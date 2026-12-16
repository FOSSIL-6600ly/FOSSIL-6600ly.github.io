-- ============================================================================
-- FOSSIL.6600ly · 보안 강화 SQL (Supabase SQL Editor에서 실행)
-- 2026-12-16 작성 · 2026-12-16 13:2x 실행용으로 수정(아래 "수정 이력" 참고)
--
-- 이 파일이 하는 일
--   1) 경매 입찰을 서버에서 원자적으로 검증하는 place_bid() 함수 (5인자)
--   2) 관리자 판별 헬퍼(is_admin) 와 관리자 감사 로그 테이블(admin_audit_logs)
--   3) 상품/주문/입찰/문의/쿠폰/프로필 테이블의 RLS 정책 정비
--      → 지금 동작하는 비회원·회원 경로는 그대로 두고, 관리자 전용 쓰기만 잠근다
--   4) 주문 금액 서버 재검증 + 재고 원자적 차감 — create_safe_order()
--   5) 주문 취소 시 포인트·쿠폰·재고 복구 — cancel_order_safe()
--
-- 실행 전 꼭 읽어 주세요
--   · 여러 번 실행해도 안전하도록 작성했습니다(IF NOT EXISTS / DROP POLICY IF EXISTS).
--   · 한 번에 다 돌아갑니다(SQL Editor에 붙여 넣고 Run).
--   · 실행 후 사이트에서 확인할 것
--       - 메인 화면 상품이 보이는지
--       - 비회원이 경매 입찰·주문을 할 수 있는지
--       - 회원이 내 주문 목록·보유 쿠폰을 보는지
--       - 관리자 계정으로 상품 등록·수정·주문 상태 변경이 되는지
--     문제가 생기면 맨 아래 "되돌리기" 섹션을 실행하면 원래 상태로 돌아갑니다.
--
-- 수정 이력 (2026-12-16, 실행 전 점검에서 발견한 문제)
--   1) bids 테이블에 "누구나 조회" 정책을 만들지 않는다.
--      bids 에는 bidder_email·bidder_phone 이 들어 있어 그대로 열면 개인정보가 공개된다.
--      공개 입찰 목록은 이미 bid_history 뷰(이름 가림 처리, owner 권한 실행)가 제공한다.
--   2) coupons 의 본인 조회·사용 정책(coupons_own_read / coupons_own_use)을 지우지 않는다.
--      지우면 회원의 보유 쿠폰 조회와 결제 시 쿠폰 사용이 막힌다.
--   3) orders 의 "본인 주문 조회"(orders_read_own_or_admin)를 유지한다.
--      지우면 회원의 내 주문 목록·후기 작성 자격 확인이 빈 목록이 된다.
--      주문 INSERT 는 check(true) 대신 "비회원은 user_id null / 회원은 auth.uid() = user_id"로 좁힌다.
--   4) 문의 INSERT 는 사이트가 로그인 후에만 쓰므로 auth.uid() = user_id 를 유지한다.
--      문의 조회는 비밀글을 작성자 본인도 볼 수 있게 유지한다.
--   5) coupons.id 는 uuid 인데 create_safe_order 가 text 변수와 비교해 오류가 났다
--      (uuid = text 연산자 없음) → id::text = v_coupon 으로 비교하고, 주문 저장 시에만 ::uuid 로 변환한다.
--      쿠폰이 유효하지 않으면 coupon_id 를 비워서 저장한다(주문은 그대로 진행).
--   6) cancel_order_safe 의 권한 확인에 구멍이 있었다. 전화번호를 null 로 넘기면
--      확인 없이 통과해 아무 주문이나 취소할 수 있었다 → 비회원은 전화번호 뒷자리 일치를 필수로 한다.
-- ============================================================================

-- ---------------------------------------------------------------------------
-- 0) 관리자 판별 헬퍼
--    (기존 is_fossil_admin() 과 같은 판정. 새 정책은 이 함수를 쓴다)
-- ---------------------------------------------------------------------------
create or replace function public.is_admin()
returns boolean
language sql
stable
as $$
  select coalesce(auth.jwt() ->> 'email', '') = 'jimingi9797@gmail.com';
$$;

grant execute on function public.is_admin() to anon, authenticated;

-- ---------------------------------------------------------------------------
-- 1) 경매 입찰 서버 검증 — place_bid()
--    · 최소 입찰가(현재 최고가 + 호가 단위, 입찰이 없으면 시작가)
--    · 마감 시각 경과 여부
--    · 마감 1분 이내 입찰이면 2분 자동 연장(사이트와 같은 규칙)
--    · 한 트랜잭션 안에서 잠그고(advisory lock) 검사 → 동시 입찰에도 최고가가 꼬이지 않음
-- ---------------------------------------------------------------------------
-- (이전 4개 인자 버전이 있으면 지우고 5개 인자 버전으로 교체 — 입찰자 전화번호 누락 방지)
drop function if exists public.place_bid(text, text, text, integer);

create or replace function public.place_bid(
  p_item_id      text,
  p_bidder_name  text,
  p_bidder_email text,
  p_bidder_phone text,
  p_amount       integer
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_note      text;
  v_start     integer := 0;
  v_step      integer := 1000;
  v_end_text  text;
  v_end       timestamptz;
  v_buynow    integer := 0;
  v_top       integer := 0;
  v_min       integer := 0;
  v_now       timestamptz := now();
  v_new_end   timestamptz;
  v_note2     text;
begin
  if p_item_id is null or length(trim(p_item_id)) = 0 then
    return jsonb_build_object('ok', false, 'error', 'item_required');
  end if;
  if coalesce(length(trim(p_bidder_name)), 0) = 0 then
    return jsonb_build_object('ok', false, 'error', 'name_required');
  end if;
  if p_amount is null or p_amount <= 0 then
    return jsonb_build_object('ok', false, 'error', 'amount_invalid');
  end if;

  -- 같은 상품에 대한 동시 입찰을 한 줄로 세운다
  perform pg_advisory_xact_lock(hashtext('fossil_bid:' || p_item_id));

  select auth_note into v_note from public.products where id::text = p_item_id for update;
  if not found then
    return jsonb_build_object('ok', false, 'error', 'item_not_found');
  end if;

  if position('[AUCTION:1]' in coalesce(v_note, '')) = 0 then
    return jsonb_build_object('ok', false, 'error', 'not_auction');
  end if;

  v_start  := coalesce(nullif(regexp_replace(coalesce((regexp_match(v_note, '\[START:([0-9]+)\]'))[1], ''), '\D', '', 'g'), '')::int, 0);
  v_step   := coalesce(nullif(regexp_replace(coalesce((regexp_match(v_note, '\[STEP:([0-9]+)\]'))[1], ''), '\D', '', 'g'), '')::int, 1000);
  v_buynow := coalesce(nullif(regexp_replace(coalesce((regexp_match(v_note, '\[BUYNOW:([0-9]+)\]'))[1], ''), '\D', '', 'g'), '')::int, 0);
  v_end_text := coalesce((regexp_match(v_note, '\[END:([^\]]+)\]'))[1], '');
  if v_step < 1 then v_step := 1000; end if;
  if v_end_text = '' then
    return jsonb_build_object('ok', false, 'error', 'no_deadline');
  end if;
  begin
    v_end := replace(trim(v_end_text), ' ', 'T')::timestamptz;
  exception when others then
    return jsonb_build_object('ok', false, 'error', 'bad_deadline');
  end;
  if v_end <= v_now then
    return jsonb_build_object('ok', false, 'error', 'closed');
  end if;

  select coalesce(max(amount), 0) into v_top from public.bids where product_id::text = p_item_id;
  if v_top > 0 then
    v_min := v_top + greatest(1, v_step);
  else
    v_min := greatest(0, v_start);
  end if;
  -- 즉시 구매가(있으면)는 그 가격 그대로 받는다
  if v_buynow > 0 and p_amount = v_buynow then
    v_min := least(v_min, v_buynow);
  end if;
  if p_amount < v_min then
    return jsonb_build_object('ok', false, 'error', 'too_low', 'min', v_min);
  end if;

  insert into public.bids (product_id, bidder_name, bidder_email, bidder_phone, amount)
  values (p_item_id, trim(p_bidder_name), nullif(trim(coalesce(p_bidder_email, '')), ''),
          nullif(trim(coalesce(p_bidder_phone, '')), ''), p_amount);

  -- 마감 1분 이내 입찰이면 2분 연장 (사이트 규칙과 동일)
  if v_end - v_now <= interval '60 seconds' then
    v_new_end := v_end + interval '2 minutes';
    v_note2 := regexp_replace(v_note, '\[END:[^\]]+\]', '[END:' || to_char(v_new_end, 'YYYY-MM-DD"T"HH24:MI:SSOF') || ']');
    update public.products set auth_note = v_note2 where id::text = p_item_id;
  else
    v_new_end := v_end;
  end if;

  return jsonb_build_object('ok', true, 'min', v_min + greatest(1, v_step),
                            'top', p_amount, 'end', to_char(v_new_end, 'YYYY-MM-DD"T"HH24:MI:SSOF'),
                            'extended', (v_end - v_now <= interval '60 seconds'));
end;
$$;

grant execute on function public.place_bid(text, text, text, text, integer) to anon, authenticated;

-- ---------------------------------------------------------------------------
-- 2) 관리자 감사 로그 (관리자 작업 영구 기록)
-- ---------------------------------------------------------------------------
create table if not exists public.admin_audit_logs (
  id          bigserial primary key,
  actor_email text,
  action      text not null,
  detail      jsonb,
  created_at  timestamptz not null default now()
);

alter table public.admin_audit_logs enable row level security;

drop policy if exists "admin_audit_read" on public.admin_audit_logs;
create policy "admin_audit_read" on public.admin_audit_logs
  for select using (public.is_admin());

drop policy if exists "admin_audit_insert" on public.admin_audit_logs;
create policy "admin_audit_insert" on public.admin_audit_logs
  for insert with check (public.is_admin());

-- ---------------------------------------------------------------------------
-- 3) RLS 정비
--    · 해당 테이블의 지금 정책을 지우고 아래 정책만 남깁니다.
--    · 비회원(anon)도 계속 되어야 하는 일: 상품 조회, 입찰(bids insert), 주문 생성,
--      비회원 주문조회(RPC track_guest_order), 공개 입찰 목록(bid_history 뷰)
--    · 회원: 내 주문 조회·내 쿠폰 조회/사용·내 프로필·문의/후기 작성
--    · 관리자만: 상품 쓰기, 주문 전체 조회·수정, 문의 답변, 회원 목록
--    · bids 는 조회 정책을 만들지 않는다 — bidder_email·bidder_phone 보호,
--      공개 목록은 bid_history 뷰가 이름을 가려서 제공한다.
-- ---------------------------------------------------------------------------
do $$
declare r record;
begin
  for r in
    select schemaname, tablename, policyname from pg_policies
    where schemaname = 'public'
      and tablename in ('products','orders','bids','inquiries','coupons','profiles')
  loop
    execute format('drop policy if exists %I on %I.%I', r.policyname, r.schemaname, r.tablename);
  end loop;
end $$;

alter table public.products   enable row level security;
alter table public.orders     enable row level security;
alter table public.bids       enable row level security;
alter table public.inquiries  enable row level security;
alter table public.coupons    enable row level security;
alter table public.profiles   enable row level security;

-- 상품: 누구나 읽기, 쓰기는 관리자만
create policy "products_read_all" on public.products for select using (true);
create policy "products_admin_write" on public.products for all
  using (public.is_admin()) with check (public.is_admin());

-- 경매 입찰: 쓰기는 누구나(비회원 입찰 유지), 수정·삭제는 관리자만, 조회 정책 없음(개인정보 보호)
create policy "bids_insert_anyone" on public.bids for insert with check (
  length(coalesce(bidder_name, '')) between 1 and 80
  and amount is not null and amount > 0
);
create policy "bids_admin_update" on public.bids for update
  using (public.is_admin()) with check (public.is_admin());
create policy "bids_admin_delete" on public.bids for delete using (public.is_admin());

-- 주문: 생성은 비회원(user_id null)·본인만, 조회는 본인·관리자, 수정·삭제는 관리자만.
--   비회원 주문조회는 security definer RPC(track_guest_order)가 대신 처리합니다.
create policy "orders_guest_insert" on public.orders for insert with check (user_id is null);
create policy "orders_insert_user"  on public.orders for insert with check (auth.uid() = user_id);
create policy "orders_read_own_or_admin" on public.orders for select
  using (auth.uid() = user_id or public.is_admin());
create policy "orders_admin_update" on public.orders for update
  using (public.is_admin()) with check (public.is_admin());
create policy "orders_admin_delete" on public.orders for delete using (public.is_admin());

-- 문의·후기: 작성은 로그인 회원만(사이트가 로그인 후에만 저장), 읽기는 공개글 전체 + 비밀글은 본인·관리자
create policy "inquiries_insert" on public.inquiries for insert with check (auth.uid() = user_id);
create policy "inquiries_read"   on public.inquiries for select using (
  coalesce(is_secret, false) = false or auth.uid() = user_id or public.is_admin()
);
create policy "inquiries_admin_update" on public.inquiries for update
  using (public.is_admin()) with check (public.is_admin());
create policy "inquiries_admin_delete" on public.inquiries for delete using (public.is_admin());

-- 쿠폰: 본인 것만 조회·사용(결제 시 is_used 갱신), 관리자는 전체
create policy "coupons_own_read" on public.coupons for select
  using (auth.uid() = user_id or public.is_admin());
create policy "coupons_own_use" on public.coupons for update
  using (auth.uid() = user_id or public.is_admin())
  with check (auth.uid() = user_id or public.is_admin());

-- 프로필: 본인 행은 읽기·쓰기, 관리자는 전체
create policy "profiles_own" on public.profiles for all
  using (public.is_admin() or auth.uid() = id)
  with check (public.is_admin() or auth.uid() = id);
create policy "profiles_admin_read" on public.profiles for select using (public.is_admin());

-- ---------------------------------------------------------------------------
-- 4) 주문 금액 서버 재검증 + 재고 원자적 차감 — create_safe_order()
--    · 클라이언트가 보낸 단가·합계를 믿지 않고 products 테이블의 실제 가격으로 다시 계산
--    · 쿠폰(coupons)·포인트(profiles.points)도 서버에서 다시 확인
--    · 재고(auth_note 안의 [STOCK:n])를 잠그고 차감 → 마지막 1개 동시 주문 방지
--    · 사이트는 RPC 미설치 시 기존 insert 로 자동 폴백하므로 실행 전에도 사이트는 정상
--    반환: { ok:true, order_id, total, ... } 또는 { ok:false, error:'...', ... }
-- ---------------------------------------------------------------------------
create or replace function public.create_safe_order(
  p_payload jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_items       jsonb := coalesce(p_payload -> 'items', '[]'::jsonb);
  v_item        jsonb;
  v_pid         text;
  v_qty         int;
  v_price       int;
  v_note        text;
  v_stock       int;
  v_subtotal    int := 0;
  v_ship        int := 0;
  v_coupon      text := nullif(trim(coalesce(p_payload ->> 'coupon_id', '')), '');
  v_coupon_uuid uuid := null;
  v_disc        int := 0;
  v_points      int := greatest(0, coalesce((p_payload ->> 'points_used')::int, 0));
  v_total       int := 0;
  v_order_id    text := nullif(trim(coalesce(p_payload ->> 'id', '')), '');
  v_uid         uuid := auth.uid();
  v_balance     int := 0;
  v_new_stock   int;
  v_disc_tag    int;
  v_unit        int;
  v_stock_done  boolean := false;
  i             int;
begin
  if v_order_id is null then
    return jsonb_build_object('ok', false, 'error', 'order_id_required');
  end if;
  if jsonb_typeof(v_items) <> 'array' or jsonb_array_length(v_items) = 0 then
    return jsonb_build_object('ok', false, 'error', 'items_required');
  end if;
  if exists (select 1 from public.orders where id = v_order_id) then
    return jsonb_build_object('ok', false, 'error', 'duplicate_order');
  end if;

  -- 1) 상품 단가·재고를 서버 값으로 다시 계산하며 한 줄씩 잠근다
  for i in 0 .. jsonb_array_length(v_items) - 1 loop
    v_item := v_items -> i;
    v_pid  := trim(coalesce(v_item ->> 'id', ''));
    v_qty  := greatest(1, coalesce((v_item ->> 'qty')::int, 1));
    if v_pid = '' then
      return jsonb_build_object('ok', false, 'error', 'item_id_required');
    end if;
    select coalesce(price, 0), auth_note into v_price, v_note
      from public.products where id::text = v_pid for update;
    if not found then
      return jsonb_build_object('ok', false, 'error', 'item_not_found', 'item', v_pid);
    end if;
    -- 재고 확인 ([STOCK:n] 태그가 없으면 재고 관리 대상 아님)
    v_stock := nullif(regexp_replace(coalesce((regexp_match(coalesce(v_note, ''), '\[STOCK:([0-9]+)\]'))[1], ''), '\D', '', 'g'), '')::int;
    if v_stock is not null and v_stock < v_qty then
      return jsonb_build_object('ok', false, 'error', 'out_of_stock', 'item', v_pid, 'stock', greatest(0, coalesce(v_stock, 0)));
    end if;
    -- 타임세일 할인([DISC:n] = n% 할인)을 서버 금액에도 그대로 적용한다 (클라이언트 effectivePrice 와 동일 규칙)
    v_disc_tag := nullif((regexp_match(coalesce(v_note, ''), '\[DISC:([0-9]{1,2})\]'))[1], '')::int;
    v_unit := case when coalesce(v_disc_tag, 0) > 0
                   then round(coalesce(v_price, 0) * (100 - v_disc_tag)::numeric / 100)::int
                   else coalesce(v_price, 0) end;
    v_subtotal := v_subtotal + greatest(0, v_unit) * v_qty;
  end loop;

  -- 2) 배송비: 클라이언트 계산값을 받되 상한선(20만 원)과 형식만 검증한다
  --    (해외 EMS 요금표를 서버에 복제하지 않기 위해 범위 검증 방식)
  v_ship := greatest(0, coalesce((p_payload ->> 'shipping')::int, 0));
  if v_ship > 200000 then
    return jsonb_build_object('ok', false, 'error', 'shipping_invalid');
  end if;

  -- 3) 쿠폰 재검증 (coupons 테이블이 있을 때만)
  --    coupons.id 는 uuid 이므로 text 와 비교할 때는 id::text 로 비교한다.
  if v_coupon is not null then
    begin
      select coalesce(discount_amount, 0), id into v_disc, v_coupon_uuid
        from public.coupons
        where id::text = v_coupon and coalesce(is_used, false) = false
        limit 1;
      if v_coupon_uuid is null then
        v_disc := 0;                                  -- 없는/이미 쓴 쿠폰 → 할인 없이 진행
      elsif v_disc > 0 then
        update public.coupons set is_used = true, used_order_id = v_order_id where id = v_coupon_uuid;
      end if;
    exception when undefined_table or undefined_column then
      v_disc := 0; v_coupon_uuid := null;
    end;
  end if;
  v_disc := least(v_disc, v_subtotal);

  -- 4) 포인트 재검증 (회원만 · 100원 단위)
  if v_points > 0 then
    if v_uid is null then
      return jsonb_build_object('ok', false, 'error', 'points_login_required');
    end if;
    if v_points % 100 <> 0 then
      return jsonb_build_object('ok', false, 'error', 'points_unit');
    end if;
    select coalesce(points, 0) into v_balance from public.profiles where id = v_uid for update;
    if v_points > coalesce(v_balance, 0) then
      return jsonb_build_object('ok', false, 'error', 'points_exceed', 'points_left', coalesce(v_balance, 0));
    end if;
    if v_points > (v_subtotal - v_disc) + v_ship then
      return jsonb_build_object('ok', false, 'error', 'points_exceed');
    end if;
  end if;

  v_total := greatest(0, (v_subtotal - v_disc) + v_ship - v_points);

  -- 5) 클라이언트가 보여 준 합계와 다르면 주문을 만들지 않는다(금액 변조 차단)
  if (p_payload ->> 'expected_total') is not null
     and coalesce((p_payload ->> 'expected_total')::int, -1) <> v_total then
    return jsonb_build_object('ok', false, 'error', 'total_mismatch', 'total', v_total);
  end if;
  if (p_payload ->> 'expected_subtotal') is not null
     and coalesce((p_payload ->> 'expected_subtotal')::int, -1) <> v_subtotal then
    return jsonb_build_object('ok', false, 'error', 'subtotal_mismatch', 'subtotal', v_subtotal);
  end if;

  -- 6) 재고 차감 (잠근 행을 그대로 갱신)
  for i in 0 .. jsonb_array_length(v_items) - 1 loop
    v_item := v_items -> i;
    v_pid  := trim(coalesce(v_item ->> 'id', ''));
    v_qty  := greatest(1, coalesce((v_item ->> 'qty')::int, 1));
    select auth_note into v_note from public.products where id::text = v_pid for update;
    v_stock := nullif(regexp_replace(coalesce((regexp_match(coalesce(v_note, ''), '\[STOCK:([0-9]+)\]'))[1], ''), '\D', '', 'g'), '')::int;
    if v_stock is not null then
      v_new_stock := greatest(0, v_stock - v_qty);
      update public.products
         set auth_note = regexp_replace(coalesce(v_note, ''), '\[STOCK:[0-9]+\]', '[STOCK:' || v_new_stock || ']')
       where id::text = v_pid;
      v_stock_done := true;
    end if;
  end loop;

  -- 7) 주문 저장 (금액은 서버 계산값으로 덮어쓴다)
  insert into public.orders (
    id, user_id, user_email, product_id, product_title, qty,
    subtotal, discount_amount, total, coupon_id, buyer_name, buyer_phone, buyer_address, status, points_used
  ) values (
    v_order_id,
    coalesce(v_uid, nullif(p_payload ->> 'user_id', '')::uuid),
    nullif(trim(coalesce(p_payload ->> 'user_email', '')), ''),
    nullif(trim(coalesce(p_payload ->> 'product_id', '')), ''),
    nullif(trim(coalesce(p_payload ->> 'product_title', '')), ''),
    coalesce((p_payload ->> 'qty')::int, 1),
    v_subtotal, v_disc, v_total, v_coupon_uuid,
    nullif(trim(coalesce(p_payload ->> 'buyer_name', '')), ''),
    nullif(trim(coalesce(p_payload ->> 'buyer_phone', '')), ''),
    (coalesce(p_payload ->> 'buyer_address', '')
      || case when v_stock_done then E'\n[STOCKDONE:1]' else '' end),
    coalesce(nullif(trim(coalesce(p_payload ->> 'status', '')), ''), 'pending'),
    v_points
  );

  -- 8) 포인트 차감
  if v_points > 0 then
    update public.profiles set points = greatest(0, coalesce(points, 0) - v_points) where id = v_uid;
  end if;

  return jsonb_build_object('ok', true, 'order_id', v_order_id, 'subtotal', v_subtotal,
                            'discount', v_disc, 'shipping', v_ship, 'points_used', v_points, 'total', v_total);
end;
$$;

grant execute on function public.create_safe_order(jsonb) to anon, authenticated;

-- ---------------------------------------------------------------------------
-- 5) 주문 취소 시 포인트·쿠폰·재고 복구 — cancel_order_safe()
--    · 권한: 관리자 / 주문 본인 / (비회원 주문이면) 전화번호 뒷자리 일치 — 셋 다 아니면 거부
--    · 이미 취소된 주문은 두 번 복구하지 않는다
-- ---------------------------------------------------------------------------
create or replace function public.cancel_order_safe(
  p_order_id text,
  p_phone    text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_order   public.orders;
  v_note    text;
  v_stock   int;
  v_uid     uuid := auth.uid();
  v_is_adm  boolean := public.is_admin();
  v_phone   text := regexp_replace(coalesce(p_phone, ''), '\D', '', 'g');
begin
  select * into v_order from public.orders where id = p_order_id for update;
  if not found then
    return jsonb_build_object('ok', false, 'error', 'not_found');
  end if;
  if coalesce(v_order.status, '') = 'cancelled' then
    return jsonb_build_object('ok', false, 'error', 'already_cancelled');
  end if;

  -- 권한 확인: 본인 주문도 아니고 관리자도 아니면 전화번호 뒷자리가 반드시 맞아야 한다
  if not v_is_adm
     and (v_order.user_id is null or v_uid is null or v_order.user_id <> v_uid) then
    if v_phone = ''
       or right(regexp_replace(coalesce(v_order.buyer_phone, ''), '\D', '', 'g'), 8) <> right(v_phone, 8) then
      return jsonb_build_object('ok', false, 'error', 'forbidden');
    end if;
  end if;

  update public.orders set status = 'cancelled' where id = p_order_id;

  -- create_safe_order 가 주문 시점에 차감한 재고([STOCKDONE:1])를 되돌린다
  if position('[STOCKDONE:1]' in coalesce(v_order.buyer_address, '')) > 0
     and position('MULTI-' in coalesce(v_order.product_id, '')) = 0 then
    select auth_note into v_note from public.products where id::text = v_order.product_id for update;
    if found then
      v_stock := nullif(regexp_replace(coalesce((regexp_match(coalesce(v_note, ''), '\[STOCK:([0-9]+)\]'))[1], ''), '\D', '', 'g'), '')::int;
      if v_stock is not null then
        update public.products
           set auth_note = regexp_replace(coalesce(v_note, ''), '\[STOCK:[0-9]+\]', '[STOCK:' || (v_stock + greatest(1, coalesce(v_order.qty, 1))) || ']')
         where id::text = v_order.product_id;
      end if;
    end if;
  end if;

  -- 포인트 복구
  if coalesce(v_order.points_used, 0) > 0 and v_order.user_id is not null then
    update public.profiles set points = coalesce(points, 0) + v_order.points_used where id = v_order.user_id;
  end if;
  -- 쿠폰 복구
  if v_order.coupon_id is not null then
    begin
      update public.coupons set is_used = false, used_order_id = null where id = v_order.coupon_id;
    exception when undefined_table or undefined_column then null;
    end;
  end if;

  return jsonb_build_object('ok', true, 'order_id', p_order_id,
                            'points_refunded', coalesce(v_order.points_used, 0),
                            'coupon_restored', v_order.coupon_id is not null);
end;
$$;

grant execute on function public.cancel_order_safe(text, text) to anon, authenticated;

-- ============================================================================
-- 되돌리기 (사이트가 동작하지 않을 때만 실행)
-- ----------------------------------------------------------------------------
-- 이 파일 3)에서 만든 정책을 지우고 원래 정책으로 되돌립니다.
--   do $$ declare r record; begin
--     for r in select policyname, tablename from pg_policies where schemaname='public'
--       and tablename in ('products','orders','bids','inquiries','coupons','profiles')
--     loop execute format('drop policy if exists %I on public.%I', r.policyname, r.tablename); end loop;
--   end $$;
--   create policy "products_read_all"        on public.products  for select using (true);
--   create policy "products_admin_write"     on public.products  for all using (is_fossil_admin()) with check (is_fossil_admin());
--   create policy "bids_insert_anyone"       on public.bids      for insert with check (true);
--   create policy "orders_insert_user"       on public.orders    for insert with check (auth.uid() = user_id);
--   create policy "guest order insert"       on public.orders    for insert with check (user_id is null);
--   create policy "orders_read_own_or_admin" on public.orders    for select using (auth.uid() = user_id or is_fossil_admin());
--   create policy "orders_admin_update"      on public.orders    for update using (is_fossil_admin());
--   create policy "inquiries_insert"         on public.inquiries for insert with check (auth.uid() = user_id);
--   create policy "inquiries_read"           on public.inquiries for select using ((not is_secret) or auth.uid() = user_id or (auth.jwt() ->> 'email') = 'jimingi9797@gmail.com');
--   create policy "inquiries_admin_update"   on public.inquiries for update using ((auth.jwt() ->> 'email') = 'jimingi9797@gmail.com');
--   create policy "coupons_own_read"         on public.coupons   for select using (auth.uid() = user_id or is_fossil_admin());
--   create policy "coupons_own_use"          on public.coupons   for update using (auth.uid() = user_id or is_fossil_admin());
--   create policy "profiles_own"             on public.profiles  for all using (auth.uid() = id) with check (auth.uid() = id);
--   create policy "profiles_admin_read"      on public.profiles  for select using ((auth.jwt() ->> 'email') = 'jimingi9797@gmail.com');
-- ============================================================================
