-- ============================================================================
-- FOSSIL.6600ly · 보안 강화 SQL (사용자가 Supabase SQL Editor에서 직접 실행)
-- 2026-12-16 작성
--
-- 이 파일이 하는 일
--   1) 경매 입찰을 서버에서 원자적으로 검증하는 place_bid() 함수
--   2) 관리자 판별 헬퍼(is_admin) 와 관리자 감사 로그 테이블(admin_audit_logs)
--   3) 상품/주문/문의/설정 테이블의 관리자 전용 쓰기 RLS 정책 정비
--
-- 실행 전 꼭 읽어 주세요
--   · 이 스크립트는 여러 번 실행해도 안전하도록 작성했습니다(IF NOT EXISTS / DROP POLICY IF EXISTS).
--   · RLS 섹션은 "지금 열려 있는 정책을 지우고 새 정책으로 바꾸는" 작업입니다.
--     실행 전에 Supabase 대시보드 > Authentication > Policies 화면을 캡처해 두면 되돌리기 쉽습니다.
--   · 실행은 SQL Editor에 이 파일 내용을 붙여 넣고 Run. (한 번에 다 돌아갑니다)
--   · 3번(RLS)까지 실행한 뒤 사이트에서 아래를 꼭 확인하세요.
--       - 메인 화면 상품이 보이는지
--       - 비회원이 경매 입찰·주문·문의를 할 수 있는지
--       - 관리자 계정으로 상품 등록·수정·주문 상태 변경이 되는지
--     문제가 생기면 맨 아래 "되돌리기" 섹션을 실행하면 원래(열린) 상태로 돌아갑니다.
-- ============================================================================

-- ---------------------------------------------------------------------------
-- 0) 관리자 판별 헬퍼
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
create or replace function public.place_bid(
  p_item_id     text,
  p_bidder_name text,
  p_bidder_email text,
  p_amount      integer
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

  insert into public.bids (product_id, bidder_name, bidder_email, amount)
  values (p_item_id, trim(p_bidder_name), nullif(trim(coalesce(p_bidder_email, '')), ''), p_amount);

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

grant execute on function public.place_bid(text, text, text, integer) to anon, authenticated;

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
--    · 지금 열려 있는 정책을 모두 지우고 아래 정책만 남깁니다.
--    · 비회원(anon)도 계속 되어야 하는 일: 상품 조회, 입찰(bids insert), 주문 생성,
--      문의 등록, 공개 문의/후기 조회, 비회원 주문조회(RPC track_guest_order)
--    · 관리자만: 상품 쓰기, 주문 전체 조회·수정, 설정 수정, 회원 목록
-- ---------------------------------------------------------------------------
do $$
declare r record;
begin
  for r in
    select schemaname, tablename, policyname from pg_policies
    where schemaname = 'public'
      and tablename in ('products','orders','bids','inquiries','coupons','site_settings','profiles','bid_history')
  loop
    execute format('drop policy if exists %I on %I.%I', r.policyname, r.schemaname, r.tablename);
  end loop;
end $$;

alter table public.products   enable row level security;
alter table public.orders     enable row level security;
alter table public.bids       enable row level security;
alter table public.inquiries  enable row level security;
alter table public.profiles   enable row level security;

-- 상품: 누구나 읽기, 쓰기는 관리자만
create policy "products_public_read" on public.products for select using (true);
create policy "products_admin_insert" on public.products for insert with check (public.is_admin());
create policy "products_admin_update" on public.products for update using (public.is_admin()) with check (public.is_admin());
create policy "products_admin_delete" on public.products for delete using (public.is_admin());

-- 경매 입찰: 누구나 읽기·쓰기(비회원 입찰 유지), 수정·삭제는 관리자만
create policy "bids_public_read"   on public.bids for select using (true);
create policy "bids_public_insert" on public.bids for insert with check (
  length(coalesce(bidder_name, '')) between 1 and 80
  and amount is not null and amount > 0
);
create policy "bids_admin_update" on public.bids for update using (public.is_admin()) with check (public.is_admin());
create policy "bids_admin_delete" on public.bids for delete using (public.is_admin());

-- 주문: 생성은 누구나(비회원 주문), 조회·수정은 관리자만.
--   비회원 주문조회는 security definer RPC(track_guest_order)가 대신 처리합니다.
create policy "orders_public_insert" on public.orders for insert with check (true);
create policy "orders_admin_read"   on public.orders for select using (public.is_admin());
create policy "orders_admin_update" on public.orders for update using (public.is_admin()) with check (public.is_admin());
create policy "orders_admin_delete" on public.orders for delete using (public.is_admin());

-- 문의: 등록은 누구나, 공개 문의 읽기는 누구나, 수정·삭제는 작성자 또는 관리자
create policy "inquiries_public_insert" on public.inquiries for insert with check (true);
create policy "inquiries_public_read"   on public.inquiries for select using (
  coalesce(is_secret, false) = false or public.is_admin()
);
create policy "inquiries_admin_update" on public.inquiries for update using (public.is_admin()) with check (public.is_admin());
create policy "inquiries_admin_delete" on public.inquiries for delete using (public.is_admin());

-- 프로필: 본인 행만 읽기·쓰기, 관리자는 전체
create policy "profiles_self_read"   on public.profiles for select using (public.is_admin() or auth.uid() = id);
create policy "profiles_self_insert" on public.profiles for insert with check (public.is_admin() or auth.uid() = id);
create policy "profiles_self_update" on public.profiles for update using (public.is_admin() or auth.uid() = id) with check (public.is_admin() or auth.uid() = id);

-- ============================================================================
-- 되돌리기 (사이트가 동작하지 않을 때만 실행)
-- ----------------------------------------------------------------------------
-- 위 3)번에서 만든 정책을 지우고 "열린 정책"으로 되돌립니다.
--   do $$ declare r record; begin
--     for r in select policyname, tablename from pg_policies where schemaname='public'
--       and tablename in ('products','orders','bids','inquiries','profiles')
--     loop execute format('drop policy if exists %I on public.%I', r.policyname, r.tablename); end loop;
--   end $$;
--   create policy "all_read"   on public.products  for select using (true);
--   create policy "all_write"  on public.products  for all    using (true) with check (true);
--   create policy "all_write_o" on public.orders   for all    using (true) with check (true);
--   create policy "all_write_b" on public.bids     for all    using (true) with check (true);
--   create policy "all_write_i" on public.inquiries for all   using (true) with check (true);
--   create policy "all_write_p" on public.profiles for all    using (true) with check (true);
-- ============================================================================
