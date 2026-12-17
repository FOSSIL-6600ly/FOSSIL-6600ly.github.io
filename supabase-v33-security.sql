-- FOSSIL.6600ly — v33 보안 강화 SQL (2026-12-18)
--  1) DB 단 속도 제한·중복 제출 차단 (주문·문의)  — 봇/연타로 상점이 막히지 않게
--  2) 이상 징후 기록 테이블 security_events + 관리자 전용 조회 RPC
--  3) create_safe_order 서버 금액 재검증 확장
--     · 쿠폰: 최소 주문 금액·본인 쿠폰·만료를 서버에서 다시 확인
--     · 배송비: 국내/해외 요금표를 서버가 다시 계산해 변조 차단
--     · 합계·상품합계 불일치, 배송비 변조, 쿠폰 오용은 거부하고 기록에 남긴다
--  4) 상품 사진 복제 방지(프론트)와 함께 쓰는 서버 측 안전장치
--  · 여러 번 실행해도 안전(idempotent)합니다. 기존 주문·상품 데이터는 바뀌지 않습니다.

-- ===========================================================================
-- 1) 속도 제한 저장소
-- ===========================================================================
create table if not exists public.rate_limit_events (
  id         bigserial primary key,
  scope      text not null,
  rl_key     text not null,
  created_at timestamptz not null default now()
);
create index if not exists rate_limit_events_lookup
  on public.rate_limit_events (scope, rl_key, created_at desc);

alter table public.rate_limit_events enable row level security;
-- 정책 없음: security definer 함수만 읽고 쓴다(손님·관리자 모두 직접 접근 불가)

-- 이상 징후 기록 (관리자만 조회)
create table if not exists public.security_events (
  id         bigserial primary key,
  kind       text not null,          -- rate_limited · duplicate · total_mismatch · shipping_mismatch · coupon_invalid ...
  scope      text,                   -- order · inquiry · review
  actor      text,                   -- 회원 uuid·전화번호 해시 (원문 저장 안 함)
  detail     jsonb,
  created_at timestamptz not null default now()
);
create index if not exists security_events_recent on public.security_events (created_at desc);

alter table public.security_events enable row level security;
drop policy if exists "security_events_admin_read" on public.security_events;
create policy "security_events_admin_read" on public.security_events
  for select using (public.is_admin());

-- 기록 함수 (실패해도 본 작업을 막지 않는다)
create or replace function public.log_security_event(
  p_kind text, p_scope text, p_actor text, p_detail jsonb default '{}'::jsonb
) returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.security_events (kind, scope, actor, detail)
  values (left(coalesce(p_kind, 'unknown'), 60), left(coalesce(p_scope, ''), 40), left(coalesce(p_actor, ''), 80), coalesce(p_detail, '{}'::jsonb));
exception when others then
  null;   -- 기록 실패는 삼킨다
end;
$$;

grant execute on function public.log_security_event(text, text, text, jsonb) to anon, authenticated;

-- 창(window) 안의 횟수를 세고, 한도 안이면 1건 기록하며 true 를 돌려준다
create or replace function public.rl_hit(
  p_scope text, p_key text, p_window_sec int, p_max int
) returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare v_n int;
begin
  if p_key is null or p_key = '' then p_key := 'anon'; end if;
  -- 가끔 오래된 기록을 정리한다(매번 지우면 느려진다)
  if random() < 0.02 then
    delete from public.rate_limit_events where created_at < now() - interval '1 hour';
  end if;
  select count(*) into v_n
    from public.rate_limit_events
   where scope = p_scope
     and rl_key = p_key
     and created_at > now() - (greatest(1, p_window_sec) || ' seconds')::interval;
  if v_n >= greatest(1, p_max) then
    return false;
  end if;
  insert into public.rate_limit_events (scope, rl_key) values (p_scope, p_key);
  return true;
end;
$$;

grant execute on function public.rl_hit(text, text, int, int) to anon, authenticated;

-- ===========================================================================
-- 2) 주문·문의 트리거 (어떤 경로로 들어와도 적용: 사이트·직접 REST 호출 모두)
-- ===========================================================================
create or replace function public.guard_order_insert()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_key   text;
  v_dup   int;
begin
  v_key := coalesce(nullif(coalesce(new.user_id::text, ''), ''),
                    'ph:' || md5(coalesce(new.buyer_phone, '') || '|' || coalesce(new.buyer_name, '')));
  -- 같은 사람이 10분에 5건을 넘기면 막는다
  if not public.rl_hit('order', v_key, 600, 5) then
    perform public.log_security_event('rate_limited', 'order', v_key,
      jsonb_build_object('order_id', new.id, 'product_id', new.product_id, 'total', new.total));
    raise exception 'Too many orders in a short time. Please try again in a few minutes.'
      using errcode = 'P0001';
  end if;
  -- 같은 상품·같은 사람이 60초 안에 또 주문하면 연타(중복 제출)로 본다
  select count(*) into v_dup
    from public.orders o
   where coalesce(o.user_id::text, 'ph:' || md5(coalesce(o.buyer_phone, '') || '|' || coalesce(o.buyer_name, ''))) = v_key
     and coalesce(o.product_id, '') = coalesce(new.product_id, '')
     and o.created_at > now() - interval '60 seconds';
  if v_dup > 0 then
    perform public.log_security_event('duplicate', 'order', v_key,
      jsonb_build_object('order_id', new.id, 'product_id', new.product_id));
    raise exception 'This order was already received. Please check your order list.'
      using errcode = 'P0001';
  end if;
  return new;
end;
$$;

drop trigger if exists orders_rate_guard on public.orders;
create trigger orders_rate_guard
  before insert on public.orders
  for each row execute function public.guard_order_insert();

create or replace function public.guard_inquiry_insert()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid text;
  v_dup int;
begin
  v_uid := coalesce(new.user_id::text, auth.uid()::text, 'anon');
  -- 60초에 3건을 넘거나 1시간에 20건을 넘으면 막는다
  if not public.rl_hit('inquiry', v_uid, 60, 3)
     or not public.rl_hit('inquiry-h', v_uid, 3600, 20) then
    perform public.log_security_event('rate_limited', 'inquiry', v_uid,
      jsonb_build_object('inquiry_id', new.id, 'title', left(coalesce(new.title, ''), 80)));
    raise exception 'Too many messages in a short time. Please try again later.'
      using errcode = 'P0001';
  end if;
  -- 같은 사람이 같은 내용을 10분 안에 다시 올리면 중복으로 본다
  if length(coalesce(new.body, '')) > 0 then
    select count(*) into v_dup
      from public.inquiries q
     where coalesce(q.user_id::text, 'anon') = v_uid
       and coalesce(q.body, '') = coalesce(new.body, '')
       and q.created_at > now() - interval '10 minutes';
    if v_dup > 0 then
      perform public.log_security_event('duplicate', 'inquiry', v_uid,
        jsonb_build_object('inquiry_id', new.id, 'title', left(coalesce(new.title, ''), 80)));
      raise exception 'This message was already sent. Please check the list below.'
        using errcode = 'P0001';
    end if;
  end if;
  return new;
end;
$$;

drop trigger if exists inquiries_rate_guard on public.inquiries;
create trigger inquiries_rate_guard
  before insert on public.inquiries
  for each row execute function public.guard_inquiry_insert();

-- ===========================================================================
-- 3) create_safe_order — 서버 금액 재검증 확장
--    (기존 버전과 같은 계약을 유지하고 쿠폰·배송비 검증과 기록을 더한다)
-- ===========================================================================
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
  v_ship_expect int := -1;
  v_country     text := 'KR';
  v_addr        text := coalesce(p_payload ->> 'buyer_address', '');
  v_coupon      text := nullif(trim(coalesce(p_payload ->> 'coupon_id', '')), '');
  v_coupon_uuid uuid := null;
  v_coupon_min  int := 0;
  v_coupon_uid  uuid := null;
  v_coupon_exp  timestamptz := null;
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
  v_actor       text;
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

  v_actor := coalesce(nullif(coalesce(v_uid::text, ''), ''), 'ph:' || md5(coalesce(p_payload ->> 'buyer_phone', '')));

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
    v_stock := nullif(regexp_replace(coalesce((regexp_match(coalesce(v_note, ''), '\[STOCK:([0-9]+)\]'))[1], ''), '\D', '', 'g'), '')::int;
    if v_stock is not null and v_stock < v_qty then
      return jsonb_build_object('ok', false, 'error', 'out_of_stock', 'item', v_pid, 'stock', greatest(0, coalesce(v_stock, 0)));
    end if;
    -- 타임세일 할인([DISC:n] = n% 할인)을 서버 금액에도 그대로 적용한다 (클라이언트와 같은 규칙)
    v_disc_tag := nullif((regexp_match(coalesce(v_note, ''), '\[DISC:([0-9]{1,2})\]'))[1], '')::int;
    v_unit := case when coalesce(v_disc_tag, 0) > 0
                   then round(coalesce(v_price, 0) * (100 - v_disc_tag)::numeric / 100)::int
                   else coalesce(v_price, 0) end;
    v_subtotal := v_subtotal + greatest(0, v_unit) * v_qty;
  end loop;

  -- 2) 배송비: 서버가 국가·상품합계로 다시 계산해 비교한다
  --    (주소 앞머리의 [KR] 같은 국가 표기를 읽는다)
  v_country := upper(coalesce((regexp_match(v_addr, '^\s*\[([^\]]{1,40})\]'))[1], ''));
  v_ship := greatest(0, coalesce((p_payload ->> 'shipping')::int, 0));

  if v_country = 'KR' then
    if v_subtotal >= 70000 then
      v_ship_expect := 0;                                   -- 국내 7만 원 이상 무료
    elsif v_ship in (4000, 5000) then
      v_ship_expect := v_ship;                              -- 국내 기본 4,000 / 제주·도서산간 5,000
    else
      v_ship_expect := 4000;
    end if;
  elsif v_country = '' then
    v_ship_expect := -1;                                    -- 국가 표기가 없는 옛 형식은 단정하지 않는다
  else
    v_ship_expect := case v_country
      when 'SG' then 16500 when 'CN' then 20000 when 'MY' then 23000
      when 'TW' then 25500 when 'TH' then 25500 when 'VN' then 25500 when 'PH' then 25500
      when 'ID' then 26500 when 'HK' then 28000 when 'MO' then 28000 when 'JP' then 28500
      when 'IN' then 29000 when 'ES' then 33500 when 'CA' then 36000 when 'FR' then 36000
      when 'NZ' then 36500 when 'US' then 38000 when 'RU' then 39500 when 'AU' then 40500
      when 'GB' then 42000 when 'IT' then 42000 when 'NL' then 42000 when 'BE' then 42000
      when 'AT' then 42000 when 'CH' then 42000 when 'SE' then 42000 when 'NO' then 42000
      when 'DK' then 42000 when 'FI' then 42000 when 'PL' then 42000 when 'CZ' then 42000
      when 'PT' then 42000 when 'IE' then 42000 when 'GR' then 42000 when 'HU' then 42000
      when 'SK' then 42000 when 'UA' then 42000 when 'DE' then 50000
      when 'AE' then 52500 when 'SA' then 52500 when 'QA' then 52500 when 'IL' then 52500
      when 'TR' then 52500 when 'EG' then 52500 when 'ZA' then 52500 when 'MX' then 52500
      when 'BR' then 52500 when 'AR' then 52500 when 'CL' then 52500 when 'CO' then 52500
      when 'PE' then 52500 else 52500 end;
  end if;

  if v_ship_expect >= 0 and v_ship <> v_ship_expect then
    perform public.log_security_event('shipping_mismatch', 'order', v_actor,
      jsonb_build_object('order_id', v_order_id, 'country', v_country,
                         'sent', v_ship, 'expected', v_ship_expect, 'subtotal', v_subtotal));
    return jsonb_build_object('ok', false, 'error', 'shipping_mismatch', 'shipping', v_ship_expect);
  end if;
  if v_ship > 200000 then
    return jsonb_build_object('ok', false, 'error', 'shipping_invalid');
  end if;

  -- 3) 쿠폰 재검증: 없는/이미 쓴/남의/최소금액 미달/만료 쿠폰은 할인 없이 진행하지 않고 거부한다
  if v_coupon is not null then
    begin
      select coalesce(discount_amount, 0), id, coalesce(min_order_amount, 0), user_id
        into v_disc, v_coupon_uuid, v_coupon_min, v_coupon_uid
        from public.coupons
        where id::text = v_coupon and coalesce(is_used, false) = false
        limit 1;
      -- 만료일 칸이 있는 스키마에서만 읽는다
      begin
        execute 'select expires_at from public.coupons where id::text = $1' into v_coupon_exp using v_coupon;
      exception when undefined_column or others then
        v_coupon_exp := null;
      end;
      if v_coupon_uuid is null then
        perform public.log_security_event('coupon_invalid', 'order', v_actor,
          jsonb_build_object('order_id', v_order_id, 'coupon', v_coupon, 'reason', 'not_found_or_used'));
        return jsonb_build_object('ok', false, 'error', 'coupon_invalid');
      end if;
      -- 남의 쿠폰 사용 차단 (쿠폰에 주인 칸이 있을 때만)
      if v_coupon_uid is not null and v_uid is not null and v_coupon_uid <> v_uid then
        perform public.log_security_event('coupon_invalid', 'order', v_actor,
          jsonb_build_object('order_id', v_order_id, 'coupon', v_coupon, 'reason', 'not_owner'));
        return jsonb_build_object('ok', false, 'error', 'coupon_not_owner');
      end if;
      if v_coupon_exp is not null and v_coupon_exp < now() then
        perform public.log_security_event('coupon_invalid', 'order', v_actor,
          jsonb_build_object('order_id', v_order_id, 'coupon', v_coupon, 'reason', 'expired'));
        return jsonb_build_object('ok', false, 'error', 'coupon_expired');
      end if;
      if v_coupon_min > 0 and v_subtotal < v_coupon_min then
        perform public.log_security_event('coupon_invalid', 'order', v_actor,
          jsonb_build_object('order_id', v_order_id, 'coupon', v_coupon, 'reason', 'min_not_met',
                             'subtotal', v_subtotal, 'min', v_coupon_min));
        return jsonb_build_object('ok', false, 'error', 'coupon_min_not_met', 'min', v_coupon_min);
      end if;
      if v_disc > 0 then
        update public.coupons set is_used = true, used_order_id = v_order_id where id = v_coupon_uuid;
      end if;
    exception when undefined_table or undefined_column then
      v_disc := 0; v_coupon_uuid := null;
    end;
  end if;
  v_disc := least(greatest(0, v_disc), v_subtotal);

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
      perform public.log_security_event('points_invalid', 'order', v_actor,
        jsonb_build_object('order_id', v_order_id, 'points', v_points, 'balance', coalesce(v_balance, 0)));
      return jsonb_build_object('ok', false, 'error', 'points_exceed', 'points_left', coalesce(v_balance, 0));
    end if;
    if v_points > (v_subtotal - v_disc) + v_ship then
      return jsonb_build_object('ok', false, 'error', 'points_exceed');
    end if;
  end if;

  v_total := greatest(0, (v_subtotal - v_disc) + v_ship - v_points);

  -- 5) 클라이언트가 보여 준 합계와 다르면 주문을 만들지 않는다(금액 변조 차단) + 기록
  if (p_payload ->> 'expected_total') is not null
     and coalesce((p_payload ->> 'expected_total')::int, -1) <> v_total then
    perform public.log_security_event('total_mismatch', 'order', v_actor,
      jsonb_build_object('order_id', v_order_id, 'sent', (p_payload ->> 'expected_total'),
                         'expected', v_total, 'subtotal', v_subtotal, 'discount', v_disc,
                         'shipping', v_ship, 'points', v_points));
    return jsonb_build_object('ok', false, 'error', 'total_mismatch', 'total', v_total);
  end if;
  if (p_payload ->> 'expected_subtotal') is not null
     and coalesce((p_payload ->> 'expected_subtotal')::int, -1) <> v_subtotal then
    perform public.log_security_event('subtotal_mismatch', 'order', v_actor,
      jsonb_build_object('order_id', v_order_id, 'sent', (p_payload ->> 'expected_subtotal'),
                         'expected', v_subtotal));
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

-- ===========================================================================
-- 4) 관리자용: 최근 이상 징후 조회 (사이트 화면 연결은 다음 단계)
-- ===========================================================================
create or replace function public.admin_security_events(p_limit int default 50)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare v_out jsonb;
begin
  if not public.is_admin() then
    return jsonb_build_object('ok', false, 'error', 'admin only');
  end if;
  select coalesce(jsonb_agg(x), '[]'::jsonb) into v_out
    from (
      select id, kind, scope, actor, detail, created_at
        from public.security_events
       order by created_at desc
       limit greatest(1, least(coalesce(p_limit, 50), 200))
    ) x;
  return jsonb_build_object('ok', true, 'events', v_out);
end;
$$;

grant execute on function public.admin_security_events(int) to authenticated;

-- 끝.
