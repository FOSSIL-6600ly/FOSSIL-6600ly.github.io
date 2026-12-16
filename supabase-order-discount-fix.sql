-- FOSSIL.6600ly — 주문 금액 서버 검증 버그 수정 (타임세일 [DISC:n] 할인 반영)
-- 증상: 할인 태그([DISC:n])가 붙은 상품을 주문하면 create_safe_order 가 할인 전 가격으로 합계를 계산해
--       'total_mismatch' 로 주문이 거부됨 (2026-12-17 확인 · 23개 중 6개 상품).
-- 처리: create_safe_order 안에서 단가를 [DISC:n] 만큼 할인한 값으로 계산하도록 교체.
--       그대로 다시 실행하면 되고(idempotent), 기존 데이터는 바뀌지 않습니다.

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
