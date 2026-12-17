-- FOSSIL.6600ly — v33 보안 SQL 실행 검증 (테스트 데이터는 전부 되돌립니다)
-- 결과: 마지막 select 의 jsonb 한 줄
create or replace function pg_temp.v33_selftest() returns jsonb
language plpgsql
as $fn$
declare
  r        jsonb := '{}'::jsonb;
  v_id     text;
  v_price  int;
  v_title  text;
  v_ship   int;
  v_bad    int;
  v_res    jsonb;
  v_ok     jsonb;
  v_seq    text := 'T33-' || to_char(now(), 'HH24MISS');
  v_cnt    int;
  v_fn     jsonb := jsonb_build_object(
     'id', null, 'product_title', 'selftest item', 'product_id', null, 'qty', 1,
     'buyer_name', 'selftest', 'buyer_address', '[KR] (12345) test road');
begin
  -- 0) 객체 생성 확인
  r := r || jsonb_build_object('objects', jsonb_build_object(
    'rate_limit_events', (select count(*) from information_schema.tables where table_schema='public' and table_name='rate_limit_events'),
    'security_events',   (select count(*) from information_schema.tables where table_schema='public' and table_name='security_events'),
    'trg_orders',        (select count(*) from pg_trigger where tgname='orders_rate_guard'),
    'trg_inquiries',     (select count(*) from pg_trigger where tgname='inquiries_rate_guard'),
    'fn_rl_hit',         (select count(*) from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' and p.proname='rl_hit'),
    'fn_events',         (select count(*) from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' and p.proname='admin_security_events'),
    'fn_cso_secdef',     (select bool_or(p.prosecdef) from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='public' and p.proname='create_safe_order')
  ));

  -- 테스트용 판매중 상품
  select id::text, coalesce(price,0), coalesce(title,'') into v_id, v_price, v_title
    from public.products where status = 'sale' order by created_at desc limit 1;
  r := r || jsonb_build_object('product', v_id, 'price', v_price);
  if v_id is null then
    return r || jsonb_build_object('error', 'no sale product');
  end if;
  v_ship := case when v_price >= 70000 then 0 else 4000 end;
  v_bad  := case when v_ship = 0 then 4000 else 0 end;   -- 일부러 틀린 배송비

  -- (a) 국내 배송비 변조: 기대값과 다른 배송비 → 거부
  v_res := public.create_safe_order(v_fn || jsonb_build_object(
    'id', v_seq || '-A', 'product_id', v_id, 'items', jsonb_build_array(jsonb_build_object('id', v_id, 'qty', 1)),
    'shipping', v_bad, 'expected_subtotal', v_price, 'expected_total', v_price + v_bad,
    'buyer_phone', '01000000000'));
  r := r || jsonb_build_object('a_shipping_tamper', v_res);

  -- (b) 합계 변조: 배송비 정상, 합계 +1000 → 거부
  v_res := public.create_safe_order(v_fn || jsonb_build_object(
    'id', v_seq || '-B', 'product_id', v_id, 'items', jsonb_build_array(jsonb_build_object('id', v_id, 'qty', 1)),
    'shipping', v_ship, 'expected_subtotal', v_price, 'expected_total', v_price + v_ship + 1000,
    'buyer_phone', '01000000000'));
  r := r || jsonb_build_object('b_total_tamper', v_res);

  -- (c) 없는 쿠폰 → 거부
  v_res := public.create_safe_order(v_fn || jsonb_build_object(
    'id', v_seq || '-C', 'product_id', v_id, 'items', jsonb_build_array(jsonb_build_object('id', v_id, 'qty', 1)),
    'shipping', v_ship, 'expected_subtotal', v_price, 'expected_total', v_price + v_ship,
    'coupon_id', '00000000-0000-0000-0000-000000000000', 'buyer_phone', '01000000000'));
  r := r || jsonb_build_object('c_coupon_missing', v_res);

  -- (d) 해외(US) 배송비 0 → 거부
  v_res := public.create_safe_order(v_fn || jsonb_build_object(
    'id', v_seq || '-D', 'product_id', v_id, 'items', jsonb_build_array(jsonb_build_object('id', v_id, 'qty', 1)),
    'shipping', 0, 'expected_subtotal', v_price, 'expected_total', v_price,
    'buyer_phone', '01000000000', 'buyer_address', '[US] (94104) market st'));
  r := r || jsonb_build_object('d_overseas_tamper', v_res);

  -- (e) 국내 정상값 → 통과해야 한다 (서브트랜잭션에서 되돌림)
  begin
    v_ok := public.create_safe_order(v_fn || jsonb_build_object(
      'id', v_seq || '-E', 'product_id', v_id, 'items', jsonb_build_array(jsonb_build_object('id', v_id, 'qty', 1)),
      'shipping', v_ship, 'expected_subtotal', v_price, 'expected_total', v_price + v_ship,
      'buyer_phone', '01000000002'));
    raise exception 'ROLLBACK_SELFTEST' using errcode = 'ZZ900';
  exception when others then
    if sqlstate = 'ZZ900' then
      r := r || jsonb_build_object('e_happy_kr', v_ok);
    else
      r := r || jsonb_build_object('e_happy_kr', jsonb_build_object('error', sqlstate || ':' || sqlerrm));
    end if;
  end;

  -- (f) 해외 정상값(US 38,000) → 통과해야 한다 (되돌림)
  begin
    v_ok := public.create_safe_order(v_fn || jsonb_build_object(
      'id', v_seq || '-F', 'product_id', v_id, 'items', jsonb_build_array(jsonb_build_object('id', v_id, 'qty', 1)),
      'shipping', 38000, 'expected_subtotal', v_price, 'expected_total', v_price + 38000,
      'buyer_phone', '01000000001', 'buyer_address', '[US] (94104) market st'));
    raise exception 'ROLLBACK_SELFTEST' using errcode = 'ZZ900';
  exception when others then
    if sqlstate = 'ZZ900' then
      r := r || jsonb_build_object('f_happy_us', v_ok);
    else
      r := r || jsonb_build_object('f_happy_us', jsonb_build_object('error', sqlstate || ':' || sqlerrm));
    end if;
  end;

  -- (g) 속도 제한 함수: 3회 true, 4회째 false
  r := r || jsonb_build_object('g_rl_hit', jsonb_build_array(
    public.rl_hit('selftest', v_seq, 600, 3),
    public.rl_hit('selftest', v_seq, 600, 3),
    public.rl_hit('selftest', v_seq, 600, 3),
    public.rl_hit('selftest', v_seq, 600, 3)));

  -- (h) 문의 트리거: 60초에 4건 중 4번째는 막혀야 한다
  begin
    for i in 1..4 loop
      insert into public.inquiries (id, user_id, author_name, title, body, is_secret)
      values ('TST33-' || i, null, 'selftest', 'test ' || i, 'body ' || i, true);
    end loop;
    r := r || jsonb_build_object('h_inquiry_4th', 'NOT_BLOCKED');
  exception when others then
    r := r || jsonb_build_object('h_inquiry_4th', sqlstate || ':' || sqlerrm);
  end;

  -- (i) 이상 징후 기록
  select count(*) into v_cnt from public.security_events where created_at > now() - interval '10 minutes';
  r := r || jsonb_build_object('i_events', v_cnt,
    'i_kinds', (select coalesce(jsonb_agg(distinct kind), '[]'::jsonb) from public.security_events where created_at > now() - interval '10 minutes'));

  -- (j) 실제 주문·문의·재고가 남지 않았는지
  select count(*) into v_cnt from public.orders where id like v_seq || '%';
  r := r || jsonb_build_object('j_orders_left', v_cnt);
  select count(*) into v_cnt from public.inquiries where id like 'TST33-%';
  r := r || jsonb_build_object('j_inquiries_left', v_cnt);

  return r;
end;
$fn$;

select pg_temp.v33_selftest();
