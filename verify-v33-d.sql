-- FOSSIL.6600ly — v33 보안 SQL 최종 검증 (v2 배송비 규칙 반영)
-- 테스트로 만든 주문·문의는 전부 되돌립니다.
create or replace function pg_temp.v33_selftest2() returns jsonb
language plpgsql
as $fn$
declare
  r        jsonb := '{}'::jsonb;
  v_id     text;
  v_price  int;
  v_id2    text;
  v_price2 int;
  v_ship   int;
  v_bad    int;
  v_res    jsonb;
  v_ok     jsonb;
  v_seq    text := 'T34-' || to_char(now(), 'HH24MISS');
  v_cnt    int;
  v_base   jsonb := jsonb_build_object(
     'product_title', 'selftest item', 'qty', 1,
     'buyer_name', 'selftest', 'buyer_address', '[KR] (12345) test road');
begin
  -- 정규식 확인: [STOCK:n] / [DISC:n] 이 SQL 안에서 그대로 읽히는지
  r := r || jsonb_build_object('regex', jsonb_build_object(
    'stock', (regexp_match('[STOCK:7]', '\[STOCK:([0-9]+)\]'))[1],
    'disc',  (regexp_match('[DISC:15]', '\[DISC:([0-9]{1,2})\]'))[1]
  ));

  -- 국내 유료 배송 상품(7만 원 미만)과 무료 배송 상품(7만 원 이상)
  select id::text, coalesce(price,0) into v_id, v_price
    from public.products where status = 'sale' order by price asc limit 1;
  select id::text, coalesce(price,0) into v_id2, v_price2
    from public.products where status = 'sale' order by price desc limit 1;
  r := r || jsonb_build_object('cheap', v_id, 'cheapPrice', v_price, 'pricey', v_id2, 'priceyPrice', v_price2);

  if v_price is null or v_id is null then
    return r || jsonb_build_object('error', 'no sale product');
  end if;

  -- (a) 저가 상품 · 국내 배송비 0 변조 → 거부
  v_res := public.create_safe_order(v_base || jsonb_build_object(
    'id', v_seq || '-A', 'product_id', v_id, 'items', jsonb_build_array(jsonb_build_object('id', v_id, 'qty', 1)),
    'shipping', 0, 'expected_subtotal', v_price, 'expected_total', v_price, 'buyer_phone', '01000000010'));
  r := r || jsonb_build_object('a_cheap_ship0', v_res);

  -- (b) 저가 상품 · 국내 배송비 5,000(제주) → 통과해야 한다 (되돌림)
  begin
    v_ok := public.create_safe_order(v_base || jsonb_build_object(
      'id', v_seq || '-B', 'product_id', v_id, 'items', jsonb_build_array(jsonb_build_object('id', v_id, 'qty', 1)),
      'shipping', 5000, 'expected_subtotal', v_price, 'expected_total', v_price + 5000, 'buyer_phone', '01000000011'));
    raise exception 'ROLLBACK_SELFTEST' using errcode = 'ZZ900';
  exception when others then
    if sqlstate = 'ZZ900' then r := r || jsonb_build_object('b_cheap_island5000', v_ok);
    else r := r || jsonb_build_object('b_cheap_island5000', jsonb_build_object('error', sqlstate || ':' || sqlerrm)); end if;
  end;

  -- (c) 저가 상품 · 국내 배송비 4,000 정상 → 통과 (되돌림)
  begin
    v_ok := public.create_safe_order(v_base || jsonb_build_object(
      'id', v_seq || '-C', 'product_id', v_id, 'items', jsonb_build_array(jsonb_build_object('id', v_id, 'qty', 1)),
      'shipping', 4000, 'expected_subtotal', v_price, 'expected_total', v_price + 4000, 'buyer_phone', '01000000012'));
    raise exception 'ROLLBACK_SELFTEST' using errcode = 'ZZ900';
  exception when others then
    if sqlstate = 'ZZ900' then r := r || jsonb_build_object('c_cheap_kr4000', v_ok);
    else r := r || jsonb_build_object('c_cheap_kr4000', jsonb_build_object('error', sqlstate || ':' || sqlerrm)); end if;
  end;

  -- (d) 고가 상품(7만 원 이상) · 배송비 4,000 → 거부 (무료여야 함)
  if v_price2 >= 70000 then
    v_res := public.create_safe_order(v_base || jsonb_build_object(
      'id', v_seq || '-D', 'product_id', v_id2, 'items', jsonb_build_array(jsonb_build_object('id', v_id2, 'qty', 1)),
      'shipping', 4000, 'expected_subtotal', v_price2, 'expected_total', v_price2 + 4000, 'buyer_phone', '01000000013'));
    r := r || jsonb_build_object('d_pricey_ship4000', v_res);
  end if;

  -- (e) 해외(캐나다) 36,000 정상 → 통과 (되돌림)
  begin
    v_ok := public.create_safe_order(v_base || jsonb_build_object(
      'id', v_seq || '-E', 'product_id', v_id, 'items', jsonb_build_array(jsonb_build_object('id', v_id, 'qty', 1)),
      'shipping', 36000, 'expected_subtotal', v_price, 'expected_total', v_price + 36000,
      'buyer_phone', '01000000014', 'buyer_address', '[CA] (M5V 2T6) king st'));
    raise exception 'ROLLBACK_SELFTEST' using errcode = 'ZZ900';
  exception when others then
    if sqlstate = 'ZZ900' then r := r || jsonb_build_object('e_ca_36000', v_ok);
    else r := r || jsonb_build_object('e_ca_36000', jsonb_build_object('error', sqlstate || ':' || sqlerrm)); end if;
  end;

  -- (f) 해외 자유 입력 국가명('[Canada]') 52,500 정상 → 통과 (되돌림)
  begin
    v_ok := public.create_safe_order(v_base || jsonb_build_object(
      'id', v_seq || '-F', 'product_id', v_id, 'items', jsonb_build_array(jsonb_build_object('id', v_id, 'qty', 1)),
      'shipping', 52500, 'expected_subtotal', v_price, 'expected_total', v_price + 52500,
      'buyer_phone', '01000000015', 'buyer_address', '[Canada] (M5V 2T6) king st'));
    raise exception 'ROLLBACK_SELFTEST' using errcode = 'ZZ900';
  exception when others then
    if sqlstate = 'ZZ900' then r := r || jsonb_build_object('f_other_named', v_ok);
    else r := r || jsonb_build_object('f_other_named', jsonb_build_object('error', sqlstate || ':' || sqlerrm)); end if;
  end;

  -- (g) 속도 제한: 3회 true, 4회째 false
  r := r || jsonb_build_object('g_rl_hit', jsonb_build_array(
    public.rl_hit('selftest2', v_seq, 600, 3), public.rl_hit('selftest2', v_seq, 600, 3),
    public.rl_hit('selftest2', v_seq, 600, 3), public.rl_hit('selftest2', v_seq, 600, 3)));

  -- (h) 문의 도배 차단
  begin
    for i in 1..4 loop
      insert into public.inquiries (id, user_id, author_name, title, body, is_secret)
      values ('TST34-' || i, null, 'selftest', 'test ' || i, 'body ' || i, true);
    end loop;
    r := r || jsonb_build_object('h_inquiry_4th', 'NOT_BLOCKED');
  exception when others then
    r := r || jsonb_build_object('h_inquiry_4th', sqlstate || ':' || sqlerrm);
  end;

  -- (i) 남은 데이터 없음 확인
  select count(*) into v_cnt from public.orders where id like v_seq || '%';
  r := r || jsonb_build_object('i_orders_left', v_cnt);
  select count(*) into v_cnt from public.inquiries where id like 'TST34-%';
  r := r || jsonb_build_object('i_inquiries_left', v_cnt);
  select count(*) into v_cnt from public.security_events where created_at > now() - interval '10 minutes';
  r := r || jsonb_build_object('i_events', v_cnt,
     'i_kinds', (select coalesce(jsonb_agg(distinct kind), '[]'::jsonb) from public.security_events where created_at > now() - interval '10 minutes'));

  return r;
end;
$fn$;

select pg_temp.v33_selftest2();
