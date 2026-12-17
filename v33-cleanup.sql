-- v33 검증 중 생긴 기록 정리 + 최종 상태
delete from public.security_events
 where coalesce(detail->>'order_id','') like 'T33-%' or coalesce(detail->>'order_id','') like 'T34-%';
delete from public.rate_limit_events
 where scope in ('selftest','selftest2') or created_at > now() - interval '40 minutes';
select (select count(*) from public.security_events)      as events_left,
       (select count(*) from public.rate_limit_events)    as rl_left,
       (select count(*) from public.orders where id like 'T3%')      as test_orders,
       (select count(*) from public.inquiries where id like 'TST%')  as test_inquiries,
       (select count(*) from pg_trigger where tgname in ('orders_rate_guard','inquiries_rate_guard')) as guards;
