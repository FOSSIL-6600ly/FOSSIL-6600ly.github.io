-- ============================================================================
-- FOSSIL.6600ly · 뉴스레터 구독 RPC (2026-12-18)
--   · 비로그인(anon) 손님이 푸터 뉴스레터로 구독 신청할 수 있게,
--     SECURITY DEFINER 함수 subscribe_newsletter 하나만 anon / authenticated 에 허용한다.
--     (inquiries 테이블은 anon INSERT 권한이 없어 직접 insert 는 RLS 이전에 막힌다)
--   · 저장 위치는 기존 public.inquiries 테이블 — title = '[Newsletter] 이메일', is_secret = true.
--     관리자 문의 목록(최신순)에 그대로 보이고, 새 테이블이나 다른 권한 변경은 필요 없다.
--   · 같은 이메일이 10분 안에 다시 신청하면 already = true 로 돌려주고 새 행을 만들지 않는다.
--   · 이메일 기준 rl_hit('newsletter', 이메일, 3600, 5) 로 한 시간에 5회 넘게 막는다.
--   · 재실행해도 안전(idempotent).
-- ============================================================================

create or replace function public.subscribe_newsletter(
  p_email   text,
  p_lang    text default 'ko',
  p_consent boolean default false
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_email text := lower(trim(coalesce(p_email, '')));
  v_lang  text := left(coalesce(nullif(trim(coalesce(p_lang, '')), ''), 'ko'), 12);
  v_dup   int;
  v_id    text;
begin
  -- 개인정보 수집·이용 동의는 서버에서도 한 번 더 확인한다
  if coalesce(p_consent, false) is not true then
    return jsonb_build_object('ok', false, 'error', 'consent_required');
  end if;
  if length(v_email) > 254 or v_email !~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]{2,}$' then
    return jsonb_build_object('ok', false, 'error', 'invalid_email');
  end if;

  -- 10분 안에 같은 이메일의 구독 신청 행이 있으면 중복으로 본다
  select count(*) into v_dup
    from public.inquiries q
   where q.title = '[Newsletter] ' || v_email
     and q.created_at > now() - interval '10 minutes';
  if v_dup > 0 then
    return jsonb_build_object('ok', true, 'already', true);
  end if;

  -- 같은 이메일로 한 시간에 5번 넘게 신청하면 막는다
  if not public.rl_hit('newsletter', v_email, 3600, 5) then
    return jsonb_build_object('ok', false, 'error', 'rate_limited');
  end if;

  v_id := 'NL-' || to_char(now(), 'YYMMDDHH24MISS') || '-' || substr(md5(random()::text || clock_timestamp()::text), 1, 4);
  insert into public.inquiries (id, user_id, author_name, title, body, is_secret)
  values (
    v_id,
    null,
    v_email,
    '[Newsletter] ' || v_email,
    '뉴스레터 구독 신청' || chr(10) || '이메일: ' || v_email || chr(10) || '동의: 개인정보 수집·이용 동의' || chr(10) || '언어: ' || v_lang,
    true
  );
  return jsonb_build_object('ok', true, 'already', false);
end;
$$;

revoke all on function public.subscribe_newsletter(text, text, boolean) from public;
grant execute on function public.subscribe_newsletter(text, text, boolean) to anon, authenticated;

-- 확인용(선택): select public.subscribe_newsletter('test@example.com', 'ko', true);
