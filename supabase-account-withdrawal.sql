-- ============================================================================
-- FOSSIL.6600ly · 회원 탈퇴 30일 유예 · 복구 · 만료 계정 정리 SQL
-- Supabase SQL Editor 에서 한 번 실행하세요. 여러 번 실행해도 안전합니다.
--
--  · 탈퇴 요청(request_account_withdrawal): profiles.deleted_at = now()
--    → 계정은 30일 동안 그대로 보관(포인트·쿠폰·주문·찜 유지)
--  · 30일 안에 로그인 → restore_my_account(): deleted_at = null (원래 계정으로 복구)
--  · 30일이 지난 뒤 로그인 → purge_expired_my_account():
--      주문은 법정 보관 기간 동안 남기되 개인식별 정보는 비식별화하고,
--      프로필·찜·쿠폰·문의를 지운 뒤 auth.users 행을 삭제해
--      같은 이메일로 새 계정 회원가입이 가능해진다.
--  · 이 SQL 을 실행하지 않아도 사이트는 오류 없이 기존 방식으로 동작한다(폴백).
-- ============================================================================

alter table public.profiles add column if not exists deleted_at timestamptz;

-- 1) 탈퇴 요청: deleted_at = now(), 복구 마감일(30일 후) 반환
create or replace function public.request_account_withdrawal()
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_at  timestamptz := now();
begin
  if v_uid is null then
    return jsonb_build_object('ok', false, 'error', 'not_authenticated');
  end if;
  update public.profiles set deleted_at = v_at where id = v_uid;
  if not found then
    return jsonb_build_object('ok', false, 'error', 'profile_not_found');
  end if;
  return jsonb_build_object('ok', true, 'deleted_at', v_at, 'grace_until', v_at + interval '30 days');
end;
$$;

grant execute on function public.request_account_withdrawal() to authenticated;

-- 2) 30일 이내 로그인 시 계정 복구
create or replace function public.restore_my_account()
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_at  timestamptz;
begin
  if v_uid is null then
    return jsonb_build_object('ok', false, 'error', 'not_authenticated');
  end if;
  select deleted_at into v_at from public.profiles where id = v_uid for update;
  if not found then
    return jsonb_build_object('ok', false, 'error', 'profile_not_found');
  end if;
  if v_at is null then
    return jsonb_build_object('ok', true, 'restored', false, 'reason', 'active');
  end if;
  if now() - v_at > interval '30 days' then
    return jsonb_build_object('ok', false, 'reason', 'expired', 'deleted_at', v_at);
  end if;
  update public.profiles set deleted_at = null where id = v_uid;
  return jsonb_build_object('ok', true, 'restored', true, 'deleted_at', v_at);
end;
$$;

grant execute on function public.restore_my_account() to authenticated;

-- 3) 30일이 지난 본인 계정 정리 + auth.users 삭제 (같은 이메일로 새 가입 가능)
create or replace function public.purge_expired_my_account()
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid uuid := auth.uid();
  v_at  timestamptz;
begin
  if v_uid is null then
    return jsonb_build_object('ok', false, 'error', 'not_authenticated');
  end if;
  select deleted_at into v_at from public.profiles where id = v_uid for update;
  if not found then
    return jsonb_build_object('ok', false, 'error', 'profile_not_found');
  end if;
  if v_at is null or now() - v_at <= interval '30 days' then
    return jsonb_build_object('ok', false, 'reason', 'not_expired');
  end if;

  -- 주문 기록: 법정 보관 기간 동안 남기되 개인식별 정보는 비식별화
  begin
    update public.orders
       set buyer_name = '탈퇴회원',
           buyer_phone = '',
           buyer_address = regexp_replace(coalesce(buyer_address, ''), '\[[A-Z]+:[^\]]*\]', '', 'g'),
           user_email = null,
           user_id = null
     where user_id = v_uid;
  exception when undefined_column then
    begin
      update public.orders
         set buyer_name = '탈퇴회원', buyer_phone = '',
             buyer_address = regexp_replace(coalesce(buyer_address, ''), '\[[A-Z]+:[^\]]*\]', '', 'g')
       where user_id = v_uid;
    exception when others then null;
    end;
  end;

  -- 개인정보·활동 기록 정리 (없는 테이블/컬럼은 조용히 건너뛴다)
  begin delete from public.inquiries where user_id = v_uid; exception when undefined_table or undefined_column then null; end;
  begin delete from public.coupons where user_id = v_uid; exception when undefined_table or undefined_column then null; end;
  begin delete from public.daily_bonus where user_id = v_uid; exception when undefined_table or undefined_column then null; end;
  begin delete from public.code_redemptions where user_id = v_uid; exception when undefined_table or undefined_column then null; end;
  begin delete from public.bids where bidder_email = (select email from auth.users where id = v_uid); exception when undefined_table or undefined_column then null; end;
  update public.profiles set wishlist = '[]'::jsonb where id = v_uid;
  delete from public.profiles where id = v_uid;

  -- 로그인 계정 자체 삭제 → 같은 이메일로 새 계정 가입 가능
  delete from auth.users where id = v_uid;

  return jsonb_build_object('ok', true, 'purged', true);
end;
$$;

grant execute on function public.purge_expired_my_account() to authenticated;

-- 확인용 (실행 후 아래 결과에서 세 함수가 보이면 정상)
-- select routine_name from information_schema.routines
--  where routine_schema = 'public'
--    and routine_name in ('request_account_withdrawal','restore_my_account','purge_expired_my_account');
