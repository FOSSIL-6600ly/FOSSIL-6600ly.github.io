-- ============================================================================
-- FOSSIL.6600ly · 2026-12-17  v30 SQL
--   1) 후기·문의(inquiries) 삭제 권한 수정 — 관리자 AND 작성자 본인
--      (원인: authenticated 롤에 테이블 DELETE 권한 자체가 없어서, RLS 정책이 있어도
--       "permission denied for table inquiries" 로 막혀 후기 삭제 버튼이 동작하지 않았음)
--   2) 프로필 이름 변경이 후기·Q&A·문의 작성자 이름에 실제로 반영되도록 함수 정리
--      + 이미 남아 있는 옛 이름(예: 지민기 → 고현동) 한 번에 정리
-- 실행: Supabase 대시보드 → SQL Editor → 이 파일 내용 전체 붙여넣기 → Run
-- (여러 번 실행해도 안전합니다)
-- ============================================================================

-- ---------------------------------------------------------------------------
-- 1) 삭제 권한 + 정책
--    · 테이블 권한: authenticated / service_role 에게 DELETE 허용 (RLS가 실제 대상을 거른다)
--    · 정책: 관리자이거나, 그 글을 쓴 본인
-- ---------------------------------------------------------------------------
grant delete on public.inquiries to authenticated;
grant delete on public.inquiries to service_role;

drop policy if exists "inquiries_delete_own_or_admin" on public.inquiries;
create policy "inquiries_delete_own_or_admin" on public.inquiries for delete
  using (public.is_admin() or auth.uid() = user_id);

-- 예전 정책(관리자 전용)은 그대로 두어도 되지만, 이름을 하나로 정리한다
drop policy if exists "inquiries_admin_delete" on public.inquiries;

-- ---------------------------------------------------------------------------
-- 2) 이름 변경 → 후기·Q&A·문의 작성자 이름 반영
--    회원은 inquiries 를 직접 고칠 수 없으므로(RLS) 본인 글만 바꾸는 함수를 둔다.
--    · 후기([REVIEW:…]) · 상품 Q&A([QNA:…]) · 일반 문의 모두 같은 테이블이라 한 번에 바뀐다
--    · 공백 정리·길이/꺾쇠 검사
-- ---------------------------------------------------------------------------
create or replace function public.update_my_review_name(p_name text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid  uuid := auth.uid();
  v_name text := btrim(coalesce(p_name, ''));
  v_n    int := 0;
begin
  if v_uid is null then
    raise exception 'login required' using errcode = '28000';
  end if;
  if length(v_name) < 1 or length(v_name) > 60 then
    return jsonb_build_object('ok', false, 'reason', 'invalid_name');
  end if;
  if v_name ~ '[<>]' then
    return jsonb_build_object('ok', false, 'reason', 'invalid_name');
  end if;

  update public.inquiries
     set author_name = v_name
   where user_id = v_uid
     and coalesce(author_name, '') <> v_name;
  get diagnostics v_n = row_count;

  return jsonb_build_object('ok', true, 'updated', v_n, 'name', v_name);
end;
$$;

grant execute on function public.update_my_review_name(text) to authenticated;

-- ---------------------------------------------------------------------------
-- 3) 이미 남아 있는 옛 작성자 이름 정리 (프로필 이름과 다르면 프로필 이름으로 맞춘다)
-- ---------------------------------------------------------------------------
update public.inquiries i
   set author_name = p.full_name
  from public.profiles p
 where i.user_id = p.id
   and coalesce(p.full_name, '') <> ''
   and coalesce(i.author_name, '') <> p.full_name;

-- ---------------------------------------------------------------------------
-- 확인용 (실행 후 결과가 보이면 정상)
--   select grantee, privilege_type from information_schema.role_table_grants
--    where table_schema='public' and table_name='inquiries' and privilege_type='DELETE';
--   select policyname, cmd, qual from pg_policies
--    where schemaname='public' and tablename='inquiries' and cmd='DELETE';
-- ---------------------------------------------------------------------------
