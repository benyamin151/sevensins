alter table members add column if not exists kind text not null default 'member';
alter table members drop constraint if exists members_kind_check;
alter table members add constraint members_kind_check check (kind in ('member', 'sinner'));

create table if not exists links (
  a text not null references members(name) on update cascade on delete cascade,
  b text not null references members(name) on update cascade on delete cascade,
  primary key (a, b),
  check (a < b)
);
alter table links enable row level security;
revoke all on links from anon, authenticated;
grant all on links to service_role;

create or replace function app_vis(x text, y text) returns boolean
language sql stable security definer set search_path = public as $f$
  select x = y
    or exists (select 1 from members where name in (x, y) and is_admin)
    or (select count(*) from members where name in (x, y) and kind = 'member') = 2
    or exists (select 1 from links where a = least(x, y) and b = greatest(x, y));
$f$;
revoke all on function app_vis(text, text) from public, anon, authenticated;

create or replace function app_login(p_name text, p_code text) returns jsonb
language plpgsql security definer set search_path = public as $f$
declare m members;
begin
  m := app_auth(p_name, p_code);
  if m.name is null then return jsonb_build_object('ok', false); end if;
  return jsonb_build_object('ok', true, 'name', m.name, 'is_admin', m.is_admin, 'kind', m.kind);
end $f$;

create or replace function app_sync(p_name text, p_code text, p_rev bigint, p_mv text) returns jsonb
language plpgsql security definer set search_path = public as $f$
declare m members; v_mv text; v_members jsonb; v_msgs jsonb;
begin
  m := app_auth(p_name, p_code);
  if m.name is null then return jsonb_build_object('ok', false); end if;
  select md5(coalesce(string_agg(name||'|'||coalesce(sin,'')||'|'||coalesce(title,'')||'|'||active::text||'|'||is_admin::text||'|'||kind, ',' order by name), ''))
    into v_mv from members where app_vis(m.name, name);
  if v_mv is distinct from p_mv then
    select coalesce(jsonb_agg(jsonb_build_object('name', name, 'sin', sin, 'title', title, 'is_admin', is_admin, 'active', active, 'kind', kind) order by name), '[]'::jsonb)
      into v_members from members where app_vis(m.name, name);
  end if;
  select coalesce(jsonb_agg(x order by (x->>'rev')::bigint), '[]'::jsonb) into v_msgs from (
    select jsonb_build_object('id', id, 'rev', rev, 'sender', sender, 'recipient', recipient,
      'body', case when deleted then '' else body end, 'deleted', deleted, 'at', created_at,
      'mp', media_path, 'mt', media_type, 'ms', media_size) as x
    from messages
    where rev > coalesce(p_rev, 0)
      and ((recipient is null and m.kind = 'member')
        or (recipient is not null and (recipient = m.name or sender = m.name) and app_vis(sender, recipient)))
    order by rev desc limit 300
  ) q;
  return jsonb_build_object('ok', true, 'mv', v_mv, 'members', v_members, 'msgs', v_msgs, 'kind', m.kind,
    'used', case when m.is_admin then app_storage_used() end);
end $f$;

create or replace function app_send(p_name text, p_code text, p_to text, p_body text) returns jsonb
language plpgsql security definer set search_path = public as $f$
declare m members; b text := btrim(coalesce(p_body, ''));
begin
  m := app_auth(p_name, p_code);
  if m.name is null then return jsonb_build_object('ok', false); end if;
  if b = '' or char_length(b) > 1000 then return jsonb_build_object('ok', false, 'error', 'bad_body'); end if;
  if coalesce(p_to, '') = '' then
    if m.kind <> 'member' then return jsonb_build_object('ok', false, 'error', 'no_group'); end if;
    p_to := null;
  elsif p_to = m.name or not exists (select 1 from members where name = p_to and active) or not app_vis(m.name, p_to) then
    return jsonb_build_object('ok', false, 'error', 'bad_recipient');
  end if;
  insert into messages(sender, recipient, body) values (m.name, p_to, b);
  return jsonb_build_object('ok', true);
end $f$;

create or replace function app_send_media(p_name text, p_code text, p_to text, p_body text, p_path text, p_type text, p_size bigint) returns jsonb
language plpgsql security definer set search_path = public as $f$
declare m members; sz bigint;
begin
  m := app_auth(p_name, p_code);
  if m.name is null then return jsonb_build_object('ok', false); end if;
  if p_type not in ('image','video','audio') or p_path !~ '^[0-9a-f-]{36}\.(jpg|png|webp|mp4|webm|mov|ogg)$' then
    return jsonb_build_object('ok', false, 'error', 'bad_media'); end if;
  select (metadata->>'size')::bigint into sz from storage.objects where bucket_id = 'chat' and name = p_path;
  if sz is null then return jsonb_build_object('ok', false, 'error', 'no_file'); end if;
  if coalesce(p_to, '') = '' then
    if m.kind <> 'member' then return jsonb_build_object('ok', false, 'error', 'no_group'); end if;
    p_to := null;
  elsif p_to = m.name or not exists (select 1 from members where name = p_to and active) or not app_vis(m.name, p_to) then
    return jsonb_build_object('ok', false, 'error', 'bad_recipient');
  end if;
  insert into messages(sender, recipient, body, media_path, media_type, media_size)
    values (m.name, p_to, left(btrim(coalesce(p_body, '')), 1000), p_path, p_type, sz);
  return jsonb_build_object('ok', true);
end $f$;

create or replace function app_profiles(p_name text, p_code text) returns jsonb
language plpgsql security definer set search_path = public as $f$
declare m members;
begin
  m := app_auth(p_name, p_code);
  if m.name is null then return jsonb_build_object('ok', false); end if;
  return jsonb_build_object('ok', true, 'list', (
    select coalesce(jsonb_agg(jsonb_build_object('name', name, 'bio', bio, 'avatar', avatar)), '[]'::jsonb)
    from members where app_vis(m.name, name)));
end $f$;

create or replace function app_seen(p_name text, p_code text) returns jsonb
language plpgsql security definer set search_path = public as $f$
declare m members;
begin
  m := app_auth(p_name, p_code);
  if m.name is null then return jsonb_build_object('ok', false); end if;
  update members set last_seen = now() where name = m.name;
  return jsonb_build_object('ok', true, 'now', extract(epoch from now()) * 1000, 'list', (
    select coalesce(jsonb_agg(jsonb_build_object('n', name,
      't', case when hide_seen and name <> m.name then null else extract(epoch from last_seen) * 1000 end,
      'h', hide_seen)), '[]'::jsonb) from members where active and app_vis(m.name, name)));
end $f$;

create or replace function app_invite_list(p_name text, p_code text) returns jsonb
language plpgsql security definer set search_path = public as $f$
declare m members;
begin
  m := app_auth(p_name, p_code);
  if m.name is null or not m.is_admin then return jsonb_build_object('ok', false); end if;
  return jsonb_build_object('ok', true, 'list', (
    select coalesce(jsonb_agg(jsonb_build_object('name', name, 'code', code, 'active', active, 'is_admin', is_admin, 'kind', kind) order by created_at), '[]'::jsonb)
    from members));
end $f$;

drop function if exists app_invite_create(text, text, text);
create or replace function app_invite_create(p_name text, p_code text, p_new text, p_kind text) returns jsonb
language plpgsql security definer set search_path = public as $f$
declare m members; n text := btrim(coalesce(p_new, '')); c text; k text := case when p_kind = 'sinner' then 'sinner' else 'member' end;
begin
  m := app_auth(p_name, p_code);
  if m.name is null or not m.is_admin then return jsonb_build_object('ok', false); end if;
  if n = '' or char_length(n) > 30 then return jsonb_build_object('ok', false, 'error', 'bad_name'); end if;
  if exists (select 1 from members where name = n) then return jsonb_build_object('ok', false, 'error', 'exists'); end if;
  c := app_gen_code();
  insert into members(name, code, kind) values (n, c, k);
  return jsonb_build_object('ok', true, 'code', c);
end $f$;

create or replace function app_set_kind(p_name text, p_code text, p_target text, p_kind text) returns jsonb
language plpgsql security definer set search_path = public as $f$
declare m members;
begin
  m := app_auth(p_name, p_code);
  if m.name is null or not m.is_admin then return jsonb_build_object('ok', false); end if;
  update members set kind = case when p_kind = 'sinner' then 'sinner' else 'member' end
    where name = p_target and not is_admin;
  return jsonb_build_object('ok', true);
end $f$;

create or replace function app_link_set(p_name text, p_code text, p_a text, p_b text, p_on boolean) returns jsonb
language plpgsql security definer set search_path = public as $f$
declare m members;
begin
  m := app_auth(p_name, p_code);
  if m.name is null or not m.is_admin then return jsonb_build_object('ok', false); end if;
  if p_a = p_b or not exists (select 1 from members where name = p_a) or not exists (select 1 from members where name = p_b) then
    return jsonb_build_object('ok', false, 'error', 'bad_pair');
  end if;
  if coalesce(p_on, false) then
    insert into links(a, b) values (least(p_a, p_b), greatest(p_a, p_b)) on conflict do nothing;
  else
    delete from links where a = least(p_a, p_b) and b = greatest(p_a, p_b);
  end if;
  return jsonb_build_object('ok', true);
end $f$;

create or replace function app_links_of(p_name text, p_code text, p_target text) returns jsonb
language plpgsql security definer set search_path = public as $f$
declare m members;
begin
  m := app_auth(p_name, p_code);
  if m.name is null or not m.is_admin then return jsonb_build_object('ok', false); end if;
  return jsonb_build_object('ok', true, 'list', (
    select coalesce(jsonb_agg(case when a = p_target then b else a end), '[]'::jsonb)
    from links where p_target in (a, b)));
end $f$;

create or replace function app_invite_delete(p_name text, p_code text, p_target text, p_force boolean) returns jsonb
language plpgsql security definer set search_path = public as $f$
declare m members; t members; nm bigint; nmed bigint;
begin
  m := app_auth(p_name, p_code);
  if m.name is null or not m.is_admin then return jsonb_build_object('ok', false); end if;
  select * into t from members where name = p_target;
  if not found or t.is_admin then return jsonb_build_object('ok', false, 'error', 'bad_target'); end if;
  select count(*) into nmed from messages where (sender = t.name or recipient = t.name) and media_path is not null;
  nmed := nmed + (select count(*) from posts where author = t.name);
  if nmed > 0 then return jsonb_build_object('ok', false, 'error', 'has_media'); end if;
  select count(*) into nm from messages where sender = t.name or recipient = t.name;
  if nm > 0 and not coalesce(p_force, false) then return jsonb_build_object('ok', false, 'error', 'used'); end if;
  delete from post_likes where liker = t.name;
  delete from post_comments where author = t.name;
  delete from messages where sender = t.name or recipient = t.name;
  delete from members where name = t.name;
  return jsonb_build_object('ok', true);
end $f$;

do $d$
declare r record; def text;
begin
  for r in select p.oid from pg_proc p join pg_namespace n on n.oid = p.pronamespace
           where n.nspname = 'public' and p.proname like 'app\_post%' loop
    def := pg_get_functiondef(r.oid);
    def := replace(def, 'm := app_auth(p_name, p_code);', 'm := app_auth(p_name, p_code); if m.name is not null and m.kind <> ''member'' then m := null; end if;');
    execute def;
  end loop;
end $d$;
