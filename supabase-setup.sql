-- Status Reports: estrutura do banco no Supabase
-- Cole tudo no Supabase em SQL Editor > New query e clique em Run. Rodar de novo não causa problema.

-- 1) Perfis: quem pode usar o site
create table if not exists public.perfis (
  id uuid primary key references auth.users(id) on delete cascade,
  nome text,
  email text,
  papel text not null default 'pendente' check (papel in ('admin','equipe','pendente','bloqueado')),
  criado_em timestamptz default now()
);

-- A primeira pessoa que criar conta vira responsável (admin). As seguintes ficam aguardando liberação.
create or replace function public.novo_perfil() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.perfis (id, nome, email, papel)
  values (new.id, coalesce(new.raw_user_meta_data->>'nome', split_part(new.email,'@',1)), new.email,
          case when exists (select 1 from public.perfis where papel = 'admin') then 'pendente' else 'admin' end)
  on conflict (id) do nothing;
  return new;
end $$;
drop trigger if exists ao_criar_usuario on auth.users;
create trigger ao_criar_usuario after insert on auth.users for each row execute function public.novo_perfil();

create or replace function public.eh_membro() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.perfis where id = auth.uid() and papel in ('admin','equipe'));
$$;
create or replace function public.eh_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.perfis where id = auth.uid() and papel = 'admin');
$$;

alter table public.perfis enable row level security;
drop policy if exists perfis_ler on public.perfis;
create policy perfis_ler on public.perfis for select to authenticated using (id = auth.uid() or public.eh_membro());
drop policy if exists perfis_admin on public.perfis;
create policy perfis_admin on public.perfis for update to authenticated using (public.eh_admin()) with check (public.eh_admin());

-- 2) Dados do site (obras, status, itens, cronograma)
create table if not exists public.docs (
  path text primary key,
  col text not null,
  data jsonb not null,
  updated_at timestamptz default now()
);
create index if not exists docs_col on public.docs(col);
alter table public.docs replica identity full;
alter table public.docs enable row level security;
drop policy if exists docs_ler on public.docs;
create policy docs_ler on public.docs for select to authenticated using (public.eh_membro());
drop policy if exists docs_inserir on public.docs;
create policy docs_inserir on public.docs for insert to authenticated with check (public.eh_membro());
drop policy if exists docs_alterar on public.docs;
create policy docs_alterar on public.docs for update to authenticated using (public.eh_membro()) with check (public.eh_membro());
drop policy if exists docs_apagar on public.docs;
create policy docs_apagar on public.docs for delete to authenticated using (public.eh_membro());

-- Atualização ao vivo entre celulares e computador
do $$ begin
  alter publication supabase_realtime add table public.docs;
exception when duplicate_object then null; end $$;

-- 3) Fotos (privadas: só quem tem acesso liberado vê)
insert into storage.buckets (id, name, public) values ('fotos','fotos',false) on conflict (id) do nothing;
drop policy if exists fotos_ler on storage.objects;
create policy fotos_ler on storage.objects for select to authenticated using (bucket_id = 'fotos' and public.eh_membro());
drop policy if exists fotos_enviar on storage.objects;
create policy fotos_enviar on storage.objects for insert to authenticated with check (bucket_id = 'fotos' and public.eh_membro());
drop policy if exists fotos_alterar on storage.objects;
create policy fotos_alterar on storage.objects for update to authenticated using (bucket_id = 'fotos' and public.eh_membro());
drop policy if exists fotos_apagar on storage.objects;
create policy fotos_apagar on storage.objects for delete to authenticated using (bucket_id = 'fotos' and public.eh_admin());

-- 4) Garante o perfil de quem já tinha conta antes deste script (o site chama sozinho ao entrar)
create or replace function public.garantir_perfil() returns text
language plpgsql security definer set search_path = public as $$
declare u auth.users; p text;
begin
  select * into u from auth.users where id = auth.uid();
  if u.id is null then return null; end if;
  insert into public.perfis (id, nome, email, papel)
  values (u.id, coalesce(u.raw_user_meta_data->>'nome', split_part(u.email,'@',1)), u.email,
          case when exists (select 1 from public.perfis where papel = 'admin') then 'pendente' else 'admin' end)
  on conflict (id) do nothing;
  select papel into p from public.perfis where id = u.id;
  return p;
end $$;
grant execute on function public.garantir_perfil() to authenticated;

-- 5) Permissões de acesso às tabelas pelo site (projetos novos do Supabase não liberam sozinhos)
grant usage on schema public to authenticated;
grant select, insert, update, delete on public.docs to authenticated;
grant select, update on public.perfis to authenticated;
grant execute on function public.eh_membro() to authenticated;
grant execute on function public.eh_admin() to authenticated;
