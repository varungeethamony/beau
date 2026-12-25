-- BeAu.ai community forum — database setup for Supabase
-- Run this once: Supabase dashboard -> SQL Editor -> New query -> paste -> Run.
-- Safe to read first: everything is locked down with Row Level Security (RLS).
--   * Only signed-in members can read anything.
--   * New members' first posts wait for moderator approval.
--   * After that, posts go live straight away, unless the member has had content hidden.
--   * 3 different members reporting an item hides it automatically until a moderator looks.

-- ── Tables ─────────────────────────────────────────────────────────────

create table public.profiles (
  user_id      uuid primary key references auth.users(id) on delete cascade,
  display_name text not null check (char_length(display_name) between 2 and 30),
  consented_at timestamptz not null default now(),
  created_at   timestamptz not null default now()
);

create table public.moderators (
  user_id uuid primary key references auth.users(id) on delete cascade
);

create table public.posts (
  id         uuid primary key default gen_random_uuid(),
  author_id  uuid not null references public.profiles(user_id) on delete cascade,
  category   text not null check (category in ('autism','therapy','daily-life','other')),
  title      text not null check (char_length(title) between 5 and 150),
  body       text not null check (char_length(body)  between 10 and 5000),
  status     text not null default 'pending' check (status in ('pending','approved','hidden')),
  created_at timestamptz not null default now()
);

create table public.replies (
  id         uuid primary key default gen_random_uuid(),
  post_id    uuid not null references public.posts(id) on delete cascade,
  author_id  uuid not null references public.profiles(user_id) on delete cascade,
  body       text not null check (char_length(body) between 2 and 3000),
  status     text not null default 'pending' check (status in ('pending','approved','hidden')),
  created_at timestamptz not null default now()
);

create table public.reports (
  id          uuid primary key default gen_random_uuid(),
  reporter_id uuid not null references auth.users(id) on delete cascade,
  post_id     uuid references public.posts(id)   on delete cascade,
  reply_id    uuid references public.replies(id) on delete cascade,
  reason      text check (char_length(reason) <= 500),
  created_at  timestamptz not null default now(),
  check ((post_id is not null)::int + (reply_id is not null)::int = 1)
);

create unique index reports_post_once  on public.reports (reporter_id, post_id)  where post_id  is not null;
create unique index reports_reply_once on public.reports (reporter_id, reply_id) where reply_id is not null;
create index posts_status_created   on public.posts   (status, created_at desc);
create index replies_post_created   on public.replies (post_id, created_at);

-- ── Helper functions ───────────────────────────────────────────────────

create or replace function public.is_moderator() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.moderators where user_id = auth.uid());
$$;

-- Decides whether a new post/reply is published immediately or waits for review.
create or replace function public.set_initial_status() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if public.is_moderator() then
    new.status := 'approved';
  elsif (
      exists (select 1 from public.posts   where author_id = new.author_id and status = 'approved')
   or exists (select 1 from public.replies where author_id = new.author_id and status = 'approved')
  ) and not (
      exists (select 1 from public.posts   where author_id = new.author_id and status = 'hidden')
   or exists (select 1 from public.replies where author_id = new.author_id and status = 'hidden')
  ) then
    new.status := 'approved';
  else
    new.status := 'pending';
  end if;
  return new;
end $$;

-- Simple spam guard: 5 posts and 30 replies per member per day.
create or replace function public.limit_rate() returns trigger
language plpgsql security definer set search_path = public as $$
declare n int; cap int;
begin
  if tg_table_name = 'posts' then
    cap := 5;
    select count(*) into n from public.posts
      where author_id = new.author_id and created_at > now() - interval '1 day';
  else
    cap := 30;
    select count(*) into n from public.replies
      where author_id = new.author_id and created_at > now() - interval '1 day';
  end if;
  if n >= cap then
    raise exception 'Daily limit reached. Please try again tomorrow.';
  end if;
  return new;
end $$;

-- Hide an item once 3 different members have reported it.
create or replace function public.auto_hide_reported() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if new.post_id is not null then
    if (select count(distinct reporter_id) from public.reports where post_id = new.post_id) >= 3 then
      update public.posts set status = 'hidden' where id = new.post_id and status = 'approved';
    end if;
  else
    if (select count(distinct reporter_id) from public.reports where reply_id = new.reply_id) >= 3 then
      update public.replies set status = 'hidden' where id = new.reply_id and status = 'approved';
    end if;
  end if;
  return null;
end $$;

create trigger posts_status   before insert on public.posts   for each row execute function public.set_initial_status();
create trigger replies_status before insert on public.replies for each row execute function public.set_initial_status();
create trigger posts_limit    before insert on public.posts   for each row execute function public.limit_rate();
create trigger replies_limit  before insert on public.replies for each row execute function public.limit_rate();
create trigger reports_hide   after  insert on public.reports for each row execute function public.auto_hide_reported();

-- ── Row Level Security ─────────────────────────────────────────────────

alter table public.profiles   enable row level security;
alter table public.moderators enable row level security;
alter table public.posts      enable row level security;
alter table public.replies    enable row level security;
alter table public.reports    enable row level security;

grant usage on schema public to authenticated;
grant select, insert, update on public.profiles   to authenticated;
grant select                  on public.moderators to authenticated;
grant select, insert, update, delete on public.posts   to authenticated;
grant select, insert, update, delete on public.replies to authenticated;
grant select, insert, delete          on public.reports to authenticated;

-- profiles: signed-in members can see display names; you manage your own
create policy "profiles read"   on public.profiles for select to authenticated using (true);
create policy "profiles insert" on public.profiles for insert to authenticated with check (user_id = auth.uid());
create policy "profiles update" on public.profiles for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());

-- moderators: you can only see whether you yourself are one
create policy "moderators self" on public.moderators for select to authenticated using (user_id = auth.uid());

-- posts
create policy "posts read"   on public.posts for select to authenticated
  using (status = 'approved' or author_id = auth.uid() or public.is_moderator());
create policy "posts insert" on public.posts for insert to authenticated with check (author_id = auth.uid());
create policy "posts mod"    on public.posts for update to authenticated
  using (public.is_moderator()) with check (public.is_moderator());
create policy "posts delete" on public.posts for delete to authenticated
  using (author_id = auth.uid() or public.is_moderator());

-- replies
create policy "replies read"   on public.replies for select to authenticated
  using (status = 'approved' or author_id = auth.uid() or public.is_moderator());
create policy "replies insert" on public.replies for insert to authenticated with check (author_id = auth.uid());
create policy "replies mod"    on public.replies for update to authenticated
  using (public.is_moderator()) with check (public.is_moderator());
create policy "replies delete" on public.replies for delete to authenticated
  using (author_id = auth.uid() or public.is_moderator());

-- reports: anyone signed in can report; only moderators can read or clear them
create policy "reports insert" on public.reports for insert to authenticated with check (reporter_id = auth.uid());
create policy "reports read"   on public.reports for select to authenticated using (public.is_moderator());
create policy "reports clear"  on public.reports for delete to authenticated using (public.is_moderator());

-- ── After the coordinator has signed in once on the site ───────────────
-- Make them a moderator (replace the email), then run just this line:
--
--   insert into public.moderators (user_id)
--   select id from auth.users where email = 'coordinator@example.com';
