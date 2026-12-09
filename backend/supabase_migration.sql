-- ============================================================================
-- MFBAS Authentication & Biometric Keystroke Schema (Supabase / PostgreSQL)
-- Run in Supabase Dashboard -> SQL Editor
-- ============================================================================

create extension if not exists pgcrypto;

-- 1. User Profiles (linked 1-to-1 with Supabase Auth users)
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique,
  email text not null unique,
  role text not null check (role in ('ADMIN', 'USER')),
  tier text not null,
  tier_locked boolean not null default true,
  session_version integer not null default 1,
  last_login_at timestamptz,
  created_at timestamptz not null default now()
);

-- 2. AES-256-GCM Encrypted Keystroke Templates (NO plaintext events stored)
create table if not exists public.keystroke_templates (
  user_id uuid primary key references public.profiles(id) on delete cascade,
  nonce bytea not null,
  ciphertext bytea not null,
  enrolled_wpm numeric(6, 2) not null,
  updated_at timestamptz not null default now()
);

-- 3. Login Attempts Audit & Lockout Tracking
create table if not exists public.login_attempts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references public.profiles(id) on delete cascade,
  ip text not null,
  success boolean not null,
  reason text not null,
  created_at timestamptz not null default now()
);

create index if not exists idx_login_attempts_user_time
  on public.login_attempts (user_id, created_at desc);

create index if not exists idx_login_attempts_ip_time
  on public.login_attempts (ip, created_at desc);

-- 4. One-Time Password Reset Tokens (SHA-256 token hashes only)
create table if not exists public.password_resets (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  token_hash text not null unique,
  expires_at timestamptz not null,
  used_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists idx_password_resets_user_time
  on public.password_resets (user_id, created_at desc);

-- ============================================================================
-- Row Level Security (RLS)
-- ============================================================================

alter table public.profiles enable row level security;
alter table public.keystroke_templates enable row level security;
alter table public.login_attempts enable row level security;
alter table public.password_resets enable row level security;

-- Profiles: authenticated browser clients can ONLY read their own profile row.
-- All inserts/updates/deletes go through the Flask backend (service role key).
drop policy if exists "profiles_select_own" on public.profiles;
create policy "profiles_select_own"
  on public.profiles
  for select
  to authenticated
  using (auth.uid() = id);

-- keystroke_templates: NO client policies (backend secret key only)
-- password_resets: NO client policies (backend secret key only)
-- login_attempts: NO client policies (backend secret key serves sanitized summary)

-- ============================================================================
-- Explicit Role Privileges (required on Supabase projects using sb_secret_ keys)
-- ============================================================================

grant usage on schema public to postgres, anon, authenticated, service_role;
grant all privileges on table public.profiles to service_role;
grant all privileges on table public.keystroke_templates to service_role;
grant all privileges on table public.login_attempts to service_role;
grant all privileges on table public.password_resets to service_role;
grant select on table public.profiles to authenticated;
