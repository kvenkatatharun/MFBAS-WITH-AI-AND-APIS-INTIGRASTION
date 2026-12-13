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

-- ============================================================================
-- 5. OTP ZEN Verification Codes (HMAC-SHA256 hashed, backend service_role only)
-- ============================================================================

create table if not exists public.otp_codes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  code_hash text not null,
  expires_at timestamptz not null,
  attempts integer not null default 0,
  used_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists idx_otp_codes_user_time
  on public.otp_codes (user_id, created_at desc);

alter table public.otp_codes enable row level security;
-- otp_codes: NO client policies (backend service_role only)
grant all privileges on table public.otp_codes to service_role;

-- 6. Additive mobile/tablet OTP-only enrollment status & private avatar_path on profiles
alter table public.profiles
  add column if not exists enrollment_status text default 'full';

alter table public.profiles
  add column if not exists avatar_path text;

-- ============================================================================
-- 7. Encrypted Per-Session Keystroke Fingerprint & Analytics History (Service Key Only)
-- ============================================================================

create table if not exists public.keystroke_sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  kind text not null check (kind in ('enroll', 'login')),
  passed boolean not null,
  wpm numeric(6, 2) not null,
  accuracy numeric(5, 2) not null default 100.0,
  consistency numeric(5, 2) not null default 0.0,
  payload bytea not null,
  created_at timestamptz not null default now()
);

create index if not exists idx_keystroke_sessions_user_time
  on public.keystroke_sessions (user_id, created_at desc);

alter table public.keystroke_sessions enable row level security;
-- keystroke_sessions: NO client policies (backend service_role only)
grant all privileges on table public.keystroke_sessions to service_role;

-- ============================================================================
-- 8. Private Storage Bucket 'avatars' (Authenticated users NEVER get public/direct list URLs;
--    backend reads/writes via service_role and issues 5-min signed URLs only)
-- ============================================================================

insert into storage.buckets (id, name, public)
values ('avatars', 'avatars', false)
on conflict (id) do update set public = false;

-- Refresh PostgREST schema cache immediately so Flask sees new columns & keystroke_sessions
notify pgrst, 'reload schema';

-- ============================================================================
-- 9. Additive Editable Profile Metadata & Email-Change OTP Purpose Support
-- ============================================================================

alter table public.profiles
  add column if not exists display_name text;

alter table public.profiles
  add column if not exists bio text;

alter table public.profiles
  add column if not exists avatar_updated_at timestamptz;

alter table public.otp_codes
  add column if not exists purpose text not null default 'login';

alter table public.otp_codes
  add column if not exists target_email text;

notify pgrst, 'reload schema';

-- ============================================================================
-- 10. Server-Authoritative Security Lockdowns & Single-Use Decision Tokens
-- ============================================================================

create table if not exists public.lockdowns (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  gateway text not null check (gateway in ('keystroke', 'otp_zen')),
  started_at timestamptz not null default now(),
  locked_until timestamptz not null,
  status text not null check (status in ('active', 'cleared_by_user', 'extended', 'expired')),
  decided_by text check (decided_by in ('its_me', 'not_me')),
  ip text,
  device_class text
);

create index if not exists idx_lockdowns_user_status
  on public.lockdowns (user_id, status);

alter table public.lockdowns enable row level security;
-- lockdowns: NO client policies (backend service_role only)
grant all privileges on table public.lockdowns to service_role;

create table if not exists public.lockdown_tokens (
  id uuid primary key default gen_random_uuid(),
  lockdown_id uuid not null references public.lockdowns(id) on delete cascade,
  action text not null check (action in ('its_me', 'not_me')),
  token_hash text not null unique,
  expires_at timestamptz not null,
  used_at timestamptz
);

create index if not exists idx_lockdown_tokens_lockdown
  on public.lockdown_tokens (lockdown_id);

alter table public.lockdown_tokens enable row level security;
-- lockdown_tokens: NO client policies (backend service_role only)
grant all privileges on table public.lockdown_tokens to service_role;

notify pgrst, 'reload schema';

-- Scheduled / periodic cleanup of expired OTP codes older than 1 day:
-- delete from public.otp_codes where expires_at < now() - interval '1 day';

-- ============================================================================
-- 11. Hierarchical Multi-Account / Sub-Account Columns, Row-Locked Trigger & RLS
-- ============================================================================

alter table public.profiles
  add column if not exists parent_id uuid references public.profiles(id) on delete cascade;

alter table public.profiles
  add column if not exists account_type text default 'main' check (account_type in ('main', 'sub'));

alter table public.profiles
  add column if not exists created_by uuid;

update public.profiles
  set account_type = 'main'
  where account_type is null and parent_id is null;

alter table public.profiles
  drop constraint if exists chk_profiles_account_hierarchy;

alter table public.profiles
  add constraint chk_profiles_account_hierarchy
  check (
    (coalesce(account_type, 'main') = 'main' and parent_id is null)
    or (account_type = 'sub' and parent_id is not null)
  );

create index if not exists idx_profiles_parent_id
  on public.profiles (parent_id);

-- Atomic database guard: locks parent row (FOR UPDATE) to prevent >2 sub accounts under concurrency
-- and blocks nested sub-account creation even if bypassed above the API layer.
create or replace function public.enforce_sub_account_guard()
returns trigger
language plpgsql
security definer
as $$
declare
  v_parent_type text;
  v_parent_role text;
  v_sub_count integer;
begin
  if coalesce(new.account_type, 'main') = 'sub' then
    if new.parent_id is null then
      raise exception 'SUB_ACCOUNT_PARENT_REQUIRED: Sub account must reference a parent main account.'
        using errcode = 'P0001';
    end if;

    -- Lock the parent profile row first so parallel creates serialize strictly
    select account_type, role
      into v_parent_type, v_parent_role
      from public.profiles
      where id = new.parent_id
      for update;

    if not found then
      raise exception 'SUB_ACCOUNT_PARENT_NOT_FOUND: Parent main account does not exist.'
        using errcode = 'P0001';
    end if;

    if coalesce(v_parent_type, 'main') = 'sub' then
      raise exception 'SUB_ACCOUNT_NESTING_FORBIDDEN: A sub account cannot create nested sub accounts.'
        using errcode = 'P0001';
    end if;

    if new.role <> v_parent_role then
      raise exception 'SUB_ROLE_MISMATCH: Sub account role must match primary account role (%).', v_parent_role
        using errcode = 'P0001';
    end if;

    select count(*)::integer
      into v_sub_count
      from public.profiles
      where parent_id = new.parent_id;

    if v_sub_count >= 2 then
      raise exception 'SUB_ACCOUNT_LIMIT_REACHED: You already have 2 sub accounts.'
        using errcode = 'P0001';
    end if;
  end if;

  return new;
end;
$$;

drop trigger if exists trg_profiles_sub_account_guard on public.profiles;
create trigger trg_profiles_sub_account_guard
  before insert on public.profiles
  for each row
  execute function public.enforce_sub_account_guard();

-- RLS: Users can read ONLY their own row and their own linked sub accounts (no client writes)
drop policy if exists "profiles_select_own" on public.profiles;
create policy "profiles_select_own"
  on public.profiles
  for select
  to authenticated
  using (auth.uid() = id or auth.uid() = parent_id);

notify pgrst, 'reload schema';

-- ============================================================================
-- 12. Recovery Email (Backup Access) Table, Uniqueness & Sub-Account Guard
-- ============================================================================

create table if not exists public.account_recovery (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null unique references public.profiles(id) on delete cascade,
  backup_email text,
  backup_email_norm text unique,
  pending_email text,
  pending_email_norm text,
  status text not null default 'none' check (status in ('none', 'pending', 'active')),
  code_hash text,
  code_purpose text check (code_purpose in ('add', 'change', 'remove')),
  code_target_inbox text check (code_target_inbox in ('primary', 'backup')),
  code_expires_at timestamptz,
  code_attempts integer not null default 0,
  resend_count_window integer not null default 0,
  resend_window_started_at timestamptz,
  last_code_sent_at timestamptz,
  changes_count_day integer not null default 0,
  changes_day_started_at timestamptz,
  activation_at timestamptz,
  verified_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_account_recovery_backup_norm
  on public.account_recovery (backup_email_norm)
  where backup_email_norm is not null;

create index if not exists idx_account_recovery_pending_norm
  on public.account_recovery (pending_email_norm)
  where pending_email_norm is not null;

alter table public.account_recovery enable row level security;
-- account_recovery: NO client policies (backend service_role key only)
grant all privileges on table public.account_recovery to service_role;

-- Enforce main-account-only & global primary/backup uniqueness atomically at DB level
create or replace function public.enforce_account_recovery_guard()
returns trigger
language plpgsql
security definer
as $$
declare
  v_account_type text;
  v_primary_email text;
begin
  select account_type, lower(email)
    into v_account_type, v_primary_email
    from public.profiles
    where id = new.user_id;

  if not found then
    raise exception 'RECOVERY_PROFILE_NOT_FOUND: Profile does not exist.'
      using errcode = 'P0001';
  end if;

  if coalesce(v_account_type, 'main') = 'sub' then
    raise exception 'BACKUP_NOT_FOR_SUB_ACCOUNT: Sub accounts cannot bind a backup recovery email.'
      using errcode = 'P0001';
  end if;

  if new.backup_email_norm is not null then
    if new.backup_email_norm = v_primary_email then
      raise exception 'BACKUP_SAME_AS_PRIMARY: Backup email must differ from primary email.'
        using errcode = 'P0001';
    end if;

    if exists (
      select 1 from public.profiles p
      where lower(p.email) = new.backup_email_norm and p.id <> new.user_id
    ) then
      raise exception 'BACKUP_EMAIL_CONFLICT: Email already belongs to an existing account.'
        using errcode = 'P0001';
    end if;
  end if;

  return new;
end;
$$;

drop trigger if exists trg_account_recovery_guard on public.account_recovery;
create trigger trg_account_recovery_guard
  before insert or update on public.account_recovery
  for each row
  execute function public.enforce_account_recovery_guard();

notify pgrst, 'reload schema';

-- Verification SQL (confirm zero rows remain anywhere after Delete Account for <user_id>):
-- select count(*) from public.profiles where id = '<user_id>';
-- select count(*) from public.account_recovery where user_id = '<user_id>';
-- select count(*) from public.keystroke_templates where user_id = '<user_id>';
-- select count(*) from public.keystroke_sessions where user_id = '<user_id>';
-- select count(*) from public.otp_codes where user_id = '<user_id>';
-- select count(*) from public.login_attempts where user_id = '<user_id>';
-- select count(*) from public.password_resets where user_id = '<user_id>';
-- select count(*) from public.lockdowns where user_id = '<user_id>';

-- =========================================================================
-- Section 13: FILE VAULT & ABAC POLICY ENGINE (Phase A + Google OAuth Table)
-- Private Supabase buckets ('vault', 'quarantine'), strict owner isolation,
-- backend service_role enforcement only (RLS ON, no client write policies).
-- =========================================================================

-- Private Storage buckets (never public)
insert into storage.buckets (id, name, public, file_size_limit)
values
  ('vault', 'vault', false, 52428800),
  ('quarantine', 'quarantine', false, 52428800)
on conflict (id) do update
set public = excluded.public,
    file_size_limit = excluded.file_size_limit;

-- 1) Vault Files (ALLOWED files stored privately per owner/account)
create table if not exists public.vault_files (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references public.profiles(id) on delete cascade,
  account_id uuid not null references public.profiles(id) on delete cascade,
  account_type text not null default 'main' check (account_type in ('main', 'sub')),
  original_name text not null,
  sanitized_name text not null,
  extension text not null,
  mime_type text not null,
  detected_mime text,
  category text not null check (category in ('images', 'pdf', 'docs', 'video', 'audio', 'files')),
  size_bytes bigint not null check (size_bytes >= 0),
  sha256 text not null,
  duplicate_of uuid,
  source text not null default 'device',
  storage_provider text not null default 'supabase',
  storage_bucket text not null default 'vault',
  storage_path text not null unique,
  status text not null default 'ALLOWED' check (status in ('ALLOWED', 'QUARANTINED', 'DELETED')),
  scan_status text not null default 'CLEAN',
  risk_score int not null default 0,
  risk_level text not null default 'Low',
  policy_decision text not null default 'ALLOW',
  policy_summary jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_vault_files_owner_status_created
  on public.vault_files(owner_id, status, created_at desc);
create index if not exists idx_vault_files_sha256
  on public.vault_files(sha256);
create index if not exists idx_vault_files_category
  on public.vault_files(category);

alter table public.vault_files enable row level security;

-- 2) Import Jobs (Batch device/drive import pipeline tracking)
create table if not exists public.import_jobs (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references public.profiles(id) on delete cascade,
  account_id uuid not null references public.profiles(id) on delete cascade,
  source text not null default 'device',
  total_files int not null default 0,
  completed_files int not null default 0,
  job_status text not null default 'pending' check (job_status in ('pending', 'processing', 'completed', 'failed')),
  current_stage text not null default 'queued',
  items jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_import_jobs_owner_created
  on public.import_jobs(owner_id, created_at desc);

alter table public.import_jobs enable row level security;

-- 3) Per-File Scan & Policy Evaluation Results
create table if not exists public.file_scan_results (
  id uuid primary key default gen_random_uuid(),
  job_id uuid not null references public.import_jobs(id) on delete cascade,
  item_key text not null,
  owner_id uuid not null references public.profiles(id) on delete cascade,
  file_id uuid references public.vault_files(id) on delete set null,
  filename text not null,
  mime_type text,
  size_bytes bigint not null default 0,
  sha256 text,
  overall_decision text not null check (overall_decision in ('PENDING', 'ALLOW', 'DENY', 'QUARANTINE')),
  current_stage text not null default 'queued',
  stages jsonb not null default '[]'::jsonb,
  policies jsonb not null default '[]'::jsonb,
  clamav_status text,
  clamav_version text,
  clamav_db_date text,
  clamav_threat text,
  risk_score int not null default 0,
  risk_level text not null default 'Low',
  risk_breakdown jsonb not null default '[]'::jsonb,
  committed boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_file_scan_results_job_item
  on public.file_scan_results(job_id, item_key);
create index if not exists idx_file_scan_results_owner_created
  on public.file_scan_results(owner_id, created_at desc);

alter table public.file_scan_results enable row level security;

-- 4) Quarantined Files (Isolated from normal File Vault listings)
create table if not exists public.quarantine_files (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references public.profiles(id) on delete cascade,
  scan_result_id uuid references public.file_scan_results(id) on delete set null,
  original_name text not null,
  mime_type text,
  size_bytes bigint not null default 0,
  sha256 text,
  quarantine_bucket text not null default 'quarantine',
  quarantine_path text,
  reason_code text not null,
  reason text not null,
  threat_name text,
  status text not null default 'quarantined' check (status in ('quarantined', 'released', 'deleted')),
  reviewed_by uuid references public.profiles(id) on delete set null,
  reviewed_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists idx_quarantine_files_owner_created
  on public.quarantine_files(owner_id, created_at desc);
create index if not exists idx_quarantine_files_status
  on public.quarantine_files(status);

alter table public.quarantine_files enable row level security;

-- 5) ABAC Policies Registry (6 Real Config-Driven Policies)
create table if not exists public.abac_policies (
  policy_key text primary key,
  policy_number int not null unique,
  title text not null,
  description text not null,
  enabled boolean not null default true,
  priority int not null default 10,
  action_on_fail text not null default 'DENY',
  config jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

insert into public.abac_policies (policy_key, policy_number, title, description, enabled, priority, action_on_fail, config)
values
  ('policy_01_file_type', 1, 'File Type Validation', 'Validates extension, MIME header, and binary magic bytes; blocks double extensions and executables.', true, 1, 'DENY', '{"enforce_magic_bytes": true, "allow_sanitized_svg": true}'::jsonb),
  ('policy_02_malware', 2, 'Malware Scan (ClamAV)', 'Streams bytes to clamd INSTREAM scanner; quarantines or marks pending when engine fails or detects threat.', true, 2, 'QUARANTINE', '{"engine": "clamd_instream", "require_scanner_up": true}'::jsonb),
  ('policy_03_size_quota', 3, 'File Size, Storage & Quota', 'Enforces non-empty payload, per-file cap, per-account storage quota, free disk check, and archive bomb limits.', true, 3, 'DENY', '{"max_file_bytes": 52428800, "default_quota_bytes": 524288000}'::jsonb),
  ('policy_04_content_integrity', 4, 'Content & Archive Integrity', 'Parses images, PDFs, Office OOXML/OLE files and archives for corruption, traversal, JS/macros, and duplicates.', true, 4, 'QUARANTINE', '{"block_path_traversal": true, "flag_macros": true}'::jsonb),
  ('policy_05_authorization', 5, 'User / Role / Account ABAC', 'Verifies authenticated session attributes, role permissions, sub-account boundaries, and owner isolation.', true, 5, 'DENY', '{"primary_can_view_sub_files": false, "admin_can_download_any": false}'::jsonb),
  ('policy_06_risk', 6, 'Risk & Environment Check', 'Computes dynamic upload risk from active lockdowns, failed attempts, auth gateway, device class, and burst rate.', true, 6, 'QUARANTINE', '{"low_max": 34, "medium_max": 64, "quarantine_min": 65, "deny_min": 80}'::jsonb)
on conflict (policy_key) do nothing;

alter table public.abac_policies enable row level security;

-- 6) Vault & ABAC Security Audit Log
create table if not exists public.vault_audit (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references public.profiles(id) on delete cascade,
  actor_id uuid,
  action text not null,
  target_type text not null,
  target_id text,
  decision text,
  reason_code text,
  ip text,
  device_class text,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists idx_vault_audit_user_created
  on public.vault_audit(user_id, created_at desc);
create index if not exists idx_vault_audit_action
  on public.vault_audit(action);

alter table public.vault_audit enable row level security;

-- 7) External Storage OAuth Connections (Phase B: Google Drive tokens encrypted at rest)
create table if not exists public.google_connections (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null unique references public.profiles(id) on delete cascade,
  provider text not null default 'google_drive',
  encrypted_tokens bytea not null,
  token_nonce bytea not null,
  scope text,
  account_hint text,
  revoked_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.google_connections enable row level security;

-- Explicit service_role privileges (required on Supabase projects using sb_secret_ keys)
grant usage on schema public to postgres, anon, authenticated, service_role;
grant all privileges on table public.vault_files to service_role;
grant all privileges on table public.import_jobs to service_role;
grant all privileges on table public.file_scan_results to service_role;
grant all privileges on table public.quarantine_files to service_role;
grant all privileges on table public.abac_policies to service_role;
grant all privileges on table public.vault_audit to service_role;
grant all privileges on table public.google_connections to service_role;

notify pgrst, 'reload schema';

-- =========================================================================
-- Section 14: ADVANCED RISK ANALYSIS ENGINE (Phase A Tables, RLS, Indexes & Atomic RPC)
-- Server-authoritative score ledger, recovery caps, and 3-hour critical lockdowns.
-- =========================================================================

alter table public.profiles
  add column if not exists session_version integer not null default 1;

-- 1) Immutable Append-Only Risk Event Ledger
create table if not exists public.risk_events (
  id uuid primary key default gen_random_uuid(),
  account_id uuid not null references public.profiles(id) on delete cascade,
  source text not null,
  event_type text not null,
  severity text not null check (severity in ('info', 'low', 'moderate', 'elevated', 'high', 'critical')),
  points numeric(6, 2) not null,
  reason_code text not null,
  reason_label text,
  idempotency_key text not null unique,
  metadata jsonb not null default '{}'::jsonb,
  processing_status text not null default 'applied' check (processing_status in ('applied', 'ignored', 'archived')),
  created_at timestamptz not null default now()
);

create index if not exists idx_risk_events_account_created
  on public.risk_events (account_id, created_at desc);

alter table public.risk_events enable row level security;
-- risk_events: NO client policies (backend service_role key only)

-- 2) Per-Account Materialized Current Risk Score & Monotonic Version
create table if not exists public.risk_scores (
  account_id uuid primary key references public.profiles(id) on delete cascade,
  score numeric(6, 2) not null default 0 check (score >= 0 and score <= 100),
  band text not null default 'LOW' check (band in ('LOW', 'MODERATE', 'ELEVATED', 'HIGH', 'CRITICAL')),
  version bigint not null default 1,
  last_delta numeric(6, 2) not null default 0,
  last_reason_code text,
  last_reason_label text,
  last_event_at timestamptz,
  last_decay_at timestamptz,
  recovery_24h_used numeric(6, 2) not null default 0,
  confirmed_malware_floor numeric(6, 2) not null default 0,
  malware_last_at timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.risk_scores enable row level security;
-- risk_scores: NO client policies (backend service_role key only)

-- 3) Critical Risk Lockdowns (Exact 3-hour lockouts on score >= 80, outranks short lockdowns)
create table if not exists public.risk_lockdowns (
  id uuid primary key default gen_random_uuid(),
  account_id uuid not null references public.profiles(id) on delete cascade,
  started_at timestamptz not null default now(),
  locked_until timestamptz not null,
  score_at_lock numeric(6, 2) not null,
  trigger_event_ids uuid[] not null default '{}'::uuid[],
  reason text not null,
  reason_code text not null default 'CRITICAL_RISK_LOCKDOWN',
  status text not null default 'active' check (status in ('active', 'expired', 'admin_released')),
  released_at timestamptz
);

create index if not exists idx_risk_lockdowns_account_status
  on public.risk_lockdowns (account_id, status);
create index if not exists idx_risk_lockdowns_account_until
  on public.risk_lockdowns (account_id, locked_until desc);
create unique index if not exists idx_risk_lockdowns_one_active
  on public.risk_lockdowns (account_id)
  where status = 'active';

alter table public.risk_lockdowns enable row level security;
-- risk_lockdowns: NO client policies (backend service_role key only)

-- Explicit service_role grants
grant all privileges on table public.risk_events to service_role;
grant all privileges on table public.risk_scores to service_role;
grant all privileges on table public.risk_lockdowns to service_role;

-- 4) Single-Transaction Postgres RPC: Insert Risk Event + Update Score + Enact 3h Lockdown + Revoke Sessions
create or replace function public.record_risk_event_tx(
  p_account_id uuid,
  p_source text,
  p_event_type text,
  p_severity text,
  p_points numeric,
  p_reason_code text,
  p_reason_label text,
  p_idempotency_key text,
  p_metadata jsonb default '{}'::jsonb,
  p_now timestamptz default now(),
  p_lockdown_threshold numeric default 80,
  p_lockdown_seconds integer default 10800,
  p_recovery_cap_24h numeric default 15,
  p_decay_per_24h numeric default 3,
  p_serious_half_life_days numeric default 7,
  p_is_serious_incident boolean default false,
  p_post_lockdown_score numeric default 60
)
returns jsonb
language plpgsql
security definer
as $$
declare
  v_event_id uuid;
  v_score numeric := 0;
  v_band text := 'LOW';
  v_version bigint := 1;
  v_last_event_at timestamptz;
  v_last_decay_at timestamptz;
  v_malware_floor numeric := 0;
  v_malware_at timestamptz;
  v_days_elapsed numeric := 0;
  v_days_idle numeric := 0;
  v_rec_used numeric := 0;
  v_avail_rec numeric := 0;
  v_applied_delta numeric := 0;
  v_new_score numeric := 0;
  v_active_lock record;
  v_lock_id uuid;
  v_locked_until timestamptz;
  v_lock_created boolean := false;
begin
  -- Ensure risk_scores row exists and lock it strictly before mutating state
  insert into public.risk_scores (account_id, score, band, version, last_decay_at, updated_at)
  values (p_account_id, 0, 'LOW', 1, p_now, p_now)
  on conflict (account_id) do nothing;

  select score, band, version, last_event_at, last_decay_at, confirmed_malware_floor, malware_last_at
    into v_score, v_band, v_version, v_last_event_at, v_last_decay_at, v_malware_floor, v_malware_at
    from public.risk_scores
    where account_id = p_account_id
    for update;

  -- Lazily expire any elapsed critical risk lockdown (sets post-lockdown baseline to 60 cleanly)
  select id, locked_until, status, reason_code
    into v_active_lock
    from public.risk_lockdowns
    where account_id = p_account_id and status = 'active'
    limit 1
    for update;

  if found and v_active_lock.locked_until <= p_now then
    update public.risk_lockdowns
      set status = 'expired', released_at = p_now
      where id = v_active_lock.id;
    v_score := least(v_score, p_post_lockdown_score);
    v_active_lock := null;
  end if;

  -- Enforce idempotency key strictly (source + source_id unique constraint)
  insert into public.risk_events (
    account_id, source, event_type, severity, points, reason_code, reason_label, idempotency_key, metadata, created_at
  )
  values (
    p_account_id, p_source, p_event_type, p_severity, p_points, p_reason_code, p_reason_label, p_idempotency_key, coalesce(p_metadata, '{}'::jsonb), p_now
  )
  on conflict (idempotency_key) do nothing
  returning id into v_event_id;

  if v_event_id is null then
    return jsonb_build_object(
      'duplicate', true,
      'account_id', p_account_id,
      'score', round(v_score, 2),
      'band', v_band,
      'version', v_version,
      'delta', 0,
      'lockdown_created', false,
      'lockdown_active', (v_active_lock.id is not null),
      'lockdown_id', v_active_lock.id,
      'locked_until', v_active_lock.locked_until
    );
  end if;

  -- Half-life decay for previous confirmed serious/malware penalty floor (slow 7-day half-life)
  if v_malware_floor > 0 and v_malware_at is not null then
    v_days_elapsed := greatest(0, extract(epoch from (p_now - v_malware_at)) / 86400.0);
    if v_days_elapsed > 0 then
      v_malware_floor := round((v_malware_floor * power(0.5, v_days_elapsed / greatest(0.1, p_serious_half_life_days)))::numeric, 2);
      v_malware_at := p_now;
    end if;
  end if;

  -- Lazy 24h idle decay against PREVIOUS floor BEFORE adding new serious-incident floor
  if v_score > v_malware_floor then
    v_days_idle := floor(greatest(0, extract(epoch from (p_now - coalesce(v_last_decay_at, v_last_event_at, p_now))) / 86400.0));
    if v_days_idle >= 1 then
      v_score := greatest(v_malware_floor, v_score - (v_days_idle * p_decay_per_24h));
    end if;
  end if;

  if p_is_serious_incident and p_points > 0 then
    v_malware_floor := least(100, v_malware_floor + p_points);
    v_malware_at := p_now;
  end if;

  -- Compute rolling 24h recovery budget from ledger
  select coalesce(abs(sum(points)), 0)
    into v_rec_used
    from public.risk_events
    where account_id = p_account_id
      and points < 0
      and id <> v_event_id
      and created_at >= (p_now - interval '24 hours');

  if p_points < 0 then
    v_avail_rec := greatest(0, p_recovery_cap_24h - v_rec_used);
    v_new_score := greatest(v_malware_floor, v_score - least(abs(p_points), v_avail_rec));
    v_applied_delta := round((v_new_score - v_score)::numeric, 2);
    update public.risk_events set points = v_applied_delta where id = v_event_id;
  else
    v_new_score := least(100, greatest(0, v_score + p_points));
    v_applied_delta := round((v_new_score - v_score)::numeric, 2);
  end if;

  v_band := case
    when v_new_score >= 80 then 'CRITICAL'
    when v_new_score >= 60 then 'HIGH'
    when v_new_score >= 40 then 'ELEVATED'
    when v_new_score >= 20 then 'MODERATE'
    else 'LOW'
  end;

  v_version := v_version + 1;

  update public.risk_scores
    set score = round(v_new_score, 2),
        band = v_band,
        version = v_version,
        last_delta = v_applied_delta,
        last_reason_code = p_reason_code,
        last_reason_label = p_reason_label,
        last_event_at = p_now,
        last_decay_at = case when p_points > 0 then p_now else coalesce(last_decay_at, p_now) end,
        recovery_24h_used = round((v_rec_used + case when v_applied_delta < 0 then abs(v_applied_delta) else 0 end)::numeric, 2),
        confirmed_malware_floor = round(v_malware_floor, 2),
        malware_last_at = v_malware_at,
        updated_at = p_now
    where account_id = p_account_id;

  -- Critical Risk Lockdown (>= 80): create exactly ONE active 3-hour lock and revoke all active sessions atomically
  if v_new_score >= p_lockdown_threshold then
    if v_active_lock.id is null then
      v_locked_until := p_now + make_interval(secs => greatest(1, p_lockdown_seconds));
      insert into public.risk_lockdowns (
        account_id, started_at, locked_until, score_at_lock, trigger_event_ids, reason, reason_code, status
      )
      values (
        p_account_id, p_now, v_locked_until, round(v_new_score, 2), array[v_event_id], coalesce(p_reason_label, p_reason_code), 'CRITICAL_RISK_LOCKDOWN', 'active'
      )
      on conflict (account_id) where status = 'active' do nothing
      returning id into v_lock_id;

      if v_lock_id is not null then
        v_lock_created := true;
        update public.profiles
          set session_version = session_version + 1
          where id = p_account_id;
      end if;
    else
      v_lock_id := v_active_lock.id;
      v_locked_until := v_active_lock.locked_until;
    end if;
  end if;

  return jsonb_build_object(
    'duplicate', false,
    'event_id', v_event_id,
    'account_id', p_account_id,
    'score', round(v_new_score, 2),
    'band', v_band,
    'version', v_version,
    'delta', v_applied_delta,
    'lockdown_created', v_lock_created,
    'lockdown_active', (v_lock_created or v_active_lock.id is not null),
    'lockdown_id', coalesce(v_lock_id, v_active_lock.id),
    'locked_until', coalesce(v_locked_until, v_active_lock.locked_until)
  );
end;
$$;

grant execute on function public.record_risk_event_tx(
  uuid, text, text, text, numeric, text, text, text, jsonb, timestamptz, numeric, integer, numeric, numeric, numeric, boolean, numeric
) to service_role;

notify pgrst, 'reload schema';

-- =========================================================================
-- Section 15: ADVANCED RISK ENGINE PHASE C (Device Context & IPinfo Posture)
-- Tracks privacy-safe hashed device baselines + IPinfo geolocation context.
-- =========================================================================

create table if not exists public.risk_context_profiles (
  id uuid primary key default gen_random_uuid(),
  account_id uuid not null references public.profiles(id) on delete cascade,
  device_hash text not null,
  device_label text not null,
  device_class text not null default 'desktop' check (device_class in ('desktop', 'tablet', 'mobile')),
  last_country text,
  last_region text,
  last_city text,
  last_asn text,
  last_ip_prefix text,
  trusted boolean not null default false,
  clean_logins_count integer not null default 0,
  first_seen_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  unique (account_id, device_hash)
);

create index if not exists idx_risk_context_account_seen
  on public.risk_context_profiles (account_id, last_seen_at desc);

alter table public.risk_context_profiles enable row level security;
-- risk_context_profiles: NO client policies (backend service_role key only)

grant all privileges on table public.risk_context_profiles to service_role;

notify pgrst, 'reload schema';

-- Updated Verification SQL (confirm zero rows remain anywhere after Delete Account for <user_id>):
-- select count(*) from public.profiles where id = '<user_id>';
-- select count(*) from public.account_recovery where user_id = '<user_id>';
-- select count(*) from public.keystroke_templates where user_id = '<user_id>';
-- select count(*) from public.keystroke_sessions where user_id = '<user_id>';
-- select count(*) from public.otp_codes where user_id = '<user_id>';
-- select count(*) from public.login_attempts where user_id = '<user_id>';
-- select count(*) from public.password_resets where user_id = '<user_id>';
-- select count(*) from public.lockdowns where user_id = '<user_id>';
-- select count(*) from public.risk_events where account_id = '<user_id>';
-- select count(*) from public.risk_scores where account_id = '<user_id>';
-- select count(*) from public.risk_lockdowns where account_id = '<user_id>';
-- select count(*) from public.risk_context_profiles where account_id = '<user_id>';
-- select count(*) from public.vault_files where owner_id = '<user_id>';
-- select count(*) from public.import_jobs where owner_id = '<user_id>';
-- select count(*) from public.file_scan_results where owner_id = '<user_id>';
-- select count(*) from public.quarantine_files where owner_id = '<user_id>';
-- select count(*) from public.vault_audit where user_id = '<user_id>';
-- select count(*) from public.google_connections where user_id = '<user_id>';
