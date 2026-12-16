-- حساباتي — قاعدة بيانات السيرفر
-- الصق الملف ده كله في Supabase ← SQL Editor واضغط Run (مرة واحدة بس).

create extension if not exists pgcrypto;

create table if not exists customers (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  phone text default '',
  note text default '',
  max_devices int not null default 1,
  active boolean not null default true,
  channel text not null default encode(gen_random_bytes(18),'hex'),
  created_at timestamptz not null default now()
);

create table if not exists activation_codes (
  code_hash text primary key,
  customer_id uuid not null references customers(id) on delete cascade,
  created_at timestamptz not null default now(),
  used_at timestamptz,
  device_id uuid
);

create table if not exists devices (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references customers(id) on delete cascade,
  name text default '',
  secret_hash text not null,
  activated_at timestamptz not null default now(),
  last_seen timestamptz,
  revoked boolean not null default false
);

create table if not exists app_users (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references customers(id) on delete cascade,
  username text not null,
  display_name text default '',
  pass_hash text not null,
  is_admin boolean not null default false,
  perms jsonb not null default '{}'::jsonb,
  active boolean not null default true,
  created_at timestamptz not null default now()
);
create unique index if not exists app_users_uname on app_users(customer_id, lower(username));

create table if not exists sessions (
  token_hash text primary key,
  customer_id uuid not null references customers(id) on delete cascade,
  user_id uuid not null references app_users(id) on delete cascade,
  device_id uuid not null references devices(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);

create sequence if not exists records_seq;
create table if not exists records (
  customer_id uuid not null references customers(id) on delete cascade,
  col text not null,
  id text not null,
  data jsonb,
  deleted boolean not null default false,
  seq bigint not null default nextval('records_seq'),
  updated_at timestamptz not null default now(),
  updated_by uuid,
  primary key (customer_id, col, id)
);
create index if not exists records_cust_seq on records(customer_id, seq);

create table if not exists audit (
  id bigserial primary key,
  customer_id uuid not null references customers(id) on delete cascade,
  user_id uuid,
  username text,
  device_name text,
  action text not null,
  detail text default '',
  at timestamptz not null default now()
);
create index if not exists audit_cust_at on audit(customer_id, at desc);

create table if not exists vendor_attempts (
  id bigserial primary key,
  at timestamptz not null default now(),
  ok boolean not null
);

-- محدش يقدر يقرا أو يكتب في الجداول دي مباشرة؛ كل حاجة بتعدي على دالة api بس
alter table customers enable row level security;
alter table activation_codes enable row level security;
alter table devices enable row level security;
alter table app_users enable row level security;
alter table sessions enable row level security;
alter table records enable row level security;
alter table audit enable row level security;
alter table vendor_attempts enable row level security;
-- تحديث ٢: ربط كل مستخدم بجهاز واحد + نسخ احتياطية على السيرفر
alter table app_users add column if not exists one_device boolean not null default true;
alter table app_users add column if not exists bound_device uuid references devices(id) on delete set null;
create table if not exists backups (
  id bigserial primary key,
  customer_id uuid not null references customers(id) on delete cascade,
  created_at timestamptz not null default now(),
  by_user text default '',
  max_seq bigint not null default 0,
  rows int not null default 0,
  data jsonb not null
);
create index if not exists backups_cust on backups(customer_id, created_at desc);
alter table backups enable row level security;
