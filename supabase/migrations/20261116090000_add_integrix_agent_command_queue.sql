-- INTEGRIX durable agent command queue and query indexes
create table if not exists public.integrix_agent_commands (
  id uuid primary key default gen_random_uuid(),
  agent_id uuid not null references public.integrix_agents(id) on delete cascade,
  command_type text not null check (command_type in (
    'refresh_state','start_monitoring','stop_monitoring','create_baseline',
    'verify_integrity','create_backup','verify_backup','restore_backup',
    'export_report','add_watch_path','remove_watch_path',
    'set_autostart','get_worker_log'
  )),
  payload jsonb not null default '{}'::jsonb,
  status text not null default 'queued'
    check (status in ('queued','claimed','completed','failed','expired')),
  created_by uuid references auth.users(id) on delete set null,
  idempotency_key text,
  result jsonb not null default '{}'::jsonb,
  error_code text,
  created_at timestamptz not null default now(),
  claimed_at timestamptz,
  completed_at timestamptz,
  expires_at timestamptz not null default (now() + interval '10 minutes'),
  constraint integrix_agent_commands_payload_object check (jsonb_typeof(payload) = 'object'),
  constraint integrix_agent_commands_result_object check (jsonb_typeof(result) = 'object')
);

create index if not exists idx_integrix_commands_agent_queue
  on public.integrix_agent_commands(agent_id, status, created_at);
create unique index if not exists idx_integrix_commands_idempotency
  on public.integrix_agent_commands(agent_id, idempotency_key)
  where idempotency_key is not null;
create index if not exists idx_integrix_licenses_owner
  on public.integrix_licenses(owner_id);
create unique index if not exists idx_integrix_events_event_key
  on public.integrix_agent_events(agent_id, event_key)
  where event_key is not null;
create unique index if not exists idx_integrix_files_fingerprint
  on public.integrix_protected_files(agent_id, file_fingerprint)
  where file_fingerprint is not null;
create index if not exists idx_integrix_reports_agent_received
  on public.integrix_agent_reports(agent_id, received_at desc);
alter table public.integrix_agent_commands enable row level security;
revoke all on public.integrix_agent_commands from anon, authenticated;
