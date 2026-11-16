drop index if exists public.idx_integrix_events_event_key;
create unique index if not exists idx_integrix_events_event_key
  on public.integrix_agent_events(agent_id, event_key);
drop index if exists public.idx_integrix_files_fingerprint;
create unique index if not exists idx_integrix_files_fingerprint
  on public.integrix_protected_files(agent_id, file_fingerprint);
