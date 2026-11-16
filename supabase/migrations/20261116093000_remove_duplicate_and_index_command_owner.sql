drop index if exists public.idx_integrix_reports_agent_received;
create index if not exists idx_integrix_commands_created_by
  on public.integrix_agent_commands(created_by);
