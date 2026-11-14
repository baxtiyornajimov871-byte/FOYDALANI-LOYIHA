# INTEGRIX Web Console

Responsive browser console for the INTEGRIX Windows application.

## Render configuration

- Branch: `feature/advanced-threat-detection`
- Root directory: repository root
- Runtime: Python
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn app:app --bind 0.0.0.0:$PORT`
- Health check path: `/health`
- Python: `3.13.2`

Set these secrets in Render → INTEGRIX → Environment. Do not commit them or send them in chat:

- `INTEGRIX_WEB_PASSWORD`: strong password for the web console
- `INTEGRIX_SESSION_SECRET`: long random session-signing secret
- `INTEGRIX_AGENT_TOKEN`: separate long random token for the Windows agent

The web console refuses to expose the dashboard until the web password is configured.

## Windows agent bridge

The authenticated web dashboard reads only snapshots posted to `POST /api/agent/report`.
The Windows agent must send an HTTPS request with:

`Authorization: Bearer <INTEGRIX_AGENT_TOKEN>`

The request body is JSON with the following optional fields:

- `agent_id`, `host`, `platform`, `version`
- `metrics`: `files_count`, `events_count`
- `monitoring`: `active`, `folder`
- `integrity`: `status`
- `events`: array of recent event objects
- `files`: array of baseline file objects (`path`, `size`, `sha256`)

The web UI intentionally shows no fabricated sample metrics. It marks the Windows agent offline until real snapshots arrive. The current bridge keeps the latest snapshot in process memory; it is a live preview transport, not durable audit storage. The Windows agent client and command channel must be implemented and security-reviewed before remote actions are enabled.
