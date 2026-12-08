# TraceDesk

TraceDesk is an incident investigation workspace for application logs, metrics, and traces. Bring in evidence from Sentry or a log file, follow related events across services, and review reports with citations to the saved observations.

[Open TraceDesk](https://tracedesk.nishantraj.me/) · [Try the demo](https://tracedesk.nishantraj.me/demo-login)

## Features

- Import Sentry snapshots, upload `.log`, `.txt`, or `.jsonl` files, or paste logs directly.
- Search events by service and severity, review timelines, and follow request flows when trace data is available.
- Investigate saved evidence with Groq and optional Jev triage through OpenRouter. Reports include findings, supporting sources, and gaps in the evidence.
- Enable automatic investigations and incident email updates for selected Sentry projects.

## How it works

```mermaid
flowchart TD
    Sentry["Sentry snapshots"] --> Import["Import and index evidence"]
    Logs["Uploaded or pasted logs"] --> Import
    Import --> Evidence[("Saved evidence in PostgreSQL")]
    Evidence --> Review["Search logs and review traces"]
    Evidence --> Investigate["Run an investigation"]
    Investigate --> Report["Report with source citations"]
    Report -->|Open a citation| Review
```

TraceDesk preserves imported observations and indexes them for search and error grouping. Request flows use the trace and span relationships recorded in the source data.

## Local setup

Use Python 3.14, Node.js 22.12 or later, and a PostgreSQL database with TLS.

```sh
git clone https://github.com/nishantnsut27/Tracedesk.git
cd Tracedesk
python -m venv .venv
```

Activate the virtual environment with `source .venv/bin/activate` on macOS or Linux, or `.\.venv\Scripts\Activate.ps1` in PowerShell.

```sh
python -m pip install -r requirements.txt
npm ci
cp .env.example .env
```

Set `DESK_DATABASE_URL` in `.env`. Use the Session pooler URI if you use Supabase. Clear `DESK_PUBLIC_URL` and `DESK_API_URL` for local development. The environment template lists settings for Sentry, model providers, and email. [Environment template](.env.example)

```sh
npm run build
python -m uvicorn backend.api:create_app --factory --host 127.0.0.1 --port 8020
```

On startup, the backend applies database migrations and loads the recorded demos. [Open the local app](http://127.0.0.1:8020)

## Tests

```sh
python -m unittest discover -s tests -p "test_*.py"
npm test
```

## Stack and deployment

The frontend uses React, TypeScript, and Vite. The backend uses Python, Starlette, LangGraph, and PostgreSQL.

Vercel serves the frontend and forwards API requests to Render. The backend connects to Supabase PostgreSQL. Backend releases use Render's manual deployment. [Vercel configuration](vercel.json) · [Render configuration](render.yaml)
