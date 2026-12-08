# SENTINEL AI

A local-first, defensive Security Operations Center (SOC) demonstration built with React, FastAPI, SQLite, and a synthetic-data Isolation Forest workflow. The interface is an analyst aid for reviewing records; it is not a production security product and does not execute real-world response actions.

## Screenshots

Captured against the bundled reserved-address synthetic sample:

![Command Center](./screenshots/command-center.png)

![Threat Detection](./screenshots/threat-detection.png)

## Features

- **Command Center:** owner-scoped metrics, event activity, severity distribution, heuristic health indicator, and a visualization of recorded alert indicators.
- **Log Analyzer:** upload CSV, JSON, or newline-delimited JSON logs; inspect events and upload history; export reports.
- **Threat Detection:** searchable, sortable suspected alerts with severity badges, risk indicators, expandable evidence and recommendations, and a synthetic ML evaluation.
- **Live Monitoring:** authenticated WebSocket event snapshots, connection status, activity chart, and an explicitly labelled synthetic-event simulator.
- **Threat Intelligence:** local synthetic indicator lookup only; no external reputation service is contacted.
- **SENTINEL Assistant:** local deterministic summaries of stored records; it is not a generative AI assistant.
- **Incident Management:** status and priority updates, analyst assignment, notes, investigation timeline, source event inspection, and incident PDF export.
- **Response Center:** analyst-approved simulated actions and an audit trail. Actions are recorded locally and are not sent to external systems.
- **Reports, Notifications, and Settings:** PDF/CSV reports, owner-scoped notifications, account preferences, password update, and confirmed local-record reset.
- Responsive interface, accessible controls, keyboard focus states, reduced-motion support, loading/empty states, and operation toasts.

All detections are **suspected** until investigated. The security-health score is a heuristic, not a measure of actual security posture. Synthetic examples use reserved documentation indicators (for example `192.0.2.66` and `.invalid` domains); do not upload sensitive logs to an untrusted deployment.

## Architecture

```text
React 18 + Vite
  └── Axios REST requests + authenticated WebSocket snapshots
        └── FastAPI
              ├── owner-scoped SQLAlchemy records in SQLite
              ├── PBKDF2 password hashes and short-lived JWT sessions
              ├── rule-assisted Isolation Forest anomaly detection
              └── deterministic local assistant and synthetic indicator lookup
```

The backend keeps user records scoped by owner. Passwords are salted and hashed; JWTs are held in browser memory and expire after two hours. Local startup creates a `.jwt-secret` if `SENTINEL_SECRET` is not set. SQLite, generated secrets, and the locally generated model are excluded from version control. The default CORS origin is `http://localhost:5173`.

The included [`backend/datasets/demo_logs.csv`](./backend/datasets/demo_logs.csv) is synthetic and uses reserved documentation IP ranges. The larger `synthetic.csv` is also generated sample data; neither dataset is a capture of real network traffic.

## Windows setup (PowerShell)

Requirements: Python 3.10+ and Node.js 18+ with npm. From the project root:

1. Start the backend:

   ```powershell
   cd backend
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r requirements.txt
   python -m app.ml.pipeline
   python -m uvicorn main:app --reload --port 8000
   ```

   The backend creates its local SQLite database and JWT secret on startup as needed. For a stable, private secret, set `SENTINEL_SECRET` in the same PowerShell session before starting the API:

   ```powershell
   $env:SENTINEL_SECRET = (python -c "import secrets; print(secrets.token_hex(48))")
   ```

2. In a second terminal, start the frontend:

   ```powershell
   cd frontend
   npm install
   npm run dev
   ```

3. Open [http://localhost:5173](http://localhost:5173), register a local analyst account, and sign in. FastAPI documentation is available at [http://localhost:8000/docs](http://localhost:8000/docs).

For frontend/API deployments on different local hosts, set `VITE_API_URL` to the FastAPI `/api` base URL and configure `SENTINEL_ORIGIN` for the frontend origin. `.env.example` documents supported variables; the backend does not automatically load `.env`, so export backend variables in the shell. Never commit a populated `.env`, `.jwt-secret`, database, or real log file.

## Demonstration flow

1. Register an analyst account and open Command Center.
2. Upload `backend/datasets/demo_logs.csv` from Log Analyzer.
3. Review suspected alerts, evidence, scores, and any generated incidents.
4. Start and stop the labelled synthetic stream in Live Monitoring.
5. Ask the local assistant to summarize stored alerts.
6. Update an incident and add a note; inspect the audit trail.
7. Record an explicitly approved simulated response and export a report.
8. Run the synthetic ML evaluation in Threat Detection.

## ML evaluation and limitations

Recorded synthetic test-set output in [`docs/evaluation.txt`](./docs/evaluation.txt):

- 600 generated test examples: 500 class 0 and 100 class 1.
- Confusion matrix: `[[454, 46], [0, 100]]`.
- Reported accuracy: `0.9233333333333333` (92.33%) on this synthetic set.
- Class 1 precision: `0.6849`; recall: `1.0`; F1: `0.8130`.

These are the existing evaluation results, not a claim about real-world accuracy. The test data is generated and may not reflect production distributions, adversarial behavior, or deployment drift. Rule thresholds, generated features, and a heuristic score also affect detections. Validate the model on representative, authorized, labelled data before drawing operational conclusions. An anomaly score or alert does not establish malicious intent.

Additional implementation limitations: the assistant is deterministic; indicator lookup is local and synthetic; WebSocket messages are recent-event snapshots; analyst assignees are free text; notification preferences are stored but do not suppress notifications; reports are basic exports; and the application has no production-grade rate limiting, session revocation, or deployment hardening.

## Verification

The focused backend workflow test and frontend production build are documented in [`docs/test-results.txt`](./docs/test-results.txt). These checks do not replace manual end-to-end testing against a production deployment. No real response system, external threat-intelligence provider, or real event source is integrated.
