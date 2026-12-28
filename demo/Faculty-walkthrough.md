# APIShield faculty demo

Double-click `Faculty-demo.cmd` on the Windows presentation laptop. Open the **Local** address printed by Vite (normally `http://localhost:15173`). Use `analyst@example.com` and `correct-horse-battery`. Keep the terminal open. Node.js and npm are required. Run once before class so dependencies are installed.

## Six-minute walkthrough

| Time | What to show | What to explain |
| --- | --- | --- |
| 0:00 | Sign in and open Dashboard. | “Imagine our team owns a checkout API. From here I can see which projects have findings and decide what to review.” Tell the audience the React interface is live and the assessment data is simulated. |
| 0:45 | Projects → Checkout API — staging → Authorization. Find ticket SEC-4821. | Identify the project, target and approval record. Explain who has authorized this assessment. |
| 1:30 | Targets → Payments API (staging). Show `/api/v1/orders`, then open Credentials. | Explain how an OpenAPI import provides an endpoint inventory. Point to the masked tenant identities used to represent different users. |
| 2:30 | Open Scans, start a demo scan and follow its status. | Explain the production path in one sentence. FastAPI records the scan, Redis queues work for Celery, and the worker persists results in PostgreSQL. The fixture simulates the transitions. |
| 3:30 | Return to a seeded completed scan and expand **View check outcomes**. | Read one completed, skipped or errored check. Explain why an endpoint with incomplete coverage still needs review. |
| 4:30 | Open a finding. Show its affected endpoint, severity, evidence and available remediation. | Explain what the evidence supports, then describe the action the API owner would take. Finish with the report controls and their intended audiences. The fixture supplies JSON data and placeholder HTML/PDF responses. |

If timing is tight, open a completed scan directly. Restart the launcher after stopping it with Ctrl+C to restore the original in-memory dataset. Use fictional credentials throughout.
