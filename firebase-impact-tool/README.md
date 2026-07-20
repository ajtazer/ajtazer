# firebase-impact-tool

A **read-only, safe-by-default** CLI for determining the blast radius of an
**exposed / leaked Firebase credential** during an authorized security
assessment.

> **Purpose:** identify *what the credential can access* so the product team can
> remediate immediately. It is **not** an exploitation tool. It never enumerates,
> downloads, or dumps data, and every operation that could create, modify, or
> delete a resource is disabled unless you pass an explicit flag.

> **Important context:** a Firebase Web API key is a *client identifier, not a
> secret*. Its real impact is governed by the project's **Security Rules** and
> **enabled sign-in providers** — which is exactly what this tool measures.

---

## Features

- Fully **asynchronous** probing (`httpx` + `asyncio`) with concurrency limits.
- **Retry with exponential backoff** on transient/5xx errors.
- **Structured logging** (colored console + full file trace under `logs/`).
- **Rich progress bars** and colored, tabular output.
- **Modular** 10-phase architecture; each phase is independent and typed.
- **Pydantic** input validation and deterministic JSON output.
- **Secret hygiene**: the API key is masked in every artifact; response bodies
  are truncated so bulk data can never be captured.

## Safety model

| Operation | Default | Flag required |
| --- | --- | --- |
| Read/reachability probes (all services) | ✅ enabled | — |
| Auth account creation (anonymous / email sign-up) | ❌ disabled | `--active` |
| Firestore / Realtime Database write probe | ❌ disabled | `--active` |
| Cloud Storage upload / delete probe | ❌ disabled | `--storage-write` |
| Cloud Functions brute-force | 🚫 never | — |

Mutating probes create a single, clearly-labeled, disposable resource and delete
it immediately.

## Install

Requires **Python 3.12+**.

```bash
cd firebase-impact-tool
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e .
```

## Usage

Read-only assessment from individual values:

```bash
firebase-impact assess \
  --project-id your-project \
  --api-key AIzaSy... \
  --output ./assessment-out
```

From a `firebaseConfig` JSON object (inline or `@file`):

```bash
firebase-impact assess --config-json @firebaseConfig.json -o ./assessment-out
```

Assess specific, known HTTPS Cloud Functions (never brute-forced):

```bash
firebase-impact assess -p your-project -k AIzaSy... \
  --function api --function webhook --region us-central1
```

Enable mutating probes (only in an authorized engagement):

```bash
# auth account-creation + Firestore/RTDB write probes
firebase-impact assess -p your-project -k AIzaSy... --active
# storage upload/delete probe
firebase-impact assess -p your-project -k AIzaSy... --storage-write
```

## Assessment phases

1. **Credential Identification** — validate the API key, record all metadata.
2. **Project Fingerprinting** — which services are reachable (headers/metadata).
3. **Authentication Assessment** — provider discovery, anon/email sign-up,
   password-reset & email-verification endpoints.
4. **Firestore Assessment** — unauthenticated read/write posture (single-doc probes).
5. **Realtime Database Assessment** — availability, public read/write (shallow).
6. **Cloud Storage Assessment** — bucket reachability, listing, read, upload, delete.
7. **Cloud Functions Assessment** — characterize supplied/known HTTPS endpoints.
8. **Security Rule Validation** — infer whether rules are restrictive.
9. **Privilege Matrix** — condensed per-service permissions table.
10. **Evidence Collection** — generate the deliverables below.

## Output artifacts

Written to the `--output` directory:

- `report.md` — human-readable Markdown report
- `report.html` — self-contained styled HTML report
- `summary.json` — compact machine-readable summary
- `raw_results.json` — full structured results incl. sanitized evidence
- `logs/assessment.log` — complete run trace

Each report includes: Executive Summary, Risk Rating, Affected Services,
Evidence, Observed Permissions, and Recommended Mitigations, plus non-sensitive
**Attribution Identifiers** (project id, app id, auth domain, storage bucket,
database URL, discovered function endpoints, console URL) to help locate the
affected project in the Firebase Console, IaC, CI/CD, or secret managers.

## Responsible use

Use only against projects you are **authorized** to assess. The tool defaults to
non-destructive validation; keep it that way unless your rules of engagement
explicitly permit mutating probes.
