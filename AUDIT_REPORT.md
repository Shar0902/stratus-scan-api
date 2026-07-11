# Stratus Scan API — Factual Codebase & Database Audit

**Repository:** `shar0902/stratus-scan-api`
**Branch:** `claude/stratus-architecture-refactor-dwgzpa`
**Date:** 2026-07-11
**Scope of this report:** *audit only* — no code, schema, or migrations are changed by this document.

---

## 1. Executive Summary

The original task brief assumed this repository already contains a multi-feature Stratus Cloud Protect platform — customer accounts, subscriptions, assessments, a dashboard, device onboarding, reporting, and an AdGuard DNS integration — and asked for it to be refactored into a multi-provider cybersecurity platform without breaking any of that.

**That assumption does not match reality.** After a full read of every file in the repository and a live query of the connected Supabase project, the actual state is:

- The repository contains **one small FastAPI service** (`scan_api.py`, 228 lines) implementing three on-demand security checks used for a marketing "Free Cybersecurity Check" lead-qualification flow, plus a health endpoint. There is no database code, no authentication, no customer/subscription/device model, and **no AdGuard integration anywhere in the code.**
- `ARCHITECTURE.md` is a **forward-looking planning document** for a different, not-yet-built system (a Flutter mobile app, a custom-built DoH proxy, an Admin/SOC portal, an AI service layer). It is aspirational, not a description of what exists. It does not describe an AdGuard integration either — AdGuard is mentioned exactly once, as a possible *future* blocklist feed source explicitly deferred to "v2" and never implemented.
- The connected Supabase project (`fpmfwbrlcwxyirtjnzfx`) is **completely empty** — zero tables, zero migrations, in any schema.

**Conclusion:** there is nothing here to "refactor" into a multi-service platform, and nothing to preserve backward compatibility with, because the customer-facing platform (accounts, subscriptions, devices, dashboard, billing, provider integrations) does not exist in this repository or its database. Per your direction, this report treats `stratus-scan-api` as what it actually is — a small, standalone scanning utility — and assesses it on its own terms, distinguishing clearly between what's implemented, what's aspirational, what's missing, and what's recommended. The customer platform itself (referred to in your direction as "the separate Lovable platform") is out of scope for this repository and is called out explicitly in section 12.

---

## 2. Current Repository Scope

```
stratus-scan-api/
├── scan_api.py        228 lines — the entire application
├── requirements.txt   6 unpinned dependencies
├── render-1.yaml       Render.com deploy config (1 web service)
└── ARCHITECTURE.md     860-line aspirational design doc (different, unbuilt system)
```

Git history is 3 commits total: initial file upload, a dependency fix (added `pydantic[email]`), and the addition of `ARCHITECTURE.md`. No `README.md`, no `tests/` directory, no `.github/` workflows, no `Dockerfile`, no `.env.example`, no linter config.

**What the service actually does:** given a domain or email address supplied in a request, it runs a real-time check against public DNS records or the HaveIBeenPwned API and returns a pass/warn/fail-style result. It holds no state — every request is independent; nothing is written to any database.

---

## 3. Implemented Endpoints

| Method & Path | Purpose | Implementation notes |
|---|---|---|
| `POST /api/scan/domain` | Checks a business domain's email-authentication posture: SPF presence, DMARC presence + policy, DKIM presence (probed against 5 common selectors: google, selector1, selector2, default, k1) | Fully implemented. Returns a `gaps` list and a `pass`/`warn`/`fail` status derived from how many checks failed. DKIM check is best-effort/heuristic — it only detects DKIM if the domain happens to use one of 5 hardcoded selector names. |
| `POST /api/scan/email` | Checks whether an email address appears in known breaches via the HaveIBeenPwned v3 API | Fully implemented, **but hard-disabled unless `HIBP_API_KEY` is set** (returns HTTP 503 otherwise). No evidence in this repo that the key is currently configured anywhere — `render-1.yaml` declares the env var but marks it `sync: false` (must be set manually in Render's dashboard, not tracked in code). |
| `POST /api/scan/filtering` | Intended to test whether DNS-level threat filtering is active, by attempting to resolve a "malware test domain" | **Implemented but not functionally complete** — see finding in §7. The request accepts an optional `resolver_ip` field that is never used; the check always queries the server process's own default system resolver, not any resolver the caller specifies. The domain used (`testsafebrowsing.appspot.com`) is explicitly flagged in the code's own comments as a placeholder that needs replacing with a real vendor test-block domain, and the pass/fail interpretation is explicitly noted as ambiguous/unverified. |
| `GET /health` | Liveness check | Fully implemented, returns `{"status": "ok"}`. Not wired into `render-1.yaml`'s deploy config (see §7). |

No other routes exist. There is no `/api/scan/device`, no `/api/scan/vulnerability`, no auth routes, no webhook receivers.

---

## 4. Current Architecture

```
                     ┌─────────────────────────┐
  Browser / lead-gen │   scan_api.py (FastAPI)  │
  frontend  ───POST──▶  /api/scan/domain        │──▶ DNS TXT lookups (dnspython)
  (CORS: *, no auth)  │  /api/scan/email         │──▶ HaveIBeenPwned API (requests)
                     │  /api/scan/filtering      │──▶ socket.gethostbyname (system resolver)
                     │  /health                  │
                     └─────────────────────────┘
                                │
                          deployed as a single
                          Render "web" service
                          (render-1.yaml)
```

- **Framework:** FastAPI, synchronous (`def`, not `async def`) route handlers — FastAPI runs these in a threadpool automatically, so blocking I/O (DNS/HTTP calls) does not block the event loop. This is a reasonable choice at current scale; the default threadpool size (Starlette default: 40 workers) is a future scaling ceiling worth knowing about, not a current problem.
- **State:** none. No ORM, no database driver, no cache, no session handling, no persistence layer of any kind.
- **Auth:** none. Every endpoint is open to any caller.
- **Deployment:** one Render web service (`stratus-scan-api`), Python buildpack, single `HIBP_API_KEY` secret.
- **CORS:** `allow_origins=["*"]`, `allow_methods=["POST"]` — open to any origin.

This is a single-purpose stateless microservice, not a platform.

---

## 5. Current Supabase State

Live query against the connected project (`fpmfwbrlcwxyirtjnzfx`, region `eu-central-1`, Postgres 17.6):

| Query | Result |
|---|---|
| `list_tables` (all schemas) | **0 tables** in `public` |
| `list_migrations` | **0 migrations** |

There is no `customers`, `subscriptions`, `devices`, `assessments`, `profiles`, `dns_events`, `alerts`, `reports`, or any other table. This repository's code does not reference Supabase at all — no client library, no connection string, no `SUPABASE_URL`/`SUPABASE_ANON_KEY` env var anywhere in `scan_api.py`, `requirements.txt`, or `render-1.yaml`. The Supabase project appears to be provisioned for the *planned* platform described in `ARCHITECTURE.md` but not yet built against.

**Database relationships:** none exist to document, because no tables exist.

---

## 6. Differences Between Code and Planning Documents

| Topic | `ARCHITECTURE.md` describes | Actually implemented in this repo |
|---|---|---|
| Client application | A Flutter mobile app (Android first) with Riverpod, go_router, VPN service, dashboard, alerts, reports | Does not exist in this repo. No Flutter code present. |
| DNS protection | A custom-built `stratus-doh-proxy` service with its own blocklist engine (StevenBlack hosts, URLhaus, PhishTank/OpenPhish feeds) | Does not exist. `scan_api.py` has one unrelated, non-functional "filtering test" endpoint (§3, §7) — not a DNS proxy, not a blocklist engine. |
| AdGuard | Mentioned once, as a possible **v2** category-filtering feed source, explicitly "deferred," never implemented, alongside OISD and Hagezi | **Does not exist anywhere.** No AdGuard API calls, no AdGuard config, no AdGuard references outside that single deferred-roadmap line. |
| Supabase schema | References `profiles`, `subscriptions`, `devices`, `cyber_safety_scores`, `dns_events`, `alerts`, `reports` as if actively in use | **Zero tables exist** in the connected project (§5). |
| Admin/SOC portal | Detailed RBAC model, blocklist review queue, audit tables, module registry | Does not exist. |
| AI service (`stratus-ai-service`) | Detailed provider-abstraction service, usage limits, audit trail | Does not exist. |
| `stratus-scan-api` (this repo) | Referenced in §7c/§6 as "continue as-is: assessments, scans, Cyber Safety Score computation, reports, business domain checks" | The real repo does none of "Cyber Safety Score computation" or "reports" — it's limited to the 3 stateless checks in §3. The document overstates this repo's current capability. |

**Interpretation:** `ARCHITECTURE.md` is a target-state design for a much larger system that has not been started. It was written as if describing a system already partly in motion (uses phrases like "reuse the existing Supabase project — same tables"), which is misleading given the project has no tables at all. This mismatch is very likely what produced the original task's incorrect assumption that a multi-feature platform already existed here.

---

## 7. Technical, Security, Privacy, and Operational Risks

### Security & privacy

| # | Finding | Impact |
|---|---|---|
| 1 | **No authentication on any endpoint.** All three scan endpoints and `/health` are fully public. | Anyone can call `/api/scan/email` to check whether an arbitrary third party's email address has been breached — this is a privacy/consent concern independent of Stratus's own customers, and a potential ToS issue with HaveIBeenPwned if used for bulk/unrelated lookups. It also lets anyone use the service as a free, unauthenticated DNS-record/email-recon tool against arbitrary targets. |
| 2 | **CORS wide open** (`allow_origins=["*"]`) | Any website can trigger these endpoints from a visitor's browser; combined with #1, there's no way to restrict usage to Stratus's own frontend. |
| 3 | **No rate limiting** | Exposes the service to abuse-driven cost (every `/api/scan/email` call consumes an HIBP API quota) and potential denial-of-service via request volume. |
| 4 | **No logging or audit trail** | No record of who queried what. For the email-breach endpoint in particular, this is a privacy gap — there's no way to detect or investigate misuse after the fact. |
| 5 | **Swagger UI (`/docs`) and OpenAPI schema are open by default** (FastAPI default, not disabled here) | Anyone can discover and interactively call all endpoints without any barrier. |

### Functional gaps / bugs

| # | Finding | Impact |
|---|---|---|
| 6 | **`scan_filtering`'s `resolver_ip` field is accepted but never used.** The check always resolves against the server process's own system default resolver via `socket.gethostbyname`, regardless of what (if anything) the caller passes. | The endpoint cannot actually verify a *specific* resolver's filtering behavior, which appears to be its intended purpose. This is effectively a stub, not a working feature. |
| 7 | **`MALWARE_TEST_DOMAIN` is a placeholder**, flagged as such in the code's own comments, with pass/fail semantics the code itself calls ambiguous ("resolving successfully does NOT necessarily mean 'no filtering'"). | The endpoint's output is not currently trustworthy for any real filtering-verification decision. |
| 8 | **DKIM check is heuristic** — only 5 hardcoded selectors are probed; any domain using a non-standard selector will incorrectly report "no DKIM." | False negatives in the domain scan's DKIM result. |

### Operational / deployment

| # | Finding | Impact |
|---|---|---|
| 9 | **Dependencies are unpinned** in `requirements.txt` (no version constraints at all). | Every build can pull different dependency versions; not reproducible, and a supply-chain/breakage risk if an upstream package ships a breaking change. |
| 10 | **No CI pipeline** (no `.github/workflows`) | No automated lint/test gate before merge or deploy. |
| 11 | **No automated tests** | No unit tests for the DNS/HIBP parsing logic, no regression protection. |
| 12 | **`render-1.yaml` does not set `healthCheckPath`**, despite `/health` existing in code. | Render cannot use the existing health endpoint to detect a broken deploy automatically. |
| 13 | **No environment separation** (no staging service, single production Render service) | Any change goes straight to the only live environment. |
| 14 | **No README** | No onboarding documentation for another engineer touching this repo. |

None of these are urgent while the service has no real traffic and no customer data flowing through it. They become material the moment this service is wired into a live customer-facing platform (see §10).

---

## 8. Should the FastAPI Endpoints Stay One Service or Split?

**Recommendation: keep as one service for now**, but organize the code so a future split is cheap.

Reasoning:
- The entire app is 228 lines. Splitting a service this small into multiple deployable units would add operational overhead (multiple Render services, multiple deploy pipelines, multiple health checks) with no present benefit — there's no independent scaling, availability, or deploy-cadence pressure between the three checks the way there is between, say, a hot-path DNS proxy and a batch report generator.
- The three checks are logically distinct (email-auth posture, breach lookup, filtering verification) but share the same traffic profile: low-volume, on-demand, synchronous, cheap to run.
- **Do** restructure internally using FastAPI's `APIRouter` per concern (`domain_scan.py`, `email_scan.py`, `filtering_scan.py`) instead of one flat file, so that if one check later needs different scaling (e.g., filtering verification becomes a scheduled job against real customer resolvers, per your item 10 below) it can be extracted without touching the others.
- Revisit a split only if/when one check acquires materially different requirements — e.g., scheduled/batch execution, a different availability SLA, or a dependency that shouldn't be in the same process as the others (this mirrors the reasoning already correctly applied in `ARCHITECTURE.md` §3 for why the DoH proxy — a genuinely different workload — should be a separate service from this one).

---

## 9. Recommended Repository Boundaries

Based on what's actually here, this repository's honest scope is:

**In scope for `stratus-scan-api`:**
- Stateless, on-demand security *checks* triggered by an external caller (domain email-auth posture, breach exposure lookup, DNS filtering verification).
- No ownership of customer identity, subscriptions, devices, billing, or long-term result storage.
- No provider integrations (AdGuard, antivirus, password managers, etc.) — those are third-party service integrations that belong to whichever system owns the customer/subscription relationship.

**Out of scope for this repository** (see §12): customer accounts, plans/subscriptions, household/business members, device inventory, onboarding, the unified dashboard, monthly reporting, billing, AdGuard/antivirus/password-manager/breach-monitoring/email-security/vulnerability-monitoring provider integrations, provider license tracking, service provisioning workflows, and the admin/SOC operations dashboard.

This keeps the service as a narrow, well-defined **utility microservice** that a larger platform calls into — consistent with how `ARCHITECTURE.md` itself describes `stratus-scan-api`'s intended boundary in §3 and §7c, even though the rest of that document describes systems that don't exist yet.

---

## 10. Recommended API Integration Model

If/when a customer-facing platform (the "separate Lovable platform," §12) needs to call this service:

1. **Server-to-server only.** This service should never be called directly from a customer's browser or mobile app. The platform's own backend (e.g., a Supabase Edge Function) should proxy the call, so this service is never exposed to end-user traffic directly.
2. **Add a shared-secret or API-key header** (e.g., `X-Stratus-Api-Key`), validated on every `/api/scan/*` route, issued only to the calling platform backend.
3. **Lock CORS down** to that platform's known server origin, or remove browser-facing CORS entirely once it's confirmed only server-to-server calls are needed.
4. **Add per-key rate limiting** to bound HIBP quota usage and general abuse exposure.
5. **Keep this service stateless.** It should return raw scan results; the calling platform is responsible for persisting results against a `customer_id`/`assessment_id` in its own database and computing any derived score. This service should not gain a database dependency just because its caller has one — that preserves the clean boundary from §9.
6. **Version the API** (`/api/v1/scan/...`) before any external system takes a real dependency on it, so the contract can evolve without breaking callers.
7. **Structured logging with PII redaction** — log caller identity, endpoint, duration, and outcome; do not log raw email addresses in plaintext (hash or truncate) given the breach-check endpoint's sensitivity.

---

## 11. Should `ARCHITECTURE.md` Be Updated, Renamed, or Replaced?

**Recommendation: replace with two separate documents** (not applied in this change — proposed only):

1. **`FUTURE_ARCHITECTURE.md`** — the current `ARCHITECTURE.md` content, retitled and with an explicit banner at the top stating it is a target-state design for a larger, not-yet-built system (Flutter app, DoH proxy, Admin/SOC portal, AI service), and that none of it currently exists in this repository. This preserves the substantial design thinking already captured without it being mistaken for a description of what's built.
2. **`CURRENT_STATE.md`** (or fold into a new `README.md`) — a short, accurate description of what this repository actually is today: the 3 endpoints, the health check, the deploy config, and this audit's key findings. This becomes the source of truth for anyone (human or AI agent) opening this repo cold, preventing the exact confusion that produced this task's original incorrect premise.

Rationale: the current single-document approach mixes aspiration and fact in a way that's easy to misread — which already happened once. Splitting current-state from target-state is a small, low-risk documentation change, not a code change, and directly prevents the next person (or agent) from repeating the same false assumption.

*(Not executed in this pass, per your instruction to complete and save the audit first — flagged here as a recommendation to action separately.)*

---

## 12. Items That Belong in the Separate (Lovable) Platform — Not This Repo

Everything the original task asked to "audit" as if it existed here actually belongs to a different system — the customer-facing Stratus Cloud Protect platform (referenced in `ARCHITECTURE.md` as built on Supabase, with "Lovable" named in its vendor stack). None of the following should be added to `stratus-scan-api`:

- Customer accounts and authentication (home + business)
- Plans and subscriptions, billing (Yoco)
- Household / business member (multi-user) management
- Device inventory and onboarding
- The unified customer protection dashboard (Cyber Safety Score, Web/Device/Password/Identity/Family/Email protection tiles, outstanding actions, monthly summary)
- Monthly/unified reporting
- Service catalogue and plan-to-service mapping
- Customer service subscriptions and activation-status tracking
- Provider integrations: AdGuard DNS, antivirus/endpoint protection, password management, breach & identity monitoring, email security, vulnerability monitoring
- Provider licence references and manual/semi-automated/API-based provisioning workflows
- Customer onboarding checklists
- The administrative operations / SOC dashboard and RBAC

This service's role, if integrated, is as **one utility the platform calls** (per §10) — not the platform itself.

---

## 13. Proposed Next Development Step

Given everything above, the recommended next step — **pending your review of this report, and not started yet** — is narrowly scoped to this repository only:

1. Harden `stratus-scan-api` per the P0 items below, so it's safe to expose to a real caller.
2. Formalize its API contract (versioned routes + OpenAPI spec) so the platform team has a stable interface to integrate against.
3. Explicitly do **not** expand this repo's scope to customers, subscriptions, devices, AdGuard, or any other platform concern — that work happens in the separate platform repository/project, informed by `ARCHITECTURE.md` (once split per §11) as its target-state design.

### Prioritised backlog (this repo only)

**P0 — before any real/external caller is wired up**
- Add API-key authentication to all `/api/scan/*` routes.
- Restrict CORS to known caller origin(s), or drop browser CORS if server-to-server only.
- Add per-key rate limiting.
- Fix or remove the unused `resolver_ip` field on `scan_filtering` (§7, finding 6).
- Add structured logging with email redaction.

**P1**
- Replace the placeholder `MALWARE_TEST_DOMAIN` with a verified vendor test-block domain and correct, unambiguous pass/fail semantics — or remove the endpoint until a real filtering vendor decision is made.
- Add automated tests (mocked DNS/HTTP) for all three checks.
- Add a CI workflow (lint + test on PR).
- Version the API under `/api/v1`.
- Add `healthCheckPath: /health` to `render-1.yaml`.
- Pin dependency versions in `requirements.txt`.

**P2**
- Split `ARCHITECTURE.md` into current-state/target-state docs per §11.
- Add short-TTL caching for repeat domain scans to reduce cost/load.
- Add basic metrics/observability (latency, error rate, volume per endpoint).
- Reorganize `scan_api.py` into per-concern `APIRouter`s (§8) in preparation for eventual extraction if any single check's requirements diverge.

---

*This report is factual and descriptive only. No code, configuration, or database changes were made. No Supabase migrations were created or executed.*
