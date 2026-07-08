# Stratus Cloud Protect — Flutter App Architecture

Target: Android first (VpnService-based DNS protection), architected for future iOS (NEPacketTunnelProvider), Windows, and macOS.

**Core architectural decision:** DNS queries are routed to a **Stratus-managed DoH proxy**, not a third-party resolver. All filtering, blocklists, plan-based rules, threat logging, and reporting happen **server-side**. The app itself stays a thin client: authentication, enabling/disabling protection, showing status, alerts, reports, and Cyber Safety Score. No filtering logic, blocklists, or plan rules ship inside the app binary.

---

## 1. Folder Structure

```
stratus_cloud_protect/
├── android/
│   └── app/src/main/kotlin/co/za/stratuscloud/protect/
│       ├── MainActivity.kt
│       ├── vpn/
│       │   ├── StratusVpnService.kt        # VpnService implementation
│       │   ├── DohForwarder.kt             # Forwards raw DNS queries to Stratus DoH proxy
│       │   ├── DnsPacketParser.kt          # Raw UDP DNS packet parsing (no inspection/filtering)
│       │   └── VpnStateNotifier.kt         # Broadcasts state to Flutter
│       └── MethodChannelHandler.kt          # Platform channel bridge
├── ios/                                      # Placeholder for NetworkExtension target (Phase 5)
├── windows/                                  # Placeholder (Phase 6)
├── macos/                                    # Placeholder (Phase 6)
├── lib/
│   ├── main.dart
│   ├── app.dart                              # MaterialApp, routing, theming
│   ├── core/
│   │   ├── config/
│   │   │   ├── env.dart                      # Env vars (Supabase URL/key, DoH proxy host)
│   │   │   └── plan_config.dart              # UI-only display of plan tier; enforcement is server-side
│   │   ├── constants/
│   │   ├── errors/
│   │   │   └── failures.dart
│   │   ├── network/
│   │   │   └── api_client.dart               # Dio/http client for scan-api & DoH proxy admin calls
│   │   ├── platform_channels/
│   │   │   └── vpn_channel.dart              # MethodChannel + EventChannel wrapper
│   │   ├── router/
│   │   │   └── app_router.dart               # go_router config + auth guards
│   │   └── theme/
│   │       └── app_theme.dart
│   ├── data/
│   │   ├── models/
│   │   │   ├── user_profile.dart
│   │   │   ├── subscription.dart
│   │   │   ├── device.dart
│   │   │   ├── cyber_safety_score.dart
│   │   │   ├── alert.dart
│   │   │   └── report.dart
│   │   ├── repositories/
│   │   │   ├── auth_repository.dart
│   │   │   ├── subscription_repository.dart
│   │   │   ├── device_repository.dart
│   │   │   ├── score_repository.dart
│   │   │   ├── alert_repository.dart
│   │   │   ├── report_repository.dart
│   │   │   └── vpn_repository.dart           # start/stop protection, points VPN at DoH proxy host
│   │   └── datasources/
│   │       ├── supabase_datasource.dart
│   │       └── scan_api_datasource.dart      # calls stratus-scan-api.onrender.com (via Edge Functions)
│   ├── domain/
│   │   ├── entities/
│   │   └── usecases/
│   │       ├── login_usecase.dart
│   │       ├── check_subscription_usecase.dart
│   │       ├── enable_protection_usecase.dart
│   │       ├── register_device_usecase.dart
│   │       └── fetch_score_usecase.dart
│   ├── features/
│   │   ├── auth/
│   │   │   ├── screens/login_screen.dart
│   │   │   ├── screens/signup_screen.dart
│   │   │   └── providers/auth_provider.dart
│   │   ├── dashboard/
│   │   │   ├── screens/dashboard_screen.dart
│   │   │   ├── widgets/score_gauge.dart
│   │   │   ├── widgets/protection_toggle_card.dart
│   │   │   └── providers/dashboard_provider.dart
│   │   ├── protection/
│   │   │   ├── screens/protection_screen.dart
│   │   │   ├── providers/vpn_provider.dart   # wraps vpn_channel state
│   │   │   └── widgets/vpn_status_indicator.dart
│   │   ├── devices/
│   │   │   ├── screens/devices_screen.dart
│   │   │   └── providers/device_provider.dart
│   │   ├── alerts/
│   │   │   ├── screens/alerts_screen.dart    # reads alerts logged server-side by the DoH proxy
│   │   │   └── providers/alert_provider.dart
│   │   ├── reports/
│   │   │   ├── screens/reports_screen.dart
│   │   │   └── providers/report_provider.dart
│   │   ├── assistant/
│   │   │   └── screens/ai_assistant_placeholder_screen.dart
│   │   └── subscription/
│   │       ├── screens/plan_screen.dart
│   │       └── providers/subscription_provider.dart
│   └── shared/
│       ├── widgets/
│       └── utils/
├── test/
├── pubspec.yaml
└── README.md
```

**Pattern:** clean-architecture-lite — `data` (Supabase/API), `domain` (use cases), `features` (UI + Riverpod state). The native VPN layer is intentionally dumb: it establishes the tun interface and forwards raw DNS bytes to the Stratus DoH proxy. It does not parse domains for filtering decisions, hold blocklists, or apply plan rules — that keeps the app lightweight and means filtering logic updates instantly server-side without an app release.

---

## 2. Flutter Dependencies

Check pub.dev for latest stable versions before locking `pubspec.yaml`.

```yaml
dependencies:
  flutter:
    sdk: flutter

  # Backend / Auth
  supabase_flutter: ^2.x        # auth, DB, realtime, storage

  # State management
  flutter_riverpod: ^2.x
  riverpod_annotation: ^2.x

  # Routing
  go_router: ^14.x

  # Networking (scan-api / proxy status calls)
  dio: ^5.x

  # Local storage / secure storage
  flutter_secure_storage: ^9.x  # session tokens, device ID
  shared_preferences: ^2.x

  # Device info / registration
  device_info_plus: ^10.x
  package_info_plus: ^8.x

  # Charts (Cyber Safety Score gauge, trend graphs)
  fl_chart: ^0.69.x

  # Push notifications (alerts)
  firebase_core: ^3.x
  firebase_messaging: ^15.x

  # Permissions (VPN prep, notifications)
  permission_handler: ^11.x

  # Utilities
  freezed_annotation: ^2.x
  json_annotation: ^4.x
  intl: ^0.19.x
  logger: ^2.x

dev_dependencies:
  build_runner: ^2.x
  freezed: ^2.x
  json_serializable: ^6.x
  riverpod_generator: ^2.x
  flutter_lints: ^4.x
  mocktail: ^1.x
```

No Flutter plugin exists for `VpnService` — that layer is written natively in Kotlin and exposed via `MethodChannel`/`EventChannel` (see section 5). Note there is no on-device blocklist package or filtering library in this dependency list — that logic doesn't live in the app.

---

## 3. Stratus DoH Proxy — Standalone Backend Service

**Confirmed:** the DoH proxy is a **separate Render service**, its own codebase and deployment, independent of `stratus-scan-api`. DNS protection is real-time and must stay fast and highly available; it should not share failure domain, deploy cadence, or workload risk (scan jobs, report generation, assessment processing) with the scan API.

| | `stratus-doh-proxy` | `stratus-scan-api` |
|---|---|---|
| **Purpose** | Real-time DNS resolution + filtering | Assessments, scans, scoring, reports |
| **Traffic pattern** | High-frequency, low-latency, constant | Bursty, request-driven |
| **Availability bar** | Must stay up — device DNS depends on it | Can tolerate brief downtime/slow jobs |
| **Deploys** | Independent, frequent (blocklist/rule tuning) | Independent, tied to feature/report changes |
| **Responsibilities** | DoH request handling, token validation, plan lookup, filtering, upstream forwarding, event logging, health checks, resolver config | Assessments, scans, Cyber Safety Score computation, reports, business domain checks |

### Service: `stratus-doh-proxy`

**Responsibilities**
1. **Accept DoH requests** from authenticated devices (RFC 8484 — both `GET /dns-query?dns=...` and `POST /dns-query`).
2. **Validate per-device DoH tokens** on every request (issued at device registration via Supabase Edge Function — see section 4); reject/drop unauthenticated traffic fast.
3. **Look up subscription/plan tier** for the token's associated user (from Supabase `subscriptions`, cached with short TTL to avoid a DB round-trip per query).
4. **Apply server-side filtering rules** matching the plan tier (malware/phishing baseline on all plans, expanded category filtering on higher tiers).
5. **Forward allowed queries to upstream resolvers** — see **Upstream Resolver Configuration** below — and return the real answer.
6. **Return DNS responses to the app** — real answer, NXDOMAIN, or sinkhole — wrapped in the tun packet by the app's `DohForwarder`.
7. **Log blocked/allowed events to Supabase `dns_events`**, asynchronously/batched so logging never blocks the hot resolution path.
8. **Expose health/status endpoints** (e.g., `GET /health`, `GET /status`) for uptime monitoring and Render health checks.
9. **Support resolver host changes via `get-doh-config`** — the Supabase Edge Function the app calls to learn the current proxy host, so the proxy can be scaled, re-hosted, or blue/green deployed without an app release.

**Suggested stack**: lightweight async framework (FastAPI or similar) for consistency with the existing scan-api codebase and team familiarity, but as its own repo/service/deploy — not a module inside scan-api.

### Upstream Resolver Configuration

The upstream resolver is a **plain DNS resolution utility** — it only ever sees a query that `stratus-doh-proxy` has already decided is allowed. It never sees subscription, plan, or customer identity, and it plays no role in filtering decisions.

| Role | Provider | Endpoint |
|---|---|---|
| **Primary** | Cloudflare DoH | `https://cloudflare-dns.com/dns-query` |
| **Secondary / failover** | Quad9 DoH | `https://dns.quad9.net/dns-query` |

**Ordering in the resolution pipeline** (strict — this order is not configurable per-request):
1. `stratus-doh-proxy` validates the device token.
2. Looks up plan tier and applies filtering rules/blocklists.
3. If blocked → return NXDOMAIN/sinkhole immediately; **no upstream call is made**.
4. If allowed → forward the already-approved query to the **primary upstream (Cloudflare)**.
5. On primary timeout/error → retry against the **secondary upstream (Quad9)**.
6. Log the outcome (allowed/blocked, which upstream served it if allowed) to `dns_events`.

**Failover behavior**
- Short timeout on the primary (e.g., 1–2s) before falling back to secondary, to keep end-to-end DNS resolution feeling instant on-device.
- Track upstream health (rolling error/timeout rate) so `/status` can report degraded state if the primary is failing frequently — useful for alerting even if failover is masking it from end users.
- Both upstream endpoints configured via environment variables (not hardcoded), so they can be swapped without a code change if needed later.

**Why filtering must happen before forwarding, not after**
- Sending every query (blocked or not) upstream and filtering the response would leak the full unfiltered browsing pattern to a third party and add latency for no benefit.
- Keeping the block/allow decision entirely inside `stratus-doh-proxy`, before any upstream call, means Cloudflare and Quad9 only ever see already-sanitized traffic and have zero visibility into — or influence over — a customer's plan tier or filtering rules.

**Suggested endpoint shape**
```
GET  /dns-query?dns=<base64url-encoded-dns-message>    # DoH per RFC 8484
POST /dns-query                                          # body: application/dns-message
GET  /health                                              # liveness
GET  /status                                              # readiness + upstream resolver health (primary/secondary)
```

**Data dependencies (Supabase)**
- Read: `subscriptions` (plan tier), `devices` (token validation, maps token → user/device), blocklist tables (see **Blocklist Engine** below, loaded into memory rather than queried per request).
- Write (async/batched): `dns_events` (query domain hash or category, action taken, which upstream resolved it, timestamp, device_id) — feeds Alerts, Reports, and Cyber Safety Score on the app side.

**Why this matters for the app**
- The app never knows what's on a blocklist, what category rules apply, what plan logic looks like, or which upstream resolver is in use — it forwards raw DNS bytes to whatever host `get-doh-config` currently points at, and displays what Supabase reports back (alerts, reports, score).
- Updating filtering rules, adding threat feeds, changing plan gating, or swapping upstream resolvers is a `stratus-doh-proxy` deploy — zero app release required, and zero risk of taking down scan/report functionality.

### Blocklist Engine (v1 — Malware & Phishing Only)

First version scope is intentionally narrow: **malware and phishing protection only**, built entirely on open-source/public threat feeds. No paid feeds, no broad category filtering (adult content, gambling, social media, etc.) yet — that's an explicit v2 step.

**v1 feed sources**
| Feed | Category | Format | Notes |
|---|---|---|---|
| StevenBlack hosts | Malware, ad/tracking (filtered to malware-relevant lists) | hosts-file | Well-maintained, widely used aggregator; use the malware-focused variant, not the everything-bundled one |
| URLhaus (abuse.ch) | Malware (active malware-distribution URLs/domains) | CSV/text | High-confidence, frequently updated |
| PhishTank / OpenPhish | Phishing | CSV/JSON | Use whichever has current free/public access at implementation time — check terms, as PhishTank's public feed availability has shifted over time; OpenPhish's free community feed is the fallback |

**Deferred to v2** (broader category filtering): OISD, AdGuard, Hagezi — noted in code/config as planned feed sources but not implemented in v1.

**Feed update job**

A scheduled job (Render Cron Job, run separately from the request-serving proxy process so a slow/failed feed fetch never affects live DNS resolution):

1. **Download** each enabled feed on its own schedule (e.g., StevenBlack/URLhaus daily, phishing feeds more frequently — phishing domains churn faster than malware hosting infrastructure).
2. **Normalize** every entry to a bare lowercase domain (strip `0.0.0.0`/`127.0.0.1` hosts-file prefixes, protocol prefixes, paths, ports, trailing dots, wildcards flattened to their base domain).
3. **Deduplicate** across and within feeds — a domain appearing in multiple sources is stored once, with all contributing sources recorded.
4. **Tag category** per entry (`malware` or `phishing`, matching v1 scope) and **record feed source + last-updated timestamp** per entry and per feed run.
5. **Check against a critical/common-domains allowlist** before committing any new block entry — see safeguard below. Anything matching gets excluded automatically and logged for manual review rather than silently blocked.
6. **Commit** the resulting set; the running proxy reloads its in-memory blocklist from this store on an interval (e.g., every 15–30 min) or via a lightweight signal/webhook after a job run, so live traffic never waits on a feed fetch.

**Data model (Supabase, separate from `subscriptions`/`devices`/`dns_events`)**
```
feed_sources
  id, name, url, category, format, enabled (bool),
  fetch_frequency, last_fetched_at, last_success_at, last_error

blocklist_domains
  domain (normalized, unique), category (malware | phishing),
  sources (array/join of contributing feed_sources), first_seen_at, last_seen_at

critical_domains_allowlist
  domain, reason, source_type (tranco | stratus_protected | customer_onboarding),
  added_by, added_at
  -- entries here are never auto-blocked; any feed match against this list
  -- is diverted to blocklist_review_queue instead of being applied

blocklist_review_queue
  id, domain, category (malware | phishing), source_feed,
  matched_allowlist_entry, reason, status (pending | approved | rejected),
  reviewed_by, reviewed_at, created_at
```

**Seeding `critical_domains_allowlist` — day one, from two sources**

1. **Public top-N domains list — Tranco Top 1M (or equivalent).**
   - Only the **highest-risk false-positive range** is loaded, not the full list — specifically the **top 10,000–50,000** domains. Truly top-tier domains (top few hundred) are extremely unlikely to appear on malware/phishing feeds in the first place and including the full 1M would make the allowlist unwieldy and dilute its purpose; the 10k–50k band is where legitimate-but-less-famous sites (that a compromised-page false positive is actually plausible for) live.
   - Loaded via a one-off/periodic import job (separate from the daily threat-feed job), tagged `source_type = tranco`.

2. **Stratus-specific protected domains — curated list, loaded manually/via seed script:**
   - South African banks (e.g., major retail and business banks' primary domains)
   - Payment providers (e.g., Yoco, and other SA payment gateways in use by customers)
   - Government / SARS domains
   - Microsoft, Google, Apple (core auth/services domains — accidentally blocking these breaks logins broadly)
   - Stratus's own vendor stack: Supabase, Yoco, Lovable, Render
   - **Customer-owned business domains**, collected during onboarding and inserted per-customer as they sign up (`source_type = customer_onboarding`) — this list grows over time via the onboarding flow, not just a static seed.
   - Tagged `source_type = stratus_protected` (or `customer_onboarding` for the per-customer entries), each with a `reason` recorded (e.g., "SA major bank", "core Microsoft auth domain", "customer business domain — Acme Ltd").

**Enable/disable per feed**
- `feed_sources.enabled` gates whether a feed is fetched and whether its existing contributed entries stay active. Disabling a feed doesn't retroactively delete `blocklist_domains` rows sourced *only* from it in v1 — simplest safe default is "stop pulling new entries," with a manual cleanup pass if a feed needs to be fully retired. This can be tightened in v2 if needed.

**Avoiding false positives on critical/common domains**
- Every new blocklist entry from a feed run is checked against `critical_domains_allowlist` before being committed as active.
- **If a feed tries to block a domain on the allowlist, the block is never applied automatically.** Instead a row is written to `blocklist_review_queue` recording: the domain, the category the feed assigned (malware/phishing), which feed source flagged it, which allowlist entry it matched, and a reason — giving a human everything needed to approve or reject it without digging through raw feed data. This queue is reviewed through the Stratus Cloud Protect SOC — see below, not via direct database access.
- This applies uniformly whether the match is against the Tranco-seeded range or a Stratus-specific/customer domain — a customer's own business domain getting flagged is exactly the kind of event that needs a human look, not silent auto-blocking.
- This review step trades a small amount of protection lag on edge cases for materially fewer support tickets and zero risk of a customer's bank, payment provider, or own business site being sinkholed without anyone knowing.

**Runtime lookup**
- The proxy loads active `blocklist_domains` **and** `critical_domains_allowlist` into in-memory hash sets (or a compact structure like a trie/bloom filter if the lists grow large) at startup and on each scheduled reload — this keeps both the malware/phishing check and the allowlist check on the DNS hot path a fast local lookup, not a per-query database call.

### Blocklist Review Queue — Stratus Cloud Protect Security Operations Centre (SOC)

The review queue is not a standalone tool — it's the first module of a **Stratus Cloud Protect SOC**, integrated into the **existing Stratus Cloud Protect Admin Portal** rather than exposed as direct Supabase table access. Reviewers work through a proper interface with context, not raw rows.

**Why it lives in the Admin Portal, not direct Supabase access**
- Direct table access has no audit trail, no explanation context, no workflow (snooze/approve/reject states), and no path to add notifications, SLAs, or AI assistance later without rebuilding from scratch.
- Housing it in the Admin Portal means auth/roles are already solved (admin-only access reuses whatever admin auth the portal already has) and the SOC becomes a natural home for future security-operations features beyond just blocklist review.

### Role-Based Access Control (RBAC) — built for one reviewer, designed for many

**Day one**: a single reviewer, Sharleen Botha, as System Administrator. **From day one**, however, access is enforced through a proper RBAC model — not a single hardcoded "is this the admin" check — so additional reviewers with different permission levels can be added later purely as data changes (new user rows, new role assignments), with no database migration or architecture change required.

**Roles and permissions**

| Role | Permissions |
|---|---|
| **System Administrator** | Approve blocks, Reject blocks, Snooze reviews, Manage allowlists, Manage feeds — plus everything below |
| **Security Analyst** | Review queue, Add comments, Recommend actions, Escalate items |
| **Read Only Auditor** | View queue, View audit history, Export reports |

**Data model**
```
soc_admin_users
  id, auth_user_id (FK to Supabase auth.users), full_name, email,
  role (system_administrator | security_analyst | read_only_auditor),
  active (bool), created_at

soc_permissions
  role, module_key, action_key
  -- e.g. (system_administrator, blocklist_review_queue, approve_block)
  --      (security_analyst, blocklist_review_queue, add_comment)
  --      (read_only_auditor, blocklist_review_queue, export_report)
  -- seeded/data-driven rather than hardcoded per-feature, so adding a new
  -- module or a new permission later is a data insert, not a schema change
```

**Design principle**: every action in every SOC module — present and future — checks `soc_permissions` for `(current user's role, module_key, action_key)` rather than embedding role checks per-feature in application code. This is what makes "add a reviewer later with no architecture change" true in practice: day-one Sharleen-only operation and a future multi-reviewer SOC run through the exact same permission-check path, just with more rows in `soc_admin_users` and richer `soc_permissions` data.

- Day one: one row in `soc_admin_users` (Sharleen, `system_administrator`), full permission matrix already seeded for all three roles even though only one is in use — so Phase 3 onboarding of Security Analysts/Read Only Auditors is just adding users, not building new permission logic.
- The Admin Portal's UI reads a user's permitted actions from this model and shows/hides Approve/Reject/Snooze/Manage buttons accordingly, rather than showing everything and relying on the backend alone to block unauthorized actions (defense in depth: enforced both in UI and in the Edge Function/backend layer that actually writes to Supabase).

**Phase 2.5 scope — Admin-only web interface**

| Feature | Description | Gated by |
|---|---|---|
| **Queue overview** | List of pending `blocklist_review_queue` entries — domain, category, feed source, age, status (pending/approved/rejected/snoozed), sortable/filterable. | View: all roles |
| **Domain details** | Drill-in view: full domain, first/last seen on the triggering feed, raw feed entry if available. | View: all roles |
| **Feed source** | Which feed(s) flagged it (StevenBlack / URLhaus / PhishTank / OpenPhish), with feed metadata (last updated, reliability notes if tracked). | View: all roles |
| **Category** | Malware or phishing, as assigned by the feed. | View: all roles |
| **Matching allowlist entry** | Which `critical_domains_allowlist` row triggered the hold, and its `source_type`/reason (Tranco range, Stratus-protected, or customer-onboarding). | View: all roles |
| **Customer impact count** | How many active devices/customers have queried this domain recently (derived from `dns_events`) — gives reviewers a sense of blast radius/urgency before deciding. | View: all roles |
| **AI-generated explanation** | A short model-generated summary contextualizing the flag — e.g., plain-language explanation of why a feed might have flagged a well-known domain (compromised subpage, shared hosting, look-alike domain, etc.) — advisory only, reviewer makes the call. | View: all roles |
| **Approve Block** | Applies the block; domain moves from `critical_domains_allowlist` protection into active `blocklist_domains` (or a per-domain override flag if it should stay allowlisted for everyone except this specific flagged path — implementation detail to confirm during build). | **System Administrator only** |
| **Reject Block** | Confirms the domain should remain allowed; entry closed as a false positive, feed match recorded but not applied. | **System Administrator only** |
| **Snooze Review** | Defers the decision (e.g., 24h/7d) without applying or rejecting — useful when a reviewer wants more data (e.g., waiting to see if customer impact count changes) before deciding. | **System Administrator only** |
| **Manage allowlists** | Add/edit `critical_domains_allowlist` entries directly (outside the review-queue flow). | **System Administrator only** |
| **Manage feeds** | Enable/disable feeds, adjust fetch frequency. | **System Administrator only** |
| **Add comments** | Attach notes to a queue item for context/discussion. | System Administrator, Security Analyst |
| **Recommend actions** | Suggest approve/reject on an item without being able to execute it — surfaces to whoever can act. | System Administrator, Security Analyst |
| **Escalate items** | Flag an item as needing priority attention. | System Administrator, Security Analyst |
| **Export reports** | Export queue/audit data (e.g., CSV). | All roles (read-level action, but still logged) |
| **Full audit history** | Every decision, on every domain, permanently visible — see audit records below. | View: all roles |

Even though only one role (System Administrator) is actually in use day one, the interface and permission checks are built against the full matrix from the start — so Phase 3 doesn't require re-architecting who can do what, just adding people.

**Audit records**

Every decision (approve, reject, snooze, snooze-expiry/re-surface) **and** every comment/recommendation/escalation generates an immutable audit row:
```
soc_review_audit
  id, review_queue_id, domain,
  action (approved | rejected | snoozed | re_surfaced | commented |
          recommended | escalated | exported),
  performed_by (soc_admin_users.id), performed_by_role (role at time of action),
  performed_at,
  notes (optional reviewer comment / recommendation text),
  snapshot (category, feed_source, matched_allowlist_entry, customer_impact_count
            at time of decision — captured so the audit record reflects what the
            reviewer actually saw, even if underlying data changes later)
```
- Audit records are write-once/append-only — no edits or deletes, standard for anything feeding compliance/support-defensibility later.
- `blocklist_review_queue.status` reflects current state; `soc_review_audit` is the permanent history of how it got there, including who held which role at the time — important once multiple reviewers exist and roles may change over time.

**Phase 3 — Multi-reviewer support**

Activates once additional `soc_admin_users` rows exist (Security Analysts, more Administrators, Read Only Auditors):
- **Assignment** — queue items can be assigned to a specific reviewer (`soc_queue_assignments`: item, assignee, assigned_by, assigned_at).
- **Ownership** — an assigned item shows a clear owner; unassigned items remain visible to all eligible roles in the shared queue.
- **Review status** — richer states beyond pending/approved/rejected/snoozed (e.g., in-review, escalated) to reflect multi-person workflow.
- **Escalation rules** — Security Analyst escalations route to available System Administrators; rules configurable (e.g., by customer impact count threshold).
- **SLA timers** — target review windows per item (higher customer-impact-count items get tighter targets); overdue items escalate visually and via notification.
- **Email notifications** — new/aging/assigned/escalated items notify the relevant reviewer(s); digest and/or immediate-for-high-impact modes.
- **Microsoft Teams integration** — queue events posted to a Teams channel with actions where feasible (adaptive cards or deep links back into the Admin Portal), so reviewers aren't required to be in the portal to notice new items.
- **AI-assisted recommendations** — beyond the Phase 2.5 explanatory summary, a lightweight suggested-action (approve/reject) with confidence and reasoning, clearly labeled as a suggestion a Security Analyst or System Administrator can accept or override — never auto-applied.

None of this requires schema rework beyond adding the new Phase 3 tables (`soc_queue_assignments`, SLA/escalation config) — the RBAC foundation, `soc_admin_users`, and `soc_permissions` from Phase 2.5 carry through unchanged.

**Data/API note**: the Admin Portal calls Supabase through its own backend/Edge Functions (consistent with how the rest of the system avoids exposing raw table access), so `soc_review_audit`, `blocklist_review_queue`, and `soc_admin_users`/`soc_permissions` reads/writes go through the same access-controlled path as everything else, not ad hoc client-side Supabase calls. Permission checks happen server-side (Edge Function/backend layer), with the UI layer's show/hide behavior as a convenience, not the security boundary.

### Future SOC Platform Vision

The Blocklist Review Queue is the **first module**, not the whole picture. The SOC is intended to become the operational centre of Stratus Cloud Protect, eventually spanning:

- Threat Intelligence
- DNS Health
- Blocklist Review Queue *(built first)*
- Customer Alerts
- Platform Health
- Device Health
- Customer Management
- AI Security Analyst
- Compliance Dashboard
- Reporting
- Billing Overview
- System Status

**Architectural implication for Phase 2.5 build decisions**: because every future module needs to plug into the same shell, the Admin Portal's SOC area should be built with a **shared navigation shell and a shared permission-check pattern** from the start — a module registry (module key, display name, route, required permissions) rather than one-off pages, and the `soc_permissions`-driven access check described above applied uniformly, not reimplemented per module. Concretely: Blocklist Review Queue should be built as "module #1 in the SOC shell," not as a page that later needs retrofitting into a shell once more modules exist. This has no bearing on Phase 2.5 scope or timeline — it's a structural note for how the admin interface's code should be organized, not new functionality to build now.

---

## 4. Supabase Integration Plan

**Reuse the existing Supabase project** already backing Stratus Cloud Protect's web app — same tables, same Edge Functions calling the FastAPI scan engine and (new) DoH proxy.

### Auth
- `supabase_flutter` with email/password + optional magic link.
- Session persisted via Supabase's built-in local storage (uses secure storage on Android).
- `AuthProvider` (Riverpod) listens to `supabase.auth.onAuthStateChange` and drives `go_router` redirect logic (unauthenticated → `/login`).

### Core tables consumed by the app
| Table | Purpose |
|---|---|
| `profiles` | user profile, linked to `auth.users` |
| `subscriptions` | plan tier, status, renewal date — read by the DoH proxy server-side, and by the app for UI display only |
| `devices` | registered devices per user (device_id, platform, name, last_seen, protection_status, doh_token) |
| `cyber_safety_scores` | historical score entries per user/device, computed from `dns_events` + scan-api results |
| `dns_events` | block/allow log written by the DoH proxy (new table, server-side only writes) |
| `alerts` | user-facing threat/block notifications, derived from `dns_events` |
| `reports` | generated periodic summaries |

### Subscription status check
- On login and app resume: query `subscriptions` for `status = active` and current `plan`.
- Cache result in Riverpod state + `shared_preferences`, purely for **UI display** (plan badge, upsell prompts) — actual filtering enforcement happens at the DoH proxy, not the app, so there's no security dependency on this cached value being tamper-proof.

### Device registration
- On first successful login on a device: generate/read a stable device UUID (`device_info_plus` + stored via `flutter_secure_storage`).
- Call a Supabase Edge Function (`register-device`) that upserts into `devices` and issues a **DoH proxy token** scoped to that device — this token is what the VPN uses to authenticate DNS traffic to the proxy (not the user's Supabase session token, to keep the hot DNS path decoupled from auth session lifecycle).
- Heartbeat: on VPN state change and periodically while foregrounded, update `last_seen` and `protection_status`.

### Device status reporting
- The native `StratusVpnService` reports connection state changes (tunnel up/down) through an `EventChannel` → Dart listens → writes to Supabase (`devices.protection_status`, `devices.last_active_at`).
- Actual **protection effectiveness** (queries filtered, threats blocked) comes from the DoH proxy's `dns_events` log, not from the device — the app is reporting "is the tunnel connected," the server is reporting "what happened."

### Realtime
- Supabase Realtime subscription on `alerts` (filtered by `user_id`) to push new alerts into the Alerts screen live, and trigger local notifications.

### Edge Functions
- `register-device` — issues DoH proxy device token.
- `get-doh-config` — returns the current DoH proxy host/endpoint the app should point the VPN at (lets you rotate/scale proxy infrastructure without an app update).
- Existing scan-api Edge Functions retained as-is for the Cyber Safety Score scan flow.

---

## 5. Android Native VpnService Plan (DNS-over-HTTPS, Server-Side Filtering)

### Goal
Route only DNS queries through a local VPN interface and forward them, unmodified, to the Stratus-hosted DoH proxy — the app does no filtering, blocklist matching, or category logic itself. It's a dumb pipe with a status light.

### Components (`android/.../vpn/`)

1. **`StratusVpnService.kt`** — extends `android.net.VpnService`
   - Builds a `VpnService.Builder`: virtual interface address (e.g., `10.111.222.1/24`), virtual DNS address (e.g., `10.111.222.2`) as the device's DNS server.
   - Since Android doesn't support true DNS-only IP routing, the common approach is to route all traffic through the tun but only actively intercept DNS-destined packets (port 53/853); non-DNS packets are passed through via `protect()` on their sockets so they bypass the tun and go straight to the real network unfiltered.
   - Calls `establish()` to get a `ParcelFileDescriptor` for the tun interface.
   - Runs as a foreground `Service` with a persistent notification (required by Android for VPN services).

2. **`DnsPacketParser.kt`**
   - Reads raw packets from the tun `FileDescriptor`.
   - Parses IP/UDP headers only enough to extract the DNS query payload and know where to send the response — it does **not** inspect the queried domain for any filtering decision.

3. **`DohForwarder.kt`** (replaces the old `DohResolver.kt` + `BlocklistEngine.kt`)
   - Takes the raw DNS query bytes and forwards them as-is via HTTPS (RFC 8484) to the **Stratus DoH proxy endpoint** (fetched from Supabase via `get-doh-config`, with a hardcoded fallback), including the device's DoH auth token as a header.
   - Uses `OkHttp` with `vpnService.protect(socket)` on the underlying socket so this HTTPS request itself bypasses the tun (avoiding an infinite loop).
   - Receives back whatever the proxy returns (real answer, NXDOMAIN, or sinkhole) and writes it back into a UDP/IP packet on the tun `FileDescriptor` — the app doesn't need to know or care which of those it was; the proxy already decided.

4. **`VpnStateNotifier.kt`**
   - Broadcasts service lifecycle state (`CONNECTING`, `CONNECTED`, `DISCONNECTED`, `ERROR`) to Flutter via `EventChannel`. No per-query block events are generated on-device — that data lives server-side and is fetched by the app via the `alerts`/`dns_events`-backed API instead.

5. **`MethodChannelHandler.kt`** (in `MainActivity.kt` or separate class)
   - Exposes methods to Dart: `startVpn(dohProxyHost, deviceToken)`, `stopVpn()`, `getVpnStatus()`, `requestVpnPermission()`.
   - Handles the mandatory `VpnService.prepare(context)` consent dialog flow — Dart calls `requestVpnPermission()`, native returns an `Intent` result via `startActivityForResult`, result relayed back over the channel.

### Dart side (`core/platform_channels/vpn_channel.dart`)
```dart
class VpnChannel {
  static const _method = MethodChannel('co.za.stratuscloud/vpn');
  static const _events = EventChannel('co.za.stratuscloud/vpn_events');

  Future<bool> requestPermission() => ...;
  Future<void> start({required String dohProxyHost, required String deviceToken}) => ...;
  Future<void> stop() => ...;
  Stream<VpnState> get stateStream => _events.receiveBroadcastStream().map(...);
}
```
`VpnProvider` (Riverpod) wraps this, drives the **Enable Protection** button UI, fetches `dohProxyHost` + the device's `deviceToken` before calling `start()`, and pushes tunnel state changes to Supabase (`devices.protection_status`).

### AndroidManifest additions
```xml
<service
    android:name=".vpn.StratusVpnService"
    android:permission="android.permission.BIND_VPN_SERVICE"
    android:exported="false">
    <intent-filter>
        <action android:name="android.net.VpnService"/>
    </intent-filter>
</service>
<uses-permission android:name="android.permission.FOREGROUND_SERVICE"/>
<uses-permission android:name="android.permission.FOREGROUND_SERVICE_SPECIAL_USE"/>
<uses-permission android:name="android.permission.POST_NOTIFICATIONS"/>
```

### Future platform notes (not built now, architected for)
- **iOS:** equivalent is `NEPacketTunnelProvider` (NetworkExtension framework), a separate app extension target — same dumb-pipe-to-DoH-proxy design, same `VpnRepository`/`VpnChannel` abstraction in Dart, different native implementation.
- **Windows/macOS:** DNS protection would more likely be implemented as a system DNS settings change pointed at the Stratus DoH proxy, or a lightweight local forwarder — kept behind the same `VpnRepository` interface so feature/UI code doesn't change. No filtering logic on these platforms either, by design.

---

## 6. Phased Implementation Steps

**Phase 1 — Foundation**
- Flutter project scaffold, folder structure, theming, `go_router` skeleton.
- Supabase project connection, auth (login/signup/logout), session persistence.
- Basic subscription status fetch (UI display only) + `get-doh-config` Edge Function.

**Phase 2 — Core Dashboard**
- Cyber Safety Score dashboard (pulls latest score from Supabase, calls scan-api via Edge Function to trigger new scans).
- Device registration on login (`register-device` Edge Function, issues DoH token), devices list screen.
- Reports screen (list/detail, pulling from `reports` table).

**Phase 2.5 — `stratus-doh-proxy` (standalone backend service, parallel track)**
- New repo, new Render service — deployed and scaled independently of `stratus-scan-api`.
- Scaffold service (FastAPI or similar) with `/dns-query` (GET+POST per RFC 8484), `/health`, `/status` endpoints.
- Implement per-device DoH token validation (tokens issued by the `register-device` Edge Function).
- Implement plan-tier lookup against Supabase `subscriptions` (cached, short TTL).
- Implement the **v1 blocklist engine**: feed update job (StevenBlack hosts, URLhaus, PhishTank/OpenPhish), domain normalization/dedup, category tagging (malware, phishing only), critical-domains allowlist safeguard, per-feed enable/disable, in-memory reload for fast lookups on the DNS hot path. Broader category feeds (OISD, AdGuard, Hagezi) explicitly deferred to v2.
- Seed `critical_domains_allowlist` day one: import Tranco Top 1M filtered to the top 10,000–50,000 range, plus a curated Stratus-specific list (SA banks, payment providers incl. Yoco, government/SARS, Microsoft/Google/Apple, Supabase/Yoco/Lovable/Render, and customer-owned domains collected at onboarding). Build the `blocklist_review_queue` and wire onboarding to insert new customer domains into the allowlist automatically.
- Implement upstream resolver forwarding for allowed queries only — primary Cloudflare DoH (`https://cloudflare-dns.com/dns-query`), failover to Quad9 DoH (`https://dns.quad9.net/dns-query`) on primary timeout/error.
- Implement async/batched write of blocked/allowed events to Supabase `dns_events`.
- Wire `get-doh-config` Edge Function to return this service's current host, so it can move/scale without an app release.
- Load-test for latency and availability before Phase 3 integration — this service is on the hot path for every device's internet access.
- Explicitly test the Cloudflare → Quad9 failover path (e.g., by blocking outbound access to Cloudflare in a test environment) to confirm resolution keeps working and the switch is logged/observable.
- This can be built in parallel with Phase 2–3 app work since the app only needs a host + token contract to integrate against.
- **Build the SOC Blocklist Review Queue admin interface** inside the existing Admin Portal, with RBAC from day one: `soc_admin_users` + `soc_permissions` seeded for all three roles (System Administrator, Security Analyst, Read Only Auditor) even though only Sharleen (System Administrator) is active initially. Queue overview, domain details, feed source, category, matching allowlist entry, customer impact count (from `dns_events`), AI-generated explanation and recommendation (advisory only, powered by `stratus-ai-service` — section 8), role-gated Approve Block / Reject Block / Snooze Review / Manage allowlists / Manage feeds actions, comment/recommend/escalate actions for Security Analysts, export for Read Only Auditors, full audit history via `soc_review_audit`. Built as the first module in a shared SOC navigation shell (see "Future SOC Platform Vision" in section 3) so later modules plug into the same pattern. No direct Supabase table access for reviewers — everything goes through the Admin Portal's own backend/Edge Functions.
- **Stand up `stratus-ai-service`** (section 8) alongside this — provider abstraction layer, `ai_model_config` table (low-cost model defaults for blocklist-explanation and DNS-event-summary use cases), usage limits/logging/audit from day one. This is what powers the SOC AI Security Analyst's blocklist explanations and DNS event summaries above; the Customer AI Security Assistant does **not** go live yet — it stays a Phase 4 placeholder (see below).

Meanwhile, `stratus-scan-api` stays scoped to assessments, scans, Cyber Safety Score computation, reports, and business domain checks — no DNS-proxying responsibility is added to it.

*Note on phase numbering: the SOC's own "Phase 3" additions (multi-reviewer support: assignment, ownership, escalation rules, SLA timers, email notifications, Microsoft Teams integration, AI-assisted recommendations) are a separate work track from the Flutter app's "Phase 3" below (Android VPN/Protection) — they can be sequenced independently and aren't blocked on each other.*

**Phase 3 — Android VPN / Protection**
- Build `StratusVpnService`, `DnsPacketParser`, `DohForwarder` (no on-device blocklist logic).
- `VpnService.prepare()` permission flow, foreground notification.
- Wire **Enable Protection** button to native start/stop (passing DoH proxy host + device token), live status indicator.
- Device status reporting (protection_status, last_seen) synced to Supabase.
- Integration test against the live DoH proxy from Phase 2.5.

**SOC Phase 3 — Multi-Reviewer Support** *(independent track, see section 3 for full scope)*
- Onboard additional `soc_admin_users` (Security Analysts, more Administrators, Read Only Auditors) — RBAC already supports this with no schema change.
- Queue item assignment and ownership.
- Escalation rules (Security Analyst → available System Administrators).
- SLA timers with overdue escalation.
- Email notifications for new/aging/assigned/escalated items.
- Microsoft Teams integration.
- AI-assisted approve/reject recommendations with confidence and reasoning, advisory only — never auto-applied.

**Phase 4 — Alerts & Plan Gating**
- Realtime alerts subscription (reading `alerts`, sourced from proxy-logged `dns_events`), local push notifications (Firebase).
- Plan-tier UI gating (badges, upsell prompts) — note actual filtering enforcement already lives server-side, so this is purely UX, not security-critical logic.
- AI Security Assistant placeholder screen (static UI, "Coming soon" + basic FAQ or canned responses) — built as a client of `stratus-ai-service` (section 8) from the start, even in placeholder form, so upgrading it to a real conversational feature later doesn't require re-architecting how it authenticates or fetches context. **Real, open-ended customer conversations are explicitly not enabled in this phase** — the shared AI service is proven out on the internal SOC Analyst use case first (Phase 2.5) before any customer-facing conversational capability goes live.

**Phase 5 — Polish & Android Release**
- Error handling, offline states, onboarding flow, play store assets.
- Internal testing → closed beta on Play Console → production rollout.

**Phase 6 — Cross-platform Expansion**
- iOS: NetworkExtension VPN target pointed at the same DoH proxy, App Store review prep (VPN apps face extra scrutiny — plan for this).
- Windows/macOS: system DNS pointed at Stratus DoH proxy, packaging (MSIX / notarized .app).

---

## 7. GitHub Setup Instructions

Three independent repos, matching the three independently-deployed pieces of the system: the Flutter app, the existing scan API, and the new DoH proxy.

### 7a. `stratus-cloud-protect-app` (Flutter)

1. **Create repo**
   ```
   gh repo create stratuscloud/stratus-cloud-protect-app --private
   ```
   or via GitHub web UI under your organization/account.

2. **Initialize Flutter project locally, then push**
   ```bash
   flutter create --org co.za.stratuscloud --platforms=android,ios,windows,macos stratus_cloud_protect
   cd stratus_cloud_protect
   git init
   git remote add origin https://github.com/<your-org>/stratus-cloud-protect-app.git
   ```

3. **`.gitignore`** — use Flutter's default plus:
   ```
   .env
   **/google-services.json
   **/GoogleService-Info.plist
   android/key.properties
   android/app/*.jks
   ```

4. **Secrets handling**
   - Supabase URL/anon key: load via `--dart-define` or a `.env` file (not committed) read with `flutter_dotenv`, injected at build time.
   - DoH proxy host: fetched at runtime via `get-doh-config` rather than hardcoded, so it's not a build-time secret — but keep a fallback constant for offline/first-run resilience.
   - Set up GitHub Actions secrets: `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `FIREBASE_*` for CI builds.

5. **Branching model**
   - `main` — release-ready.
   - `develop` — integration branch.
   - `feature/*` — per feature (e.g., `feature/vpn-service`, `feature/dashboard-score`).
   - PRs into `develop`, merged to `main` at release checkpoints per phase above.

6. **CI (GitHub Actions)** — `.github/workflows/flutter-ci.yml`
   ```yaml
   name: Flutter CI
   on: [push, pull_request]
   jobs:
     build:
       runs-on: ubuntu-latest
       steps:
         - uses: actions/checkout@v4
         - uses: subosito/flutter-action@v2
           with:
             flutter-version: '3.x'
         - run: flutter pub get
         - run: flutter analyze
         - run: flutter test
         - run: flutter build apk --debug
   ```

### 7b. `stratus-doh-proxy` (new, standalone service)

1. **Create repo**
   ```
   gh repo create stratuscloud/stratus-doh-proxy --private
   ```

2. **Scaffold and push**
   ```bash
   mkdir stratus-doh-proxy && cd stratus-doh-proxy
   git init
   git remote add origin https://github.com/<your-org>/stratus-doh-proxy.git
   # scaffold FastAPI (or chosen framework) app, requirements.txt, Dockerfile if desired
   ```

3. **Render deployment** — new, separate Render web service pointed at this repo (not a new route added to the existing `stratus-scan-api` Render service). Configure:
   - Health check path: `/health`
   - Env vars: Supabase service credentials (read `subscriptions`/`devices`, write `dns_events`), upstream resolver address.

4. **Branching/CI** — same pattern as the app repo (`main`/`develop`/`feature/*`, GitHub Actions running lint + tests before deploy). Deploys here should be able to ship independently and frequently (rule/blocklist tuning) without touching the app or scan-api release trains.

5. **Secrets** — Supabase service role key, upstream resolver credentials (if any) as Render environment variables, never committed.

### 7c. `stratus-scan-api` (existing — no proxy code added)

- Continue as-is: assessments, scans, Cyber Safety Score computation, reports, business domain checks.
- No DoH/DNS-proxying code is added here — that boundary is what keeps scan/report workloads from ever affecting DNS protection uptime.

### 7d. `stratus-ai-service` (new, standalone service — section 8)

1. **Create repo**
   ```
   gh repo create stratuscloud/stratus-ai-service --private
   ```

2. **Render deployment** — separate Render web service, own deploy lifecycle, called by both the Flutter app and the Admin Portal as a client.

3. **Secrets** — AI provider API key(s), Supabase service credentials (for context retrieval), as Render environment variables, never committed.

4. **Branching/CI** — same pattern as the other backend repo (`main`/`develop`/`feature/*`, lint + tests before deploy).

### General

**Since Claude Code will drive development:**
- Clone the app repo locally, open the folder with Claude Code, work through Phases 1–6 (section 6).
- Clone `stratus-doh-proxy` separately (can be a sibling folder or a second Claude Code session) for Phase 2.5 work.
- Clone `stratus-ai-service` separately when work begins on the Customer AI Security Assistant and/or SOC AI Security Analyst (section 8).
- Keep this architecture doc (`ARCHITECTURE.md`) in the **app repo root** as the source of truth across sessions; consider a short `ARCHITECTURE.md` stub in `stratus-doh-proxy` and `stratus-ai-service` too, linking back to the relevant sections here (3, 6, 8) so context isn't lost if either repo is opened on its own.
- Commit at the end of each completed feature so there's a clean rollback point — this matters especially for the native VPN code (app repo), the token-validation/filtering logic (`stratus-doh-proxy`), and the data-access boundary enforcement (`stratus-ai-service`), all of which are highest-risk.

---

## 8. AI Service Layer — Shared Foundation, Separate Interfaces

**Confirmed:** one shared AI capability, two separate interfaces — the **Customer AI Security Assistant** (in the Flutter app) and the **SOC AI Security Analyst** (in the Admin Portal) are built on a common service layer rather than as two independent AI integrations. This avoids duplicating provider config, safety rules, logging, and audit plumbing, while keeping the two surfaces strictly separated on data access and permissions.

### What's shared vs. what's separate

| Shared | Separate |
|---|---|
| Authentication pattern (how a caller proves who it is to the AI service) | UI |
| AI provider configuration (model, keys, endpoints, fallback provider if any) | Prompts |
| Prompt safety rules (input/output filtering, guardrails) | Permissions |
| Logging | Tone |
| Usage limits | Data access rules |
| Audit trail | Output format |
| Customer/security context retrieval mechanism (*how* context is fetched) | *What* context each caller is allowed to fetch |

The shared layer is infrastructure; the two products built on top of it are deliberately distinct in what they say, how they say it, and what they're allowed to see.

### Service: `stratus-ai-service`

Following the same pattern as `stratus-doh-proxy`: a standalone backend service (own repo, own Render deployment) rather than logic embedded inside `stratus-scan-api` or the Admin Portal directly. Both the Flutter app and the Admin Portal call it as clients.

**Responsibilities (shared layer)**
1. **Authenticate callers** — the Flutter app authenticates as a customer (Supabase user session/JWT); the Admin Portal authenticates as a SOC user (`soc_admin_users` identity, carrying their role). Both go through the same token-validation mechanism, just with different identity types attached.
2. **Hold AI provider configuration** centrally — model selection, API keys/credentials, timeouts, fallback behavior — so provider changes are a `stratus-ai-service` config change, not a change in two separate app codebases.
3. **Enforce prompt safety rules** uniformly — input sanitization, output filtering/guardrails — applied to every request regardless of which interface it came from.
4. **Log every request** (caller identity, interface used, timestamp, token/cost usage, latency) to a shared log store.
5. **Enforce usage limits** — e.g., per-customer rate limits tied to plan tier for the Customer Assistant, per-analyst limits for the SOC Analyst — using the same limiting mechanism with different limit values per caller type.
6. **Write an audit trail** for every interaction, consistent with the audit approach used elsewhere in the system (append-only, tied to caller identity).
7. **Retrieve context** on behalf of the caller — a shared mechanism for pulling relevant data to ground a response — but **what** it's allowed to pull is determined by which interface/identity is calling (see data access rules below), not by the retrieval mechanism itself.

### Provider Abstraction Layer

Built from day one so the underlying AI provider/model can change without touching the Flutter app, the Admin Portal, or any calling code — only `stratus-ai-service` internals and configuration change.

**Pattern**: a single internal interface (e.g., `AIProvider` with a method like `complete(prompt, context, modelConfig) → response`) with one implementation per provider (`OpenAIProvider`, `AnthropicProvider`, and room for others later). Every caller (Customer Assistant, SOC Analyst) talks to this interface, never to a specific provider's SDK directly.

**Model config table** — provider/model selection is data, not code:
```
ai_model_config
  id, use_case (e.g. blocklist_explanation | dns_event_summary |
                approve_reject_recommendation | customer_assistant_placeholder),
  provider (openai | anthropic | other), model_name,
  cost_tier (low | standard | premium), max_tokens, temperature,
  active (bool), updated_at, updated_by
```
- Changing which provider/model handles a given use case is an update to `ai_model_config`, not a redeploy or code change — the service reads the active config row for a use case at request time.
- Multiple use cases can point at different models simultaneously (e.g., routine explanations on a low-cost model, a more complex future use case on a stronger model) without any code branching per use case.

**Initial seed data (confirmed)**
```
ai_model_config
  use_case                        provider   model_name       cost_tier   active
  blocklist_explanation            openai    gpt-4o-mini       low         true
  dns_event_summary                openai    gpt-4o-mini       low         true
  approve_reject_recommendation    openai    gpt-4o-mini       low         true
  customer_assistant_placeholder   —         —                 —           false   -- not configured; no live provider call
```
- All three active SOC Analyst use cases start on **OpenAI `gpt-4o-mini`** — chosen for its low cost, adequate quality for explanation/summary/recommendation tasks, and to keep Phase 2.5 spend predictable while the SOC Analyst is validated internally.
- `customer_assistant_placeholder` has no active provider row — the placeholder UI does not make live model calls in Phase 4; if it later shows canned/FAQ content via the service, that's static content, not a model completion, so no config entry is needed until real conversations are actually being scoped.
- Switching any SOC Analyst use case to Anthropic or another OpenAI model later is a row update, consistent with the provider abstraction goal above.

### Rollout Order — SOC Analyst First, Customer Assistant Stays a Placeholder

**Confirmed build order**: the **SOC AI Security Analyst is built first**, for internal use, ahead of any real customer-facing AI capability.

**SOC AI Security Analyst — initial capabilities**
- **Explain blocklist review items** — plain-language context on why a domain was flagged, pulling the same feed/category/allowlist-match data a human reviewer sees (this is the "AI-generated explanation" feature described in the Blocklist Review Queue scope above).
- **Summarize DNS events** — condensed summaries of `dns_events` activity (e.g., for a domain, a device, or a time window) to speed up review without a reviewer manually scanning raw event rows.
- **Recommend approve/reject/snooze** — a suggested action with reasoning, surfaced alongside a queue item.

**Hard rule, enforced architecturally, not just by convention**: every SOC Analyst output is **advisory only** and clearly labeled as such in the UI (e.g., "AI suggestion — review required"). The AI has **no write path** to `blocklist_review_queue` status changes, `blocklist_domains`, or `critical_domains_allowlist` — those writes only happen through the existing Approve Block / Reject Block / Snooze Review actions gated to System Administrators (section 3). The AI service can produce a recommendation; only a human role with the right permission can execute it. There is no configuration or "trusted mode" that allows the AI to auto-approve or auto-block — this isn't a setting to be toggled later, it's an absence of a write path.

**Customer AI Security Assistant — Phase 4 scope stays a placeholder**
- Static UI, "Coming soon" + basic FAQ or canned responses, as originally scoped.
- **No real customer conversations are enabled in Phase 4.** The placeholder may call `stratus-ai-service` for simple canned/FAQ-style responses if useful, but open-ended conversational capability for customers is explicitly deferred — the shared service layer is proven out on the internal-only SOC Analyst first before any customer-facing conversational surface goes live.

**Low-cost models for routine use cases**: `ai_model_config` entries for `blocklist_explanation` and `dns_event_summary` default to a low-cost model tier — these are high-frequency, low-complexity tasks (explaining a flagged domain, summarizing events) that don't need a premium model. `approve_reject_recommendation` can use a different tier if reasoning quality matters more there; this is a config choice, adjustable per use case without a deploy.

### Usage Limits, Logging & Audit — from day one

Even with a single internal user (Sharleen) and no live customer traffic yet, these are built now rather than retrofitted later — partly cost control, partly a sanity check that catches runaway usage (e.g., a bug causing repeated calls) early rather than after it's expensive.

**Initial limits (confirmed, apply to SOC Analyst use — Customer Assistant has no active provider config to limit yet)**

| Limit | Value |
|---|---|
| Daily spend cap | $1 |
| Monthly spend cap | $20 |
| Max requests per day | 100 |
| Max input tokens per request | 6,000 |
| Max output tokens per request | 800 |

- These are enforced **inside `stratus-ai-service`**, before a provider call is made — a request that would exceed the daily/monthly spend cap, the daily request count, or the per-request token limits is rejected with a clear error rather than silently truncated or allowed through.
- Spend is tracked using each request's actual `tokens_used`/`cost` (from `ai_requests`) rolled up against the daily/monthly cap; token limits are enforced at request time by truncating/rejecting oversized input or capping `max_tokens` on the provider call itself.
- Limits are configuration, not hardcoded, so they can be raised later (e.g., once multiple SOC reviewers are active in Phase 3, or if the Customer Assistant goes live) without a code change:
```
ai_usage_limits
  id, scope (global | caller_type | use_case), scope_value,
  daily_spend_cap, monthly_spend_cap, max_requests_per_day,
  max_input_tokens, max_output_tokens, active, updated_at, updated_by
```

**Logging**: every `stratus-ai-service` request logged via `ai_requests` regardless of caller — there's no "internal use, skip logging" exception, since the habits and plumbing built now are what the Customer Assistant will rely on later.

**Audit trail**: every AI-generated recommendation tied back to the specific queue item, feed data, and DNS events it was generated from (`ai_audit` below), so a reviewer — or Sharleen looking back later — can see exactly what the AI saw when it made a suggestion.

**What each interface supplies separately**
- **Prompts/system instructions** — the Customer Assistant and SOC Analyst each have their own prompt templates reflecting their distinct purpose and audience.
- **Permissions** — Customer Assistant permission scope is tied to the calling customer's own account/devices only; SOC Analyst permission scope is tied to the caller's SOC role (System Administrator, Security Analyst, Read Only Auditor) via the same `soc_permissions` model used elsewhere in the SOC.
- **Tone** — Customer Assistant: approachable, plain-language, consumer-facing. SOC Analyst: technical, operational, analyst-facing.
- **Data access rules** — see below; this is the hard boundary.
- **Output format** — Customer Assistant responses are shaped for the mobile app UI (short, conversational). SOC Analyst responses are shaped for the Admin Portal (structured, may include references to queue items, feeds, domains, etc.).

### Data access boundary — the non-negotiable part

**The Customer AI Security Assistant must never access SOC-only data.** Concretely, it can only retrieve:
- The requesting customer's own profile, subscription/plan, devices, alerts, reports, and Cyber Safety Score.
- General cybersecurity knowledge/guidance not tied to any customer or operational data.

It has **no path** — not even indirectly — to `blocklist_review_queue`, `soc_review_audit`, `feed_sources`, `blocklist_domains`, `critical_domains_allowlist`, `dns_events` in aggregate/cross-customer form, `soc_admin_users`, or any other SOC/operational table.

**The SOC AI Security Analyst may access internal operational data, gated by the caller's RBAC role** — using the same `soc_permissions` model as the rest of the SOC (section 3). For example: a Security Analyst using the AI Analyst can pull queue/feed/domain context to help form a recommendation, consistent with what a Security Analyst can already see manually; a Read Only Auditor using it would only get read/export-consistent context, not action-triggering capability, matching their existing permission ceiling.

**Enforcement point**: this boundary is enforced **inside `stratus-ai-service`'s context-retrieval step**, based on which identity type/role made the request — not left to the prompt or the calling application to self-restrict. A context-retrieval function call for "SOC operational data" simply isn't reachable from a request authenticated as a customer, regardless of what the customer's prompt asks for. This mirrors the rest of the architecture's principle of enforcing access server-side rather than trusting the client.

### Suggested data model additions
```
ai_requests
  id, caller_type (customer | soc_analyst), caller_id,
  soc_role (nullable — role at time of request, for soc_analyst callers only),
  interface (customer_assistant | soc_analyst), use_case (FK to ai_model_config.use_case),
  model_config_id (FK to ai_model_config — which provider/model actually served this),
  tokens_used, cost, latency_ms, created_at

ai_audit
  id, ai_request_id, context_sources_accessed (array — what data was actually
  retrieved, for defensibility), recommendation (nullable — e.g. suggested
  approve|reject|snooze, for soc_analyst use cases), advisory_only (bool, always
  true for recommendation-producing use cases), output_summary_hash, created_at
```

### Why this matters for the two products
- The Customer AI Security Assistant (currently the app's placeholder screen) and the future SOC AI Security Analyst module both plug into `stratus-ai-service` as clients — building the Customer Assistant first doesn't mean rebuilding shared plumbing when the SOC Analyst is built later, and vice versa.
- A provider switch, a safety-rule tightening, or a usage-limit change is one service-level change, applied consistently everywhere the AI is used — not two divergent implementations to keep in sync.
- The hard data-access boundary means there's no scenario where a customer-facing prompt injection or unusual phrasing could surface SOC-internal information — the boundary is architectural, not prompt-based.

---

*Resolved: `stratus-doh-proxy` is a standalone Render service, decoupled from `stratus-scan-api`, forwarding to Cloudflare DoH (primary) and Quad9 DoH (failover) after all filtering happens locally. The v1 blocklist engine (StevenBlack hosts, URLhaus, PhishTank/OpenPhish; malware/phishing only) writes flagged critical-domain matches to a Blocklist Review Queue, the first module of the **Stratus Cloud Protect SOC** inside the existing Admin Portal, with RBAC (`soc_admin_users` + data-driven `soc_permissions`) built for three roles from day one even though only Sharleen (System Administrator) is active initially. The **Customer AI Security Assistant** and **SOC AI Security Analyst** share one `stratus-ai-service` layer with a provider abstraction (`ai_model_config`) and a hard, server-side-enforced data boundary. Initial config is confirmed: **OpenAI `gpt-4o-mini`** powers all three active SOC Analyst use cases (blocklist explanation, DNS event summary, approve/reject/snooze recommendation — always advisory, no AI write path to actual decisions), with initial limits of a $1 daily / $20 monthly spend cap, 100 requests/day, 6,000 max input tokens and 800 max output tokens per request, enforced inside `stratus-ai-service` before any provider call. The Customer Assistant has no active model config and stays a Phase 4 placeholder with no real conversations. Architecture for this build is complete through Phase 2.5 — ready for implementation.*
