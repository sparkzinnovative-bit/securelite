# SecureLite — Technical Blueprint & Build Plan

**A next-generation WordPress security platform built on an assume-breach architecture.**

Version 1.0 · Prepared for: Naveen · Date: June 25, 2026

---

## 0. The one-sentence thesis

> Every incumbent (Wordfence, Solid Security, Sucuri, Patchstack) is built to *prevent* intrusion and treats getting-in as failure. SecureLite assumes the attacker will eventually get in, and wins on three things they're structurally weaker at: **(1) a watcher they can't kill**, **(2) detecting what an attacker does *after* the breach**, and **(3) one-click verified recovery.**

> **⚠️ Verified-facts correction (2026-06-25).** An earlier draft claimed cross-site threat correlation was "the one capability a single-site defender can never have." That is **wrong**: Solid Security's *free* tier already runs Network Brute Force Protection across a ~1-million-site blocklist network. Cross-site sharing is not greenfield — they have a decade head start and a million-site graph. SecureLite can still differentiate by correlating *more signal types* than brute-force IPs (exploit attempts, file hashes, supply-chain anomalies) and pushing rules in near-real-time, but treat it as **competing against an existing network**, not inventing one. The genuine structural edges are the off-site tamper-evident watcher, post-breach behavior detection, per-site reachability scoring, one-click recovery, and a clean lightweight codebase.

This document is the architecture, the data model, the detection logic, and a phased build plan you can hand to Claude to implement.

---

## 1. Design around the kill chain, not a feature checklist

Real WordPress compromises follow five paths. Map every SecureLite capability to a stage of this chain — if a feature doesn't defend a real stage, cut it.

| # | Kill-chain stage | How attackers do it | Incumbent coverage | SecureLite's edge |
|---|---|---|---|---|
| 1 | **Initial access via known CVE** | Mass-scan for vulnerable plugin/theme versions, fire public exploit within hours of disclosure | Strong (signature/version match) — **commoditized** | Contextual scoring: is the vulnerable path actually reachable on *this* site? |
| 2 | **Credential access** | Brute force, but mostly credential stuffing + XML-RPC/REST amplification | **Strong** — local lockout *and* a free ~1M-site network blocklist | Multi-signal correlation (beyond IPs), protocol-aware throttling — but competing vs an existing network |
| 3 | **Supply chain** | Compromised plugin update server / sold plugin ships malicious update to all sites automatically | **Near-zero** | Update-diff inspection; outbound-call baseline; flag new admin-creation on activation |
| 4 | **Post-exploitation & persistence** | Backdoor, hidden admin, `mu-plugins` dropin, DB-stored payload, SEO/spam injection | **Weak** (daily MD5 file scan, filesystem only) | Real-time write hooks; DB-as-attack-surface; behavioral session scoring |
| 5 | **Privilege escalation via misconfig** | Exposed `wp-config` backups, debug logs, PHP execution in `/uploads`, weak perms | Partial | Continuous config posture checks + remediation |

**Volume reality:** stage 1 and 2 are where the *noise* is — and where incumbents are already strong (Solid Security free covers brute force, network blocklist, 2FA, and 4×/day vulnerability scanning). Stages 3, 4, and 5 are where sites actually die quietly and where coverage is thin. **Your differentiation lives in 3–5, plus a smarter contextual layer on top of 1–2 — not in matching their free hardening.**

---

## 2. The attacker's view of current defenses (red-team notes)

These are the assumptions a competent attacker makes, and the architectural answer SecureLite needs.

**"I'll disable the security plugin first."**
Most WordPress malware's opening move after file access is to neuter the security plugin — deactivate it, drop its tables, kill its cron, or rename its folder. If protection lives only inside WordPress, it dies the instant they're in.
→ **Answer: the watcher is off-site.** The on-site agent is a thin sensor that heartbeats to the cloud. *Silence is an alert.* If the agent stops checking in or its integrity token changes, the cloud raises a tamper alarm. No incumbent has this dead-man's-switch.

**"I'll enter through a path the scanner doesn't watch."**
`mu-plugins/` (loads silently, no activation), dropins (`object-cache.php`, `advanced-cache.php`), `wp-config.php` includes, theme `functions.php`, and the **database** (`wp_options` can store and `eval()` payloads — file scanners never look there).
→ **Answer: treat the DB as an attack surface.** Monitor `wp_options` autoloaded entries, scheduled events (`cron` option), and unexpected `mu-plugins`/dropin files specifically, not just the filesystem.

**"I'll be patient."**
Solid Security's file scan runs once a day on WP-Cron. Compromise, work, clean up inside the 24h window — or just disable the cron.
→ **Answer: hook real file-write events**, don't sweep on a schedule. Cron can be disabled; an `add_action` on the write path plus cloud-side heartbeat cannot be silently skipped without tripping the tamper alarm.

**"I'll look human."**
A sophisticated attacker throttles to 3 attempts/hour from rotating residential proxies. Naive per-site anomaly detection is defeated.
→ **Answer: don't oversell single-site AI.** Cross-site correlation helps — the same campaign hitting many sites is visible to a network and not to one site. **But note Solid Security already has this for brute force across ~1M sites (free).** So correlation alone isn't a moat; the edge is correlating signals they *don't* network (exploit attempts, file hashes, supply-chain anomalies, behavioral patterns) and pairing it with the off-site watcher and contextual scoring.

**"I'll poison your network."**
If federated intelligence accepts signals from any site, an attacker registers, feeds false signals, and gets you to auto-block Googlebot or Cloudflare ranges across all customers — you DoS your own users.
→ **Answer: build reputation weighting, consensus thresholds, allow-list protection (never auto-block known-good ASNs), and submission rate limits from day one.** This is the single most important "build it in, don't bolt it on" item.

---

## 3. The assume-breach posture (the strategic reframe)

Stop competing on "we detect more." Compete on **blast-radius containment and recovery** — the posture serious infrastructure moved to a decade ago.

Three things that make an attacker actually annoyed at a SecureLite-protected site:

1. **Tamper-evident, off-site monitoring** — they can't kill the watcher because it isn't on the site; killing the sensor *is* the alarm.
2. **Post-login / post-exploitation behavior detection** — getting in isn't game over. The moment a session creates a hidden admin, edits `wp-config`, writes to `mu-plugins`, or installs an unknown plugin, it's flagged and the session is contained.
3. **One-click verified recovery** — a known-good baseline (core checksums + plugin/theme hashes + critical DB options) means "restore to clean" is instant. Wordfence finds malware and leaves you to hand-clean it. **Owning remediation is a bigger UX moat than owning detection.**

---

## 4. System architecture

```
┌─────────────────────────────────────────────────────────────┐
│  WORDPRESS SITE                                              │
│                                                             │
│  SecureLite Agent (lightweight plugin, target < 500 KB)     │
│  ├── Signal Collector (hooks, not polling)                  │
│  │    ├── auth: wp_login, wp_login_failed, authenticate     │
│  │    ├── session: post-login action stream                 │
│  │    ├── filesystem: write-event integrity (+ diff hash)   │
│  │    ├── DB surface: wp_options autoload, cron, mu-plugins │
│  │    ├── supply chain: upgrader_process_complete hooks     │
│  │    └── outbound: pre_http_request host baseline          │
│  ├── Local Enforcer (applies rules pushed from cloud)       │
│  │    ├── login throttle / lockout / 2FA gate               │
│  │    ├── firewall rules (request blocking)                 │
│  │    └── session containment (force-logout / lock action)  │
│  ├── Heartbeat + integrity token  ──── (dead-man's switch)  │
│  └── REST client → SecureLite Cloud (signed, async)         │
└───────────────────────────────┬─────────────────────────────┘
                                 │  HTTPS, HMAC-signed, batched
                                 ▼
┌─────────────────────────────────────────────────────────────┐
│  SECURELITE CLOUD (your moat — iterate here, not in PHP)     │
│  ├── Ingest API (per-site keys, replay protection)          │
│  ├── Contextual CVE engine (config-correlated risk scoring)  │
│  ├── Cross-site correlation engine (campaign detection)      │
│  ├── Behavioral / session anomaly scoring                    │
│  ├── File-diff triage: cheap heuristics → AI explain (1%)    │
│  ├── Federated rule generator (reputation-weighted)          │
│  ├── Recovery baseline store (checksums, hashes, snapshots)  │
│  └── Alert generator (plain-English) + notifications         │
└───────────────────────────────┬─────────────────────────────┘
                                 ▼
              Dashboard (web app, or wp-admin page calling the API)
              Risk score · AI-explained alerts · 1-click recover
```

**Why this split is correct for a solo WordPress developer:** the PHP half is hooks you already know and stays small and stable. All the intelligence — the part that needs constant iteration — lives in a standard REST backend (Laravel or Node) you can redeploy without touching 500K sites. The agent rarely changes; the brain changes daily.

---

## 5. The plugin (agent) — what it actually hooks

Keep it dumb on purpose. It collects and enforces; it never decides.

**Auth signals**
- `wp_login` (success: user, IP, UA, timestamp, geo-resolved cloud-side)
- `wp_login_failed` (username attempted, IP, UA)
- `authenticate` filter (pre-auth inspection, XML-RPC + REST + wp-login coverage)

**Session / post-login behavior** *(the differentiator incumbents lack)*
Stream meaningful authenticated actions to the cloud for scoring:
- `user_register`, `set_user_role`, `add_user_role` (new/elevated accounts)
- `profile_update` on admin email change
- `activated_plugin`, `switch_theme`, `wp_insert_post` bursts
- access to `users.php?export`, `export.php` (data exfil signals)

**Filesystem integrity** *(event-driven first, fast sweep as backstop)*
- Hook WordPress write paths (uploads, the updater, media handlers) to catch changes that go *through* WP in real time.
- **Honest limit:** an attacker writing a backdoor via FTP, SSH, or a direct exploit bypasses PHP entirely — no WP hook fires. So pair the hooks with a **frequent lightweight integrity sweep** (e.g. every few minutes over the small set of high-risk paths, not a full daily site scan). The combination closes the 24-hour window incumbents leave open without the cost of a full sweep.
- Watch set: `wp-config.php`, `.htaccess`, `mu-plugins/`, dropins, theme `functions.php`, `wp-content/uploads/**/*.php` (no PHP should ever appear here).
- Store hash **and** capture a diff for changed files so the cloud can triage *what* changed.

**Database attack surface** *(nobody covers this)*
- New autoloaded `wp_options` entries (common payload hiding spot)
- Changes to the `cron` option (rogue scheduled events)
- Unexpected `mu-plugins`/dropin appearance

**Supply chain**
- `upgrader_process_complete` → capture pre/post diff of any plugin/theme update; flag new outbound hosts, new admin creation, base64/obfuscation, new file-write or eval constructs introduced by the update.

**Outbound baseline**
- `pre_http_request` → learn the normal set of domains the site calls; flag first-seen hosts (especially from a plugin that just updated).

**Heartbeat + tamper detection**
- Signed heartbeat on a short interval. Cloud tracks expected cadence; missed heartbeats or a changed integrity token = tamper alarm.

**Enforcer**
- Applies cloud-pushed rules: login lockouts, firewall request blocks, forced logout / session lock. Rules are signed; the agent verifies before applying.

---

## 6. The five detection engines (cloud-side logic)

### 6.1 Contextual CVE scoring — *your strongest, most defensible feature*
Important: this is **not primarily AI.** It's deterministic config correlation.

```
For each installed plugin/theme with a known CVE:
  base = CVE severity (from Patchstack/NVD)
  reachable = is the vulnerable code path exposed on THIS site?
     ├── Does the site have the required component active? (e.g. WooCommerce)
     ├── Is the vulnerable endpoint reachable from the internet?
     ├── Does exploitation need a role the site actually allows? (open registration?)
     └── Is a compensating control already in place? (WAF rule, feature disabled)
  contextual_risk = base × reachability_multiplier

  Output (plain English):
   "Plugin X has a known SQL injection, but it only triggers on the
    checkout page. WooCommerce isn't active here, so your real risk is
    LOW. No immediate action required."
```
This is exactly the "outdated ≠ exploitable" gap that frustrates users about Patchstack-style flagging. Ship it without an LLM; add AI only to phrase the explanation.

### 6.2 Cross-site correlation — *a network effect, but NOT a unique moat*
> Reality check: Solid Security already runs a ~1M-site brute-force blocklist in its **free** tier. So plain failed-credential sharing is table stakes, not a differentiator. SecureLite's correlation only adds value where it networks signals they *don't*: CVE-exploit attempts, malicious file hashes, supply-chain anomalies, and behavioral patterns. Lead with those, and with the contextual/UX layer — not with "we have a network."
```
Aggregate signals across all sites:
  - Same failed-credential pattern across N sites → credential-stuffing campaign (NOTE: incumbents already do this)
  - Same new-CVE exploit attempt seen on N sites → emerging-exploit alert + pre-emptive firewall rule (differentiator)
  - Same malicious file hash across sites → instant network-wide signature (differentiator)
  - Same supply-chain update anomaly across sites → malicious-update alarm (differentiator — nobody does this)
Guardrails (mandatory):
  - Reputation-weight each site's signal
  - Consensus threshold before any auto-block
  - Permanent allow-list for known-good ASNs (Google, Cloudflare, Bing, UptimeRobot…)
  - Per-site submission rate limit (anti-poisoning)
```

### 6.3 Behavioral session scoring
```
Per user, build a baseline: typical geo, hours, device fingerprint, action mix.
Score each authenticated session against it. Combine device + behavior:
  trusted device + 3am + foreign geo + immediate user-export = HIGH → contain session
Defeats the stolen-session-cookie case that pure device fingerprinting misses.
(Be honest in marketing: this raises the bar, it isn't infallible. Correlation is the hard edge.)
```

### 6.4 File-diff triage (cheap-first, AI-second)
```
On any flagged file change:
  Stage 1 — local/cheap heuristics (covers ~99%):
     regex + entropy + lightweight AST checks for
     eval, base64_decode, gzinflate, new outbound hosts,
     obfuscated strings, new admin creation, new file writes.
  Stage 2 — only the ~1% that trips heuristics goes to an LLM:
     "Here is the diff of ContactForm7 between v5.x and v5.y.
      Is anything suspicious?"  →
     "Update adds an outbound POST to unknown-domain.ru. Review before proceeding."
Why: sending every change to an LLM is cost- and latency-fatal on busy sites.
```

### 6.5 Recovery baseline + verified restore
```
Maintain per-site known-good:
  - WP core checksums (official API)
  - Plugin/theme file hashes at last-known-clean state
  - Snapshot of critical wp_options (siteurl, home, active_plugins, cron, user_roles)
On compromise: diff against baseline → present exact bad changes →
  one-click "restore to clean" with a confirmation of what will change.
```

---

## 7. Data model (starting schema)

**Cloud (Postgres/MySQL):**
- `sites` — id, url, api_key_hash, plan, agent_version, last_heartbeat, integrity_token
- `events` — id, site_id, type, payload(jsonb), ip, ua, geo, created_at *(partitioned by month)*
- `cve_assessments` — site_id, plugin_slug, cve_id, base_severity, reachable(bool), contextual_score, rationale
- `campaigns` — id, signature, first_seen, site_count, confidence, action_taken
- `rules` — id, site_id(nullable=global), type, spec(jsonb), signed_blob, active
- `baselines` — site_id, core_checksums(jsonb), file_hashes(jsonb), options_snapshot(jsonb), captured_at
- `alerts` — site_id, severity, title, plain_english_body, recommended_action, status

**Agent (WordPress, keep tables minimal — heavy data lives in cloud):**
- `securelite_queue` — outbound event buffer (id, payload, attempts, created_at)
- `securelite_rules_cache` — last validated ruleset for offline enforcement
- `securelite_state` — single-row: api_key, integrity_token, last_sync

Contrast: Solid Security creates ~14 tables on install. Your agent should need ~3.

---

## 8. Security of the security plugin (non-negotiable)

A vulnerability *in* a security plugin is reputation-ending. Bake these in:
- Every input sanitized/escaped; every privileged action behind `current_user_can` + nonces.
- Agent ↔ cloud: per-site key, **HMAC-signed** payloads, timestamp + nonce for **replay protection**, TLS pinning where feasible.
- Cloud-pushed rules are **signed**; the agent verifies signatures before applying (so a MITM can't push a malicious "rule").
- Least privilege on the cloud: a leaked site key exposes one site, never the network.
- The agent stores no site content in the cloud — only hashes, metadata, anonymized signals. Make **zero-knowledge** a marketing pillar ("we protect your site without seeing your data") — it wins GDPR-sensitive agencies and EU clients.
- Budget a dedicated 2–3 week security audit of the agent before public launch. Treat your own attack surface as hostile.

---

## 9. Phased build plan (solo, with Claude doing the heavy lifting)

Realistic with you reviewing/architecting and Claude generating code. Pad estimates if this is part-time.

### Phase 1 — Agent + minimal cloud + dashboard MVP (target ~4–6 weeks)
**Goal:** a clean, well-designed hardening + signal-collection plugin that phones home, plus a dashboard showing a basic risk score. This is what gets you on WordPress.org and funds the rest.
- Plugin scaffold: settings, REST client, nonce/cap handling, queue, heartbeat.
- Collectors: auth signals, basic file-integrity (write hooks), config posture checks.
- Enforcer: login throttle/lockout, 2FA gate.
- Cloud: ingest API, site registration, key management, event store.
- Dashboard: login, single risk score, event feed.
- **Differentiator even at MVP:** the dead-man's-switch heartbeat. Ship it in Phase 1 — it's cheap and no one else has it.

### Phase 2 — Contextual CVE engine + Patchstack integration (target ~4–6 weeks)
**Goal:** your first real "better than Solid Security" claim.
- Integrate Patchstack/NVD as the CVE data source (license their API rather than rebuild it).
- Build the contextual reachability checks (component active? endpoint exposed? role required? compensating control?).
- Plain-English alert generator.
- Dashboard: contextual risk view ("what actually matters for your site").

### Phase 3 — Multi-signal correlation + supply-chain + recovery (target ~6–10 weeks)
**Goal:** the defensible layer — supply-chain detection, recovery, and correlation of signals incumbents *don't* network (not brute-force IPs, which Solid Security already covers free).
- Correlation engine with anti-poisoning guardrails (reputation, consensus, allow-list, rate limits) — **build guardrails first.**
- Supply-chain update-diff inspection + outbound-host baseline.
- File-diff triage (heuristics → AI second stage).
- Recovery baselines + one-click verified restore.
- Behavioral session scoring.

**Cumulative:** roughly 3–5 months to the full vision solo-with-Claude, vs 18–24 months traditional. The earlier estimates hold; the order above front-loads the cheap, unique wins (heartbeat, contextual scoring) so you're differentiated from week six.

---

## 10. Ready-to-use Claude build prompts

Paste these (adapt paths/names) when you start each chunk. Each is scoped so Claude returns reviewable, testable code.

**Plugin scaffold**
> "Generate a WordPress plugin skeleton named SecureLite Agent. Include: main plugin file with header, an autoloaded PSR-4 `SecureLite\` namespace, an activation hook that creates three tables (`securelite_queue`, `securelite_rules_cache`, `securelite_state`), a settings page under Settings with nonce-protected save, and a REST API client class that sends HMAC-signed JSON to a configurable endpoint with timestamp+nonce replay protection. Keep total footprint minimal. Add PHPUnit test stubs."

**Signal collector**
> "Add a `SignalCollector` class to the SecureLite Agent plugin that hooks `wp_login`, `wp_login_failed`, the `authenticate` filter, `user_register`, `set_user_role`, `activated_plugin`, `upgrader_process_complete`, and `pre_http_request`. Each hook should enqueue a structured event into `securelite_queue`. Include capability checks and full sanitization. Provide unit tests mocking each hook."

**File-integrity write hooks**
> "Implement write-event file integrity for SecureLite: monitor `wp-config.php`, `.htaccess`, `mu-plugins/`, dropins, theme `functions.php`, and any `.php` under `wp-content/uploads`. On change, store SHA-256 and capture a unified diff into the queue. Avoid a heavy daily cron sweep — hook the write path. Include tests."

**Contextual CVE engine (cloud, Laravel)**
> "In a Laravel API, build a `ContextualCveService` that takes a site's plugin/theme list and config flags (woocommerce_active, open_registration, exposed_endpoints[]) plus a CVE record, and returns a contextual risk score with a plain-English rationale. Implement reachability multipliers and write feature tests covering low/medium/high cases."

**Correlation guardrails first**
> "Design and implement, with tests, the anti-poisoning layer for a federated threat network: per-site reputation weighting, a consensus threshold before any auto-block, a permanent allow-list of known-good ASNs (Google, Cloudflare, Bing, UptimeRobot), and per-site submission rate limiting. Only after these pass should an auto-block rule be emitted."

---

## 11. Positioning one-liners (for the site + WordPress.org listing)

- "Solid Security tells you a plugin has a CVE. SecureLite tells you whether it actually puts *your* site at risk — and what to do about it, in plain English."
- "We assume you'll be attacked. SecureLite is built to catch what happens *after* — and put your site back to clean in one click."
- "The more sites join, the safer every site gets."
- "We protect your site without storing your data."

---

## 12. What to deliberately NOT build (yet)

- Don't try to out-database Wordfence/Patchstack on raw CVE coverage — license it.
- Don't try to beat Solid Security's *free* tier on hardening — they already ship free 2FA, network brute-force blocklist (~1M sites), 4×/day vuln scanning, and file-change detection. Compete against their **Pro** with the contextual/AI/recovery layer instead.
- Don't ship single-site "AI behavioral" claims you can't defend against a patient attacker — and don't sell "we have a network" as the moat, because they already have one. Lead with multi-signal correlation + contextual reachability + recovery.
- Don't add 14 tables and a 26 MB footprint chasing feature parity — your *thinness* is a selling point.
- Don't build federation without the guardrails — an unguarded network is a liability, not a feature.

---

*This blueprint is a living document. As you build Phase 1 and see real signal volume, revisit Section 6 thresholds and Section 9 estimates.*
