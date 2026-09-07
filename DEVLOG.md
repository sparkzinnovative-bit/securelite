# SecureLite — Development Log

A running record of what's been built and decided. Newest entries first.

---

## 2026-06-25 — Fact-check: Solid Security free tier (corrections to prior assumptions)

Verified the actual Solid Security **free (Basic)** feature set against the live WordPress.org listing and SolidWP docs. Earlier strategy advice overstated several competitive gaps. Corrections now applied to the blueprint:

**What Solid Security free actually includes (verified):**
- Two-Factor Authentication (mobile app / email / backup codes) — **free**. Pro only adds "require 2FA" + "remember device".
- Network Brute Force Protection across a **~1M-site blocklist** — **free**.
- Local brute force + ban users — free.
- Site Scanner: known-vuln scan of core/plugins/themes + Google Safe Browsing, **4×/day** — free (Pro = hourly + Patchstack virtual patching + Patchstack Priority scoring).
- File Change Detection — free.
- Firewall with custom rules + IP management, Hide Login URL, Enforce SSL, DB backups, DB-prefix/user-ID/salts tools — free.
- ~700k+ active installs, 4.6★.

**Corrected claims (were wrong):**
1. ❌ "Free 2FA is our wedge vs their paywalled 2FA." → Their 2FA is already free. No wedge.
2. ❌ "Cross-site correlation is something a single-site defender can never have — our unbeatable moat." → They already run a ~1M-site brute-force network in free. Correlation is **not** greenfield; we compete against an existing network. Only differentiated where we network signals they don't (CVE-exploit attempts, file hashes, supply-chain anomalies, behavior).
3. ❌ "Vulnerability scanning is a Pro-only gap." → Free already scans 4×/day. Real Pro-gated piece = Patchstack virtual patching + Priority scoring (which is itself close to our "contextual" pitch).

**What genuinely survives as differentiation:** per-site reachability scoring (is the CVE exploitable on *your* config), off-site tamper-evident watcher/heartbeat, post-breach behavioral detection, supply-chain update-diffing, AI plain-English alerts + guided remediation, one-click verified recovery, and a clean lightweight codebase (their 26MB/bloat + recent breakage reviews validate this angle).

**Strategic takeaway:** can't win by beating their *free* hardening — at parity-or-behind there. Path is the contextual/AI/recovery layer competing against their **Pro**.

Sources: wordpress.org/plugins/better-wp-security/ ; solidwp.com 2FA settings guide.

---

## 2026-06-25 — Phase 1 MVP plugin built & verified

**Deliverable:** `securelite-agent/` — the on-site agent (Phase 1 of the blueprint). ~100 KB, 17 PHP files. Runs standalone; cloud is optional.

### Built
- **Bootstrap** (`securelite-agent.php`) — plugin header, PSR-4-ish autoloader for the `SecureLite\` namespace, custom 5-minute cron interval (registered at load so it's available during activation), activation/deactivation hooks.
- **Activator / Deactivator / uninstall** — creates 3 lean tables (`securelite_queue`, `securelite_rules_cache`, `securelite_state`) vs Solid Security's ~14; seeds defaults; generates a per-site HMAC secret + install UUID; schedules heartbeat / queue-flush / integrity-sweep; full cleanup on uninstall.
- **State** — tiny JSON key/value store over the state table.
- **Queue** — local outbound event buffer with a 5,000-row safety cap and backpressure; events flush asynchronously so collection never blocks page loads.
- **Signal_Collector** — hooks auth (`wp_login`, `wp_login_failed`), account/role/email changes, plugin/theme lifecycle, `upgrader_process_complete`, and `pre_http_request` (first-seen outbound host baseline; observe-only, never blocks).
- **Enforcer** — brute-force IP lockout (double weight on `admin`/`administrator` guesses), XML-RPC block, `?author=N` + REST users-endpoint enumeration block, generic login errors (no username disclosure).
- **Two_Factor** — self-contained RFC 6238 TOTP (own base32 + HMAC, no external library), per-user profile enrollment with otpauth URI, ±1 step clock-drift tolerance.
- **File_Integrity** — event-driven + frequent lightweight sweep over high-risk paths (`wp-config.php`, `.htaccess`, `mu-plugins/`, dropins, theme `functions.php`, and any PHP appearing in `/uploads`); baseline re-captured after legitimate updates to avoid false positives.
- **Posture** — local hardening checks (file-edit, debug display, `admin` user, XML-RPC, HTTPS, PHP version) producing a 0–100 score with prioritized findings + fixes.
- **Rest_Client** — HMAC-SHA256 signed transport with timestamp + nonce replay protection; the dead-man's-switch heartbeat; standalone mode prunes the queue locally when no cloud is configured.
- **Admin** — sidebar menu, sanitized single-option settings page, dashboard (posture score, agent status, findings, recent file changes), action links, scoped CSS.
- **readme.txt** — WordPress.org-format listing.

### Key decisions
- **Assume-breach posture** drives the design: the watcher's brain lives off-site (cloud), so killing the on-site agent trips the heartbeat alarm rather than going silent.
- **Thinness is a feature** — agent collects + enforces only; all scoring/intelligence is deferred to the cloud (Phase 2). Target footprint < 500 KB (currently ~100 KB).
- **Honest file-integrity** — hooks can't catch FTP/exploit writes, so paired with a frequent lightweight sweep instead of being sold as real-time magic.
- **Standalone-first** — login hardening, 2FA, hardening, integrity, and posture all work with no cloud connection.

### Verification
- All 17 PHP files parse clean via a real PHP parser (phply) — not just bracket counting.
- TOTP validated against all three RFC 6238 SHA-1 test vectors (T=59, 1111111109, 1234567890) — PASS.
- Fixed an activation-order bug: the 5-min cron interval was registered inside `plugins_loaded` (too late for the activation hook); moved to load time.
- Recovered two files corrupted during writing (NUL-byte padding in `class-plugin.php`; truncation of `securelite-agent.php` at 1934 bytes — rewritten via shell to 2404 bytes, full and valid).

### Not yet built (Phase 2+)
- Cloud backend: ingest API, contextual CVE scoring, cross-site correlation (with anti-poisoning guardrails), supply-chain update-diff inspection, file-diff AI triage, one-click verified recovery.
- Rule-signature verification on cloud-pushed rules (currently TODO in `Rest_Client::cache_rules`).
- TOTP recovery codes and per-role 2FA enforcement.
- PHPUnit test suite.

---

## 2026-06-25 — Technical blueprint authored

**Deliverable:** `SecureLite-Technical-Blueprint.md`

- Mapped every capability to a 5-stage WordPress attacker kill chain (initial access, credentials, supply chain, post-exploitation, privilege escalation).
- Documented the assume-breach reframe and the three structural wins over Solid Security: off-site watcher, post-breach behavior detection, one-click recovery.
- Specified the plugin/cloud split, agent hooks, five cloud detection engines (with pseudocode), starting data schema, and the security-of-the-security-plugin checklist.
- Phased solo-with-Claude build plan (~3–5 months) with copy-paste Claude build prompts.
- Honest caveats baked in: federation needs anti-poisoning guardrails first; pure-WP file hooks miss FTP/exploit writes.
- Moved the blueprint from `medflowx-cowork/` into the `securelite/` folder.
