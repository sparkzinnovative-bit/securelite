=== SecureLite Agent ===
Contributors: securelite
Tags: security, login security, two-factor, brute force, file integrity
Requires at least: 5.8
Tested up to: 6.5
Requires PHP: 7.4
Stable tag: 0.1.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Lightweight, assume-breach WordPress security agent. Login hardening, TOTP 2FA, real-time signal collection, file-integrity monitoring, and a tamper-evident heartbeat. Runs standalone or with SecureLite Cloud.

== Description ==

SecureLite Agent is the on-site half of the SecureLite platform. It stays small and fast on purpose: it collects security signals and enforces rules, while the heavy intelligence (contextual CVE scoring, cross-site correlation, AI alert explanations) lives in the cloud.

Phase 1 (this release) is fully usable on its own:

* **Brute-force lockout** — IP throttling with double-weight on "admin"/"administrator" guesses, generic login errors (no username disclosure).
* **TOTP two-factor** — RFC 6238, self-contained, per-user enrollment. Works with Google Authenticator, Authy, 1Password.
* **Hardening** — block XML-RPC, stop ?author=N user enumeration and the public REST users list.
* **File-integrity monitoring** — event-driven plus a frequent lightweight sweep over high-risk paths (wp-config.php, .htaccess, mu-plugins, dropins, theme functions.php, and any PHP that appears in /uploads).
* **Config posture scoring** — a simple local security score with prioritized findings and fixes.
* **Dead-man's-switch heartbeat** — when connected to the cloud, a missed heartbeat raises a tamper alarm there. The watcher you can't silently kill.
* **Signal collection** — login, account/role changes, admin-email changes, plugin/theme lifecycle, package upgrades, and first-seen outbound hosts — buffered locally and flushed asynchronously.

Connect SecureLite Cloud (optional) to unlock contextual CVE risk scoring, cross-site threat correlation, supply-chain update inspection, and one-click verified recovery.

== Installation ==

1. Upload the `securelite-agent` folder to `/wp-content/plugins/`.
2. Activate through the Plugins screen.
3. Visit **SecureLite > Settings** to configure. It works standalone — the cloud fields are optional.

== Frequently Asked Questions ==

= Does it work without the cloud? =
Yes. Login protection, 2FA, hardening, file integrity, and posture scoring all run locally. The cloud adds intelligence and cross-site features.

= Will it slow my site down? =
The agent is designed to stay under ~500KB and never blocks page loads — events are queued and flushed on a schedule.

== Changelog ==

= 0.1.0 =
* Initial MVP: login hardening, TOTP 2FA, signal collection, file integrity, posture scoring, heartbeat, standalone + cloud transport.
