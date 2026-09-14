=== SecureLite Agent ===
Contributors: securelite
Tags: security, firewall, malware scanner, brute force, two-factor
Requires at least: 5.8
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 0.2.2
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Firewall, malware scanning, login hardening and 2FA, with a one-click simulation that proves each protection actually blocks a real attack.

== Description ==

Most security plugins give you a list of switches and leave you hoping they work. SecureLite adds a button that finds out.

**Run Attack Simulation** fires ten real but harmless attacks at your own site over loopback — SQL injection, XSS, directory traversal, user enumeration, brute force, malicious and executable uploads, XML-RPC abuse, scanner signatures, and a planted malware sample — then reports, per protection, whether it actually blocked, is switched off, or failed. Anything short of a pass gets an Enable & re-test button. The result is a printable report you can hand to a client.

Everything runs on your site. There is no reverse proxy in front of your domain, so your caching, your CDN and your visitors' real IP addresses all keep working exactly as they did.

= Protection =

* **Firewall** — inspects query strings, POST bodies, cookies, URLs and user agents for SQL injection, XSS, directory traversal and known scanner tools. Monitor mode first, then block when you're confident.
* **Malicious upload blocking** — a virtual patch for the executable-upload vulnerability class, including PHP disguised with an image extension.
* **Brute-force lockout** — persistent per-IP and per-username, surviving cache flushes. Guesses at "admin" count double. Login errors never disclose whether a username exists.
* **Two-factor authentication** — TOTP (RFC 6238), per-user enrollment, works with any authenticator app.
* **Hidden login URL** — serve wp-login.php at a secret slug and 404 the default.
* **Malware and injection scanning** — signature and heuristic scanning of PHP, JavaScript and HTML for backdoors, web shells and packed payloads, plus the database for injected fake-captcha and redirect scripts that a file scanner would never find.
* **File-integrity monitoring** — event-driven, with a lightweight sweep over the paths attackers actually touch: wp-config.php, .htaccess, mu-plugins, dropins, theme functions.php, and any PHP appearing in uploads.
* **Rate limiting** — caps requests per IP before the page renders, with a tighter budget for unauthenticated admin-ajax.
* **Uploads hardening** — an admin-approved .htaccess rule that stops PHP executing in your uploads folder.
* **Posture scoring** — a local security score with prioritized findings and one-click fixes.
* **Post-hack recovery** — log everyone out, regenerate salts, reset passwords, rename the user 1 account.
* **Trusted IPs** — exempt your own address or office range from the lockout and rate limiter, so you can't shut yourself out.

= What this plugin is not =

A PHP plugin cannot stop a volumetric DDoS, and SecureLite does not claim to. For that you want Cloudflare or server-level rate limiting in front of the site. SecureLite owns the depth on the site itself.

== Installation ==

1. Upload the `securelite-agent` folder to `/wp-content/plugins/`, or install the zip through Plugins > Add New > Upload.
2. Activate through the Plugins screen.
3. Go to **SecureLite > Verification** and click **Run Attack Simulation**. Whatever is not yet protecting you gets an Enable button right there.
4. Optionally visit **SecureLite > Settings** to tune thresholds, hide your login URL, or add your own IP as trusted.

The firewall starts in Monitor mode so you can watch what it would have blocked before enforcing.

== Frequently Asked Questions ==

= Will this lock me out of my own site? =

It can, the same as any plugin that limits login attempts — which is why there are three ways back in. Lockouts expire on their own after the window you set (15 minutes by default). Adding your IP under Settings > Trusted IPs exempts you in advance. And if you are already locked out and cannot reach the settings screen, add this to wp-config.php:

`define( 'SECURELITE_ALLOW_IP', '203.0.113.45' );`

That address is then trusted immediately, with every protection still active for everyone else. File access alone is enough — you never need database access to recover.

= Does it slow my site down? =

The firewall inspects the request before WordPress renders anything and adds well under a millisecond in normal use. Scanning is scheduled, budgeted and never runs during a page load. Logged-in administrators are never filtered or rate limited.

= Will the firewall block legitimate traffic? =

It ships in Monitor mode precisely so you can find out on your own site before enforcing. Logged-in administrators are exempt entirely. If something legitimate is caught, the dashboard shows exactly which rule matched and on which parameter.

= Does it phone home? =

No. SecureLite makes no outbound connections at all. There is no account to create, no API key, no telemetry, and no third-party service involved. Every protection runs on your own server, which also means no outage anywhere else can affect your site and nobody but you can see your security events.

= What does it store on my site? =

Security events are written to a table in your own database: login attempts, account and role changes, plugin and theme lifecycle, and firewall matches, each with the client IP and user agent. The table is a rolling buffer capped at the most recent entries, so it cannot grow without bound. Uninstalling the plugin drops it completely.

= Is it compatible with WooCommerce, Elementor and page builders? =

Yes. Logged-in administrators bypass request filtering, so builder and checkout traffic is unaffected. If you do hit a false positive, Monitor mode and the firewall log will show you the rule involved.

== External Services ==

None. SecureLite Agent does not connect to any external service, does not send telemetry, and does not require an account or an API key. All processing happens on your own server and all data stays in your own database.

== Screenshots ==

1. Security Verification — ten real attacks fired at your own site, with an honest pass, not-enabled or failed result for each, and a printable report.
2. Dashboard — posture score, recent firewall blocks, and current malware scan findings.
3. Firewall — blocked requests with the rule that matched and the parameter it matched on.
4. Login protection — lockout thresholds, two-factor, hidden login URL and trusted IPs.
5. Recovery — log out all sessions, regenerate salts, reset passwords, rename the user 1 account.

== Changelog ==

= 0.2.2 =
* Security: wp-config.php backups were written next to wp-config.php in the site root, where a default server configuration serves them as plain text. They are now kept under wp-content in a protected directory with an unguessable filename, only the three most recent are retained, and any backup left in the site root by an earlier version is deleted automatically on update.
* Fixed: being asked for a two-factor code counted as a failed login, so users with two-factor enabled could be locked out of their own site while entering the correct password. Wrong authenticator codes now have their own, more forgiving budget.
* Fixed: retrying while locked out extended the lockout by the full window each time.
* Verified search-engine crawlers (Google, Bing, Yandex, Baidu, DuckDuckGo, Apple) are no longer rate limited. Each is confirmed by forward-confirmed reverse DNS, so a spoofed user-agent gains nothing. robots.txt and sitemaps are always served.
* Rate limiting now ships in monitor mode, and the default allowance is 240 requests per minute rather than 120. A per-IP cap also counts everyone sharing one address, so the log should be reviewed before it starts turning requests away.
* SecureLite now refuses to edit wp-config.php at all if it cannot write a backup first.

= 0.2.1 =
* SecureLite now runs entirely on your own site. The optional cloud transport has been removed along with its settings, so the plugin makes no outbound connections of any kind.
* Added a trusted-IP allowlist (exact address or CIDR, IPv4 and IPv6) exempting the brute-force lockout and rate limiter.
* Added the SECURELITE_ALLOW_IP wp-config constant so an administrator who is locked out can recover with file access alone.
* Added a tenth verification probe that plants an inert malware sample and confirms the scanner flags it, then removes it.
* Fixed: the rate limiter accepted an unvalidated authentication cookie name as proof of login.
* Admin interface refinements and cache-busted stylesheets.

= 0.2.0 =
* Added the request firewall (SQL injection, XSS, directory traversal, scanner signatures) with monitor and block modes.
* Added malware, JavaScript-injection and database scanning.
* Added the executable-upload virtual patch.
* Added rate limiting and Heartbeat API throttling.
* Added the hidden login URL, uploads hardening, post-hack recovery toolkit and Run Attack Simulation.

= 0.1.0 =
* Initial release: login hardening, TOTP two-factor, signal collection, file-integrity monitoring, posture scoring, heartbeat.

== Upgrade Notice ==

= 0.2.2 =
Security fix: wp-config.php backups written by earlier versions sit in your site root and can be read over the web, exposing your database password. Updating removes them automatically. Also fixes a bug that could lock users with two-factor enabled out of their own sites, and stops verified search engines being rate limited. Update as soon as you can.

= 0.2.1 =
Fixes a rate-limiter bypass in which a forged cookie name was accepted as proof of login. Adds a trusted-IP allowlist and a wp-config recovery constant. Recommended for all users.
