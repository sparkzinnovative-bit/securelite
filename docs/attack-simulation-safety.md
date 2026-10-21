# Attack Simulation — safety model

SecureLite Security 0.2.17 and later. This page describes, for every check the simulation runs, what it touches, what it writes, how it cleans up, and what happens if a run is interrupted. It is the contract the code is tested against (`tests/test-sim-zero-traffic.php`).

## The short version

- **No attack and no login is sent over the network.** Each attack is handed to SecureLite's own rules inside WordPress, as values held in memory, and the result is what those rules would do with it.
- **Your host's firewall, your CDN and other security plugins never see a test.** There is nothing for them to block, ban, log or email you about.
- **Nothing is written to disk, and nothing is left in the database.** The one check that writes anything (brute force) writes only counters for a reserved test address, and deletes them before the step returns.
- **Test events never reach the security log, the dashboard or the daily summary.**
- **It is built for production.** You do not need a staging copy.

## Per-check safety table

| Check | How it is tested | Network | Writes | Cleanup | Timeout |
|---|---|---|---|---|---|
| SQL injection | `id=1' UNION SELECT …` passed to `Firewall::evaluate()` | None | None | Nothing to clean | In-process, no I/O |
| Cross-site scripting | `s=<script>alert(1)</script>` passed to `Firewall::evaluate()` | None | None | Nothing to clean | In-process |
| Directory traversal / LFI | `file=../../../../etc/passwd` passed to `Firewall::evaluate()` | None | None | Nothing to clean | In-process |
| Attack-tool signature | User-Agent `sqlmap/1.7` passed to `Firewall::evaluate()` | None | None | Nothing to clean | In-process |
| Malicious upload | File name `sl-selftest.jpg` + PHP bytes held in memory, passed to `Firewall::check_file()` | None | None (no file is created) | Nothing to clean | In-process |
| Executable upload | File name `sl-selftest.php` held in memory, passed to `Firewall::check_file()` | None | None | Nothing to clean | In-process |
| User enumeration | `Enforcer::is_enum_query( ['author' => '1'] )`, plus a check that the `?author=` redirect and the REST user-list restriction are attached | None | None | Nothing to clean | In-process |
| XML-RPC | Checks SecureLite's login module is running and that pingback methods are removed, then runs the real account-password refusal on this request's own login chain and checks only non-password methods remain | None | None: the login chain is put back exactly, in a `finally`, and no login is attempted | Restored in the same step | In-process |
| Comment spam from bots | A bot-style comment (no form), a filled hidden decoy, a normal comment and an over-the-limit address are given to `Comment_Shield::decide()` in memory | None | None (nothing is posted, no comment, transient or log entry is created) | Nothing to clean | In-process |
| Login bots without a real browser | `Smart::check_login()` is run in memory on a pretend POST three times: no browser proof, a made-up proof, and a proof solved in PHP. Runs as a reserved test address (192.0.2.0/24) with the check page replaced by a recorder and no cookies set | None | None (no login is sent, no password is checked, no cookie, transient or log entry is created; the request method, cookies and address are put back in a `finally`) | Nothing to clean | In-process |
| Brute force | Confirms all four lockout gates are attached to the login, then runs `Enforcer::simulate_attempt()` from a reserved address in `192.0.2.0/24` with generated `sl_selftest_*` usernames | None | Lockout counters for the test address and two test usernames | Deleted in a `finally` before the step returns; crash backstop below | Max attempts + 3 in-memory attempts (8 by default), no network |
| Malware scanner | A PHP backdoor and a JS injection sample held in memory, passed to `Malware_Scanner::scan_content()` | None | None | Nothing to clean | In-process |
| PHP execution in uploads | If a PHP file already in uploads is read and found to contain only comments (e.g. a plugin's "Silence is golden" `index.php`), one GET for that file; otherwise a GET for a random, non-existent `.php` address. If refused, one GET for a `.txt` control. Follows a redirect only when it changes just http/https or `www.` (same file) | 1–3 plain GETs, no payload; a file with any code in it is never requested | None — nothing in uploads is created, changed or removed | Nothing to clean | 12 s per request |
| `.git` exposure | Looks for `.git` / `.svn` on disk first. If none: passes, no request. If present: one GET for `.git/config` | 0, or 1 plain GET | None | Nothing to clean | 12 s |
| `readme.html` version | Reads `readme.html` from disk. Missing, or no version in it: passes, no request. Version present: one GET | 0, or 1 plain GET | None | Nothing to clean | 12 s |

Every network request the simulation still makes is a plain `GET` with no body, to no login, XML-RPC or AJAX endpoint, and is a request SecureLite's own firewall would allow in Block mode. The test suite asserts all of this.

## Who blocked it: SecureLite or the host?

A result of **Passed** means SecureLite's own rule would refuse the attack, with the rule named in the detail (for example "Would be refused with HTTP 403 by the SQL injection rule"). Because the attack never reaches the host, the result is never confused with a block by the host's firewall or CDN. That is the attribution question answered by construction rather than by inspecting response headers.

What the in-WordPress test does not prove on its own is that real requests reach the rule. Each check therefore first confirms that the protection is actually attached to WordPress's request handling (the firewall on `init`, the four lockout gates on `authenticate` and `wp_login_failed`, the enumeration and XML-RPC handlers). If a protection is switched on but something has removed it, the check reports **Failed** and says so.

Proving that your host or CDN also blocks attacks from the outside needs traffic from outside your server. That belongs in a separate, opt-in, external test (planned for SecureLite Cloud, with verified domain ownership), never in the free plugin's default run.

## Interrupted runs

The run is stepped: one check per request, driven by the Verification screen.

- **Tab closed mid-run.** Each step calls `ignore_user_abort( true )`, so a step that has started always finishes, including its own cleanup. The remaining checks simply never start, the previously saved report is kept, and the run's token expires on its own after 10 minutes. If the connection drops but the screen stays open, unfinished checks are recorded as "Did not run".
- **Step dies halfway** (PHP fatal error, a host's time limit). Before creating anything, the brute-force step records what it is about to create in `selftest_pending`. Those entries are removed the next time a run starts, a run finishes, or the Verification screen is opened.
- **The sweep can never lift a real lockout.** It only deletes counters for addresses in `192.0.2.0/24` (a documentation range no real visitor can have) and usernames starting with `sl_selftest_`. A forged or corrupt pending record naming a real address or username is ignored.
- **No cron, no retries.** The simulation schedules nothing. A dead run is never retried in the background.
- **The administrator cannot be locked out.** The test never runs as the administrator's address or the server's address. Every lockout counter it creates belongs to the reserved test address.

## What changed from 0.2.16

Up to 0.2.16, the attack checks were sent over loopback HTTP: real SQLi/XSS/LFI query strings, a multipart upload to `admin-ajax.php`, an XML-RPC POST and eight or more failed logins to `wp-login.php`. On hosts running Imunify360, ModSecurity or LiteSpeed protection, that traffic could briefly get the server's own address banned, trip other security plugins' brute-force alerts, and add test events to the log. 0.2.17 moves every attack inside WordPress and keeps only the three plain file requests above.
