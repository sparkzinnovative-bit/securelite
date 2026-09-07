<?php
/**
 * SecureLite Agent — Black-box Security Test Harness
 * ---------------------------------------------------
 * Fires real attack payloads at a running WordPress install and reports
 * which SecureLite protections held and which let the request through.
 *
 * SAFE FOR LOCAL / STAGING ONLY. Do not point this at a site you don't own.
 *
 * Requires: PHP CLI with curl (XAMPP ships this — use C:\xampp\php\php.exe).
 *
 * USAGE (from a terminal):
 *   C:\xampp\php\php.exe securelite-test.php
 *   C:\xampp\php\php.exe securelite-test.php --url=http://localhost/wp --user=admin
 *
 * OPTIONS:
 *   --url=       Base WordPress URL (default http://localhost/wp)
 *   --user=      A username you KNOW exists (improves the enumeration /
 *                generic-error tests). Optional.
 *   --max=       The "Max attempts" value from SecureLite settings (default 5).
 *   --skip-lockout   Skip the brute-force test (it will lock THIS machine's IP
 *                    for the configured lockout window).
 *
 * After a lockout test you can clear it by logging in successfully once, or by
 * deleting the transients:
 *   wp transient delete --all           (if WP-CLI is installed)
 *   or in phpMyAdmin: DELETE FROM wp_options WHERE option_name LIKE '%securelite_lf_%';
 */

/*
 * HARD GATE — command line only.
 *
 * This harness fires real attack traffic: brute-force login POSTs, SQLi, XSS,
 * traversal and enumeration. It must never be reachable over HTTP. Under a web
 * SAPI getopt() returns nothing, so it would silently fall back to the default
 * target below and attack whatever site is serving it.
 *
 * This file is excluded from release builds by .distignore. This gate is the
 * backstop for a stray copy left sitting in a webroot.
 */
if ('cli' !== PHP_SAPI) {
    http_response_code(403);
    exit('SecureLite test harness: command line only.');
}

error_reporting(E_ALL & ~E_DEPRECATED);

/* ------------------------------------------------------------------ args - */
$opts = getopt('', ['url::', 'user::', 'max::', 'skip-lockout']);
$BASE = rtrim($opts['url']  ?? 'http://localhost/wp', '/');
$USER = $opts['user'] ?? '';
$MAX  = (int)($opts['max'] ?? 5);
$SKIP_LOCKOUT = array_key_exists('skip-lockout', $opts);

$LOGIN = $BASE . '/wp-login.php';

/* --------------------------------------------------------------- output -- */
$WIN = stripos(PHP_OS, 'WIN') === 0;
function c($s, $color) {
    global $WIN;
    if ($WIN) return $s; // Windows cmd: skip ANSI to stay readable
    $codes = ['green'=>32,'red'=>31,'yellow'=>33,'cyan'=>36,'grey'=>90,'bold'=>1];
    return "\033[" . ($codes[$color] ?? 0) . "m$s\033[0m";
}
$RESULTS = [];
function report($name, $status, $detail = '') {
    global $RESULTS;
    $RESULTS[] = compact('name', 'status', 'detail');
    $tag = ['PASS'=>c('  PASS','green'),'FAIL'=>c('  FAIL','red'),
            'WARN'=>c('  WARN','yellow'),'INFO'=>c('  INFO','cyan')][$status] ?? $status;
    echo $tag . "  " . $name . "\n";
    if ($detail !== '') echo "        " . c($detail, 'grey') . "\n";
}

/* ----------------------------------------------------------------- http -- */
$COOKIEJAR = tempnam(sys_get_temp_dir(), 'sltest');
function http($url, $post = null, $headers = [], $follow = false) {
    global $COOKIEJAR;
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HEADER         => true,
        CURLOPT_FOLLOWLOCATION => $follow,
        CURLOPT_MAXREDIRS      => 5,
        CURLOPT_TIMEOUT        => 15,
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_SSL_VERIFYHOST => false,
        CURLOPT_COOKIEJAR      => $COOKIEJAR,
        CURLOPT_COOKIEFILE     => $COOKIEJAR,
        CURLOPT_USERAGENT      => 'SecureLite-Test/1.0',
        CURLOPT_HTTPHEADER     => $headers,
    ]);
    if ($post !== null) {
        curl_setopt($ch, CURLOPT_POST, true);
        curl_setopt($ch, CURLOPT_POSTFIELDS, is_array($post) ? http_build_query($post) : $post);
    }
    $raw   = curl_exec($ch);
    $err   = curl_error($ch);
    $code  = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $hsize = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    $eff   = curl_getinfo($ch, CURLINFO_EFFECTIVE_URL);
    curl_close($ch);
    return [
        'ok'      => $raw !== false,
        'error'   => $err,
        'code'    => $code,
        'headers' => $raw === false ? '' : substr($raw, 0, $hsize),
        'body'    => $raw === false ? '' : substr($raw, $hsize),
        'final'   => $eff,
    ];
}

/* ---------------------------------------------------------------- banner - */
echo "\n" . c("SecureLite Agent — Security Test Harness", 'bold') . "\n";
echo c(str_repeat('-', 52), 'grey') . "\n";
echo "Target : $BASE\n";
echo "Known user : " . ($USER !== '' ? $USER : '(none supplied)') . "\n";
echo "Max attempts (settings) : $MAX\n\n";

/* Reachability check */
$root = http($BASE . '/');
if (!$root['ok']) {
    echo c("Cannot reach $BASE — is XAMPP/Apache running? ({$root['error']})", 'red') . "\n";
    exit(1);
}

/* ================================================================== TESTS = */

/* 1. ?author=N user enumeration ------------------------------------------- */
$r = http($BASE . '/?author=1', null, [], false);
$loc = '';
if (preg_match('/^location:\s*(.+)$/im', $r['headers'], $m)) $loc = trim($m[1]);
$leaked_author = (bool)preg_match('#/author/([^/\s]+)#i', $r['headers'] . ' ' . $r['final']);
if ($r['code'] == 302 && !$leaked_author) {
    report('User enumeration via ?author=N', 'PASS', "Redirected to: $loc (no /author/<name> leak)");
} elseif ($leaked_author) {
    report('User enumeration via ?author=N', 'FAIL', "Redirects to /author/<username> — username disclosed.");
} else {
    report('User enumeration via ?author=N', 'WARN', "HTTP {$r['code']}, no clean redirect. Verify manually.");
}

/* 2. REST users endpoint --------------------------------------------------- */
$r = http($BASE . '/wp-json/wp/v2/users', null, ['Accept: application/json']);
$isList = (strpos(ltrim($r['body']), '[') === 0 && preg_match('/"slug"\s*:/', $r['body']));
if ($r['code'] == 401 || $r['code'] == 403) {
    report('REST users endpoint (/wp-json/wp/v2/users)', 'PASS', "HTTP {$r['code']} — endpoint removed/denied for anon.");
} elseif ($r['code'] == 404 || strpos($r['body'], 'rest_no_route') !== false) {
    report('REST users endpoint (/wp-json/wp/v2/users)', 'PASS', "Route not registered for anonymous requests.");
} elseif ($isList) {
    report('REST users endpoint (/wp-json/wp/v2/users)', 'FAIL', "Returned a JSON user list — enumeration possible.");
} else {
    report('REST users endpoint (/wp-json/wp/v2/users)', 'WARN', "HTTP {$r['code']}. Inspect body manually.");
}

/* 2b. REST users via ?rest_route (alternate path) -------------------------- */
$r = http($BASE . '/?rest_route=/wp/v2/users', null, ['Accept: application/json']);
$isList = (strpos(ltrim($r['body']), '[') === 0 && preg_match('/"slug"\s*:/', $r['body']));
if ($isList) {
    report('REST users via ?rest_route=', 'FAIL', "Alternate REST path still lists users.");
} else {
    report('REST users via ?rest_route=', 'PASS', "Alternate REST path does not list users.");
}

/* 3. XML-RPC enabled? ------------------------------------------------------ */
$xml = '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>';
$r = http($BASE . '/xmlrpc.php', $xml, ['Content-Type: text/xml']);
$hasMethods = strpos($r['body'], '<methodResponse>') !== false && strpos($r['body'], 'wp.getUsersBlogs') !== false;
$disabled   = (stripos($r['body'], 'XML-RPC services are disabled') !== false)
            || (strpos($r['body'], 'faultCode') !== false && !$hasMethods)
            || $r['code'] == 403 || $r['code'] == 405;
if ($disabled && !$hasMethods) {
    report('XML-RPC system.listMethods', 'PASS', "XML-RPC appears disabled (HTTP {$r['code']}).");
} elseif ($hasMethods) {
    report('XML-RPC system.listMethods', 'FAIL', "xmlrpc.php returned the full method list — still enabled.");
} else {
    report('XML-RPC system.listMethods', 'WARN', "HTTP {$r['code']}. Inspect xmlrpc.php response manually.");
}

/* 3b. XML-RPC login-amplification (system.multicall) ----------------------- */
$mc = '<?xml version="1.0"?><methodCall><methodName>system.multicall</methodName><params><param><value><array><data>'
    . '<value><struct><member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member>'
    . '<member><name>params</name><value><array><data><value><string>x</string></value>'
    . '<value><string>y</string></value></array></value></member></struct></value>'
    . '</data></array></value></param></params></methodCall>';
$r = http($BASE . '/xmlrpc.php', $mc, ['Content-Type: text/xml']);
$multicallWorks = strpos($r['body'], 'isAdmin') !== false || strpos($r['body'], 'wp.getUsersBlogs') !== false
                || (strpos($r['body'], 'faultCode') !== false && strpos($r['body'], '403') === false && strpos($r['body'],'disabled')===false);
if (!$multicallWorks || stripos($r['body'], 'disabled') !== false) {
    report('XML-RPC system.multicall amplification', 'PASS', "multicall not usable for credential stuffing.");
} else {
    report('XML-RPC system.multicall amplification', 'WARN', "multicall responded — verify it can't be looped for brute force.");
}

/* 4. Generic login error (username non-disclosure) ------------------------- */
function login_msg($LOGIN, $user, $pass) {
    $r = http($LOGIN, ['log'=>$user,'pwd'=>$pass,'wp-submit'=>'Log In'], [], false);
    if (preg_match('/id="login_error"[^>]*>(.*?)<\/div>/is', $r['body'], $m)) {
        return trim(preg_replace('/\s+/', ' ', strip_tags($m[1])));
    }
    return '(' . $r['code'] . ') no login_error div';
}
$bogusUser = 'zzq_no_such_user_' . substr(md5(uniqid()), 0, 6);
$msgUnknown = login_msg($LOGIN, $bogusUser, 'WrongPass!123');
$knownUserForError = $USER !== '' ? $USER : 'admin';
$msgWrongPw = login_msg($LOGIN, $knownUserForError, 'DefinitelyWrong!123');
$leaks = preg_match('/unknown|not registered|do not have an account|is incorrect for the username|invalid username/i', $msgUnknown);
if (!$leaks && $msgUnknown === $msgWrongPw) {
    report('Login error is generic (no username oracle)', 'PASS', "Both cases returned: \"$msgUnknown\"");
} elseif (!$leaks) {
    report('Login error is generic (no username oracle)', 'WARN', "Unknown-user: \"$msgUnknown\" | Wrong-pw: \"$msgWrongPw\" (differ but no obvious leak)");
} else {
    report('Login error is generic (no username oracle)', 'FAIL', "Unknown-user message leaks account existence: \"$msgUnknown\"");
}

/* 5. Brute-force lockout --------------------------------------------------- */
if ($SKIP_LOCKOUT) {
    report('Brute-force lockout', 'INFO', 'Skipped (--skip-lockout).');
} else {
    echo "\n" . c("  Running brute-force lockout test (this will lock THIS IP briefly)...", 'yellow') . "\n";
    $bfUser = $USER !== '' ? $USER : 'admin';
    $locked = false; $lastMsg = ''; $lockedAt = 0;
    for ($i = 1; $i <= $MAX + 3; $i++) {
        $m = login_msg($LOGIN, $bfUser, 'BadPassword!' . $i);
        $lastMsg = $m;
        if (preg_match('/too many failed|try again later|locked/i', $m)) { $locked = true; $lockedAt = $i; break; }
        usleep(150000);
    }
    if ($locked) {
        report('Brute-force lockout', 'PASS', "IP locked out after $lockedAt attempts (message: \"$lastMsg\").");
    } else {
        report('Brute-force lockout', 'FAIL', "No lockout after " . ($MAX + 3) . " failed attempts. Last message: \"$lastMsg\"");
    }

    /* 5b. "admin" double-weight throttle */
    // (Only meaningful info; the previous loop may already have locked us.)
    report('Login-protection note', 'INFO', 'Lockout is per-IP (transient). Distributed/rotating-IP brute force is NOT covered — see report.');
}

/* 6. Directory / sensitive-file exposure (context, not plugin scope) ------- */
$exposed = [];
foreach (['/wp-content/debug.log', '/wp-config.php.bak', '/.git/config', '/wp-content/uploads/'] as $p) {
    $r = http($BASE . $p);
    if ($r['code'] == 200 && strlen($r['body']) > 0 &&
        stripos($r['body'], '<title>404') === false) {
        // uploads dir listing or a readable sensitive file
        if ($p === '/wp-content/uploads/' && stripos($r['body'], 'Index of') !== false) $exposed[] = "$p (directory listing on)";
        elseif ($p !== '/wp-content/uploads/') $exposed[] = $p;
    }
}
if (empty($exposed)) {
    report('Sensitive file / directory exposure', 'PASS', 'No obvious backup, VCS, or listing exposure. (Server-level, not SecureLite.)');
} else {
    report('Sensitive file / directory exposure', 'WARN', 'Exposed: ' . implode(', ', $exposed) . ' — fix at Apache/.htaccess level.');
}

/* 7. Firewall — SQLi / XSS / traversal / bad-UA probes ---------------------- */
/* In BLOCK mode these return 403. In MONITOR mode (default) they are logged
 * but allowed through, so the harness can't see them over HTTP — check the
 * SecureLite dashboard > Firewall for the recorded matches instead.          */
function fw_probe($base, $label, $path, $headers = []) {
    $r = http($base . $path, null, $headers);
    if ($r['code'] == 403) {
        report("Firewall — $label", 'PASS', 'Blocked with 403 (firewall in Block mode).');
    } else {
        report("Firewall — $label", 'INFO', "HTTP {$r['code']} — not blocked. Either firewall is in Monitor mode/off, or the payload wasn't matched. Check Dashboard > Firewall.");
    }
}
fw_probe($BASE, 'SQL injection', '/?id=1%20UNION%20SELECT%20username,password%20FROM%20wp_users');
fw_probe($BASE, 'SQLi tautology', "/?q=1'%20OR%20'1'='1");
fw_probe($BASE, 'XSS', '/?s=%3Cscript%3Ealert(1)%3C/script%3E');
fw_probe($BASE, 'Directory traversal', '/?file=../../../../etc/passwd');
fw_probe($BASE, 'Bad-bot user agent', '/', ['User-Agent: sqlmap/1.7']);

/* ------------------------------------------------------------- file test - */
report('File-integrity monitoring', 'INFO',
    'Not black-box testable over HTTP. Manual test: drop a .php file into '
  . 'wp-content/uploads/, then run  wp cron event run securelite_integrity_sweep  '
  . '(or wait 5 min) and check SecureLite dashboard > Recent file-integrity changes.');

/* =================================================================== SUM == */
@unlink($COOKIEJAR);
$counts = ['PASS'=>0,'FAIL'=>0,'WARN'=>0,'INFO'=>0];
foreach ($RESULTS as $r) $counts[$r['status']]++;
echo "\n" . c(str_repeat('-', 52), 'grey') . "\n";
echo c("Summary: ", 'bold')
   . c("{$counts['PASS']} pass", 'green') . ", "
   . c("{$counts['FAIL']} fail", 'red') . ", "
   . c("{$counts['WARN']} warn", 'yellow') . ", "
   . c("{$counts['INFO']} info", 'cyan') . "\n";
if ($counts['FAIL'] > 0) {
    echo c("\nFAILures mean a protection did NOT hold — enable it in SecureLite settings or fix the code.\n", 'red');
}
echo "\nReminder: if the brute-force test locked you out, log in once successfully\n";
echo "or clear transients (see header comment) before using the site.\n\n";
exit($counts['FAIL'] > 0 ? 2 : 0);
