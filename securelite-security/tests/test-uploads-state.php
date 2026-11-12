<?php
/**
 * Dashboard › File protection must agree with the Attack Simulation.
 *
 * Field case (12 Nov 2026, Naveen's site): the simulation passed "PHP execution
 * blocked in uploads" — the server refused a real PHP file there with HTTP 403
 * — while the dashboard said "No rule found", because the block lives in the
 * server's own setup, not in the uploads .htaccess SecureLite reads.
 *
 * Run: php tests/test-uploads-state.php
 */
define( 'ABSPATH', __DIR__ . '/' );
require __DIR__ . '/../includes/class-hardening.php';

use SecureLite\Hardening;

$fail = 0;
$pass = 0;
function check( $label, $got, $want ) {
	global $fail, $pass;
	if ( $got === $want ) {
		++$pass;
		echo "  ok    $label\n";
	} else {
		++$fail;
		echo "  FAIL  $label: got '$got', want '$want'\n";
	}
}

$row = function ( $status, $rule = null ) {
	$r = array( 'key' => 'uploads_exec', 'status' => $status );
	if ( null !== $rule ) {
		$r['rule_present'] = $rule;
	}
	return array( array( 'key' => 'firewall', 'status' => 'passed' ), $r );
};

// The field case: no rule in the file, the server refused a real PHP file.
check( 'no rule, simulation passed → enforced', Hardening::uploads_state( false, $row( 'passed', false ) ), 'enforced' );
// The fresh-probe 403 path records no rule_present.
check( 'no rule, passed without rule_present → enforced', Hardening::uploads_state( false, $row( 'passed' ) ), 'enforced' );
check( 'rule, simulation passed → enforced', Hardening::uploads_state( true, $row( 'passed', true ) ), 'enforced' );

// PHP ran: the rule in the file does not help.
check( 'rule, simulation failed → runs', Hardening::uploads_state( true, $row( 'failed', true ) ), 'runs' );
check( 'no rule, simulation failed → runs', Hardening::uploads_state( false, $row( 'failed', false ) ), 'runs' );

// The rule changed after the run: the result is out of date.
check( 'rule added after a failed run → rule', Hardening::uploads_state( true, $row( 'failed', false ) ), 'rule' );
check( 'rule removed after a passing run → none', Hardening::uploads_state( false, $row( 'passed', true ) ), 'none' );

// Could not run, or never ran: the file decides, as before.
check( 'skipped, no rule → none', Hardening::uploads_state( false, $row( 'error', false ) ), 'none' );
check( 'skipped, rule → rule', Hardening::uploads_state( true, $row( 'error', true ) ), 'rule' );
check( 'never ran, no rule → none', Hardening::uploads_state( false, array() ), 'none' );
check( 'never ran, rule → rule', Hardening::uploads_state( true, null ), 'rule' );
check( 'junk saved results → none', Hardening::uploads_state( false, array( 'x', array( 'key' => 'uploads_exec' ) ) ), 'none' );

echo "\n$pass passed, $fail failed\n";
exit( $fail ? 1 : 0 );
