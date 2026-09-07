<?php
/**
 * Posture — configuration hardening checks. Produces a simple local risk score
 * and a list of findings the dashboard renders. Cloud later enriches this with
 * contextual CVE scoring.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Posture {

	public function hooks() {
		add_action( 'securelite_heartbeat', array( $this, 'run_scan' ) );
	}

	/**
	 * Run all checks and store findings + score.
	 *
	 * @return array
	 */
	public function run_scan() {
		$findings = array();

		// 1. File editing enabled in admin (unless the admin has opted to allow it).
		if ( ( ! defined( 'DISALLOW_FILE_EDIT' ) || ! DISALLOW_FILE_EDIT ) && ! securelite_setting( 'allow_file_edit' ) ) {
			$findings[] = $this->finding( 'file_edit', 2, __( 'Built-in theme/plugin file editor is enabled.', 'securelite-agent' ), __( 'Add define(\'DISALLOW_FILE_EDIT\', true); to wp-config.php.', 'securelite-agent' ) );
		}

		// 2. Debug display on in production.
		if ( defined( 'WP_DEBUG' ) && WP_DEBUG && defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY ) {
			$findings[] = $this->finding( 'debug_display', 2, __( 'WP_DEBUG_DISPLAY is on — errors may leak to visitors.', 'securelite-agent' ), __( 'Set WP_DEBUG_DISPLAY to false on production.', 'securelite-agent' ) );
		}

		// 3. Default 'admin' username exists.
		if ( username_exists( 'admin' ) ) {
			$findings[] = $this->finding( 'admin_user', 1, __( 'A user named "admin" exists — a common brute-force target.', 'securelite-agent' ), __( 'Create a new admin with a unique name and remove "admin".', 'securelite-agent' ) );
		}

		// 4. XML-RPC reachable (and not blocked by us).
		if ( ! securelite_setting( 'block_xmlrpc' ) ) {
			$findings[] = $this->finding( 'xmlrpc', 1, __( 'XML-RPC is enabled and can be abused for amplification attacks.', 'securelite-agent' ), __( 'Enable XML-RPC blocking in SecureLite settings.', 'securelite-agent' ) );
		}

		// 5. Not served over HTTPS (skipped on local/dev hosts, where http is normal).
		if ( ! is_ssl() && 'https' !== wp_parse_url( home_url(), PHP_URL_SCHEME ) && ! $this->is_local_site() ) {
			$findings[] = $this->finding( 'no_https', 2, __( 'Site does not appear to enforce HTTPS.', 'securelite-agent' ), __( 'Install an SSL certificate and force HTTPS.', 'securelite-agent' ) );
		}

		// 6. Outdated PHP.
		if ( version_compare( PHP_VERSION, '8.1', '<' ) ) {
			$findings[] = $this->finding( 'php_version', 1, sprintf( /* translators: %s: PHP version */ __( 'PHP %s is outdated and may miss security fixes.', 'securelite-agent' ), PHP_VERSION ), __( 'Upgrade to PHP 8.1 or newer.', 'securelite-agent' ) );
		}

		// Score: start at 100, subtract weighted findings.
		$penalty = 0;
		foreach ( $findings as $f ) {
			$penalty += ( 2 === $f['severity'] ) ? 15 : 8;
		}
		$score = max( 0, 100 - $penalty );

		State::set( 'posture_findings', $findings );
		State::set( 'posture_score', $score );
		State::set( 'posture_scanned_at', time() );

		if ( ! empty( $findings ) ) {
			Queue::add( 'posture_scan', array( 'score' => $score, 'count' => count( $findings ) ), 0 );
		}

		return array(
			'score'    => $score,
			'findings' => $findings,
		);
	}

	/**
	 * Is this a local / development site? Used to suppress the HTTPS finding,
	 * which is noise on a dev machine.
	 *
	 * @return bool
	 */
	private function is_local_site() {
		$host = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		if ( '' === $host ) {
			return false;
		}
		if ( in_array( $host, array( 'localhost', '127.0.0.1', '::1' ), true ) ) {
			return true;
		}
		foreach ( array( '.local', '.test', '.localhost', '.dev', '.example' ) as $tld ) {
			if ( substr( $host, -strlen( $tld ) ) === $tld ) {
				return true;
			}
		}
		// Private IP ranges.
		if ( filter_var( $host, FILTER_VALIDATE_IP ) && ! filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return true;
		}
		return false;
	}

	/**
	 * Build a finding row.
	 */
	private function finding( $id, $severity, $message, $fix ) {
		return array(
			'id'       => $id,
			'severity' => (int) $severity,
			'message'  => $message,
			'fix'      => $fix,
		);
	}
}
