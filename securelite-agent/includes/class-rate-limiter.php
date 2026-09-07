<?php
/**
 * Rate_Limiter — application-layer request throttling + baseline load reducers.
 *
 * Honest scope: a PHP plugin runs *after* WordPress has started booting, so it
 * cannot stop a true volumetric DDoS (that needs the edge/CDN or the web
 * server). What it CAN do is short-circuit an abusive client as early as
 * possible — at plugins_loaded, before the theme, main query, and page render —
 * which is the expensive part. For "one source keeps hammering the site and CPU
 * hits 99%", that's the right lever and it meaningfully cuts load.
 *
 * - Per-IP request cap over a sliding window (429 when exceeded).
 * - A much stricter cap for UNauthenticated admin-ajax.php (a common flood
 *   target that bypasses page cache and runs PHP every time).
 * - Logged-in users are never limited.
 * - Tames the WP Heartbeat API to cut constant background load.
 *
 * Counter storage prefers APCu, then a persistent object cache, then transients.
 * For heavy floods, pair this with Cloudflare or server-level rate limiting —
 * see the dashboard note.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Rate_Limiter {

	public function hooks() {
		// Throttle first, as early as we can (we're already at plugins_loaded).
		$this->guard();

		// Slow the Heartbeat API (admin-ajax background pings).
		if ( securelite_setting( 'tame_heartbeat', 1 ) ) {
			add_filter(
				'heartbeat_settings',
				function ( $settings ) {
					$settings['interval'] = 60; // seconds (default 15).
					return $settings;
				}
			);
		}
	}

	/**
	 * Enforce the per-IP request cap.
	 */
	private function guard() {
		if ( $this->bypass() ) {
			return;
		}
		// Don't count our own Security Verification probes toward the limit.
		if ( Verification::is_selftest_request() ) {
			return;
		}

		$ip = securelite_client_ip();
		if ( '0.0.0.0' === $ip ) {
			return;
		}

		$window = max( 5, (int) securelite_setting( 'rate_window', 60 ) );
		$max    = max( 10, (int) securelite_setting( 'rate_max', 120 ) );

		// Unauthenticated admin-ajax gets a much tighter budget.
		if ( $this->is_ajax() ) {
			$max = max( 5, (int) floor( $max / 4 ) );
		}

		$count = $this->hit( $ip, $window );
		if ( $count <= $max ) {
			return;
		}

		// Log once, on the request that crosses the threshold.
		if ( $count === $max + 1 ) {
			Queue::add( 'rate_limited', array( 'count' => $count, 'window' => $window ), 2 );
			$this->record( $ip, $count );
		}

		if ( 'block' === securelite_setting( 'rate_mode', 'block' ) ) {
			if ( ! headers_sent() ) {
				status_header( 429 );
				header( 'Retry-After: ' . $window );
				nocache_headers();
				header( 'Content-Type: text/plain; charset=utf-8' );
			}
			exit( 'Too many requests. Please slow down and try again shortly.' );
		}
		// Monitor mode: logged only, request proceeds.
	}

	/**
	 * Never throttle CLI, cron, or logged-in users.
	 *
	 * @return bool
	 */
	private function bypass() {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return true;
		}
		if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
			return true;
		}
		if ( securelite_ip_allowed() ) {
			return true;
		}

		// Trust a logged-in visitor — but only on a cookie that actually
		// VALIDATES. Matching the cookie name alone (as this once did) let any
		// anonymous client switch the limiter off with a forged header, which
		// defeated the entire flood protection.
		//
		// wp_validate_auth_cookie() is safe to call here: pluggable.php is
		// loaded before plugins_loaded fires, and unlike is_user_logged_in() it
		// does not set up the current user this early — doing that would cache
		// the user before other plugins can filter authentication.
		//
		// Cost note: with no cookie present it returns false immediately, so
		// the anonymous flood path (the one that matters) stays cheap.
		if ( function_exists( 'wp_validate_auth_cookie' ) && wp_validate_auth_cookie( '', 'logged_in' ) ) {
			return true;
		}

		return false;
	}

	/**
	 * Is this an admin-ajax request?
	 *
	 * @return bool
	 */
	private function is_ajax() {
		if ( defined( 'DOING_AJAX' ) && DOING_AJAX ) {
			return true;
		}
		$script = isset( $_SERVER['SCRIPT_NAME'] ) ? (string) $_SERVER['SCRIPT_NAME'] : '';
		return false !== strpos( $script, 'admin-ajax.php' );
	}

	/**
	 * Increment and return the request count for this IP in the current window.
	 * Uses the fastest available persistent store.
	 *
	 * @param string $ip     Client IP.
	 * @param int    $window Window length (seconds).
	 * @return int
	 */
	private function hit( $ip, $window ) {
		$bucket = (int) floor( time() / $window );
		$key    = 'sl_rl_' . md5( $ip . '|' . $bucket );

		// 1. APCu — in-memory, atomic, no DB.
		if ( function_exists( 'apcu_enabled' ) && apcu_enabled() ) {
			$ok  = false;
			$new = apcu_inc( $key, 1, $ok );
			if ( ! $ok || false === $new ) {
				apcu_store( $key, 1, $window );
				return 1;
			}
			return (int) $new;
		}

		// 2. Persistent object cache (Redis/Memcached).
		if ( function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache() ) {
			$n = (int) wp_cache_get( $key, 'securelite' );
			$n = $n ? $n + 1 : 1;
			wp_cache_set( $key, $n, 'securelite', $window );
			return $n;
		}

		// 3. Transient fallback (DB). Fine for single-IP abuse; for large
		// floods a persistent object cache or the edge is strongly preferred.
		$n = (int) get_transient( $key );
		$n = $n ? $n + 1 : 1;
		set_transient( $key, $n, $window );
		return $n;
	}

	/**
	 * Keep a short ring buffer of recently limited IPs for the dashboard.
	 *
	 * @param string $ip    IP.
	 * @param int    $count Count that tripped the limit.
	 */
	private function record( $ip, $count ) {
		$ring = State::get( 'rate_recent', array() );
		if ( ! is_array( $ring ) ) {
			$ring = array();
		}
		array_unshift( $ring, array( 'ip' => $ip, 'count' => (int) $count, 'at' => time() ) );
		State::set( 'rate_recent', array_slice( $ring, 0, 15 ) );
		State::set( 'rate_last_at', time() );
	}
}
