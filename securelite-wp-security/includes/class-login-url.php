<?php
/**
 * Login_Url — change the login URL (hide wp-login.php / wp-admin).
 *
 * Serves the login form only at a secret slug; direct hits to wp-login.php and
 * wp-admin from logged-out visitors are turned away (so automated brute force
 * and login scanners hit a dead end). Login/logout/lost-password/registration
 * links are rewritten to the slug so the site keeps working normally.
 *
 * Supports pretty and plain permalinks, and subdirectory installs (e.g.
 * localhost/wp). Single-site only.
 *
 * SAFETY: if you forget the slug and get logged out, you are NOT permanently
 * locked out — deactivate this plugin (rename its folder via FTP/file manager,
 * or `wp plugin deactivate securelite-wp-security`) and the normal /wp-login.php
 * returns immediately.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Login_Url {

	public function hooks() {
		if ( is_multisite() ) {
			return; // Not supported on multisite.
		}
		if ( '' === $this->slug() ) {
			return;
		}

		add_action( 'wp_loaded', array( $this, 'intercept' ), 1 );

		// Rewrite the login-related URLs WordPress generates.
		add_filter( 'site_url', array( $this, 'filter_site_url' ), 10, 4 );
		add_filter( 'network_site_url', array( $this, 'filter_network_site_url' ), 10, 3 );
		add_filter( 'wp_redirect', array( $this, 'filter_redirect' ), 10, 1 );
		add_filter( 'login_url', array( $this, 'filter_passthru' ), 20, 1 );
		add_filter( 'logout_url', array( $this, 'filter_passthru' ), 20, 1 );
		add_filter( 'lostpassword_url', array( $this, 'filter_passthru' ), 20, 1 );
		add_filter( 'register_url', array( $this, 'filter_passthru' ), 20, 1 );
	}

	/**
	 * The sanitized login slug.
	 *
	 * @return string
	 */
	public function slug() {
		return sanitize_title( (string) securelite_setting( 'login_slug', '' ) );
	}

	/**
	 * Does this install use pretty permalinks?
	 *
	 * @return bool
	 */
	private function pretty() {
		return (bool) get_option( 'permalink_structure' );
	}

	/**
	 * The full custom login URL.
	 *
	 * @param string|null $scheme URL scheme.
	 * @return string
	 */
	public function new_login_url( $scheme = null ) {
		$slug = $this->slug();
		if ( $this->pretty() ) {
			return user_trailingslashit( home_url( '/', $scheme ) . $slug );
		}
		return home_url( '/', $scheme ) . '?' . $slug;
	}

	/**
	 * Is the current request the secret login slug?
	 *
	 * @return bool
	 */
	private function is_login_request() {
		$slug = $this->slug();

		if ( $this->pretty() ) {
			$req  = wp_parse_url( isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- matched against fixed patterns, never output or stored; sanitizing would alter what the server actually routes.
			$path = isset( $req['path'] ) ? untrailingslashit( $req['path'] ) : '';
			$want = untrailingslashit( home_url( $slug, 'relative' ) );
			return '' !== $want && $path === $want;
		}

		// Plain permalinks: matched by ?slug present.
		return isset( $_GET[ $slug ] ); // phpcs:ignore WordPress.Security.NonceVerification
	}

	/**
	 * Main request interception.
	 */
	public function intercept() {
		global $pagenow;

		// 1. Serve the login form at the secret slug.
		if ( $this->is_login_request() ) {
			// wp-login.php normally runs in the global scope and expects these
			// to exist. We load it from within a method, so declare them global
			// and give the ones the login template reads a default — otherwise
			// WP_DEBUG surfaces "Undefined variable" notices on the login page.
			global $user_login, $error, $errors, $redirect_to, $interim_login, $action;
			$user_login = '';
			$error      = '';

			$pagenow = 'wp-login.php';
			require_once ABSPATH . 'wp-login.php';
			exit;
		}

		// 2. Turn logged-out visitors away from the real login / admin.
		if ( is_user_logged_in() ) {
			return;
		}

		$uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- matched against fixed patterns, never output or stored; sanitizing would alter what the server actually routes.

		// Always allow the two front-facing admin endpoints.
		if ( false !== strpos( $uri, 'admin-ajax.php' ) || false !== strpos( $uri, 'admin-post.php' ) ) {
			return;
		}

		$path          = (string) wp_parse_url( $uri, PHP_URL_PATH );
		$hitting_login = ( 'wp-login.php' === $pagenow );
		$hitting_admin = ( false !== strpos( $path, '/wp-admin' ) );

		if ( $hitting_login || $hitting_admin ) {
			Queue::add( 'login_url_blocked', array(), 1 );
			// Send them to the front page — no hint that a login exists here.
			wp_safe_redirect( home_url( '/' ), 302 );
			exit;
		}
	}

	/* ------------------------------------------------------- save-time proof */

	/**
	 * After the setting is saved, prove the new login URL actually serves a
	 * login form — and switch the feature back off if it does not.
	 *
	 * The order is forced by how the feature works: the slug is only served once
	 * it is the saved setting, so it cannot be tested beforehand. Save, prove,
	 * roll back is therefore the only honest sequence, and it turns the classic
	 * failure here — "I changed the login URL and now it 404s and I can't get
	 * in" — into a setting that quietly refuses to stay on.
	 *
	 * @param mixed $old Previous settings.
	 * @param mixed $new Saved settings.
	 */
	public static function verify_after_save( $old, $new ) {
		static $running = false;
		if ( $running ) {
			return; // Our own rollback write re-fires this hook.
		}

		if ( ! is_array( $new ) || empty( $new['hide_login'] ) || empty( $new['login_slug'] ) ) {
			return;
		}
		if ( is_multisite() ) {
			return; // Unsupported; hooks() bails too.
		}

		$was_on   = is_array( $old ) && ! empty( $old['hide_login'] );
		$old_slug = ( is_array( $old ) && isset( $old['login_slug'] ) ) ? $old['login_slug'] : '';
		if ( $was_on && $old_slug === $new['login_slug'] ) {
			return; // Nothing about the login URL changed.
		}

		$instance = new self();
		$url      = $instance->new_login_url();

		$res = wp_remote_get(
			$url,
			array(
				'timeout'     => 12,
				'redirection' => 0,
				'sslverify'   => false,
				'cookies'     => array(),
			)
		);

		$code = is_wp_error( $res ) ? 0 : (int) wp_remote_retrieve_response_code( $res );
		$body = is_wp_error( $res ) ? '' : (string) wp_remote_retrieve_body( $res );
		$ok   = ( 200 === $code && false !== strpos( $body, 'loginform' ) );

		if ( $ok ) {
			set_transient( 'securelite_login_url_notice', array( 'ok' => true, 'url' => $url ), 5 * MINUTE_IN_SECONDS );
			self::mail_new_url( $url );
			Queue::add( 'login_url_verified', array(), 0 );
			return;
		}

		// Could not prove it. Turn hiding back off rather than leave someone
		// one logout away from being locked out of their own site.
		$running          = true;
		$revert           = $new;
		$revert['hide_login'] = 0;
		update_option( 'securelite_settings', $revert );
		$running = false;

		set_transient(
			'securelite_login_url_notice',
			array(
				'ok'   => false,
				'url'  => $url,
				'code' => $code,
			),
			5 * MINUTE_IN_SECONDS
		);
		Queue::add( 'login_url_rejected', array( 'code' => $code ), 2 );
	}

	/**
	 * Send the new login URL to the site administrator, so it exists somewhere
	 * other than the browser tab it was created in.
	 *
	 * @param string $url The new login URL.
	 */
	private static function mail_new_url( $url ) {
		$to = get_option( 'admin_email' );
		if ( ! $to || ! is_email( $to ) ) {
			return;
		}
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );

		wp_mail(
			$to,
			/* translators: %s: site name */
			sprintf( __( '[%s] Your login address has changed', 'securelite-wp-security' ), $site ),
			sprintf(
				/* translators: 1: site name, 2: new login URL */
				__(
					"The login address for %1\$s is now:\n\n%2\$s\n\nThe old /wp-login.php address no longer shows a login form. Save this message — you will need this address to sign in.\n\nIf you are ever locked out, deactivating the SecureLite plugin (rename its folder over FTP, or run: wp plugin deactivate securelite-wp-security) restores the normal login page immediately.",
					'securelite-wp-security'
				),
				$site,
				$url
			)
		);
	}

	/**
	 * Report the outcome of the last login-URL change.
	 */
	public static function save_notice() {
		$notice = get_transient( 'securelite_login_url_notice' );
		if ( ! is_array( $notice ) ) {
			return;
		}
		delete_transient( 'securelite_login_url_notice' );

		if ( ! empty( $notice['ok'] ) ) {
			printf(
				'<div class="notice notice-success"><p><strong>%s</strong><br /><code>%s</code><br />%s</p></div>',
				esc_html__( 'Your login address has changed. It has also been emailed to the site administrator.', 'securelite-wp-security' ),
				esc_html( $notice['url'] ),
				esc_html__( 'Bookmark it now. If you are ever locked out, deactivating this plugin restores the normal login page.', 'securelite-wp-security' )
			);
			return;
		}

		printf(
			'<div class="notice notice-error"><p><strong>%s</strong><br />%s<br /><code>%s</code>%s</p></div>',
			esc_html__( 'Hiding the login page was switched back off.', 'securelite-wp-security' ),
			esc_html__( 'SecureLite asked your site for the new login address and did not get a login form back, so it undid the change rather than risk locking you out. This usually means a caching layer, a redirect, or a server rule is handling that address.', 'securelite-wp-security' ),
			esc_html( isset( $notice['url'] ) ? $notice['url'] : '' ),
			! empty( $notice['code'] )
				? '<br />' . esc_html( sprintf( /* translators: %d: HTTP status code */ __( 'The site answered HTTP %d.', 'securelite-wp-security' ), (int) $notice['code'] ) )
				: '<br />' . esc_html__( 'The site could not be reached over HTTP from itself (loopback).', 'securelite-wp-security' )
		);
	}

	/* ---------------------------------------------------------------- URLs -- */

	/**
	 * Rewrite any URL that points at wp-login.php to the custom slug.
	 *
	 * @param string      $url    URL.
	 * @param string|null $scheme Scheme.
	 * @return string
	 */
	private function rewrite( $url, $scheme = null ) {
		if ( false === strpos( $url, 'wp-login.php' ) ) {
			return $url;
		}
		if ( is_ssl() ) {
			$scheme = 'https';
		}
		$parts = explode( '?', $url );
		if ( isset( $parts[1] ) ) {
			parse_str( $parts[1], $query );
			return add_query_arg( $query, $this->new_login_url( $scheme ) );
		}
		return $this->new_login_url( $scheme );
	}

	public function filter_site_url( $url, $path, $scheme, $blog_id ) {
		return $this->rewrite( $url, $scheme );
	}

	public function filter_network_site_url( $url, $path, $scheme ) {
		return $this->rewrite( $url, $scheme );
	}

	public function filter_redirect( $location ) {
		return $this->rewrite( $location );
	}

	public function filter_passthru( $url ) {
		return $this->rewrite( $url );
	}
}
