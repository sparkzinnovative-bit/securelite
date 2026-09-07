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
 * or `wp plugin deactivate securelite-agent`) and the normal /wp-login.php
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
			$req  = wp_parse_url( isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : '' );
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

		$uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : '';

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
