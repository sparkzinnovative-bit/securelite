<?php
/**
 * Daily totals of what SecureLite stopped.
 *
 * Collected locally and not shown in the free plugin: the "What SecureLite
 * stopped" view, with its history across sites, is part of SecureLite Cloud
 * (decided 21 Oct 2026). Until a site is connected, the totals stay here.
 *
 * The security log keeps detail but is capped at 5,000 rows, so on a busy site
 * it cannot answer "how much was stopped this month". These are plain daily
 * counts per kind, kept for 90 days in one small row of the plugin's own
 * state table. Nothing here leaves the site.
 *
 * Counts are of real traffic only: Attack Simulation's in-process tests never
 * reach them.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Stats {

	/** State key holding array( 'Y-m-d' => array( kind => count ) ). */
	const KEY = 'stats_days';

	/** Days kept. */
	const KEEP = 90;

	/**
	 * Log event types that are counted automatically when logged. Each is
	 * logged once per thing worth counting: one blocked attack, one refused
	 * login, one address rate-limited in a window, one XML-RPC request.
	 */
	const FROM_LOG = array( 'firewall_blocked', 'login_blocked', 'ip_locked', 'xmlrpc_blocked', 'user_enum_blocked', 'login_url_blocked', 'rate_limited' );

	/**
	 * Add to today's count of a kind.
	 *
	 * @param string $kind Kind, e.g. 'comment_blocked'.
	 * @param int    $n    Amount.
	 */
	public static function bump( $kind, $n = 1 ) {
		if ( function_exists( 'securelite_simulated_ip' ) && null !== securelite_simulated_ip() ) {
			return;
		}
		$day = gmdate( 'Y-m-d' );
		$all = State::get( self::KEY, array() );
		$all = is_array( $all ) ? $all : array();
		if ( ! isset( $all[ $day ] ) || ! is_array( $all[ $day ] ) ) {
			$all[ $day ] = array();
		}
		$kind                 = sanitize_key( $kind );
		$all[ $day ][ $kind ] = ( isset( $all[ $day ][ $kind ] ) ? (int) $all[ $day ][ $kind ] : 0 ) + (int) $n;
		if ( count( $all ) > self::KEEP ) {
			ksort( $all );
			$all = array_slice( $all, -self::KEEP, null, true );
		}
		State::set( self::KEY, $all );
	}

	/**
	 * Totals per kind over the last N days, today included.
	 *
	 * @param int $days Days.
	 * @return array<string,int>
	 */
	public static function totals( $days ) {
		$all  = State::get( self::KEY, array() );
		$from = gmdate( 'Y-m-d', time() - ( max( 1, (int) $days ) - 1 ) * DAY_IN_SECONDS );
		$out  = array();
		foreach ( is_array( $all ) ? $all : array() as $day => $kinds ) {
			if ( strcmp( (string) $day, $from ) < 0 || ! is_array( $kinds ) ) {
				continue;
			}
			foreach ( $kinds as $k => $n ) {
				$out[ $k ] = ( isset( $out[ $k ] ) ? $out[ $k ] : 0 ) + (int) $n;
			}
		}
		return $out;
	}

	/**
	 * The first day anything was counted, or '' when nothing has been.
	 *
	 * @return string Y-m-d.
	 */
	public static function since() {
		$all = State::get( self::KEY, array() );
		if ( ! is_array( $all ) || ! $all ) {
			return '';
		}
		$days = array_keys( $all );
		sort( $days );
		return (string) $days[0];
	}

	/**
	 * What each kind is called, in words a site owner uses. Kinds that share a
	 * line are grouped: the counts of every kind in a group are added up.
	 *
	 * @return array<string,array{0:string,1:string[]}> line id => (label, kinds)
	 */
	public static function lines() {
		return array(
			'attacks'   => array( __( 'Hacking attempts blocked', 'securelite-security' ), array( 'firewall_blocked' ) ),
			'logins'    => array( __( 'Password-guessing attempts refused', 'securelite-security' ), array( 'login_blocked', 'xmlrpc_blocked' ) ),
			'lockouts'  => array( __( 'Addresses locked out for guessing passwords', 'securelite-security' ), array( 'ip_locked' ) ),
			'comments'  => array( __( 'Spam comments refused', 'securelite-security' ), array( 'comment_blocked' ) ),
			'pings'     => array( __( 'Pingbacks and trackbacks refused', 'securelite-security' ), array( 'pingback_blocked', 'trackback_blocked' ) ),
			'floods'    => array( __( 'Visitors slowed for flooding the site', 'securelite-security' ), array( 'rate_limited' ) ),
			'usernames' => array( __( 'Attempts to find your usernames blocked', 'securelite-security' ), array( 'user_enum_blocked' ) ),
			'oldlogin'  => array( __( 'Visits to your old login address turned away', 'securelite-security' ), array( 'login_url_blocked' ) ),
		);
	}

	/**
	 * Rows for display: today, 7 days and 30 days per line, lines with nothing
	 * in 30 days left out.
	 *
	 * @return array<int,array{label:string,today:int,week:int,month:int}>
	 */
	public static function table() {
		$t    = self::totals( 1 );
		$w    = self::totals( 7 );
		$m    = self::totals( 30 );
		$sum  = function ( $set, $kinds ) {
			$n = 0;
			foreach ( $kinds as $k ) {
				$n += isset( $set[ $k ] ) ? (int) $set[ $k ] : 0;
			}
			return $n;
		};
		$rows = array();
		foreach ( self::lines() as $line ) {
			$month = $sum( $m, $line[1] );
			if ( $month <= 0 ) {
				continue;
			}
			$rows[] = array(
				'label' => $line[0],
				'today' => $sum( $t, $line[1] ),
				'week'  => $sum( $w, $line[1] ),
				'month' => $month,
			);
		}
		return $rows;
	}
}
