<?php
/**
 * Email_Layout — the branded HTML frame for SecureLite's emails.
 *
 * Built for mail clients, not browsers: tables for layout, inline styles only
 * (Gmail drops <style> blocks), PNG images (Gmail and Outlook drop SVG) and no
 * web fonts. Every image travels inside the email itself (an embedded "cid:"
 * part, a few KB in all), so it shows without the reader having to allow
 * images, works from sites a mail service cannot reach (localhost, staging),
 * and opening an email contacts nothing at all. Every image has alt text.
 *
 * Dark mode: Gmail and Outlook recolour emails in dark mode by themselves and
 * no markup can stop all of them. So the frame is light, and the brand comes
 * from the logo tile and the gold rule, which recolour cleanly. A dark header
 * gets flipped to a pale one, which is what looked wrong.
 *
 * The frame never carries information the plain-text part does not. The
 * Notifier always sends both, and the text part is the record.
 *
 * Colour rules:
 *  - Brand (near-black green, gold) is used only in the logo, the rule under
 *    the header and the button.
 *    Gold is never used for text: it is too faint on white to read.
 *  - The status band is the only part that changes colour, and it carries
 *    meaning: green = nothing to do, amber = worth a look, red = act now.
 *    If every day were green, green would stop meaning anything.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Email_Layout {

	/** Brand colours. */
	const INK   = '#121D19';
	const GOLD  = '#E3B862';
	const PAPER = '#F2F4F1';

	/**
	 * Band tones: background, title, body text, icon file.
	 *
	 * @var array<string,string[]>
	 */
	private static $tones = array(
		'green' => array( '#EAF3DE', '#27500A', '#3B6D11', 'band-green' ),
		'amber' => array( '#FAEEDA', '#633806', '#854F0B', 'band-amber' ),
		'red'   => array( '#FCEBEB', '#791F1F', '#A32D2D', 'band-red' ),
	);

	/**
	 * Icons that ship in assets/email/. A row asking for anything else gets the
	 * shield, so a new kind of row can never break the layout.
	 *
	 * @var string[]
	 */
	private static $icons = array(
		'wall', 'eye', 'lock', 'ban', 'gauge', 'plug-x', 'user-search', 'door-exit',
		'message-off', 'link-off', 'clock', 'file-search', 'file-alert', 'file-diff',
		'chart-line', 'shield', 'file-check',
	);

	/** Prefix of the Content-ID of every embedded image. */
	const CID = 'securelite-';

	/**
	 * Reference to an embedded image in assets/email/. The Notifier attaches
	 * the file under the same Content-ID when it sends.
	 *
	 * @param string $name File name without extension.
	 * @return string
	 */
	public static function image( $name ) {
		return 'cid:' . self::CID . preg_replace( '/[^a-z0-9\-]/', '', (string) $name );
	}

	/**
	 * Every image an email refers to, as file name => Content-ID.
	 *
	 * @param string $html Rendered email.
	 * @return array<string,string>
	 */
	public static function embedded( $html ) {
		$out = array();
		if ( preg_match_all( '/cid:' . preg_quote( self::CID, '/' ) . '([a-z0-9\-]+)/', (string) $html, $m ) ) {
			foreach ( array_unique( $m[1] ) as $name ) {
				$out[ $name . '.png' ] = self::CID . $name;
			}
		}
		return $out;
	}

	/**
	 * Which icon a row will actually use.
	 *
	 * @param string $name Requested icon.
	 * @return string
	 */
	public static function icon( $name ) {
		return in_array( $name, self::$icons, true ) ? $name : 'shield';
	}

	/**
	 * Render a complete email.
	 *
	 * @param array $a {
	 *     @type string $site      Site name for the header and footer.
	 *     @type string $date      Short label under the brand name, e.g. "Daily summary · 26 Oct".
	 *     @type string $preheader Inbox preview text.
	 *     @type array  $band      { tone: green|amber|red, title, text }.
	 *     @type array  $hero      { label, number, caption, trend: { text, dir: up|down|same } }.
	 *     @type array  $rows      List of { icon, label, note, value, tone: ''|green|red }.
	 *     @type array  $notes     Plain-text paragraphs.
	 *     @type array  $list      Lines shown in a box under the alert (file paths); an item
	 *                             may be { text, details[] } to list what changed inside.
	 *     @type string $list_more "and 7 more on the dashboard", under the list.
	 *     @type array  $steps     Numbered steps: list of { title, code, note }. The
	 *                             code is shown in a monospace box, whole, so it
	 *                             can be copied; it is never shortened.
	 *     @type array  $button    { label, url, tone: brand|red }.
	 *     @type string $settings  URL of the notification settings.
	 *     @type string $footer    Footer sentence, for emails that are not the
	 *                             daily summary. Default: the summary's footer.
	 * }
	 * @return string
	 */
	public static function render( array $a ) {
		$a = array_merge(
			array(
				'site'      => '',
				'date'      => '',
				'preheader' => '',
				'band'      => null,
				'hero'      => null,
				'rows'      => array(),
				'notes'     => array(),
				'list'      => array(),
				'list_more' => '',
				'steps'     => array(),
				'button'    => null,
				'settings'  => '',
				'footer'    => '',
			),
			$a
		);

		$font = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
		$h    = '';

		$h .= '<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">';
		$h .= '<meta name="color-scheme" content="light only"><title>' . self::e( $a['site'] ) . '</title></head>';
		$h .= '<body style="margin:0;padding:0;background:#F8F8F6;">';

		// Inbox preview line, hidden in the body.
		if ( '' !== $a['preheader'] ) {
			$h .= '<div style="display:none;max-height:0;overflow:hidden;mso-hide:all;">' . self::e( $a['preheader'] ) . '</div>';
		}

		$h .= '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#F8F8F6;"><tr><td align="center" style="padding:24px 12px;">';
		$h .= '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;background:#ffffff;border:1px solid #ECEAE4;border-radius:12px;font-family:' . $font . ';color:#1a1a1a;">';

		// Header: logo and name on the left, on white, with the gold rule.
		$h .= '<tr><td style="border-radius:12px 12px 0 0;padding:16px 20px 14px;">';
		$h .= '<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>';
		$h .= '<td style="vertical-align:middle;padding-right:10px;"><img src="' . self::e( self::image( 'logo' ) ) . '" width="36" height="36" alt="SecureLite" style="display:block;border:0;border-radius:8px;"></td>';
		$h .= '<td style="vertical-align:middle;text-align:left;">';
		$h .= '<div style="font-size:16px;font-weight:600;color:' . self::INK . ';line-height:1.2;">SecureLite</div>';
		if ( '' !== $a['date'] ) {
			$h .= '<div style="font-size:12px;color:#5F5E5A;line-height:1.4;">' . self::e( $a['date'] ) . '</div>';
		}
		$h .= '</td></tr></table></td></tr>';
		$h .= '<tr><td style="padding:0 20px;"><div style="height:3px;line-height:3px;font-size:0;background:' . self::GOLD . ';border-radius:2px;">&nbsp;</div></td></tr>';

		// Status band.
		if ( is_array( $a['band'] ) ) {
			$tone = isset( self::$tones[ $a['band']['tone'] ] ) ? self::$tones[ $a['band']['tone'] ] : self::$tones['green'];
			$h   .= '<tr><td style="padding:16px 20px 0;">';
			$h   .= '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:' . $tone[0] . ';border-radius:8px;"><tr>';
			$h   .= '<td style="width:22px;padding:11px 0 11px 14px;vertical-align:top;"><img src="' . self::e( self::image( $tone[3] ) ) . '" width="18" height="18" alt="" style="display:block;border:0;"></td>';
			$h   .= '<td style="padding:10px 14px 10px 8px;vertical-align:top;">';
			$h   .= '<div style="font-size:14px;font-weight:600;color:' . $tone[1] . ';line-height:1.45;">' . self::e( $a['band']['title'] ) . '</div>';
			if ( ! empty( $a['band']['text'] ) ) {
				$h .= '<div style="font-size:13px;color:' . $tone[2] . ';line-height:1.5;">' . self::e( $a['band']['text'] ) . '</div>';
			}
			$h .= '</td></tr></table></td></tr>';
		}

		// Files the alert is about, straight under it. Capped by the caller, with
		// a "more" line, so ten changed files never turn into a wall of paths.
		if ( $a['list'] ) {
			$h   .= '<tr><td style="padding:10px 20px 0;"><div style="background:#F6F5F1;border:1px solid #ECEAE4;border-radius:8px;padding:4px 12px;">';
			$last = count( $a['list'] ) - 1;
			foreach ( array_values( $a['list'] ) as $i => $item ) {
				// An item is a line, or { text, details } where details are what
				// changed inside the file (wp-config.php), shown under it.
				$details = ( is_array( $item ) && ! empty( $item['details'] ) ) ? (array) $item['details'] : array();
				$item    = is_array( $item ) ? ( isset( $item['text'] ) ? $item['text'] : '' ) : $item;
				// "path — modified on 26 Oct, 14:02": the path may wrap anywhere,
				// the date sits on its own line and never breaks mid-word.
				$parts = explode( ' — ', (string) $item, 2 );
				$sep   = ( $i < $last || '' !== $a['list_more'] ) ? 'border-bottom:1px solid #ECEAE4;' : '';
				$h    .= '<div style="padding:7px 0;' . $sep . '">';
				$h    .= '<div style="font-family:Menlo,Consolas,monospace;font-size:12px;color:#2C2C2A;line-height:1.5;word-break:break-all;">' . self::e( $parts[0] ) . '</div>';
				if ( isset( $parts[1] ) ) {
					$h .= '<div style="font-family:' . $font . ';font-size:12px;color:#5F5E5A;line-height:1.5;">' . self::e( self::upper_first( $parts[1] ) ) . '</div>';
				}
				foreach ( $details as $d ) {
					$h .= '<div style="font-family:' . $font . ';font-size:12px;color:#2C2C2A;line-height:1.5;padding-left:10px;border-left:2px solid #E5E3DC;margin-top:3px;word-break:break-word;">' . self::e( $d ) . '</div>';
				}
				$h .= '</div>';
			}
			if ( '' !== $a['list_more'] ) {
				$h .= '<div style="padding:7px 0;font-family:' . $font . ';font-size:12px;color:#5F5E5A;">' . self::e( self::upper_first( $a['list_more'] ) ) . '</div>';
			}
			$h .= '</div></td></tr>';
		}

		// Hero number, centred.
		if ( is_array( $a['hero'] ) ) {
			$h .= '<tr><td align="center" style="padding:22px 20px 6px;text-align:center;">';
			$h .= '<div style="font-size:13px;color:#5F5E5A;">' . self::e( $a['hero']['label'] ) . '</div>';
			$h .= '<div style="font-size:40px;font-weight:600;color:' . self::INK . ';line-height:1.2;">' . self::e( $a['hero']['number'] ) . '</div>';
			if ( ! empty( $a['hero']['caption'] ) ) {
				$h .= '<div style="font-size:13px;color:#5F5E5A;">' . self::e( $a['hero']['caption'] ) . '</div>';
			}
			if ( ! empty( $a['hero']['trend']['text'] ) ) {
				$up  = ( 'up' === $a['hero']['trend']['dir'] );
				$bg  = $up ? '#FAEEDA' : '#F1EFE8';
				$fg  = $up ? '#633806' : '#444441';
				$h  .= '<div style="margin-top:8px;"><span style="display:inline-block;font-size:12px;padding:3px 10px;border-radius:8px;background:' . $bg . ';color:' . $fg . ';">' . self::e( $a['hero']['trend']['text'] ) . '</span></div>';
			}
			$h .= '</td></tr>';
		}

		// Stat rows.
		if ( $a['rows'] ) {
			$h    .= '<tr><td style="padding:12px 20px 4px;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="font-size:13px;">';
			$last  = count( $a['rows'] ) - 1;
			foreach ( array_values( $a['rows'] ) as $i => $r ) {
				$line  = ( $i < $last ) ? 'border-bottom:1px solid #E5E3DC;' : '';
				$color = '#1a1a1a';
				if ( isset( $r['tone'] ) && 'green' === $r['tone'] ) {
					$color = '#3B6D11';
				} elseif ( isset( $r['tone'] ) && 'red' === $r['tone'] ) {
					$color = '#A32D2D';
				}
				$icon = self::icon( isset( $r['icon'] ) ? (string) $r['icon'] : '' );
				$h   .= '<tr>';
				$h   .= '<td style="width:24px;padding:9px 0;vertical-align:top;' . $line . '"><img src="' . self::e( self::image( $icon ) ) . '" width="16" height="16" alt="" style="display:block;border:0;margin-top:1px;"></td>';
				$h   .= '<td style="padding:9px 8px 9px 0;vertical-align:top;color:#5F5E5A;text-align:left;' . $line . '">' . self::e( $r['label'] );
				if ( ! empty( $r['note'] ) ) {
					$h .= '<div style="font-size:12px;color:#888780;">' . self::e( $r['note'] ) . '</div>';
				}
				$h .= '</td>';
				$h .= '<td style="padding:9px 0;vertical-align:top;text-align:right;font-weight:600;white-space:nowrap;color:' . $color . ';' . $line . '">' . self::e( $r['value'] ) . '</td>';
				$h .= '</tr>';
			}
			$h .= '</table></td></tr>';
		}


		// Notes.
		foreach ( $a['notes'] as $p ) {
			$h .= '<tr><td style="padding:12px 20px 0;font-size:13px;line-height:1.6;color:#444441;">' . self::e( $p ) . '</td></tr>';
		}

		// Numbered steps, each with the exact thing to type. The number is text in
		// a tinted cell, not an image, so it shows in every client.
		if ( $a['steps'] ) {
			$h .= '<tr><td style="padding:12px 20px 0;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">';
			$n  = 0;
			foreach ( $a['steps'] as $st ) {
				$n++;
				$h .= '<tr>';
				$h .= '<td style="width:30px;padding:12px 0 0;vertical-align:top;"><div style="width:22px;height:22px;line-height:22px;border-radius:11px;background:#F1EFE8;color:' . self::INK . ';font-size:12px;font-weight:600;text-align:center;">' . $n . '</div></td>';
				$h .= '<td style="padding:12px 0 0;vertical-align:top;">';
				$h .= '<div style="font-size:14px;font-weight:600;color:#1a1a1a;line-height:1.45;padding-top:1px;">' . self::e( isset( $st['title'] ) ? $st['title'] : '' ) . '</div>';
				if ( ! empty( $st['code'] ) ) {
					$h .= '<div style="margin-top:6px;background:#F6F5F1;border:1px solid #ECEAE4;border-radius:8px;padding:9px 12px;font-family:Menlo,Consolas,monospace;font-size:12px;color:#2C2C2A;line-height:1.6;word-break:break-all;">' . nl2br( self::e( $st['code'] ) ) . '</div>';
				}
				if ( ! empty( $st['note'] ) ) {
					$h .= '<div style="margin-top:6px;font-size:12px;color:#5F5E5A;line-height:1.5;">' . self::e( $st['note'] ) . '</div>';
				}
				$h .= '</td></tr>';
			}
			$h .= '</table></td></tr>';
		}

		// Button.
		if ( is_array( $a['button'] ) ) {
			$red    = isset( $a['button']['tone'] ) && 'red' === $a['button']['tone'];
			$bg     = $red ? '#A32D2D' : self::INK;
			$fg     = $red ? '#ffffff' : self::PAPER;
			$border = $red ? '#A32D2D' : self::GOLD;
			$h     .= '<tr><td align="center" style="padding:20px 20px 22px;text-align:center;">';
			$h     .= '<a href="' . self::u( $a['button']['url'] ) . '" style="display:inline-block;background:' . $bg . ';color:' . $fg . ';font-size:14px;font-weight:600;text-decoration:none;padding:11px 24px;border-radius:8px;border-bottom:2px solid ' . $border . ';">' . self::e( $a['button']['label'] ) . '</a>';
			$h     .= '</td></tr>';
		}

		// Footer.
		$h .= '<tr><td style="padding:14px 20px;border-top:1px solid #E5E3DC;font-size:11px;line-height:1.6;color:#888780;text-align:center;">';
		$h .= self::e(
			'' !== $a['footer'] ? $a['footer'] : sprintf(
				/* translators: %s: site name */
				__( 'Sent by SecureLite Security from your own site, %s. You only get a summary on days something happened.', 'securelite-security' ),
				$a['site']
			)
		);
		if ( '' !== $a['settings'] ) {
			$h .= '<br><a href="' . self::u( $a['settings'] ) . '" style="color:#5F5E5A;text-decoration:underline;">' . self::e( __( 'Change or turn off these emails', 'securelite-security' ) ) . '</a>';
		}
		$h .= '</td></tr>';

		$h .= '</table></td></tr></table></body></html>';
		return $h;
	}

	/**
	 * First letter up: "modified on…" stands on its own line.
	 *
	 * @param string $s Text.
	 * @return string
	 */
	private static function upper_first( $s ) {
		$s = (string) $s;
		return function_exists( 'mb_strtoupper' ) ? mb_strtoupper( mb_substr( $s, 0, 1 ) ) . mb_substr( $s, 1 ) : ucfirst( $s );
	}

	/**
	 * Escape text for HTML.
	 *
	 * @param string $s Text.
	 * @return string
	 */
	public static function e( $s ) {
		return function_exists( 'esc_html' ) ? esc_html( (string) $s ) : htmlspecialchars( (string) $s, ENT_QUOTES, 'UTF-8' );
	}

	/**
	 * Escape a URL for an attribute.
	 *
	 * @param string $s URL.
	 * @return string
	 */
	private static function u( $s ) {
		return function_exists( 'esc_url' ) ? esc_url( (string) $s ) : htmlspecialchars( (string) $s, ENT_QUOTES, 'UTF-8' );
	}
}
