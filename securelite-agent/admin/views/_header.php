<?php
/**
 * Shared branded topbar. Set $sl_page (string) before requiring.
 *
 * @package SecureLite
 */

namespace SecureLite;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Views are required from inside Admin/Verification/Support methods, so every
// variable below is local to that method's scope, not a global.
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound

$sl_ver  = defined( 'SECURELITE_VERSION' ) ? SECURELITE_VERSION : '';
$sl_page = isset( $sl_page ) ? $sl_page : '';
?>
<div class="sl-topbar">
	<span class="sl-logo">
		<svg viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
			<path d="M12 2.5 4.5 5.5v5.2c0 4.6 3.2 8.9 7.5 10.3 4.3-1.4 7.5-5.7 7.5-10.3V5.5L12 2.5Z" fill="rgba(255,255,255,.16)" stroke="#fff" stroke-width="1.4" stroke-linejoin="round"/>
			<path d="m8.6 12 2.3 2.3 4.5-4.6" stroke="#fff" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>
		</svg>
	</span>
	<span class="sl-word">Secure<span>Lite</span></span>
	<?php if ( '' !== $sl_ver ) : ?>
		<span class="sl-ver">v<?php echo esc_html( $sl_ver ); ?></span>
	<?php endif; ?>
	<?php if ( '' !== $sl_page ) : ?>
		<span class="sl-page"><?php echo esc_html( $sl_page ); ?></span>
	<?php endif; ?>
</div>
<?php
unset( $sl_page );
