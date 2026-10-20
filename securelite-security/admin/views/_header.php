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
<?php
// WordPress's common.js moves notices to just after .wp-header-end, or, when
// there is none, after the first h1/h2 in .wrap. The topbar has no heading,
// so without these two lines every notice lands inside the first card.
?>
<h1 class="screen-reader-text"><?php echo esc_html( '' !== $sl_page ? 'SecureLite — ' . $sl_page : 'SecureLite' ); ?></h1>
<div class="sl-topbar">
	<span class="sl-logo">
		<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
			<path d="M16 3 5 7v8c0 7 4.6 12 11 14 6.4-2 11-7 11-14V7L16 3Z" stroke="#D2AC6C" stroke-width="1.8" stroke-linejoin="round"/>
			<path d="m11 16 3.5 3.5L21.5 12" stroke="#DCE4DF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>
		</svg>
	</span>
	<span class="sl-word">SecureLite</span>
	<?php if ( '' !== $sl_ver ) : ?>
		<span class="sl-ver">v<?php echo esc_html( $sl_ver ); ?></span>
	<?php endif; ?>
	<?php if ( '' !== $sl_page ) : ?>
		<span class="sl-page"><?php echo esc_html( $sl_page ); ?></span>
	<?php endif; ?>
</div>
<hr class="wp-header-end">
<?php
unset( $sl_page );
