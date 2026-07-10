<?php

// -----------------------------------------------------------------------
// Cloudflare origin verification.
//
// Cloudflare adds a secret header to every request it forwards to us.
// If a request arrives without the correct value, it didn't come through
// Cloudflare (e.g. someone hit our *.pantheonsite.io URL directly,
// skipping Cloudflare's WAF) — so we reject it. Requests that pass the
// check are trusted enough to let Drupal treat Cloudflare as a proxy.
//
// Cloudflare dashboard setup (one-time):
// Create a new Request Header Transform Rule
// * all incoming requests
// * static
// * Header Name: X-Origin-Verify
// * Value: [the secret shared with you and also stored in Pantheon's Secrets Manager]
//
// Pantheon setup (one-time):
// * Go to Site Dashboard > Site Settings > Secrets tab. Click + Create new secret.
// * Type: Runtime
// * Scope: Web
// * Name: CF_VERIFY_SECRET
// * Value: [the secret shared with you and also stored in Cloudflare]
// -----------------------------------------------------------------------

// Only exists when running on Pantheon's infrastructure.
$cf_verify_secret = function_exists( 'pantheon_get_secret' )
	? pantheon_get_secret( 'CF_VERIFY_SECRET' )
	: null;

// Default: don't trust any reverse proxy unless verified below.
$settings['reverse_proxy'] = false;

// hash_equals() (instead of ===) avoids leaking timing info that could
// help an attacker guess the secret.
if ( $cf_verify_secret
	&& isset( $_SERVER['HTTP_X_ORIGIN_VERIFY'] )
	&& hash_equals( $cf_verify_secret, $_SERVER['HTTP_X_ORIGIN_VERIFY'] )
) {
	// Secret matched — this request really came through Cloudflare.
	$settings['reverse_proxy']           = true;
	$settings['reverse_proxy_addresses'] = array( $_SERVER['REMOTE_ADDR'] );

	// Swap in the real visitor IP (CF-Connecting-IP) so Drupal's logging
	// and access checks don't just see Cloudflare's own IP.
	if ( ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ) {
		$_SERVER['REMOTE_ADDR'] = $_SERVER['HTTP_CF_CONNECTING_IP'];
	}
} else {

	// LEVEL 1 - detect and log any request that bypassed Cloudflare
	// No Cloudflare header present — this request bypassed Cloudflare
	// (e.g. hit the platform domain directly). Log it for detection;
	// we still let the request through (fail-open).
	error_log(
		sprintf(
			'[CF-BYPASS] host=%s ip=%s uri=%s ua=%s',
			$_SERVER['HTTP_HOST'] ?? '-',
			$_SERVER['REMOTE_ADDR'] ?? '-',
			$_SERVER['REQUEST_URI'] ?? '-',
			$_SERVER['HTTP_USER_AGENT'] ?? '-'
		)
	);

	// LEVEL 2 - block any request that bypassed Cloudflare
	http_response_code( 403 );
	exit( 'Direct access not permitted.' );
}
