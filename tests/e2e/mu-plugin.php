<?php

/**
 * End-to-end tests only, mapped into wp-env's site by .wp-env.json: boots
 * the limiter as a site's config/application.php would, with a low limit.
 * mu-plugins load before plugins, so the package's autoloader is loaded here.
 */

use GeneroWP\RateLimiter\ClientIp\RemoteAddr;
use GeneroWP\RateLimiter\RateLimiter;
use GeneroWP\RateLimiter\Store\CacheStore;

require_once WP_PLUGIN_DIR.'/gds-rate-limiter/vendor/autoload.php';

RateLimiter::boot([
    'limit' => 5,
    'ban' => 30,
    'subnet_limit' => 0,
    'store' => new CacheStore,
    // Docker's requests come from its private network.
    'client_ip' => new RemoteAddr(allowPrivate: true),
    'bypass_token' => 'e2e-bypass',
]);

// A script that answers and exits before WordPress could check the request,
// like a mu-plugin's beacon on muplugins_loaded or WooCommerce's wc-api
// handler early on parse_request.
$exitOn = (string) ($_GET['e2e-exit-on'] ?? '');
if (in_array($exitOn, ['muplugins_loaded', 'parse_request'], true)) {
    add_action($exitOn, static function (): void {
        exit('exited');
    }, 0);
}
