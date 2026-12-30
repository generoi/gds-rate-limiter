<?php

/**
 * Runs the tests in a site, against the versions of WordPress and the plugins
 * that it has installed. From the site's root, with its own PHPUnit config:
 *
 *   dir=web/app/mu-plugins/gds-rate-limiter/tests
 *   vendor/bin/phpunit --bootstrap $dir/bootstrap-site.php $dir/Integration
 */
$site = dirname(__DIR__, 5);
$vendor = $site.'/vendor';

(require $vendor.'/autoload.php')->addPsr4('GeneroWP\\RateLimiter\\Tests\\', __DIR__);
require_once $vendor.'/wp-phpunit/wp-phpunit/includes/functions.php';

// Only this plugin and what it needs: not the site's mu-plugins, nor its theme.
define('WPMU_PLUGIN_DIR', __DIR__.'/no-mu-plugins');
tests_add_filter('pre_option_template', fn () => 'none');
tests_add_filter('pre_option_stylesheet', fn () => 'none');

require __DIR__.'/bootstrap.php';
