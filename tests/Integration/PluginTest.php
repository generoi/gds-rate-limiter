<?php

namespace GeneroWP\RateLimiter\Tests\Integration;

use GeneroWP\RateLimiter\Options;
use GeneroWP\RateLimiter\Plugin;
use GeneroWP\RateLimiter\RateLimiter;
use GeneroWP\RateLimiter\Store\CacheStore;
use GeneroWP\RateLimiter\Tests\Support\RecordingResponder;
use WP_UnitTestCase;

/**
 * The mu-plugin's half: the check boot() left, once WordPress can tell
 * whether a login cookie belongs to a logged-in user.
 */
class PluginTest extends WP_UnitTestCase
{
    private const SERVER = ['REMOTE_ADDR' => '203.0.113.9'];

    public function test_the_check_runs_first_on_plugins_loaded(): void
    {
        $this->assertSame(PHP_INT_MIN, $this->priority());
    }

    public function test_a_logged_in_user_is_never_limited_and_a_forged_cookie_is(): void
    {
        $responder = new RecordingResponder;
        $limiter = new RateLimiter(Options::from(['limit' => 2, 'store' => new CacheStore, 'log' => fn () => null]), $responder);
        $cookie = ['wordpress_logged_in_x' => 'forged'];

        wp_set_current_user(self::factory()->user->create());
        for ($i = 0; $i < 5; $i++) {
            $limiter->early(self::SERVER, $cookie);
            $limiter->late(self::SERVER, is_user_logged_in());
        }
        $this->assertSame([], $responder->rejected);

        wp_set_current_user(0);
        for ($i = 0; $i < 3; $i++) {
            $limiter->early(self::SERVER, $cookie);
            $limiter->late(self::SERVER, is_user_logged_in());
        }
        $this->assertCount(1, $responder->rejected);
        $this->assertSame(1, (int) get_transient(CacheStore::GROUP.':203.0.113.9:bans'));
    }

    /** sage-cachetags' warmer sends the warm token through this filter. */
    public function test_the_cache_warmer_gets_the_warm_header(): void
    {
        $instance = new \ReflectionProperty(RateLimiter::class, 'instance');
        $saved = $instance->getValue();
        try {
            RateLimiter::boot(['bypass_token' => 'secret', 'store' => new CacheStore]);

            $headers = apply_filters('cachetags/warm/request-headers', ['User-Agent' => 'warmer']);

            $this->assertSame(['User-Agent' => 'warmer', RateLimiter::WARM_HEADER => 'secret'], $headers);
        } finally {
            $instance->setValue(null, $saved);
        }
    }

    public function test_without_a_limiter_the_warm_headers_are_untouched(): void
    {
        $instance = new \ReflectionProperty(RateLimiter::class, 'instance');
        $saved = $instance->getValue();
        $instance->setValue(null, null);
        try {
            $this->assertSame(['User-Agent' => 'warmer'], apply_filters('cachetags/warm/request-headers', ['User-Agent' => 'warmer']));
        } finally {
            $instance->setValue(null, $saved);
        }
    }

    /** WordPress's requests to its own host carry the self token; others don't. */
    public function test_requests_to_the_site_itself_get_the_self_header(): void
    {
        $instance = new \ReflectionProperty(RateLimiter::class, 'instance');
        $saved = $instance->getValue();
        try {
            $limiter = RateLimiter::boot(['bypass_token' => 'secret', 'store' => new CacheStore]);

            $own = apply_filters('http_request_args', ['headers' => ['Accept' => 'text/html']], site_url('wp-cron.php'));
            $other = apply_filters('http_request_args', ['headers' => []], 'https://api.example.com/');

            $this->assertSame(['Accept' => 'text/html', RateLimiter::SELF_HEADER => $limiter?->selfToken()], $own['headers']);
            $this->assertSame([], $other['headers']);
        } finally {
            $instance->setValue(null, $saved);
        }
    }

    /** On a network, one site's requests to another carry it too. */
    public function test_requests_to_another_site_on_the_network_get_the_self_header(): void
    {
        if (! is_multisite()) {
            $this->markTestSkipped('Needs a multisite test install.');
        }
        $instance = new \ReflectionProperty(RateLimiter::class, 'instance');
        $saved = $instance->getValue();
        try {
            $limiter = RateLimiter::boot(['bypass_token' => 'secret', 'store' => new CacheStore]);
            self::factory()->blog->create(['domain' => 'other.example.org', 'path' => '/']);

            $sibling = apply_filters('http_request_args', ['headers' => []], 'https://other.example.org/wp-json/');
            $stranger = apply_filters('http_request_args', ['headers' => []], 'https://elsewhere.example.org/');

            $this->assertSame([RateLimiter::SELF_HEADER => $limiter?->selfToken()], $sibling['headers']);
            $this->assertSame([], $stranger['headers']);
        } finally {
            $instance->setValue(null, $saved);
        }
    }

    /**
     * wp-login.php, admin-ajax.php and the other scripts that load WordPress
     * without wp() never reach the REST server, so a rest_route and an
     * Authorization header there don't put the check off.
     */
    public function test_api_credentials_on_wp_login_are_checked_on_plugins_loaded(): void
    {
        $this->assertDeferredRequestsAreCounted(['HTTP_AUTHORIZATION' => 'Basic eDp5'], []);
    }

    /** Nor does a made-up login cookie along with them. */
    public function test_a_forged_login_cookie_with_api_credentials_on_wp_login_is_counted(): void
    {
        $this->assertDeferredRequestsAreCounted(['HTTP_AUTHORIZATION' => 'Basic eDp5'], ['wordpress_logged_in_x' => 'forged']);
    }

    /**
     * On the front controller a REST request waits for the REST server: a
     * credential it accepts isn't counted, one it doesn't is, once.
     */
    public function test_api_credentials_on_the_front_controller_wait_for_the_rest_server(): void
    {
        $responder = $this->boot();
        $GLOBALS['wp_did_header'] = true;
        $this->request(['HTTP_AUTHORIZATION' => 'Basic eDp5'], ['rest_route' => '/wp/v2/users/me']);

        wp_set_current_user(self::factory()->user->create());
        for ($i = 0; $i < 5; $i++) {
            RateLimiter::instance()?->early($_SERVER, []);
            $this->checkDeferred();
            apply_filters('rest_authentication_errors', null);
        }
        $this->assertSame([], $responder->rejected);

        wp_set_current_user(0);
        for ($i = 0; $i < 3; $i++) {
            RateLimiter::instance()?->early($_SERVER, []);
            $this->checkDeferred();
            apply_filters('rest_authentication_errors', null);
        }
        $this->assertCount(1, $responder->rejected);
        $this->assertSame(1, RateLimiter::instance()?->limiter->bans('203.0.113.9'));
    }

    /** A REST-looking URL that WordPress doesn't route to the REST server is checked as it parses the request. */
    public function test_a_rest_looking_request_wordpress_doesnt_serve_as_rest_is_checked_on_parse_request(): void
    {
        $responder = $this->boot();
        $GLOBALS['wp_did_header'] = true;
        $this->request(['HTTP_AUTHORIZATION' => 'Basic eDp5'], ['rest_route' => '']);

        $wp = new \WP;
        for ($i = 0; $i < 3; $i++) {
            RateLimiter::instance()?->early($_SERVER, []);
            $this->checkDeferred();
            do_action_ref_array('parse_request', [&$wp]);
        }
        $this->assertCount(1, $responder->rejected);
    }

    /**
     * Requests on wp-login.php (no wp()) with a rest_route: limit 2, so the
     * third is refused on plugins_loaded.
     *
     * @param  array<string,string>  $server
     * @param  array<string,string>  $cookies
     */
    private function assertDeferredRequestsAreCounted(array $server, array $cookies): void
    {
        $responder = $this->boot();
        unset($GLOBALS['wp_did_header']);
        $this->request($server + ['REQUEST_URI' => '/wp/wp-login.php?rest_route=/x', 'SCRIPT_FILENAME' => ABSPATH.'wp-login.php'], ['rest_route' => '/x']);

        for ($i = 0; $i < 3; $i++) {
            RateLimiter::instance()?->early($_SERVER, $cookies);
            $this->checkDeferred();
        }
        $this->assertCount(1, $responder->rejected);
    }

    private ?RateLimiter $savedInstance = null;

    /** @var array<string,mixed> */
    private array $savedServer = [];

    /** @var array<string,mixed> */
    private array $savedGet = [];

    private mixed $savedDidHeader = null;

    public function set_up(): void
    {
        parent::set_up();
        $this->savedInstance = RateLimiter::instance();
        $this->savedServer = $_SERVER;
        $this->savedGet = $_GET;
        $this->savedDidHeader = $GLOBALS['wp_did_header'] ?? null;
    }

    public function tear_down(): void
    {
        (new \ReflectionProperty(RateLimiter::class, 'instance'))->setValue(null, $this->savedInstance);
        $_SERVER = $this->savedServer;
        $_GET = $this->savedGet;
        if ($this->savedDidHeader === null) {
            unset($GLOBALS['wp_did_header']);
        } else {
            $GLOBALS['wp_did_header'] = $this->savedDidHeader;
        }
        parent::tear_down();
    }

    /** A limiter of 2 a window, with the cache store, as RateLimiter::instance(). */
    private function boot(): RecordingResponder
    {
        $responder = new RecordingResponder;
        $limiter = new RateLimiter(Options::from(['limit' => 2, 'store' => new CacheStore, 'log' => fn () => null]), $responder);
        (new \ReflectionProperty(RateLimiter::class, 'instance'))->setValue(null, $limiter);

        return $responder;
    }

    /**
     * @param  array<string,string>  $server
     * @param  array<string,string>  $query
     */
    private function request(array $server, array $query): void
    {
        $_SERVER = $server + self::SERVER + $_SERVER;
        $_GET = $query;
        $_SERVER['QUERY_STRING'] = http_build_query($query);
    }

    /** What the mu-plugin runs first on plugins_loaded. */
    private function checkDeferred(): void
    {
        (new \ReflectionMethod(Plugin::class, 'checkDeferred'))->invoke(null);
    }

    public function test_flush_events_fires_wordpress_action(): void
    {
        $responder = new RecordingResponder;
        $limiter = new RateLimiter(Options::from([
            'limit' => 10,
            'site_limit' => 2,
            'surge_limit' => 1,
            'store' => new CacheStore,
            'log' => fn () => null,
        ]), $responder);

        $received = [];
        $listener = function (string $event, string $message, array $context) use (&$received): void {
            $received[] = compact('event', 'message', 'context');
        };
        add_action(RateLimiter::EVENT_HOOK, $listener, 10, 3);
        try {
            $limiter->check(['REMOTE_ADDR' => '203.0.113.10']);
            $limiter->check(['REMOTE_ADDR' => '203.0.113.11']);
            $limiter->check(['REMOTE_ADDR' => '203.0.113.12']);
            $this->assertSame([], $received, 'buffered until flushEvents runs on plugins_loaded');

            $limiter->flushEvents();
            $this->assertCount(1, $received);
            $this->assertSame('surge_started', $received[0]['event']);
            $this->assertSame([], $limiter->pendingEvents());
        } finally {
            remove_action(RateLimiter::EVENT_HOOK, $listener, 10);
        }
    }

    private function priority(): ?int
    {
        global $wp_filter;
        foreach ($wp_filter['plugins_loaded']->callbacks ?? [] as $priority => $callbacks) {
            foreach ($callbacks as $callback) {
                if ($callback['function'] instanceof \Closure && str_contains((string) (new \ReflectionFunction($callback['function']))->getFileName(), 'gds-rate-limiter/src/Plugin.php')) {
                    return (int) $priority;
                }
            }
        }

        return null;
    }
}
