<?php

namespace GeneroWP\RateLimiter;

/**
 * The site's limiter: booted from config/application.php with its options,
 * it checks a request before WordPress loads. A request with a login cookie
 * or API credentials (an application password, a WooCommerce key) waits
 * until WordPress can tell whether it's a logged-in user (who is never
 * limited), and so does every request when the store needs WordPress; the
 * mu-plugin runs those on plugins_loaded, or for credentials on a REST
 * request once WordPress serves it. One its script answered before any of
 * that is counted at shutdown. A banned IP's login cookie only waits when it
 * looks like a live session.
 */
final class RateLimiter
{
    /**
     * Sent by sage-cachetags' warmer (see Plugin): a request carrying the warm
     * token isn't counted, and while the site is busy it gets a 429, which
     * makes the warmer stop its run.
     */
    public const WARM_HEADER = 'X-Cache-Warm';

    /**
     * Sent on WordPress's own requests to the site (see Plugin): loopbacks,
     * cron spawning. A request carrying the self token is never limited, so
     * the server's outbound address needn't be in `allow`.
     */
    public const SELF_HEADER = 'X-Rate-Limit-Self';

    /**
     * WordPress action fired once plugins_loaded runs for surge start/end and
     * store errors: `do_action('gds/rate_limiter/event', $event, $message, $context)`.
     * Listeners (e.g. gds-monitoring) can forward these without gds-rate-limiter
     * depending on them.
     */
    public const EVENT_HOOK = 'gds/rate_limiter/event';

    private const PENDING_EVENTS_KEY = 'gds_rate_limiter_pending_events';

    private static ?self $instance = null;

    public readonly Limiter $limiter;

    private bool $deferred = false;

    private bool $awaitsApiAuth = false;

    /** False while settle() counts a request already answered. */
    private bool $answer = true;

    /** @var list<array{event: string, message: string, context: array<string, mixed>}> */
    private array $events = [];

    private bool $wpReady = false;

    private \Closure $clock;

    /**
     * Options that can't be read (a typo, a wrong type) are logged and leave
     * requests unlimited, not the site down.
     *
     * @param  array<string,mixed>  $options
     */
    public static function boot(array $options = []): ?self
    {
        try {
            self::$instance = new self(Options::from($options));
        } catch (\Throwable $e) {
            self::$instance = null;
            error_log('[Rate Limit] Not booted: '.$e->getMessage());

            return null;
        }
        // WP-CLI and cron from the shell aren't visitors; the instance is
        // still there for `wp rate-limit`.
        if (PHP_SAPI !== 'cli') {
            $instance = self::$instance;
            $instance->early($_SERVER, $_COOKIE);
            if ($instance->deferred) {
                register_shutdown_function(static function () use ($instance): void {
                    // A store that needs WordPress can't count before it's loaded.
                    if ($instance->options->store->needsWordPress() && ! function_exists('get_transient')) {
                        return;
                    }
                    $instance->settle($_SERVER, function_exists('is_user_logged_in') && is_user_logged_in());
                });
            }
        }

        return self::$instance;
    }

    public static function instance(): ?self
    {
        return self::$instance;
    }

    public function __construct(
        public readonly Options $options,
        private Responder $responder = new Responder,
        ?\Closure $clock = null,
    ) {
        $this->clock = $clock ?? fn (): int => time();
        $this->limiter = new Limiter($options, $this->clock);
    }

    /**
     * Before WordPress: check now, or leave it for late().
     *
     * @param  array<string,mixed>  $server
     * @param  array<string,mixed>  $cookies
     */
    public function early(array $server, array $cookies): void
    {
        if ($this->skipped($cookies)) {
            return;
        }
        // A SHORTINIT script never loads plugins, so nothing would tell its
        // user later: a cookie or credentials are no reason to wait there.
        $user = ! (defined('SHORTINIT') && SHORTINIT);
        $this->awaitsApiAuth = $user && $this->options->trustApiCredentials && self::hasCredentials($server);
        $needsWordPress = $this->options->store->needsWordPress();
        $cookie = $user && self::hasLoginCookie($cookies);
        if ($this->awaitsApiAuth || $needsWordPress || $cookie) {
            // Waiting boots WordPress, and a made-up login cookie costs a
            // client nothing: its ban is served now. A cookie shaped like a
            // live session still waits, so a logged-in user on a banned
            // address isn't refused.
            if ($cookie && ! $this->awaitsApiAuth && ! $needsWordPress
                && ! self::hasSessionCookie($cookies, ($this->clock)()) && $this->servedBan($server)) {
                return;
            }
            $this->deferred = true;

            return;
        }
        $this->check($server);
    }

    /**
     * Left by early() for API credentials, which WordPress checks only once
     * it's serving the REST API.
     */
    public function awaitsApiAuth(): bool
    {
        return $this->deferred && $this->awaitsApiAuth;
    }

    /**
     * Once WordPress has loaded plugins: the requests early() left, unless a
     * user is logged in.
     *
     * @param  array<string,mixed>  $server
     */
    public function late(array $server, bool $loggedIn): void
    {
        if (! $this->deferred) {
            return;
        }
        $this->deferred = false;
        if (! $loggedIn) {
            $this->check($server);
        }
    }

    /**
     * At shutdown (boot() registers it): a request early() left that nothing
     * checked, because its script answered before WordPress could tell who
     * sent it. Counted, so it adds up to a ban, but not answered: the answer
     * is out.
     *
     * @param  array<string,mixed>  $server
     */
    public function settle(array $server, bool $loggedIn): void
    {
        $this->answer = false;
        try {
            $this->late($server, $loggedIn);
        } finally {
            $this->answer = true;
        }
    }

    /**
     * @param  array<string,mixed>  $server
     */
    public function check(array $server): void
    {
        if (self::sent($server, self::SELF_HEADER, $this->selfToken())) {
            return;
        }
        if (self::sent($server, self::WARM_HEADER, $this->warmToken())) {
            if ($this->busy()) {
                $this->reject(new Decision(false, $this->options->window, 'busy'), null);
            }

            return;
        }

        $ip = $this->options->clientIp->resolve($server);
        if ($ip === null || Ip::matches($ip, $this->options->allow)) {
            return;
        }

        try {
            $decision = $this->limiter->hit($ip, self::isPrefetch($server));
        } catch (\Throwable $e) {
            // A store that breaks lets the request through.
            $msg = 'Store error: '.$e->getMessage();
            $this->log($msg, failure: true);
            $this->recordEvent('store_error', $msg, ['error' => $e->getMessage()]);

            return;
        }
        if (($ended = $decision->surgeEnded) !== null) {
            // Before a start in the same request: the last surge ended first.
            $msg = sprintf(
                'Surge ended: peak %d requests in %ds, refused %d requests from %d IPs over %ds',
                $ended->peak,
                $this->options->window,
                $ended->refused,
                $ended->ips,
                $this->options->surgeFor,
            );
            $this->log($msg);
            $this->recordEvent('surge_ended', $msg, [
                'peak' => $ended->peak,
                'window' => $this->options->window,
                'refused' => $ended->refused,
                'ips' => $ended->ips,
                'surge_for' => $this->options->surgeFor,
            ]);
        }
        if ($decision->surgeStarted > 0) {
            $msg = sprintf(
                'Surge: %d requests in %ds over the site limit of %d; each IP gets %d a window for %ds',
                $decision->surgeStarted,
                $this->options->window,
                $this->options->siteLimit,
                $this->options->surgeLimit,
                $this->options->surgeFor,
            );
            $this->log($msg);
            $this->recordEvent('surge_started', $msg, [
                'requests' => $decision->surgeStarted,
                'window' => $this->options->window,
                'site_limit' => $this->options->siteLimit,
                'surge_limit' => $this->options->surgeLimit,
                'surge_for' => $this->options->surgeFor,
            ]);
        }
        if ($decision->allowed) {
            return;
        }
        $this->persistPendingEvents();
        if ($decision->reason === 'surge' || $decision->reason === 'prefetch') {
            // Not logged per request: a surge is many of them, and its start
            // is logged once; a refused prefetch costs the visitor nothing.
            $this->reject($decision, null);

            return;
        }

        if ($decision->reason === 'banned') {
            $this->refuseBanned($ip, $decision);

            return;
        }
        if ($decision->reason === 'subnet') {
            $this->log(sprintf('Subnet limit: %s (%d/%ds), %ds ban', $decision->key, $decision->count, $this->options->window, $decision->retryAfter));
        }
        $this->log(sprintf(
            'IP: %s | Retry-After: %ds | URI: %s | Method: %s | User-Agent: %s',
            $ip,
            $decision->retryAfter,
            self::printable((string) ($server['REQUEST_URI'] ?? 'unknown'), 200),
            preg_replace('/[^A-Z]/', '', strtoupper((string) ($server['REQUEST_METHOD'] ?? 'unknown'))),
            self::printable((string) ($server['HTTP_USER_AGENT'] ?? 'unknown'), 100),
        ));

        $this->reject($decision, $decision->escalate ? function () use ($ip): void {
            $this->block($ip);
        } : null);
    }

    /**
     * Refuses the request now when its IP or subnet is banned; false when
     * it isn't, or when the request is one check() never counts.
     *
     * @param  array<string,mixed>  $server
     */
    private function servedBan(array $server): bool
    {
        if (self::sent($server, self::SELF_HEADER, $this->selfToken()) || self::sent($server, self::WARM_HEADER, $this->warmToken())) {
            return false;
        }
        $ip = $this->options->clientIp->resolve($server);
        if ($ip === null || Ip::matches($ip, $this->options->allow)) {
            return false;
        }
        try {
            $decision = $this->limiter->banned($ip);
        } catch (\Throwable) {
            return false; // check() logs the store error once WordPress has loaded
        }
        if ($decision === null) {
            return false;
        }
        $this->refuseBanned($ip, $decision);

        return true;
    }

    /**
     * A ban is logged when it starts; after that only its 10th, 100th, 1000th
     * … refusal, which says how hard a client keeps at it without a line per
     * request (thousands a day from one scanner).
     */
    private function refuseBanned(string $ip, Decision $decision): void
    {
        if (self::milestone($decision->count)) {
            $this->log(sprintf(
                'Still banned: %s%s | refused %d times this ban | Retry-After: %ds',
                $ip,
                $decision->key !== $ip ? " ({$decision->key})" : '',
                $decision->count,
                $decision->retryAfter,
            ));
        }
        $this->reject($decision, null);
    }

    /**
     * @param  callable():void|null  $after
     */
    private function reject(Decision $decision, ?callable $after): void
    {
        if ($this->answer) {
            $this->responder->reject($decision, $after);
        } elseif ($after !== null) {
            $after();
        }
    }

    /**
     * The token the cache warmer sends in WARM_HEADER: `bypass_token` when
     * set, else one derived from AUTH_KEY, so WP-CLI and the web server agree
     * on it without configuration. '' when there's neither.
     */
    public function warmToken(): string
    {
        if ($this->options->bypassToken !== '') {
            return $this->options->bypassToken;
        }

        return self::derived('gds-rate-limiter/cache-warm', self::authKey());
    }

    /**
     * The token in SELF_HEADER, derived from `bypass_token` when set, else
     * from AUTH_KEY. '' when there's neither. `wp rate-limit token` prints it
     * for scripts that request the site from the server.
     */
    public function selfToken(): string
    {
        return self::derived('gds-rate-limiter/self', $this->options->bypassToken !== '' ? $this->options->bypassToken : self::authKey());
    }

    private static function authKey(): string
    {
        return defined('AUTH_KEY') && is_string(AUTH_KEY) ? AUTH_KEY : '';
    }

    private static function derived(string $purpose, string $key): string
    {
        return $key === '' ? '' : hash_hmac('sha256', $purpose, $key);
    }

    /**
     * Too busy for the warmer: surging, or past half the site limit. Without a
     * site limit the warmer is never held back.
     */
    public function busy(): bool
    {
        $o = $this->options;

        return $o->siteLimit > 0
            && ($this->limiter->surgeLeft() > 0 || $this->limiter->count('site') * 2 > $o->siteLimit);
    }

    /**
     * @param  array<string,mixed>  $server
     */
    private static function sent(array $server, string $header, string $token): bool
    {
        $sent = (string) ($server['HTTP_'.strtoupper(str_replace('-', '_', $header))] ?? '');

        return $token !== '' && $sent !== '' && hash_equals($token, $sent);
    }

    /**
     * Adds $ip to every edge blocklist; true when one took it. Only ever a
     * single validated address: an edge block lasts until removed by hand,
     * so a subnet must never reach here.
     */
    public function block(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }
        $any = false;
        foreach ($this->options->edge as $edge) {
            $ok = $edge->block($ip);
            $this->log($ok ? "Escalated {$ip} to the {$edge->name()} blocklist" : "Couldn't add {$ip} to the {$edge->name()} blocklist", failure: ! $ok);
            $any = $any || $ok;
        }

        return $any;
    }

    /**
     * Dispatches any events buffered before WordPress loaded (including ones
     * stashed in APCu when an early 429 exited before plugins_loaded) and marks
     * WordPress ready so later events fire immediately.
     */
    public function flushEvents(): void
    {
        $this->wpReady = true;
        $queued = $this->drainPersistedEvents();
        if ($this->events !== []) {
            $queued = [...$queued, ...$this->events];
            $this->events = [];
        }
        if (! function_exists('do_action')) {
            return;
        }
        foreach ($queued as $item) {
            do_action(self::EVENT_HOOK, $item['event'], $item['message'], $item['context']);
        }
    }

    /**
     * Events waiting for WordPress to load (useful in tests).
     *
     * @return list<array{event: string, message: string, context: array<string, mixed>}>
     */
    public function pendingEvents(): array
    {
        return $this->events;
    }

    /**
     * @param  array<string, mixed>  $context
     */
    private function recordEvent(string $event, string $message, array $context = []): void
    {
        if ($this->wpReady && function_exists('do_action')) {
            do_action(self::EVENT_HOOK, $event, $message, $context);

            return;
        }
        $this->events[] = [
            'event' => $event,
            'message' => $message,
            'context' => $context,
        ];
    }

    /**
     * When a request exits early with 429 before WordPress loads, carry any
     * surge/store event across to the next allowed request via APCu.
     */
    private function persistPendingEvents(): void
    {
        if ($this->wpReady || $this->events === [] || PHP_SAPI === 'cli' || ! function_exists('apcu_enabled') || ! apcu_enabled()) {
            return;
        }
        $existing = apcu_fetch(self::PENDING_EVENTS_KEY);
        $merged = is_array($existing) ? array_merge($existing, $this->events) : $this->events;
        if (count($merged) > 20) {
            $merged = array_slice($merged, -20);
        }
        apcu_store(self::PENDING_EVENTS_KEY, $merged, 3600);
        $this->events = [];
    }

    /**
     * @return list<array{event: string, message: string, context: array<string, mixed>}>
     */
    private function drainPersistedEvents(): array
    {
        if (! function_exists('apcu_enabled') || ! apcu_enabled()) {
            return [];
        }
        $existing = apcu_fetch(self::PENDING_EVENTS_KEY, $ok);
        if (! $ok || ! is_array($existing)) {
            return [];
        }
        apcu_delete(self::PENDING_EVENTS_KEY);

        /** @var list<array{event: string, message: string, context: array<string, mixed>}> */
        return array_values($existing);
    }

    /**
     * A `failure` is something to look at (a broken store, a refused edge
     * call) and stays on error_log even with `log_file`; the routine lines
     * go to the file, so they stay out of the host's error stream.
     */
    public function log(string $message, bool $failure = false): void
    {
        $line = "[Rate Limit] {$message}";
        if ($this->options->log !== null) {
            ($this->options->log)($line);

            return;
        }
        if (! $failure && $this->options->logFile !== null
            && @error_log(date('Y-m-d H:i:s ').$line."\n", 3, $this->options->logFile)) {
            return;
        }
        error_log($line);
    }

    /**
     * @param  array<string,mixed>  $cookies
     */
    public static function hasLoginCookie(array $cookies): bool
    {
        foreach (array_keys($cookies) as $name) {
            if (str_starts_with((string) $name, 'wordpress_logged_in_') || str_starts_with((string) $name, 'wordpress_sec_')) {
                return true;
            }
        }

        return false;
    }

    /**
     * A login cookie whose value has the shape of a WordPress session that
     * hasn't expired: `user|expiry|token|hmac`. Only WordPress can tell
     * whether it's real; this tells one worth waiting for from a made-up one.
     *
     * @param  array<string,mixed>  $cookies
     */
    public static function hasSessionCookie(array $cookies, int $now): bool
    {
        foreach ($cookies as $name => $value) {
            if (! is_string($value) || ! (str_starts_with((string) $name, 'wordpress_logged_in_') || str_starts_with((string) $name, 'wordpress_sec_'))) {
                continue;
            }
            $parts = explode('|', $value);
            if (count($parts) === 4 && ctype_digit($parts[1]) && (int) $parts[1] > $now && preg_match('/^[0-9a-f]{64}$/', $parts[3]) === 1) {
                return true;
            }
        }

        return false;
    }

    /**
     * Basic auth (application passwords, WooCommerce keys) or WooCommerce's
     * consumer_key in the query string. Whether they're valid is WordPress's
     * to decide: until it does, they're just a reason to wait.
     *
     * @param  array<string,mixed>  $server
     */
    public static function hasCredentials(array $server): bool
    {
        foreach (['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION', 'PHP_AUTH_USER'] as $key) {
            if ((string) ($server[$key] ?? '') !== '') {
                return true;
            }
        }
        parse_str((string) ($server['QUERY_STRING'] ?? ''), $query);

        return (string) ($query['consumer_key'] ?? '') !== '';
    }

    /**
     * A prefetch or prerender the browser started by itself: speculation
     * rules (WordPress core adds them) and `<link rel="prefetch">` send
     * `Sec-Purpose: prefetch`, a prerender `prefetch;prerender`.
     *
     * @param  array<string,mixed>  $server
     */
    public static function isPrefetch(array $server): bool
    {
        return str_starts_with(strtolower(trim((string) ($server['HTTP_SEC_PURPOSE'] ?? ''))), 'prefetch');
    }

    /**
     * @param  array<string,mixed>  $cookies
     */
    private function skipped(array $cookies): bool
    {
        if ($this->options->disable) {
            return true;
        }
        $token = $this->options->bypassToken;

        return $token !== '' && hash_equals($token, (string) ($cookies['rate_limit_bypass'] ?? ''));
    }

    /** 10, 100, 1000 …: the refusals of a ban that are logged. */
    private static function milestone(int $n): bool
    {
        for ($m = 10; $m <= $n; $m *= 10) {
            if ($m === $n) {
                return true;
            }
        }

        return false;
    }

    private static function printable(string $value, int $max): string
    {
        return substr((string) preg_replace('/[^\x20-\x7e]/', '', $value), 0, $max);
    }
}
