import { execFileSync } from 'node:child_process';
import { expect, test, type APIRequestContext } from '@playwright/test';

/**
 * Real requests to wp-env's site, booted with a limit of 5 a minute and the
 * cache store (tests/e2e/mu-plugin.php): what a visitor, a logged-in user and
 * an e2e run with the bypass cookie get.
 */
test.describe.configure({ mode: 'serial' });

function wp(...args: string[]): string {
    return execFileSync('pnpm', ['exec', 'wp-env', 'run', 'cli', 'wp', ...args], { encoding: 'utf8' });
}

test.beforeEach(() => {
    wp('rate-limit', 'flush');
});

async function statuses(request: APIRequestContext, n: number, headers: Record<string, string> = {}): Promise<number[]> {
    const out: number[] = [];
    for (let i = 0; i < n; i++) {
        out.push((await request.get('/?p=1', { headers, maxRedirects: 0 })).status());
    }
    return out;
}

test('the request over the limit gets a 429 that is never cached', async ({ request }) => {
    expect(await statuses(request, 5)).toEqual([200, 200, 200, 200, 200]);

    const refused = await request.get('/?p=1');
    expect(refused.status()).toBe(429);
    expect(refused.headers()['retry-after']).toBe('30');
    expect(refused.headers()['cache-control']).toContain('no-store');
    expect(await refused.text()).toBe('Rate limit exceeded. Please retry after 30 seconds.');

    // Banned: the next one too, until `wp rate-limit flush`.
    expect((await request.get('/?p=1')).status()).toBe(429);
    wp('rate-limit', 'flush');
    expect((await request.get('/?p=1')).status()).toBe(200);
});

test('the bypass cookie is never limited', async ({ request }) => {
    expect(await statuses(request, 10, { Cookie: 'rate_limit_bypass=e2e-bypass' })).not.toContain(429);
});

test('a logged-in user is never limited', async ({ request }) => {
    const login = await request.post('/wp-login.php', {
        form: { log: 'admin', pwd: 'password', 'wp-submit': 'Log In', testcookie: '1' },
        headers: { Cookie: 'wordpress_test_cookie=WP%20Cookie%20check' },
        maxRedirects: 0,
    });
    expect(login.status()).toBe(302);

    expect(await statuses(request, 10)).not.toContain(429);
});

test('a login cookie that is not a logged-in user is counted', async ({ request }) => {
    const statusesSeen = await statuses(request, 6, { Cookie: 'wordpress_logged_in_x=forged' });

    expect(statusesSeen).toEqual([200, 200, 200, 200, 200, 429]);
});

const madeUpCredentials = { Authorization: 'Basic eDp5' };

async function loginAttempts(request: APIRequestContext, n: number, url: string, headers: Record<string, string>): Promise<number[]> {
    const out: number[] = [];
    for (let i = 0; i < n; i++) {
        const response = await request.post(url, { form: { log: 'admin', pwd: 'wrong' }, headers, maxRedirects: 0 });
        out.push(response.status());
    }
    return out;
}

// wp-login.php never runs the REST server, so a rest_route and an
// Authorization header don't make it wait for one.
test('wp-login.php with a rest_route and an Authorization header is counted', async ({ request }) => {
    expect(await loginAttempts(request, 6, '/wp-login.php?rest_route=/x', madeUpCredentials)).toEqual([200, 200, 200, 200, 200, 429]);
});

test('wp-login.php with a made-up login cookie is counted', async ({ request }) => {
    expect(await loginAttempts(request, 6, '/wp-login.php', { Cookie: 'wordpress_logged_in_x=forged' })).toEqual([200, 200, 200, 200, 200, 429]);
});

test('admin-ajax.php with a rest_route and an Authorization header is counted', async ({ request }) => {
    const out: number[] = [];
    for (let i = 0; i < 6; i++) {
        out.push((await request.get('/wp-admin/admin-ajax.php?rest_route=/x&action=e2e', { headers: madeUpCredentials })).status());
    }
    expect(out).toEqual([400, 400, 400, 400, 400, 429]);
});

test('a REST request with a valid application password is never limited', async ({ request }) => {
    const password = wp('user', 'application-password', 'create', 'admin', `e2e-${Date.now()}`, '--porcelain').trim();
    const headers = { Authorization: `Basic ${Buffer.from(`admin:${password}`).toString('base64')}` };

    const out: number[] = [];
    for (let i = 0; i < 10; i++) {
        out.push((await request.get('/?rest_route=/wp/v2/users/me', { headers })).status());
    }
    expect(out).toEqual(Array(10).fill(200));
});

// Answered before WordPress could check them (e2e-exit-on in mu-plugin.php):
// still counted, at shutdown, so they add up to a ban.
test('a REST-looking request answered before the REST server is counted', async ({ request }) => {
    for (let i = 0; i < 6; i++) {
        expect((await request.get('/?rest_route=/x&e2e-exit-on=parse_request', { headers: madeUpCredentials })).status()).toBe(200);
    }
    expect((await request.get('/?p=1')).status()).toBe(429);
});

test('a made-up login cookie on a request answered before plugins load is counted', async ({ request }) => {
    for (let i = 0; i < 6; i++) {
        expect((await request.get('/?e2e-exit-on=muplugins_loaded', { headers: { Cookie: 'wordpress_logged_in_x=forged' } })).status()).toBe(200);
    }
    expect((await request.get('/?p=1')).status()).toBe(429);
});
