import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
    isPrivateIp,
    isBlockedHostname,
    normalizeAuditUrl,
    collectUniqueTargets,
} from '../src/url.js';
import {
    assertSafeRemoteUrl,
    traceHttpRedirects,
    MAX_RESPONSE_BYTES,
} from '../src/http.js';
import { parseHtmlSeoMetadata, extractPageLinks } from '../src/parsers/html.js';
import { expandSitemapUrls } from '../src/sitemap.js';
import { auditUrl } from '../src/auditor.js';
import { runActor } from '../src/main.js';

function startMockServer(handler) {
    return new Promise((resolve) => {
        const server = http.createServer(handler);
        server.listen(0, '127.0.0.1', () => {
            const addr = server.address();
            resolve({
                server,
                baseUrl: `http://127.0.0.1:${addr.port}`,
                close: () => new Promise((res) => server.close(res)),
            });
        });
    });
}

test('SSRF guards block private IPv4, IPv6, IPv4-mapped IPv6, metadata, and internal hostnames', () => {
    // IPv4 private / loopback / link-local / metadata / CGNAT / reserved
    assert.equal(isPrivateIp('127.0.0.1'), true);
    assert.equal(isPrivateIp('127.255.255.254'), true);
    assert.equal(isPrivateIp('169.254.169.254'), true);
    assert.equal(isPrivateIp('10.0.0.1'), true);
    assert.equal(isPrivateIp('172.16.0.1'), true);
    assert.equal(isPrivateIp('172.31.255.254'), true);
    assert.equal(isPrivateIp('192.168.1.10'), true);
    assert.equal(isPrivateIp('100.64.0.1'), true);
    assert.equal(isPrivateIp('0.0.0.0'), true);
    assert.equal(isPrivateIp('224.0.0.1'), true);

    // IPv6 loopback / ULA / link-local / IPv4-mapped hex & dotted
    assert.equal(isPrivateIp('::1'), true);
    assert.equal(isPrivateIp('::'), true);
    assert.equal(isPrivateIp('::ffff:127.0.0.1'), true);
    assert.equal(isPrivateIp('::ffff:7f00:1'), true);
    assert.equal(isPrivateIp('0:0:0:0:0:ffff:7f00:1'), true);
    assert.equal(isPrivateIp('::ffff:169.254.169.254'), true);
    assert.equal(isPrivateIp('::ffff:a9fe:a9fe'), true);
    assert.equal(isPrivateIp('fc00::1'), true);
    assert.equal(isPrivateIp('fd12:3456:789a::1'), true);
    assert.equal(isPrivateIp('fe80::1'), true);
    assert.equal(isPrivateIp('ff02::1'), true);

    // Public IPs allowed
    assert.equal(isPrivateIp('1.1.1.1'), false);
    assert.equal(isPrivateIp('93.184.216.34'), false);
    assert.equal(isPrivateIp('2606:4700:4700::1111'), false);

    // Hostname blocking
    assert.equal(isBlockedHostname('localhost'), true);
    assert.equal(isBlockedHostname('localhost.localdomain'), true);
    assert.equal(isBlockedHostname('metadata.google.internal'), true);
    assert.equal(isBlockedHostname('service.internal'), true);
    assert.equal(isBlockedHostname('printer.local'), true);
    assert.equal(isBlockedHostname('redis'), true);
    assert.equal(isBlockedHostname('apify.com'), false);
});

test('URL normalization preserves http vs https, strips hashes, rejects invalid schemes/SSRF, and deduplicates', () => {
    const httpTarget = normalizeAuditUrl('http://github.com');
    const httpsTarget = normalizeAuditUrl('https://github.com#section');
    assert.equal(httpTarget.url, 'http://github.com/');
    assert.equal(httpsTarget.url, 'https://github.com/');
    assert.notEqual(httpTarget.dedupeKey, httpsTarget.dedupeKey);

    assert.equal(normalizeAuditUrl('http://127.0.0.1'), null);
    assert.equal(normalizeAuditUrl('http://[::ffff:127.0.0.1]/'), null);
    assert.equal(normalizeAuditUrl('http://2130706433/'), null);
    assert.equal(normalizeAuditUrl('http://169.254.169.254/latest/meta-data'), null);
    assert.equal(normalizeAuditUrl('http://localhost:8080'), null);
    assert.equal(normalizeAuditUrl('javascript:alert(1)'), null);
    assert.equal(normalizeAuditUrl('file:///etc/passwd'), null);
    assert.equal(normalizeAuditUrl('https://user:secret@apify.com/'), null);

    const collected = collectUniqueTargets({
        urls: [
            'http://github.com',
            'http://github.com/',
            'https://apify.com',
            'http://127.0.0.1',
            'javascript:alert(1)',
        ],
        startUrls: [
            { url: 'https://apify.com#top' },
            { url: 'https://apify.com/404-check' },
        ],
        maxUrls: 10,
    });

    assert.equal(collected.targets.length, 3);
    assert.deepEqual(collected.targets.map((t) => t.url), [
        'http://github.com/',
        'https://apify.com/',
        'https://apify.com/404-check',
    ]);
    assert.equal(collected.duplicatesSkipped, 2);
    assert.equal(collected.rejectedInputs.length, 2);
});

test('DNS rebinding check runs on every redirect hop and blocks private IP on hop 2', async () => {
    const lookupCalls = [];
    const mockLookup = async (hostname) => {
        lookupCalls.push(hostname);
        if (hostname === 'public.example') {
            return [{ address: '93.184.216.34', family: 4 }];
        }
        if (hostname === 'rebind.example') {
            return [{ address: '127.0.0.1', family: 4 }];
        }
        return [{ address: '93.184.216.34', family: 4 }];
    };

    await assert.doesNotReject(() => assertSafeRemoteUrl('https://public.example/', { lookupFn: mockLookup }));
    await assert.rejects(
        () => assertSafeRemoteUrl('https://rebind.example/', { lookupFn: mockLookup }),
        /Blocked non-public DNS resolution/,
    );

    const originalFetch = globalThis.fetch;
    const fetchedUrls = [];
    globalThis.fetch = async (targetUrl) => {
        fetchedUrls.push(targetUrl);
        return new Response(null, {
            status: 302,
            headers: { location: 'http://rebind.example/admin' },
        });
    };

    try {
        const res = await traceHttpRedirects('https://public.example/start', {
            allowPrivateHosts: false,
            lookupFn: mockLookup,
            maxRetries: 0,
        });

        assert.equal(res.ssrfBlocked, true);
        assert.equal(res.hopCount, 1);
        assert.equal(res.finalStatusCode, 0);
        assert.match(res.error, /Blocked non-public DNS resolution/);
        // Must have fetched hop 1 ONLY and never fetched hop 2 after DNS lookup blocked it
        assert.deepEqual(fetchedUrls, ['https://public.example/start']);
        assert.deepEqual(lookupCalls, ['public.example', 'rebind.example', 'public.example', 'rebind.example']);
    } finally {
        globalThis.fetch = originalFetch;
    }
});

test('Mock server: redirect chains, redirect loops, max redirects cap, 404/500, SEO tags, slow response & 1.5MB cap', async () => {
    const mock = await startMockServer((req, res) => {
        if (req.url === '/ok') {
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            res.end(`<!doctype html><html><head>
                <title>Healthy Page</title>
                <link rel="canonical" href="${mock.baseUrl}/ok">
                <meta name="robots" content="index, follow">
            </head><body><p>Hello</p></body></html>`);
            return;
        }
        if (req.url === '/chain-1') {
            res.writeHead(301, { Location: '/chain-2' });
            res.end();
            return;
        }
        if (req.url === '/chain-2') {
            res.writeHead(302, { Location: '/chain-3' });
            res.end();
            return;
        }
        if (req.url === '/chain-3') {
            res.writeHead(307, { Location: '/ok' });
            res.end();
            return;
        }
        if (req.url === '/loop-a') {
            res.writeHead(302, { Location: '/loop-b' });
            res.end();
            return;
        }
        if (req.url === '/loop-b') {
            res.writeHead(302, { Location: '/loop-a' });
            res.end();
            return;
        }
        if (req.url.startsWith('/infinite/')) {
            const n = Number(req.url.split('/').pop()) || 0;
            res.writeHead(301, { Location: `/infinite/${n + 1}` });
            res.end();
            return;
        }
        if (req.url === '/seo-issues') {
            res.writeHead(200, {
                'Content-Type': 'text/html',
                'X-Robots-Tag': 'noindex, nofollow',
            });
            res.end(`<html><head>
                <link rel="canonical" href="${mock.baseUrl}/other-canonical">
                <meta name="robots" content="noindex">
            </head><body>No title and noindex</body></html>`);
            return;
        }
        if (req.url === '/slow') {
            setTimeout(() => {
                res.writeHead(200, { 'Content-Type': 'text/html' });
                res.end('<html><head><title>Slow</title></head><body>Slow</body></html>');
            }, 120);
            return;
        }
        if (req.url === '/huge') {
            res.writeHead(200, { 'Content-Type': 'text/html' });
            const chunk = 'a'.repeat(512 * 1024);
            res.end(`<html><head><title>Huge</title></head><body>${chunk}${chunk}${chunk}${chunk}</body></html>`);
            return;
        }
        if (req.url === '/server-error') {
            res.writeHead(500, { 'Content-Type': 'text/plain' });
            res.end('Internal Error');
            return;
        }
        res.writeHead(404, { 'Content-Type': 'text/html' });
        res.end('<html><body>Not Found</body></html>');
    });

    try {
        const opts = { allowPrivateHosts: true, maxRetries: 0 };

        // 1. Healthy 200 page
        const okRes = await auditUrl(normalizeAuditUrl(`${mock.baseUrl}/ok`, { allowPrivateHosts: true }), opts);
        assert.equal(okRes.finalStatusCode, 200);
        assert.equal(okRes.hopCount, 0);
        assert.equal(okRes.title, 'Healthy Page');
        assert.equal(okRes.canonicalMatchesFinal, true);
        assert.equal(okRes.isIndexable, true);
        assert.equal(okRes.issueSeverity, 'ok');
        assert.deepEqual(okRes.issues, []);

        // 2. Multi-hop redirect chain
        const chainRes = await auditUrl(normalizeAuditUrl(`${mock.baseUrl}/chain-1`, { allowPrivateHosts: true }), opts);
        assert.equal(chainRes.initialStatusCode, 301);
        assert.equal(chainRes.finalStatusCode, 200);
        assert.equal(chainRes.hopCount, 3);
        assert.equal(chainRes.isRedirectChain, true);
        assert.equal(chainRes.hasPermanentRedirect, true);
        assert.equal(chainRes.hasTemporaryRedirect, true);
        assert.deepEqual(chainRes.redirectTypes, [301, 302, 307]);
        assert.equal(chainRes.hops.length, 3);
        for (const hop of chainRes.hops) {
            assert.equal(typeof hop.url, 'string');
            assert.equal(typeof hop.statusCode, 'number');
            assert.equal(typeof hop.location, 'string');
            assert.equal(typeof hop.durationMs, 'number');
        }
        assert.ok(chainRes.issues.includes('redirect_chain_too_long'));
        assert.ok(chainRes.issues.includes('temporary_redirect_302'));
        assert.ok(chainRes.issues.includes('temporary_redirect_307'));
        assert.equal(chainRes.issueSeverity, 'warning');

        // 3. Redirect loop
        const loopRes = await auditUrl(normalizeAuditUrl(`${mock.baseUrl}/loop-a`, { allowPrivateHosts: true }), opts);
        assert.equal(loopRes.redirectLoop, true);
        assert.equal(loopRes.isBroken, true);
        assert.equal(loopRes.issueSeverity, 'error');
        assert.ok(loopRes.issues.includes('redirect_loop'));

        // 4. Hard cap <= 10 redirects even if input asks for 99
        const infRes = await auditUrl(normalizeAuditUrl(`${mock.baseUrl}/infinite/0`, { allowPrivateHosts: true }), {
            ...opts,
            maxRedirects: 99,
        });
        assert.equal(infRes.hopCount, 10);
        assert.equal(infRes.exceededMaxRedirects, true);
        assert.equal(infRes.isBroken, true);
        assert.ok(infRes.issues.includes('max_redirects_exceeded'));

        // 5. 404 & 500
        const notFoundRes = await auditUrl(normalizeAuditUrl(`${mock.baseUrl}/missing`, { allowPrivateHosts: true }), opts);
        assert.equal(notFoundRes.finalStatusCode, 404);
        assert.equal(notFoundRes.isBroken, true);
        assert.equal(notFoundRes.issueSeverity, 'error');
        assert.ok(notFoundRes.issues.includes('http_404_not_found'));

        const err500Res = await auditUrl(normalizeAuditUrl(`${mock.baseUrl}/server-error`, { allowPrivateHosts: true }), opts);
        assert.equal(err500Res.finalStatusCode, 500);
        assert.equal(err500Res.isBroken, true);
        assert.ok(err500Res.issues.includes('http_5xx_server_error'));

        // 6. Canonical mismatch + noindex + missing title
        const seoRes = await auditUrl(normalizeAuditUrl(`${mock.baseUrl}/seo-issues`, { allowPrivateHosts: true }), opts);
        assert.equal(seoRes.canonicalMatchesFinal, false);
        assert.equal(seoRes.isIndexable, false);
        assert.ok(seoRes.issues.includes('canonical_mismatch'));
        assert.ok(seoRes.issues.includes('noindex_detected'));
        assert.ok(seoRes.issues.includes('missing_title'));

        // 7. Slow response
        const slowRes = await auditUrl(normalizeAuditUrl(`${mock.baseUrl}/slow`, { allowPrivateHosts: true }), {
            ...opts,
            slowResponseThresholdMs: 50,
        });
        assert.ok(slowRes.ttfbMs >= 50);
        assert.ok(slowRes.issues.includes('slow_response'));

        // 8. 1.5 MB cap
        const hugeRes = await auditUrl(normalizeAuditUrl(`${mock.baseUrl}/huge`, { allowPrivateHosts: true }), opts);
        assert.equal(hugeRes.bodyTruncated, true);
        assert.equal(hugeRes.responseBytes, MAX_RESPONSE_BYTES);
    } finally {
        await mock.close();
    }
});

test('Sitemap index expansion and on-page broken link audit (with HEAD->GET fallback and SSRF block)', async () => {
    const mock = await startMockServer((req, res) => {
        if (req.url === '/sitemap_index.xml') {
            res.writeHead(200, { 'Content-Type': 'application/xml' });
            res.end(`<?xml version="1.0" encoding="UTF-8"?>
                <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
                    <sitemap><loc>${mock.baseUrl}/sitemap-pages.xml</loc></sitemap>
                </sitemapindex>`);
            return;
        }
        if (req.url === '/sitemap-pages.xml') {
            res.writeHead(200, { 'Content-Type': 'application/xml' });
            res.end(`<?xml version="1.0" encoding="UTF-8"?>
                <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
                    <url><loc>${mock.baseUrl}/page-with-links</loc></url>
                    <url><loc>${mock.baseUrl}/good-head</loc></url>
                    <url><loc>${mock.baseUrl}/extra-ignored</loc></url>
                </urlset>`);
            return;
        }
        if (req.url === '/page-with-links') {
            res.writeHead(200, { 'Content-Type': 'text/html' });
            res.end(`<html><head><title>Hub Page</title></head><body>
                <a href="/good-head">Good HEAD</a>
                <a href="/get-only">GET only</a>
                <a href="/broken-target">Broken 404</a>
                <a href="mailto:hello@example.com">Email</a>
                <a href="#top">Top</a>
            </body></html>`);
            return;
        }
        if (req.url === '/good-head') {
            res.writeHead(200, { 'Content-Type': 'text/plain' });
            res.end('ok');
            return;
        }
        if (req.url === '/get-only') {
            if (req.method === 'HEAD') {
                res.writeHead(405);
                res.end();
                return;
            }
            res.writeHead(200, { 'Content-Type': 'text/plain' });
            res.end('ok via GET');
            return;
        }
        res.writeHead(404);
        res.end('not found');
    });

    try {
        const expanded = await expandSitemapUrls(`${mock.baseUrl}/sitemap_index.xml`, {
            maxUrls: 2,
            allowPrivateHosts: true,
        });
        assert.equal(expanded.sitemapsFetched, 2);
        assert.deepEqual(expanded.urls, [
            `${mock.baseUrl}/page-with-links`,
            `${mock.baseUrl}/good-head`,
        ]);

        const pageTarget = normalizeAuditUrl(`${mock.baseUrl}/page-with-links`, { allowPrivateHosts: true });
        const auditRes = await auditUrl(pageTarget, {
            allowPrivateHosts: true,
            maxRetries: 0,
            checkPageLinks: true,
            maxLinksPerPage: 10,
        });

        assert.equal(auditRes.pageLinksCheckedCount, 3);
        assert.equal(auditRes.brokenLinksCount, 1);
        assert.equal(auditRes.brokenLinks[0].url, `${mock.baseUrl}/broken-target`);
        assert.equal(auditRes.brokenLinks[0].statusCode, 404);
        assert.ok(auditRes.issues.includes('broken_page_links_found'));
        assert.equal(auditRes.issueSeverity, 'warning');

        // Verify HTML parser helpers directly
        const meta = parseHtmlSeoMetadata('<title>  Test   Title </title><link rel="canonical" href="/x">', 'https://example.com/x');
        assert.equal(meta.title, 'Test Title');
        assert.equal(meta.canonicalMatchesFinal, true);
        const links = extractPageLinks('<a href="mailto:a@b.com">m</a><a href="/a">A</a><a href="https://other.com/b">B</a>', 'https://example.com/', 10);
        assert.equal(links.length, 2);
        assert.equal(links[0].type, 'internal');
        assert.equal(links[1].type, 'external');
    } finally {
        await mock.close();
    }
});

test('End-to-end runActor integration with ACTOR_TEST_PAY_PER_EVENT=true, dataset & AUDIT_SUMMARY', async () => {
    const mock = await startMockServer((req, res) => {
        if (req.url === '/redirect-me') {
            res.writeHead(301, { Location: '/final-ok' });
            res.end();
            return;
        }
        if (req.url === '/final-ok') {
            res.writeHead(200, { 'Content-Type': 'text/html' });
            res.end(`<html><head><title>Final</title><link rel="canonical" href="${mock.baseUrl}/final-ok"></head><body>OK</body></html>`);
            return;
        }
        res.writeHead(404);
        res.end('Not Found');
    });

    const tmpStorage = fs.mkdtempSync(path.join(os.tmpdir(), 'apify-actor4-test-'));
    const kvsDefault = path.join(tmpStorage, 'key_value_stores', 'default');
    fs.mkdirSync(kvsDefault, { recursive: true });
    fs.writeFileSync(
        path.join(kvsDefault, 'INPUT.json'),
        JSON.stringify({
            urls: [
                `${mock.baseUrl}/redirect-me`,
                `${mock.baseUrl}/missing-404`,
                `${mock.baseUrl}/redirect-me`, // duplicate
                'javascript:alert(1)', // invalid scheme -> free
            ],
            concurrency: 2,
            maxUrls: 10,
        }),
    );

    const prevEnv = {
        CRAWLEE_STORAGE_DIR: process.env.CRAWLEE_STORAGE_DIR,
        CRAWLEE_PURGE_ON_START: process.env.CRAWLEE_PURGE_ON_START,
        ACTOR_TEST_PAY_PER_EVENT: process.env.ACTOR_TEST_PAY_PER_EVENT,
        ACTOR_USE_CHARGING_LOG_DATASET: process.env.ACTOR_USE_CHARGING_LOG_DATASET,
        ACTOR_MAX_TOTAL_CHARGE_USD: process.env.ACTOR_MAX_TOTAL_CHARGE_USD,
    };

    process.env.CRAWLEE_STORAGE_DIR = tmpStorage;
    process.env.CRAWLEE_PURGE_ON_START = '0';
    process.env.ACTOR_TEST_PAY_PER_EVENT = 'true';
    process.env.ACTOR_USE_CHARGING_LOG_DATASET = 'true';
    process.env.ACTOR_MAX_TOTAL_CHARGE_USD = '5';

    try {
        await runActor({ allowPrivateHosts: true, exitProcess: false });

        const datasetDir = path.join(tmpStorage, 'datasets', 'default');
        const files = fs.readdirSync(datasetDir).filter((f) => f.endsWith('.json'));
        assert.equal(files.length, 2);

        const items = files.map((f) => JSON.parse(fs.readFileSync(path.join(datasetDir, f), 'utf8')));
        const redirectItem = items.find((i) => i.url.endsWith('/redirect-me'));
        const brokenItem = items.find((i) => i.url.endsWith('/missing-404'));

        assert.equal(redirectItem.initialStatusCode, 301);
        assert.equal(redirectItem.finalStatusCode, 200);
        assert.equal(redirectItem.hopCount, 1);

        assert.equal(brokenItem.finalStatusCode, 404);
        assert.equal(brokenItem.isBroken, true);

        const chargingLogDir = path.join(tmpStorage, 'datasets', 'charging_log');
        const chargeFiles = fs.readdirSync(chargingLogDir).filter((f) => f.endsWith('.json'));
        assert.equal(chargeFiles.length, 2);
        const chargeItems = chargeFiles.map((f) => JSON.parse(fs.readFileSync(path.join(chargingLogDir, f), 'utf8')));
        assert.ok(chargeItems.every((c) => c.eventName === 'url-checked' && c.chargedCount === 1));

        const summaryPath = path.join(kvsDefault, 'AUDIT_SUMMARY.json');
        assert.equal(fs.existsSync(summaryPath), true);
        const summary = JSON.parse(fs.readFileSync(summaryPath, 'utf8'));
        assert.equal(summary.totalTargets, 2);
        assert.equal(summary.auditedCount, 2);
        assert.equal(summary.chargedCount, 2);
        assert.equal(summary.brokenCount, 1);
        assert.equal(summary.duplicatesSkipped, 1);
        assert.equal(summary.rejectedInputsCount, 1);
    } finally {
        await mock.close();
        for (const [k, v] of Object.entries(prevEnv)) {
            if (v === undefined) delete process.env[k];
            else process.env[k] = v;
        }
        fs.rmSync(tmpStorage, { recursive: true, force: true });
    }
});
