import dns from 'node:dns/promises';
import net from 'node:net';
import { isBlockedHostname, isPrivateIp } from './url.js';

export const MAX_RESPONSE_BYTES = 1572864; // 1.5 MB hard cap
export const HARD_MAX_REDIRECTS = 10;

const RETRYABLE_STATUS = new Set([408, 425, 429, 502, 503, 504]);

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

function isTextLikeContentType(contentType) {
    if (!contentType) return true;
    const mime = contentType.split(';')[0].trim().toLowerCase();
    if (!mime) return true;
    return (
        mime.startsWith('text/')
        || mime === 'application/xhtml+xml'
        || mime === 'application/xml'
        || mime === 'application/json'
        || mime.endsWith('+xml')
        || mime.endsWith('+json')
    );
}

/**
 * Resolves a hostname via dns.lookup and verifies every A/AAAA record is a public IP.
 */
export async function resolveVerifiedPublicIps(hostname, options = {}) {
    const {
        allowPrivateHosts = false,
        lookupFn = dns.lookup,
    } = options;

    const cleanHost = (hostname || '').replace(/^\[|\]$/g, '').trim().toLowerCase();
    if (!cleanHost) {
        throw new Error('Blocked empty hostname');
    }

    if (allowPrivateHosts) {
        if (net.isIP(cleanHost) !== 0) return [cleanHost];
        const records = await lookupFn(cleanHost, { all: true });
        return records.map((r) => r.address);
    }

    if (isBlockedHostname(cleanHost)) {
        throw new Error(`Blocked internal/private host: ${cleanHost}`);
    }

    if (net.isIP(cleanHost) !== 0) {
        if (isPrivateIp(cleanHost)) {
            throw new Error(`Blocked private IP: ${cleanHost}`);
        }
        return [cleanHost];
    }

    const records = await lookupFn(cleanHost, { all: true });
    if (!Array.isArray(records) || records.length === 0) {
        throw new Error(`DNS resolution returned no records for ${cleanHost}`);
    }
    if (records.some((r) => isPrivateIp(r.address))) {
        throw new Error(`Blocked non-public DNS resolution for ${cleanHost}`);
    }
    return records.map((r) => r.address);
}

/**
 * Validates protocol, absence of embedded credentials, hostname, and DNS resolution before opening a request.
 */
export async function assertSafeRemoteUrl(targetUrl, options = {}) {
    const parsed = new URL(targetUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new Error(`Unsupported protocol: ${parsed.protocol}`);
    }
    if (parsed.username || parsed.password) {
        throw new Error('Blocked URL containing embedded credentials');
    }
    return resolveVerifiedPublicIps(parsed.hostname, options);
}

/**
 * Reads a fetch Response body strictly capped at maxBytes (default 1.5 MB).
 */
export async function readCappedBuffer(response, maxBytes = MAX_RESPONSE_BYTES) {
    if (!response.body) {
        return { buffer: Buffer.alloc(0), bytes: 0, truncated: false };
    }

    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    let truncated = false;

    while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;

        if (total + value.byteLength > maxBytes) {
            const remaining = maxBytes - total;
            if (remaining > 0) {
                chunks.push(value.subarray(0, remaining));
                total += remaining;
            }
            truncated = true;
            try {
                await reader.cancel();
            } catch {
                // ignore stream cancellation errors
            }
            break;
        }
        chunks.push(value);
        total += value.byteLength;
    }

    return {
        buffer: Buffer.concat(chunks),
        bytes: total,
        truncated,
    };
}

/**
 * Manually traces every HTTP redirect hop (`redirect: 'manual'`), enforcing SSRF checks on every hop,
 * detecting redirect loops, capping redirects at <= 10, capping body reads at 1.5 MB, and timing TTFB + total duration.
 */
export async function traceHttpRedirects(url, options = {}) {
    const {
        method = 'GET',
        timeoutMs = 10000,
        maxRetries = 1,
        maxRedirects = HARD_MAX_REDIRECTS,
        maxBytes = MAX_RESPONSE_BYTES,
        headers = {},
        allowPrivateHosts = false,
        lookupFn = dns.lookup,
        readBody = true,
        textOnlyBody = true,
    } = options;

    const clampedMaxRedirects = Math.min(Math.max(0, Number(maxRedirects) || 0), HARD_MAX_REDIRECTS);
    const clampedTimeoutMs = Math.min(Math.max(500, Number(timeoutMs) || 10000), 30000);
    const clampedMaxBytes = Math.min(Math.max(1024, Number(maxBytes) || MAX_RESPONSE_BYTES), MAX_RESPONSE_BYTES);

    let lastResult = null;

    for (let attempt = 0; attempt <= maxRetries; attempt++) {
        const totalStartedAt = Date.now();
        const hops = [];
        const visited = new Set([url]);
        let currentUrl = url;
        let initialStatusCode = 0;
        let finalStatusCode = 0;
        let ttfbMs = 0;
        let redirectLoop = false;
        let exceededMaxRedirects = false;
        let missingRedirectLocation = false;
        let ssrfBlocked = false;
        let response = null;
        let errorMessage = null;
        let retryable = false;

        try {
            for (let hopIndex = 0; hopIndex <= clampedMaxRedirects; hopIndex++) {
                finalStatusCode = 0;
                await assertSafeRemoteUrl(currentUrl, { allowPrivateHosts, lookupFn });

                const hopStartedAt = Date.now();
                const controller = new AbortController();
                const timer = setTimeout(() => controller.abort(), clampedTimeoutMs);

                try {
                    response = await fetch(currentUrl, {
                        method,
                        redirect: 'manual',
                        signal: controller.signal,
                        headers: {
                            Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                            'Accept-Encoding': 'gzip, deflate, br',
                            ...headers,
                        },
                    });
                } finally {
                    clearTimeout(timer);
                }

                const hopDurationMs = Date.now() - hopStartedAt;
                if (hopIndex === 0) {
                    initialStatusCode = response.status;
                }
                finalStatusCode = response.status;
                ttfbMs = hopDurationMs;

                if (response.status >= 300 && response.status < 400) {
                    const rawLocation = response.headers.get('location');
                    try {
                        await response.body?.cancel();
                    } catch {
                        // ignore body cancellation error on redirect
                    }

                    if (!rawLocation) {
                        missingRedirectLocation = true;
                        errorMessage = `HTTP ${response.status} redirect missing Location header`;
                        break;
                    }

                    let nextUrl;
                    try {
                        const resolved = new URL(rawLocation, currentUrl);
                        resolved.hash = '';
                        nextUrl = resolved.toString();
                    } catch {
                        missingRedirectLocation = true;
                        errorMessage = `Invalid redirect Location header: ${rawLocation}`;
                        break;
                    }

                    if (hopIndex >= clampedMaxRedirects) {
                        exceededMaxRedirects = true;
                        errorMessage = `Exceeded max redirects (${clampedMaxRedirects})`;
                        break;
                    }

                    hops.push({
                        url: currentUrl,
                        statusCode: response.status,
                        location: nextUrl,
                        durationMs: hopDurationMs,
                    });

                    if (visited.has(nextUrl)) {
                        redirectLoop = true;
                        currentUrl = nextUrl;
                        errorMessage = `Redirect loop detected pointing back to ${nextUrl}`;
                        break;
                    }

                    visited.add(nextUrl);
                    currentUrl = nextUrl;
                    response = null;
                    continue;
                }

                break;
            }

            if (RETRYABLE_STATUS.has(finalStatusCode) && attempt < maxRetries) {
                try {
                    await response?.body?.cancel();
                } catch {
                    // ignore
                }
                retryable = true;
            }

            if (retryable) {
                const jitter = Math.floor(Math.random() * 120);
                await sleep(250 * (attempt + 1) + jitter);
                continue;
            }

            const normalizedHeaders = {};
            if (response?.headers) {
                response.headers.forEach((value, key) => {
                    normalizedHeaders[key.toLowerCase()] = value;
                });
            }

            const contentType = normalizedHeaders['content-type'] || '';
            let bodyBuffer = Buffer.alloc(0);
            let bytes = 0;
            let truncated = false;

            const shouldRead = readBody
                && response
                && !redirectLoop
                && !exceededMaxRedirects
                && !missingRedirectLocation
                && (!textOnlyBody || isTextLikeContentType(contentType));

            if (shouldRead) {
                const bodyRes = await readCappedBuffer(response, clampedMaxBytes);
                bodyBuffer = bodyRes.buffer;
                bytes = bodyRes.bytes;
                truncated = bodyRes.truncated;
            } else if (response?.body) {
                try {
                    await response.body.cancel();
                } catch {
                    // ignore
                }
            }

            return {
                ok: finalStatusCode >= 200 && finalStatusCode < 300 && !redirectLoop && !exceededMaxRedirects && !ssrfBlocked,
                url,
                finalUrl: currentUrl,
                initialStatusCode,
                finalStatusCode,
                hops,
                hopCount: hops.length,
                redirectLoop,
                exceededMaxRedirects,
                missingRedirectLocation,
                ssrfBlocked,
                headers: normalizedHeaders,
                contentType,
                body: bodyBuffer.toString('utf8'),
                bodyBuffer,
                bytes,
                truncated,
                ttfbMs,
                totalDurationMs: Date.now() - totalStartedAt,
                error: errorMessage,
            };
        } catch (err) {
            const msg = err?.name === 'AbortError'
                ? `Timeout after ${clampedTimeoutMs}ms`
                : (err?.message || 'Request failed');

            const isSecurityBlock = msg.startsWith('Blocked ')
                || msg.startsWith('Unsupported protocol')
                || msg.startsWith('DNS resolution returned no records');

            if (isSecurityBlock) {
                ssrfBlocked = true;
            }

            lastResult = {
                ok: false,
                url,
                finalUrl: currentUrl,
                initialStatusCode,
                finalStatusCode: 0,
                hops,
                hopCount: hops.length,
                redirectLoop,
                exceededMaxRedirects,
                missingRedirectLocation,
                ssrfBlocked,
                headers: {},
                contentType: '',
                body: '',
                bodyBuffer: Buffer.alloc(0),
                bytes: 0,
                truncated: false,
                ttfbMs,
                totalDurationMs: Date.now() - totalStartedAt,
                error: msg,
            };

            if (isSecurityBlock || attempt >= maxRetries) {
                return lastResult;
            }

            const jitter = Math.floor(Math.random() * 120);
            await sleep(250 * (attempt + 1) + jitter);
        }
    }

    return lastResult;
}
