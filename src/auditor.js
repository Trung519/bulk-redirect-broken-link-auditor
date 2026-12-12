import { traceHttpRedirects, HARD_MAX_REDIRECTS, MAX_RESPONSE_BYTES } from './http.js';
import { parseHtmlSeoMetadata, extractPageLinks } from './parsers/html.js';
import { stripWww } from './url.js';

function getMimeType(contentType) {
    if (!contentType) return '';
    return contentType.split(';')[0].trim().toLowerCase();
}

function isHtmlMimeOrMarkup(mime, body) {
    if (mime === 'text/html' || mime === 'application/xhtml+xml') return true;
    if (!mime && body && /<!doctype\s+html|<html[\s>]|<head[\s>]|<title[\s>]/i.test(body.slice(0, 2048))) {
        return true;
    }
    return false;
}

async function runPool(items, concurrency, workerFn) {
    let idx = 0;
    const count = Math.min(Math.max(1, concurrency), items.length);
    await Promise.all(
        Array.from({ length: count }, async () => {
            while (idx < items.length) {
                const current = idx;
                idx += 1;
                await workerFn(items[current]);
            }
        }),
    );
}

/**
 * Probes an extracted on-page link safely via HEAD (falling back to GET on 400/403/405/501).
 */
async function probePageLink(link, options) {
    const {
        timeoutMs = 8000,
        userAgent,
        allowPrivateHosts = false,
        lookupFn,
    } = options;

    const commonOpts = {
        timeoutMs: Math.min(timeoutMs, 8000),
        maxRetries: 0,
        maxRedirects: 5,
        readBody: false,
        allowPrivateHosts,
        lookupFn,
        headers: { 'User-Agent': userAgent },
    };

    let res = await traceHttpRedirects(link.url, { ...commonOpts, method: 'HEAD' });
    if ([400, 403, 405, 501].includes(res.finalStatusCode)) {
        res = await traceHttpRedirects(link.url, { ...commonOpts, method: 'GET' });
    }

    const broken = res.ssrfBlocked
        || res.redirectLoop
        || res.exceededMaxRedirects
        || res.finalStatusCode === 0
        || res.finalStatusCode >= 400;

    return {
        url: link.url,
        linkText: link.linkText,
        type: link.type,
        statusCode: res.finalStatusCode,
        finalUrl: res.finalUrl,
        broken,
        error: res.ssrfBlocked
            ? 'Blocked internal/private link target (SSRF protection)'
            : (res.error || (res.finalStatusCode >= 400 ? `HTTP ${res.finalStatusCode}` : null)),
    };
}

/**
 * Audits a single URL target: traces manual redirect hops (up to 10), enforces SSRF protection per hop,
 * checks HTTP->HTTPS upgrades, extracts HTML SEO canonical/robots tags, and optionally checks on-page links.
 */
export async function auditUrl(target, options = {}) {
    const {
        timeoutMs = 10000,
        maxRetries = 1,
        maxRedirects = HARD_MAX_REDIRECTS,
        slowResponseThresholdMs = 2000,
        checkPageLinks = false,
        maxLinksPerPage = 25,
        userAgent = 'Mozilla/5.0 (compatible; BulkRedirectLinkAuditor/1.0; +https://apify.com)',
        allowPrivateHosts = false,
        lookupFn,
    } = options;

    const trace = await traceHttpRedirects(target.url, {
        method: 'GET',
        timeoutMs,
        maxRetries,
        maxRedirects,
        maxBytes: MAX_RESPONSE_BYTES,
        readBody: true,
        textOnlyBody: true,
        allowPrivateHosts,
        lookupFn,
        headers: { 'User-Agent': userAgent },
    });

    const hops = trace.hops;
    const hopCount = hops.length;
    const isRedirectChain = hopCount >= 2;
    const redirectTypes = [...new Set(hops.map((h) => h.statusCode))];
    const hasPermanentRedirect = redirectTypes.some((code) => code === 301 || code === 308);
    const hasTemporaryRedirect = redirectTypes.some((code) => code === 302 || code === 303 || code === 307);

    let initialParsed;
    let finalParsed;
    try {
        initialParsed = new URL(target.url);
    } catch {
        initialParsed = null;
    }
    try {
        finalParsed = new URL(trace.finalUrl || target.url);
    } catch {
        finalParsed = initialParsed;
    }

    const sameBrandHost = initialParsed && finalParsed
        ? stripWww(initialParsed.hostname) === stripWww(finalParsed.hostname)
        : false;

    const httpToHttpsUpgrade = Boolean(
        initialParsed
        && finalParsed
        && initialParsed.protocol === 'http:'
        && finalParsed.protocol === 'https:'
        && sameBrandHost,
    );

    const httpsToHttpDowngrade = Boolean(
        initialParsed
        && finalParsed
        && initialParsed.protocol === 'https:'
        && finalParsed.protocol === 'http:',
    );

    const crossDomainRedirect = Boolean(
        hopCount > 0 && initialParsed && finalParsed && !sameBrandHost,
    );

    const finalStatusCode = trace.finalStatusCode;
    const contentType = getMimeType(trace.contentType);
    const isHtml = isHtmlMimeOrMarkup(contentType, trace.body);

    const xRobotsTag = trace.headers['x-robots-tag'] || null;
    const hasNoindexHeader = xRobotsTag ? /\bnoindex\b/i.test(xRobotsTag) : false;

    let seo = {
        title: null,
        canonicalUrl: null,
        canonicalCount: 0,
        canonicalMatchesFinal: null,
        metaRobots: null,
        metaRefreshUrl: null,
        hasNoindexMeta: false,
    };

    if (finalStatusCode >= 200 && finalStatusCode < 300 && isHtml && trace.body) {
        seo = parseHtmlSeoMetadata(trace.body, trace.finalUrl);
    }

    const isBroken = trace.ssrfBlocked
        || trace.redirectLoop
        || trace.exceededMaxRedirects
        || trace.missingRedirectLocation
        || finalStatusCode === 0
        || finalStatusCode >= 400;

    const isIndexable = !isBroken
        && finalStatusCode === 200
        && !seo.hasNoindexMeta
        && !hasNoindexHeader;

    let pageLinksCheckedCount = 0;
    let brokenLinks = [];

    if (checkPageLinks && finalStatusCode === 200 && isHtml && trace.body) {
        const extractedLinks = extractPageLinks(trace.body, trace.finalUrl, maxLinksPerPage);
        pageLinksCheckedCount = extractedLinks.length;
        if (extractedLinks.length > 0) {
            const probed = [];
            await runPool(extractedLinks, 5, async (link) => {
                const outcome = await probePageLink(link, {
                    timeoutMs,
                    userAgent,
                    allowPrivateHosts,
                    lookupFn,
                });
                if (outcome.broken) {
                    probed.push({
                        url: outcome.url,
                        linkText: outcome.linkText,
                        type: outcome.type,
                        statusCode: outcome.statusCode,
                        finalUrl: outcome.finalUrl,
                        error: outcome.error,
                    });
                }
            });
            brokenLinks = probed;
        }
    }

    const errorIssues = [];
    const warningIssues = [];

    if (trace.ssrfBlocked) errorIssues.push('ssrf_blocked_redirect');
    if (trace.redirectLoop) errorIssues.push('redirect_loop');
    if (trace.exceededMaxRedirects) errorIssues.push('max_redirects_exceeded');
    if (trace.missingRedirectLocation) errorIssues.push('missing_redirect_location');

    if (finalStatusCode === 0 && !trace.ssrfBlocked) {
        if (trace.error && trace.error.startsWith('Timeout after')) {
            errorIssues.push('network_timeout');
        } else {
            errorIssues.push('network_error');
        }
    } else if (finalStatusCode === 404) {
        errorIssues.push('http_404_not_found');
    } else if (finalStatusCode === 410) {
        errorIssues.push('http_410_gone');
    } else if (finalStatusCode >= 400 && finalStatusCode < 500) {
        errorIssues.push('http_4xx_error');
    } else if (finalStatusCode >= 500) {
        errorIssues.push('http_5xx_server_error');
    }

    if (isRedirectChain) warningIssues.push('redirect_chain_too_long');
    if (redirectTypes.includes(302)) warningIssues.push('temporary_redirect_302');
    if (redirectTypes.includes(307)) warningIssues.push('temporary_redirect_307');
    if (redirectTypes.includes(303)) warningIssues.push('temporary_redirect_303');
    if (httpsToHttpDowngrade) warningIssues.push('https_to_http_downgrade');
    if (seo.canonicalMatchesFinal === false) warningIssues.push('canonical_mismatch');
    if (seo.canonicalCount > 1) warningIssues.push('multiple_canonicals');
    if (!isBroken && (seo.hasNoindexMeta || hasNoindexHeader)) warningIssues.push('noindex_detected');
    if (seo.metaRefreshUrl) warningIssues.push('meta_refresh_redirect');
    if (isHtml && finalStatusCode === 200 && !seo.title) warningIssues.push('missing_title');
    if (!isBroken && trace.ttfbMs > slowResponseThresholdMs) warningIssues.push('slow_response');
    if (brokenLinks.length > 0) warningIssues.push('broken_page_links_found');

    const issues = [...errorIssues, ...warningIssues];
    const issueSeverity = errorIssues.length > 0
        ? 'error'
        : (warningIssues.length > 0 ? 'warning' : 'ok');

    const status = trace.ssrfBlocked
        ? 'ssrf_blocked'
        : (isBroken ? 'broken' : 'ok');

    return {
        url: target.url,
        inputUrl: target.inputRaw,
        finalUrl: trace.finalUrl,
        status,
        initialStatusCode: trace.initialStatusCode,
        finalStatusCode,
        hopCount,
        isRedirectChain,
        redirectTypes,
        hasPermanentRedirect,
        hasTemporaryRedirect,
        httpToHttpsUpgrade,
        httpsToHttpDowngrade,
        crossDomainRedirect,
        redirectLoop: trace.redirectLoop,
        exceededMaxRedirects: trace.exceededMaxRedirects,
        ssrfBlocked: trace.ssrfBlocked,
        isBroken,
        hops,
        contentType,
        title: seo.title,
        canonicalUrl: seo.canonicalUrl,
        canonicalMatchesFinal: seo.canonicalMatchesFinal,
        metaRobots: seo.metaRobots,
        xRobotsTag,
        isIndexable,
        metaRefreshUrl: seo.metaRefreshUrl,
        ttfbMs: trace.ttfbMs,
        totalDurationMs: trace.totalDurationMs,
        responseBytes: trace.bytes,
        bodyTruncated: trace.truncated,
        issueSeverity,
        issues,
        error: trace.error,
        pageLinksCheckedCount,
        brokenLinksCount: brokenLinks.length,
        brokenLinks,
        auditedAt: new Date().toISOString(),
    };
}
