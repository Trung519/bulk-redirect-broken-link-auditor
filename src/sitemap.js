import zlib from 'node:zlib';
import * as cheerio from 'cheerio';
import { traceHttpRedirects, MAX_RESPONSE_BYTES } from './http.js';
import { normalizeAuditUrl } from './url.js';

const MAX_SITEMAP_DEPTH = 2;
const MAX_CHILD_SITEMAPS = 25;
const MAX_GUNZIP_BYTES = 5 * 1024 * 1024; // Guard against gzip bombs on 256MB container

function decodeSitemapBuffer(buffer, contentType = '', url = '') {
    if (!buffer || buffer.length === 0) return '';
    const isGzipMagic = buffer.length >= 2 && buffer[0] === 0x1f && buffer[1] === 0x8b;
    const looksGzipped = isGzipMagic
        || contentType.toLowerCase().includes('gzip')
        || url.toLowerCase().endsWith('.gz');

    if (looksGzipped && isGzipMagic) {
        const decompressed = zlib.gunzipSync(buffer, { maxOutputLength: MAX_GUNZIP_BYTES });
        return decompressed.toString('utf8');
    }
    return buffer.toString('utf8');
}

/**
 * Fetches and parses an XML sitemap or sitemapindex recursively (with SSRF checks & memory caps),
 * returning up to `maxUrls` normalized URL strings.
 */
export async function expandSitemapUrls(sitemapUrl, options = {}) {
    const {
        maxUrls = 500,
        timeoutMs = 10000,
        userAgent = 'Mozilla/5.0 (compatible; BulkRedirectLinkAuditor/1.0; +https://apify.com)',
        allowPrivateHosts = false,
        lookupFn,
    } = options;

    const normalizedEntry = normalizeAuditUrl(sitemapUrl, { allowPrivateHosts });
    if (!normalizedEntry) {
        return {
            urls: [],
            sitemapsFetched: 0,
            error: `Invalid or blocked sitemapUrl: ${sitemapUrl}`,
        };
    }

    const collected = [];
    const seenUrls = new Set();
    const visitedSitemaps = new Set();
    let sitemapsFetched = 0;
    let firstError = null;

    async function walkSitemap(currentSitemapUrl, depth) {
        if (collected.length >= maxUrls) return;
        if (depth > MAX_SITEMAP_DEPTH) return;
        if (visitedSitemaps.has(currentSitemapUrl)) return;
        if (sitemapsFetched >= MAX_CHILD_SITEMAPS) return;

        visitedSitemaps.add(currentSitemapUrl);
        sitemapsFetched += 1;

        const res = await traceHttpRedirects(currentSitemapUrl, {
            method: 'GET',
            maxRedirects: 5,
            timeoutMs,
            maxRetries: 1,
            maxBytes: MAX_RESPONSE_BYTES,
            textOnlyBody: false,
            allowPrivateHosts,
            lookupFn,
            headers: {
                'User-Agent': userAgent,
                Accept: 'application/xml,text/xml,application/xhtml+xml;q=0.9,*/*;q=0.8',
            },
        });

        if (!res.ok || !res.bodyBuffer || res.bodyBuffer.length === 0) {
            if (!firstError) {
                firstError = res.error || `Sitemap HTTP ${res.finalStatusCode || 0}`;
            }
            return;
        }

        let xmlText = '';
        try {
            xmlText = decodeSitemapBuffer(res.bodyBuffer, res.contentType, res.finalUrl);
        } catch (err) {
            if (!firstError) firstError = `Failed to decode sitemap XML: ${err.message}`;
            return;
        }

        const $ = cheerio.load(xmlText, { xml: true });

        // Check for <sitemapindex> child sitemaps
        const childSitemaps = [];
        $('sitemapindex > sitemap > loc, sitemap > loc').each((_, el) => {
            const loc = $(el).text().trim();
            if (loc) childSitemaps.push(loc);
        });

        if (childSitemaps.length > 0) {
            for (const childLoc of childSitemaps) {
                if (collected.length >= maxUrls || sitemapsFetched >= MAX_CHILD_SITEMAPS) break;
                const safeChild = normalizeAuditUrl(childLoc, { allowPrivateHosts });
                if (safeChild) {
                    await walkSitemap(safeChild.url, depth + 1);
                }
            }
            return;
        }

        // Standard <urlset> entries
        $('urlset > url > loc, url > loc').each((_, el) => {
            if (collected.length >= maxUrls) return false;
            const loc = $(el).text().trim();
            if (!loc) return;
            const safeUrl = normalizeAuditUrl(loc, { allowPrivateHosts });
            if (safeUrl && !seenUrls.has(safeUrl.dedupeKey)) {
                seenUrls.add(safeUrl.dedupeKey);
                collected.push(safeUrl.url);
            }
        });
    }

    await walkSitemap(normalizedEntry.url, 0);

    return {
        urls: collected,
        sitemapsFetched,
        error: collected.length === 0 ? firstError : null,
    };
}
