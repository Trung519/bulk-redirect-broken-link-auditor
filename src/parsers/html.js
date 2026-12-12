import * as cheerio from 'cheerio';
import { areUrlsEquivalentForCanonical } from '../url.js';

function cleanText(text) {
    if (!text) return null;
    const collapsed = text.replace(/\s+/g, ' ').trim();
    return collapsed.length > 0 ? collapsed : null;
}

/**
 * Parses HTML document metadata (title, canonical URL, meta robots, meta refresh) safely with Cheerio.
 */
export function parseHtmlSeoMetadata(html, finalUrl) {
    if (!html || typeof html !== 'string') {
        return {
            title: null,
            canonicalUrl: null,
            canonicalCount: 0,
            canonicalMatchesFinal: null,
            metaRobots: null,
            metaRefreshUrl: null,
            hasNoindexMeta: false,
        };
    }

    const $ = cheerio.load(html);
    const title = cleanText($('title').first().text());

    const canonicalLinks = [];
    $('link[rel]').each((_, el) => {
        const rel = ($(el).attr('rel') || '').toLowerCase().split(/\s+/);
        if (rel.includes('canonical')) {
            const href = ($(el).attr('href') || '').trim();
            if (href) canonicalLinks.push(href);
        }
    });

    let canonicalUrl = null;
    if (canonicalLinks.length > 0) {
        try {
            const resolved = new URL(canonicalLinks[0], finalUrl);
            resolved.hash = '';
            canonicalUrl = resolved.toString();
        } catch {
            canonicalUrl = canonicalLinks[0];
        }
    }

    const robotsValues = [];
    $('meta[name]').each((_, el) => {
        const name = ($(el).attr('name') || '').trim().toLowerCase();
        if (name === 'robots' || name === 'googlebot') {
            const content = cleanText($(el).attr('content'));
            if (content) robotsValues.push(content);
        }
    });
    const metaRobots = robotsValues.length > 0 ? robotsValues.join(', ') : null;
    const hasNoindexMeta = metaRobots ? /\bnoindex\b/i.test(metaRobots) : false;

    let metaRefreshUrl = null;
    $('meta[http-equiv]').each((_, el) => {
        const eq = ($(el).attr('http-equiv') || '').trim().toLowerCase();
        if (eq === 'refresh') {
            const content = ($(el).attr('content') || '').trim();
            const match = /url\s*=\s*['"]?([^'";\s]+)['"]?/i.exec(content);
            if (match?.[1]) {
                try {
                    const resolved = new URL(match[1], finalUrl);
                    resolved.hash = '';
                    metaRefreshUrl = resolved.toString();
                } catch {
                    metaRefreshUrl = match[1];
                }
            }
        }
    });

    const canonicalMatchesFinal = canonicalUrl
        ? areUrlsEquivalentForCanonical(canonicalUrl, finalUrl)
        : null;

    return {
        title,
        canonicalUrl,
        canonicalCount: canonicalLinks.length,
        canonicalMatchesFinal,
        metaRobots,
        metaRefreshUrl,
        hasNoindexMeta,
    };
}

/**
 * Extracts unique HTTP/HTTPS <a href> links from HTML up to maxLinksPerPage, skipping mailto/tel/javascript/anchors.
 */
export function extractPageLinks(html, baseUrl, maxLinksPerPage = 25) {
    if (!html || typeof html !== 'string' || maxLinksPerPage <= 0) return [];

    const $ = cheerio.load(html);
    const baseParsed = new URL(baseUrl);
    const baseHost = baseParsed.hostname.toLowerCase();
    const seen = new Set();
    const links = [];

    $('a[href]').each((_, el) => {
        if (links.length >= maxLinksPerPage) return false;

        const rawHref = ($(el).attr('href') || '').trim();
        if (!rawHref || rawHref.startsWith('#')) return;
        if (/^(mailto:|tel:|javascript:|data:|sms:|blob:)/i.test(rawHref)) return;

        let resolved;
        try {
            resolved = new URL(rawHref, baseUrl);
        } catch {
            return;
        }

        if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return;
        resolved.hash = '';
        const normalizedUrl = resolved.toString();
        if (seen.has(normalizedUrl)) return;
        seen.add(normalizedUrl);

        const targetHost = resolved.hostname.toLowerCase();
        const type = targetHost === baseHost ? 'internal' : 'external';
        const linkText = cleanText($(el).text()) || cleanText($(el).attr('aria-label')) || null;

        links.push({
            url: normalizedUrl,
            linkText: linkText ? linkText.slice(0, 120) : null,
            type,
        });
    });

    return links;
}
