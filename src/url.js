import net from 'node:net';

const PRIVATE_HOSTNAMES = new Set([
    'localhost',
    'localhost.localdomain',
    'ip6-localhost',
    'ip6-loopback',
    'metadata.google.internal',
    'metadata',
]);

/**
 * Parses an IPv6 address (including IPv4-embedded suffixes) into 8 16-bit integer groups.
 * Returns null if the address is not valid IPv6 syntax.
 */
function parseIpv6Groups(ip) {
    const clean = (ip || '').replace(/^\[|\]$/g, '').split('%')[0].trim().toLowerCase();
    if (!clean || net.isIPv6(clean) === false) return null;

    let working = clean;
    // Handle embedded IPv4 tail such as ::ffff:127.0.0.1
    const lastColon = working.lastIndexOf(':');
    if (lastColon !== -1 && working.slice(lastColon + 1).includes('.')) {
        const ipv4Part = working.slice(lastColon + 1);
        if (!net.isIPv4(ipv4Part)) return null;
        const octets = ipv4Part.split('.').map(Number);
        const hi = ((octets[0] << 8) | octets[1]).toString(16);
        const lo = ((octets[2] << 8) | octets[3]).toString(16);
        working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
    }

    const parts = working.split('::');
    if (parts.length > 2) return null;

    const head = parts[0] ? parts[0].split(':').filter(Boolean) : [];
    const tail = parts.length === 2 && parts[1] ? parts[1].split(':').filter(Boolean) : [];
    const missing = 8 - (head.length + tail.length);

    if ((parts.length === 1 && head.length !== 8) || (parts.length === 2 && missing < 0)) {
        return null;
    }

    const fullHex = parts.length === 2
        ? [...head, ...Array(missing).fill('0'), ...tail]
        : head;

    if (fullHex.length !== 8) return null;
    const groups = fullHex.map((g) => Number.parseInt(g, 16));
    if (groups.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)) return null;
    return groups;
}

function groupsToIpv4(gHi, gLo) {
    return `${(gHi >> 8) & 0xff}.${gHi & 0xff}.${(gLo >> 8) & 0xff}.${gLo & 0xff}`;
}

/**
 * Checks whether an IPv4 or IPv6 address belongs to loopback, private, link-local, metadata, or reserved space.
 */
export function isPrivateIp(ip) {
    if (!ip || typeof ip !== 'string') return true;
    const clean = ip.replace(/^\[|\]$/g, '').split('%')[0].trim().toLowerCase();
    if (!clean) return true;

    const version = net.isIP(clean);
    if (version === 4) {
        const parts = clean.split('.').map(Number);
        if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
            return true;
        }
        const [a, b, c] = parts;
        if (a === 0) return true; // 0.0.0.0/8
        if (a === 10) return true; // 10.0.0.0/8 RFC1918
        if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
        if (a === 127) return true; // 127.0.0.0/8 loopback
        if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
        if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
        if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
        if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
        if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
        if (a >= 224) return true; // Multicast & reserved (224.0.0.0+)
        return false;
    }

    if (version === 6) {
        const groups = parseIpv6Groups(clean);
        if (!groups) return true;

        const allZeroPrefix6 = groups.slice(0, 6).every((g) => g === 0);
        // :: (unspecified) or ::1 (loopback)
        if (allZeroPrefix6 && groups[6] === 0 && (groups[7] === 0 || groups[7] === 1)) {
            return true;
        }

        // ::ffff:0:0/96 IPv4-mapped IPv6
        if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
            return isPrivateIp(groupsToIpv4(groups[6], groups[7]));
        }

        // ::/96 IPv4-compatible IPv6
        if (allZeroPrefix6 && (groups[6] !== 0 || groups[7] > 1)) {
            return isPrivateIp(groupsToIpv4(groups[6], groups[7]));
        }

        // 64:ff9b::/96 NAT64 well-known prefix
        if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups.slice(2, 6).every((g) => g === 0)) {
            return isPrivateIp(groupsToIpv4(groups[6], groups[7]));
        }

        // 64:ff9b:1::/48 local-use NAT64
        if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0x0001) {
            return true;
        }

        const g0 = groups[0];
        if ((g0 & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
        if ((g0 & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
        if ((g0 & 0xffc0) === 0xfec0) return true; // fec0::/10 site-local (deprecated)
        if ((g0 & 0xff00) === 0xff00) return true; // ff00::/8 multicast
        if (g0 === 0x2001 && groups[1] === 0x0000) return true; // Teredo
        if (g0 === 0x2002) {
            // 6to4 embedded IPv4
            return isPrivateIp(groupsToIpv4(groups[1], groups[2]));
        }
        return false;
    }

    return true;
}

/**
 * Checks whether a hostname is internal, loopback, metadata, or single-label before DNS lookup.
 */
export function isBlockedHostname(hostname) {
    const host = (hostname || '').replace(/^\[|\]$/g, '').trim().toLowerCase().replace(/\.$/, '');
    if (!host) return true;
    if (PRIVATE_HOSTNAMES.has(host)) return true;
    if (
        host.endsWith('.local')
        || host.endsWith('.internal')
        || host.endsWith('.localhost')
        || host.endsWith('.arpa')
    ) {
        return true;
    }
    if (net.isIP(host) !== 0) {
        return isPrivateIp(host);
    }
    if (!host.includes('.')) {
        return true;
    }
    return false;
}

/**
 * Normalizes a host string without leading `www.` for cross-domain comparison.
 */
export function stripWww(hostname) {
    const clean = (hostname || '').replace(/^\[|\]$/g, '').trim().toLowerCase().replace(/\.$/, '');
    return clean.startsWith('www.') ? clean.slice(4) : clean;
}

/**
 * Compares two URLs for SEO canonical equivalence (ignoring hash fragments and normalizing host/default ports).
 */
export function areUrlsEquivalentForCanonical(urlA, urlB) {
    if (!urlA || !urlB) return false;
    try {
        const a = new URL(urlA);
        const b = new URL(urlB);
        a.hash = '';
        b.hash = '';
        return a.toString() === b.toString();
    } catch {
        return false;
    }
}

/**
 * Normalizes an input URL (preserving explicit http:// vs https://) and enforces SSRF safety.
 * Returns null if the entry is malformed, non-HTTP(S), contains credentials, or targets a private host.
 */
export function normalizeAuditUrl(rawEntry, { allowPrivateHosts = false } = {}) {
    const raw = typeof rawEntry === 'string'
        ? rawEntry.trim()
        : (rawEntry && typeof rawEntry.url === 'string' ? rawEntry.url.trim() : '');

    if (!raw || /\s/.test(raw)) return null;

    // Reject explicit non-HTTP(S) schemes like javascript:, data:, file:, ftp:, mailto:
    if (/^[a-zA-Z][a-zA-Z0-9+-]*:/.test(raw) && !/^https?:\/\//i.test(raw)) {
        return null;
    }
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw) && !/^https?:\/\//i.test(raw)) {
        return null;
    }

    const withScheme = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
    let parsed;
    try {
        parsed = new URL(withScheme);
    } catch {
        return null;
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return null;
    }

    if (parsed.username || parsed.password) {
        return null;
    }

    if (!allowPrivateHosts && isBlockedHostname(parsed.hostname)) {
        return null;
    }

    parsed.hash = '';
    const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
    const canonicalUrl = parsed.toString();

    return {
        inputRaw: raw,
        url: canonicalUrl,
        protocol: parsed.protocol,
        hostname,
        port: parsed.port || '',
        dedupeKey: canonicalUrl,
    };
}

/**
 * Merges `urls`, `startUrls`, and optional sitemap-expanded URLs, deduplicating while respecting `maxUrls`.
 */
export function collectUniqueTargets(input = {}, extraUrls = [], { allowPrivateHosts = false } = {}) {
    const combined = [];
    if (Array.isArray(input.urls)) {
        combined.push(...input.urls);
    }
    if (Array.isArray(input.startUrls)) {
        combined.push(...input.startUrls);
    }
    if (Array.isArray(extraUrls) && extraUrls.length > 0) {
        combined.push(...extraUrls);
    }

    const maxUrls = Number.isInteger(input.maxUrls) && input.maxUrls > 0
        ? Math.min(input.maxUrls, 50000)
        : 500;

    const seen = new Set();
    const targets = [];
    const rejectedInputs = [];
    let duplicatesSkipped = 0;

    for (const entry of combined) {
        const normalized = normalizeAuditUrl(entry, { allowPrivateHosts });
        if (!normalized) {
            const label = typeof entry === 'string' ? entry : JSON.stringify(entry);
            if (label && label !== '""') {
                rejectedInputs.push(label);
            }
            continue;
        }
        if (seen.has(normalized.dedupeKey)) {
            duplicatesSkipped += 1;
            continue;
        }
        seen.add(normalized.dedupeKey);
        targets.push(normalized);
        if (targets.length >= maxUrls) {
            break;
        }
    }

    return {
        targets,
        rejectedInputs,
        duplicatesSkipped,
        maxUrls,
    };
}
