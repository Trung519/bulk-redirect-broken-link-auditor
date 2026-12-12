# Bulk Redirect Chain, Status & Broken Link Auditor

Ultra-fast, HTTP-only (`256 MB` RAM, zero headless browser overhead, zero proxies) bulk URL health, redirect-chain tracer, SEO canonical/indexability checker, sitemap expander, and optional on-page broken link auditor.

Built for **SEO agencies**, **site migration teams**, **DevOps/SREs**, and **AI agents** who need accurate hop-by-hop redirect diagnostics at **$1.00 / 1,000 URLs**.

---

## Key Capabilities

1. **Manual Hop-by-Hop Redirect Tracer (`redirect: 'manual'`, up to 10 hops)**
   - Records every hop in `hops`: `[{ url, statusCode, location, durationMs }]`
   - Distinguishes permanent (`301`, `308`) vs temporary (`302`, `303`, `307`) redirects
   - Detects **redirect chains** (`hopCount >= 2` -> `redirect_chain_too_long`)
   - Detects **redirect loops** (`redirectLoop: true` -> `redirect_loop`)
   - Verifies **HTTP -> HTTPS upgrades** (`httpToHttpsUpgrade`) and flags unsafe **HTTPS -> HTTP downgrades**
   - Catches broken destinations (`404`, `410`, `4xx`, `5xx`, network timeouts, missing `Location`, >10 hops)

2. **SEO Canonical & Indexability Inspection (HTML `200` Pages)**
   - Extracts `<title>`, `<link rel="canonical">` (resolved against `finalUrl`), `<meta name="robots">`, `X-Robots-Tag`, and `<meta http-equiv="refresh">`
   - Flags `canonical_mismatch`, `multiple_canonicals`, `noindex_detected`, `missing_title`, `meta_refresh_redirect`, and `slow_response` (`ttfbMs` above threshold)
   - Reports boolean `isIndexable` and `issueSeverity` (`ok | warning | error`) plus machine-readable `issues`

3. **Sitemap Auto-Expansion (`sitemapUrl`)**
   - Fetches and expands standard `<urlset>` sitemaps, recursive `<sitemapindex>` trees, and gzipped `.xml.gz` sitemaps up to `maxUrls`

4. **Optional On-Page Broken Link Checker (`checkPageLinks: true`)**
   - Extracts up to `maxLinksPerPage` unique internal & external `<a href>` links per HTML `200` page
   - Probes links efficiently with `HEAD` (auto-falling back to `GET` on `400/403/405/501`) and reports `brokenLinksCount` + `brokenLinks`

5. **Strict SSRF & Resource Hardening**
   - Validates protocols (`http:` / `https:` only), blocks private/loopback/link-local/metadata IPv4 & IPv6 targets, and verifies `dns.lookup` resolution on **every redirect hop** to block DNS rebinding
   - Caps response body reads at `1.5 MB` and enforces strict per-hop timeouts

---

## Transparent Pay-Per-Event Pricing

- **$0.00 Actor start fee**
- **$0.001 per audited URL** (`$1.00 / 1,000 URLs`) via the `url-checked` event
- **Invalid URL formats, SSRF-blocked targets, and duplicates are free** (never charged)
- Supports Apify `maxTotalChargeUsd` spending limits cleanly

---

## Input Parameters

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `urls` | `string[]` | `["http://github.com", "https://apify.com", ...]` | List of HTTP/HTTPS URLs or domains to audit. |
| `startUrls` | `object[]` | `[]` | Optional Apify `requestListSources` array merged with `urls`. |
| `sitemapUrl` | `string` | `""` | Optional `sitemap.xml` or sitemap index URL to expand up to `maxUrls`. |
| `maxUrls` | `integer` | `500` | Maximum unique URLs audited in one run (`1–50000`). |
| `maxRedirects` | `integer` | `10` | Max redirect hops traced per URL (`1–10`). |
| `concurrency` | `integer` | `10` | Parallel URL workers (`1–30`). |
| `timeoutMs` | `integer` | `10000` | HTTP timeout per request hop in ms (`2000–30000`). |
| `slowResponseThresholdMs` | `integer` | `2000` | TTFB threshold in ms for flagging `slow_response`. |
| `checkPageLinks` | `boolean` | `false` | When `true`, probes `<a href>` links on HTML `200` pages. |
| `maxLinksPerPage` | `integer` | `25` | Max `<a href>` links checked per page (`1–100`). |
| `userAgent` | `string` | `BulkRedirectLinkAuditor/1.0` | HTTP `User-Agent` header sent on probes. |

---

## Output Views

- **URL Health Overview** (`overview`): Status codes, hop counts, chain/loop/broken flags, canonical alignment, indexability, TTFB, severity, and issues.
- **Redirect Chains & Errors** (`redirectsAndErrors`): Full hop-by-hop `hops` trace array, `3xx` code breakdown, HTTP->HTTPS upgrades, and error diagnostics.
- **SEO Canonicals & Page Links** (`seoAndLinks`): Titles, canonicals, robots directives, and broken on-page links.
- **Run Summary** (`AUDIT_SUMMARY` in Key-Value Store): Aggregate counts across the entire run.
