import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Actor, log } from 'apify';
import { collectUniqueTargets } from './url.js';
import { expandSitemapUrls } from './sitemap.js';
import { auditUrl } from './auditor.js';

const PPE_EVENT_NAME = 'url-checked';

/**
 * Runs a bounded concurrency worker pool over targets while respecting budget stop signals.
 */
async function runWorkerPool(items, concurrency, workerFn, shouldStop) {
    let index = 0;
    const workerCount = Math.min(Math.max(1, concurrency), items.length);

    const workers = Array.from({ length: workerCount }, async () => {
        while (true) {
            if (shouldStop()) return;
            const currentIdx = index;
            index += 1;
            if (currentIdx >= items.length) return;
            await workerFn(items[currentIdx], currentIdx);
        }
    });

    await Promise.all(workers);
}

/**
 * Main Apify Actor execution entrypoint.
 * Exported for testing as well as direct CLI execution.
 */
export async function runActor({ allowPrivateHosts = false, exitProcess = true, lookupFn } = {}) {
    await Actor.init();

    try {
        const input = (await Actor.getInput()) || {};
        const {
            sitemapUrl = '',
            maxUrls = 500,
            maxRedirects = 10,
            concurrency = 10,
            timeoutMs = 10000,
            slowResponseThresholdMs = 2000,
            checkPageLinks = false,
            maxLinksPerPage = 25,
            userAgent = 'Mozilla/5.0 (compatible; BulkRedirectLinkAuditor/1.0; +https://apify.com)',
        } = input;

        let sitemapExpandedUrls = [];
        let sitemapsFetched = 0;
        let sitemapError = null;

        if (typeof sitemapUrl === 'string' && sitemapUrl.trim()) {
            const sitemapRes = await expandSitemapUrls(sitemapUrl.trim(), {
                maxUrls,
                timeoutMs,
                userAgent,
                allowPrivateHosts,
                lookupFn,
            });
            sitemapExpandedUrls = sitemapRes.urls;
            sitemapsFetched = sitemapRes.sitemapsFetched;
            sitemapError = sitemapRes.error;

            if (sitemapError) {
                log.warning('Sitemap expansion warning', {
                    sitemapUrl: sitemapUrl.trim(),
                    error: sitemapError,
                });
            } else {
                log.info('Expanded sitemap URLs', {
                    sitemapUrl: sitemapUrl.trim(),
                    sitemapsFetched,
                    urlsExtracted: sitemapExpandedUrls.length,
                });
            }
        }

        const { targets, rejectedInputs, duplicatesSkipped } = collectUniqueTargets(
            input,
            sitemapExpandedUrls,
            { allowPrivateHosts },
        );

        if (rejectedInputs.length > 0) {
            log.warning('Skipped invalid or SSRF-blocked inputs (not charged)', {
                rejectedCount: rejectedInputs.length,
                sample: rejectedInputs.slice(0, 5),
            });
        }

        if (targets.length === 0) {
            log.warning('No valid URLs found in input (`urls`, `startUrls`, or `sitemapUrl`). Exiting cleanly.');
            await Actor.setValue('AUDIT_SUMMARY', {
                totalTargets: 0,
                auditedCount: 0,
                okCount: 0,
                warningCount: 0,
                brokenCount: 0,
                redirectChainsCount: 0,
                redirectLoopsCount: 0,
                nonIndexableCount: 0,
                canonicalMismatchCount: 0,
                brokenPageLinksTotal: 0,
                chargedCount: 0,
                duplicatesSkipped,
                rejectedInputsCount: rejectedInputs.length,
                sitemapsFetched,
                sitemapError,
                completedAt: new Date().toISOString(),
            });
            await Actor.exit('No valid URLs provided in input.', { exit: exitProcess });
            return;
        }

        const chargingManager = Actor.getChargingManager();
        const pricingInfo = chargingManager.getPricingInfo();
        const runId = Actor.getEnv().actorRunId || `local-${Date.now()}`;

        log.info('Starting Bulk Redirect & Broken Link Audit', {
            targetCount: targets.length,
            duplicatesSkipped,
            rejectedInputsCount: rejectedInputs.length,
            concurrency,
            maxRedirects: Math.min(Math.max(0, Number(maxRedirects) || 10), 10),
            checkPageLinks,
            pricingModel: pricingInfo.pricingModel || 'LOCAL_FREE',
            isPayPerEvent: pricingInfo.isPayPerEvent,
            maxTotalChargeUsd: Number.isFinite(pricingInfo.maxTotalChargeUsd)
                ? pricingInfo.maxTotalChargeUsd
                : 'unlimited',
        });

        let budgetReached = false;
        let inFlightAudits = 0;
        let auditedCount = 0;
        let chargedCount = 0;
        const summaryRows = [];

        await runWorkerPool(
            targets,
            concurrency,
            async (target) => {
                if (budgetReached) return;

                const remainingCapacity = chargingManager.calculateMaxEventChargeCountWithinLimit(PPE_EVENT_NAME);
                if (remainingCapacity <= 0 || inFlightAudits >= remainingCapacity) {
                    if (remainingCapacity <= 0) {
                        budgetReached = true;
                        log.warning('Pay-per-event spending limit reached; stopping remaining URLs.', {
                            chargedCount,
                        });
                    }
                    return;
                }

                inFlightAudits += 1;
                let result;
                try {
                    result = await auditUrl(target, {
                        timeoutMs,
                        maxRetries: 1,
                        maxRedirects,
                        slowResponseThresholdMs,
                        checkPageLinks,
                        maxLinksPerPage,
                        userAgent,
                        allowPrivateHosts,
                        lookupFn,
                    });

                    auditedCount += 1;

                    try {
                        const chargeRes = await Actor.charge({
                            eventName: PPE_EVENT_NAME,
                            count: 1,
                            idempotencyKey: `url-audit:${target.dedupeKey}:${runId}`,
                        });
                        chargedCount += chargeRes.chargedCount;
                        if (chargeRes.eventChargeLimitReached) {
                            budgetReached = true;
                            log.warning('Event charge limit reached after billing URL.', {
                                url: result.url,
                                chargedCount,
                            });
                        }
                    } catch (err) {
                        log.warning('Non-fatal Actor.charge warning', {
                            url: result.url,
                            message: err.message,
                        });
                    }
                } finally {
                    inFlightAudits -= 1;
                }

                await Actor.pushData(result);
                summaryRows.push({
                    url: result.url,
                    finalUrl: result.finalUrl,
                    initialStatusCode: result.initialStatusCode,
                    finalStatusCode: result.finalStatusCode,
                    hopCount: result.hopCount,
                    isRedirectChain: result.isRedirectChain,
                    redirectLoop: result.redirectLoop,
                    isBroken: result.isBroken,
                    isIndexable: result.isIndexable,
                    canonicalMatchesFinal: result.canonicalMatchesFinal,
                    brokenLinksCount: result.brokenLinksCount,
                    issueSeverity: result.issueSeverity,
                    issues: result.issues,
                });

                log.info('Audited URL', {
                    url: result.url,
                    initialStatusCode: result.initialStatusCode,
                    finalStatusCode: result.finalStatusCode,
                    hopCount: result.hopCount,
                    issueSeverity: result.issueSeverity,
                    ttfbMs: result.ttfbMs,
                    totalDurationMs: result.totalDurationMs,
                });
            },
            () => budgetReached,
        );

        const okCount = summaryRows.filter((r) => r.issueSeverity === 'ok').length;
        const warningCount = summaryRows.filter((r) => r.issueSeverity === 'warning').length;
        const brokenCount = summaryRows.filter((r) => r.isBroken).length;
        const redirectChainsCount = summaryRows.filter((r) => r.isRedirectChain).length;
        const redirectLoopsCount = summaryRows.filter((r) => r.redirectLoop).length;
        const nonIndexableCount = summaryRows.filter((r) => !r.isBroken && !r.isIndexable).length;
        const canonicalMismatchCount = summaryRows.filter((r) => r.canonicalMatchesFinal === false).length;
        const brokenPageLinksTotal = summaryRows.reduce((acc, r) => acc + r.brokenLinksCount, 0);

        const summary = {
            totalTargets: targets.length,
            auditedCount,
            okCount,
            warningCount,
            brokenCount,
            redirectChainsCount,
            redirectLoopsCount,
            nonIndexableCount,
            canonicalMismatchCount,
            brokenPageLinksTotal,
            chargedCount,
            budgetReached,
            duplicatesSkipped,
            rejectedInputsCount: rejectedInputs.length,
            sitemapsFetched,
            sitemapError,
            urls: summaryRows,
            completedAt: new Date().toISOString(),
        };

        await Actor.setValue('AUDIT_SUMMARY', summary);
        log.info('Bulk Redirect & Broken Link Audit finished', {
            auditedCount,
            okCount,
            warningCount,
            brokenCount,
            redirectChainsCount,
            redirectLoopsCount,
            chargedCount,
        });

        await Actor.exit(
            `Audited ${auditedCount}/${targets.length} URLs (ok: ${okCount}, warnings: ${warningCount}, broken: ${brokenCount}, redirect chains: ${redirectChainsCount})`,
            { exit: exitProcess },
        );
    } catch (err) {
        log.exception(err, 'Actor execution failed');
        await Actor.fail(err.message, { exit: exitProcess });
    }
}

function isExecutedDirectly() {
    if (!process.argv[1]) return false;
    try {
        return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
    } catch {
        return false;
    }
}

if (isExecutedDirectly()) {
    await runActor();
}
