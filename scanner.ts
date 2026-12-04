/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { type PluginNative } from "@utils/types";

import {
    analyzeAttachmentFilename,
    analyzeUrlHeuristics,
    extractDomainFromVisibleText,
    getRegistrableDomain,
    normalizeHostname,
    parseCustomDomainList,
    type ThreatLevel
} from "./heuristics";
import type {
    BlocklistMatch,
    BlocklistStats,
    MalwareBazaarSummary,
    RedirectResult,
    UrlHausSummary,
    VirusTotalSummary
} from "./native";
import { settings } from "./settings";

export type ScanStatus = "scanning" | ThreatLevel;

export interface UrlScanResult {
    key: string;
    url: string;
    domain: string;
    finalUrl: string;
    redirectChain: string[];
    status: ScanStatus;
    reasons: string[];
    isTrusted: boolean;
    blocklist?: BlocklistMatch;
    redirect?: RedirectResult;
    urlhaus?: UrlHausSummary;
    vt?: VirusTotalSummary;
    scannedAt: number;
}

export interface AttachmentScanResult {
    id: string;
    filename: string;
    url: string;
    size: number;
    status: ScanStatus;
    reasons: string[];
    sha256?: string;
    tooLarge?: boolean;
    manualPending?: boolean;
    vt?: VirusTotalSummary;
    malwareBazaar?: MalwareBazaarSummary;
    error?: string;
    scannedAt: number;
}

const CACHE_TTL_MS = 30 * 60 * 1000;
const MAX_CACHE_ENTRIES = 500;
const MAX_CONCURRENT_SCANS = 3;
const VT_AUTO_MIN_INTERVAL_MS = 16_000;

const urlCache = new Map<string, UrlScanResult>();
const urlInFlight = new Map<string, Promise<UrlScanResult>>();
const urlListeners = new Map<string, Set<(res: UrlScanResult) => void>>();

const attachmentCache = new Map<string, AttachmentScanResult>();
const attachmentInFlight = new Map<string, Promise<AttachmentScanResult>>();
const attachmentListeners = new Map<string, Set<(res: AttachmentScanResult) => void>>();

let activeJobs = 0;
const jobQueue: Array<() => void> = [];
let lastAutoVtAt = 0;

function getNative(): PluginNative<typeof import("./native")> | undefined {
    return VencordNative?.pluginHelpers?.AntiPhishing as PluginNative<typeof import("./native")> | undefined;
}

function runWithConcurrency<T>(fn: () => Promise<T>): Promise<T> {
    return new Promise<T>((resolve, reject) => {
        const execute = () => {
            activeJobs++;
            fn()
                .then(resolve, reject)
                .finally(() => {
                    activeJobs--;
                    const next = jobQueue.shift();
                    if (next) next();
                });
        };

        if (activeJobs < MAX_CONCURRENT_SCANS) execute();
        else jobQueue.push(execute);
    });
}

function pruneMap<K, V>(map: Map<K, V>) {
    while (map.size > MAX_CACHE_ENTRIES) {
        const oldestKey = map.keys().next().value;
        if (oldestKey === undefined) break;
        map.delete(oldestKey);
    }
}

function elevateStatus(current: ThreatLevel, next: ThreatLevel): ThreatLevel {
    const order: Record<ThreatLevel, number> = { safe: 0, redirect: 1, warning: 2, danger: 3 };
    return order[next] > order[current] ? next : current;
}

function notifyUrl(key: string, result: UrlScanResult) {
    urlCache.set(key, result);
    pruneMap(urlCache);
    const set = urlListeners.get(key);
    if (!set) return;
    for (const cb of set) {
        try { cb(result); } catch { }
    }
}

function notifyAttachment(id: string, result: AttachmentScanResult) {
    attachmentCache.set(id, result);
    pruneMap(attachmentCache);
    const set = attachmentListeners.get(id);
    if (!set) return;
    for (const cb of set) {
        try { cb(result); } catch { }
    }
}

export function getUrlCacheKey(rawUrl: string, visibleText?: string): string {
    const visibleDomain = extractDomainFromVisibleText(visibleText);
    if (!visibleDomain) return rawUrl;

    try {
        const urlHost = normalizeHostname(new URL(rawUrl).hostname);
        // Разделяем ключ кэша только при реальной подмене домена в тексте ссылки
        if (getRegistrableDomain(visibleDomain) !== getRegistrableDomain(urlHost)) {
            return `${rawUrl}::${visibleDomain}`;
        }
    } catch { }

    return rawUrl;
}

export function subscribeUrlScan(key: string, cb: (res: UrlScanResult) => void): () => void {
    let set = urlListeners.get(key);
    if (!set) {
        set = new Set();
        urlListeners.set(key, set);
    }
    set.add(cb);
    return () => {
        set?.delete(cb);
        if (set?.size === 0) urlListeners.delete(key);
    };
}

export function subscribeAttachmentScan(id: string, cb: (res: AttachmentScanResult) => void): () => void {
    let set = attachmentListeners.get(id);
    if (!set) {
        set = new Set();
        attachmentListeners.set(id, set);
    }
    set.add(cb);
    return () => {
        set?.delete(cb);
        if (set?.size === 0) attachmentListeners.delete(id);
    };
}

export function getCachedUrlScan(key: string): UrlScanResult | undefined {
    const hit = urlCache.get(key);
    if (!hit) return undefined;
    if (hit.status !== "scanning" && Date.now() - hit.scannedAt > CACHE_TTL_MS) {
        urlCache.delete(key);
        return undefined;
    }
    return hit;
}

export function getCachedAttachmentScan(id: string): AttachmentScanResult | undefined {
    const hit = attachmentCache.get(id);
    if (!hit) return undefined;
    if (hit.status !== "scanning" && Date.now() - hit.scannedAt > CACHE_TTL_MS) {
        attachmentCache.delete(id);
        return undefined;
    }
    return hit;
}

export async function initBlocklists(force = false): Promise<BlocklistStats | null> {
    if (!settings.store.enableLocalBlocklists && !force) return null;
    const native = getNative();
    if (!native?.refreshBlocklists) return null;
    try {
        return await native.refreshBlocklists(force);
    } catch {
        return null;
    }
}

export async function fetchBlocklistStats(): Promise<BlocklistStats | null> {
    const native = getNative();
    if (!native?.getBlocklistStats) return null;
    try {
        return await native.getBlocklistStats();
    } catch {
        return null;
    }
}

export function clearScanCaches() {
    urlCache.clear();
    attachmentCache.clear();
}

export function scanUrl(
    rawUrl: string,
    visibleText?: string,
    options: { force?: boolean; forceVt?: boolean; submitVt?: boolean; } = {}
): Promise<UrlScanResult> {
    const key = getUrlCacheKey(rawUrl, visibleText);

    if (!options.force && !options.forceVt && !options.submitVt) {
        const cached = getCachedUrlScan(key);
        if (cached) return Promise.resolve(cached);
        const existing = urlInFlight.get(key);
        if (existing) return existing;
    }

    let domain = "";
    try {
        domain = normalizeHostname(new URL(rawUrl).hostname);
    } catch {
        domain = rawUrl;
    }

    const customWhitelist = parseCustomDomainList(settings.store.customWhitelist);
    const customBlacklist = parseCustomDomainList(settings.store.customBlacklist);
    const heuristic = analyzeUrlHeuristics(rawUrl, visibleText, customWhitelist, customBlacklist);

    const initial: UrlScanResult = {
        key,
        url: rawUrl,
        domain,
        finalUrl: rawUrl,
        redirectChain: [rawUrl],
        status: heuristic.level === "danger" ? "danger" : "scanning",
        reasons: [...heuristic.reasons],
        isTrusted: heuristic.isTrusted,
        scannedAt: Date.now()
    };
    notifyUrl(key, initial);

    const task = runWithConcurrency(async () => {
        const native = getNative();
        const reasons = [...heuristic.reasons];
        let level: ThreatLevel = heuristic.level;
        let finalUrl = rawUrl;
        let redirectChain = [rawUrl];
        let blocklist: BlocklistMatch | undefined;
        let redirect: RedirectResult | undefined;
        let urlhaus: UrlHausSummary | undefined;
        let vt: VirusTotalSummary | undefined;

        const domainsToCheck = new Set<string>();
        if (domain) domainsToCheck.add(domain);

        // 1. Локальная фишинг-база по исходному домену
        if (native?.checkBlocklistDomains && settings.store.enableLocalBlocklists && domainsToCheck.size > 0) {
            try {
                blocklist = await native.checkBlocklistDomains([...domainsToCheck]);
                if (blocklist.matched) {
                    level = elevateStatus(level, "danger");
                    reasons.push(`Найден в базе фишинга ${blocklist.source}: ${blocklist.domain}`);
                }
            } catch { }
        }

        // 2. Проверка редиректов (никогда не ходим по IP-логгерам и уже подтверждённому фишингу)
        const shouldCheckRedirects =
            native?.resolveRedirects &&
            !heuristic.skipRedirect &&
            !blocklist?.matched &&
            (
                (settings.store.checkRedirects === "all" && !heuristic.isTrusted) ||
                (settings.store.checkRedirects === "shorteners" && heuristic.isShortener)
            );

        if (shouldCheckRedirects) {
            try {
                redirect = await native.resolveRedirects(rawUrl);
                finalUrl = redirect.finalUrl || rawUrl;
                redirectChain = redirect.chain?.length ? redirect.chain : [rawUrl];

                if (redirect.redirected) {
                    const finalHost = normalizeHostname(new URL(finalUrl).hostname);
                    level = elevateStatus(level, "redirect");
                    reasons.push(`Редирект (${redirectChain.length - 1} перех.) → ${finalHost}`);

                    const hopHosts: string[] = [];
                    for (const hopUrl of redirectChain.slice(1)) {
                        try {
                            const hopHost = normalizeHostname(new URL(hopUrl).hostname);
                            if (hopHost) hopHosts.push(hopHost);
                        } catch { }
                    }

                    // Проверяем финальный URL эвристикой и фишинг-базами
                    const finalHeuristic = analyzeUrlHeuristics(finalUrl, undefined, customWhitelist, customBlacklist);
                    if (finalHeuristic.level !== "safe") {
                        level = elevateStatus(level, finalHeuristic.level);
                        for (const r of finalHeuristic.reasons) {
                            if (!reasons.includes(r)) reasons.push(`Конечный адрес: ${r}`);
                        }
                    }

                    if (native.checkBlocklistDomains && settings.store.enableLocalBlocklists && hopHosts.length > 0) {
                        const hopMatch = await native.checkBlocklistDomains(hopHosts);
                        if (hopMatch.matched) {
                            blocklist = hopMatch;
                            level = elevateStatus(level, "danger");
                            reasons.push(`Редирект ведёт на фишинговый домен (${hopMatch.source}: ${hopMatch.domain})`);
                        }
                    }
                }
            } catch { }
        }

        // 3. URLhaus API (если указан Auth-Key от abuse.ch)
        const abuseKey = settings.store.abuseChAuthKey.trim();
        if (native?.checkUrlHaus && abuseKey && (!heuristic.isTrusted || options.force)) {
            try {
                urlhaus = await native.checkUrlHaus(finalUrl, abuseKey);
                if (urlhaus.found) {
                    level = elevateStatus(level, "danger");
                    const tagsText = urlhaus.tags?.length ? ` [${urlhaus.tags.join(", ")}]` : "";
                    reasons.push(`URLhaus: обнаружена угроза (${urlhaus.threat ?? "malware"})${tagsText}`);
                }
            } catch { }
        }

        // 4. VirusTotal API v3 (при ручном запросе или если включён автоскан с учётом лимита)
        const vtKey = settings.store.virusTotalApiKey.trim();
        const canAutoVt = settings.store.virusTotalAutoScanUrls && !heuristic.isTrusted && Date.now() - lastAutoVtAt >= VT_AUTO_MIN_INTERVAL_MS;
        const shouldRunVt = Boolean(vtKey && (options.submitVt || options.forceVt || canAutoVt));
        if (native && shouldRunVt) {
            if (!options.forceVt && !options.submitVt) lastAutoVtAt = Date.now();
            try {
                if (options.submitVt) {
                    if (native.submitUrlVirusTotal) {
                        vt = await native.submitUrlVirusTotal(finalUrl, vtKey);
                    } else {
                        vt = { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, error: "Перезапустите Discord для обновления native-модуля" };
                    }
                } else if (native.checkUrlVirusTotal) {
                    vt = await native.checkUrlVirusTotal(finalUrl, vtKey);
                }

                if (vt?.found) {
                    const vtTotal = vt.malicious + vt.suspicious + vt.harmless + vt.undetected;
                    const scopeLabel = vt.scope === "domain" ? " (по домену)" : "";
                    if (vt.malicious >= 3) {
                        level = elevateStatus(level, "danger");
                        reasons.push(`VirusTotal${scopeLabel}: ${vt.malicious}/${vtTotal} антивирусов пометили как опасную`);
                    } else if (vt.malicious > 0) {
                        level = elevateStatus(level, "warning");
                        reasons.push(`VirusTotal${scopeLabel}: ${vt.malicious}/${vtTotal} срабатываний (возможен ложный детект)`);
                    } else if (vt.suspicious > 0) {
                        level = elevateStatus(level, "warning");
                        const fpNote = vt.suspicious <= 3 ? " (возможен ложный детект)" : "";
                        reasons.push(`VirusTotal${scopeLabel}: ${vt.suspicious}/${vtTotal} антивирусов сочли подозрительной${fpNote}`);
                    }
                }
            } catch { }
        }

        const finalResult: UrlScanResult = {
            key,
            url: rawUrl,
            domain,
            finalUrl,
            redirectChain,
            status: level,
            reasons,
            isTrusted: heuristic.isTrusted,
            blocklist,
            redirect,
            urlhaus,
            vt,
            scannedAt: Date.now()
        };

        notifyUrl(key, finalResult);
        return finalResult;
    }).finally(() => {
        urlInFlight.delete(key);
    });

    urlInFlight.set(key, task);
    return task;
}

export function shouldAutoRenderAttachment(filename: string): boolean {
    const mode = settings.store.scanAttachmentsMode;
    const h = analyzeAttachmentFilename(filename);
    if (h.level === "danger" || h.level === "warning") return true;
    if (mode === "all") return true;
    if (mode === "non_media") return !h.isMedia;
    return !h.isMedia;
}

export function scanAttachmentItem(
    attachment: { id: string; filename: string; url: string; size?: number; },
    options: { force?: boolean; } = {}
): Promise<AttachmentScanResult> {
    const { id, filename, url } = attachment;
    const size = Number(attachment.size ?? 0);

    if (!options.force) {
        const cached = getCachedAttachmentScan(id);
        if (cached && (!cached.manualPending || settings.store.scanAttachmentsMode === "manual")) {
            return Promise.resolve(cached);
        }
        const existing = attachmentInFlight.get(id);
        if (existing) return existing;
    }

    const heuristic = analyzeAttachmentFilename(filename);
    const mode = settings.store.scanAttachmentsMode;
    const shouldHash = options.force || mode === "all" || (mode === "non_media" && (!heuristic.isMedia || heuristic.level !== "safe"));

    if (!shouldHash) {
        const manualResult: AttachmentScanResult = {
            id,
            filename,
            url,
            size,
            status: heuristic.level,
            reasons: [...heuristic.reasons],
            manualPending: true,
            scannedAt: Date.now()
        };
        notifyAttachment(id, manualResult);
        return Promise.resolve(manualResult);
    }

    const maxBytes = Math.max(1, Number(settings.store.maxAttachmentSizeMb) || 25) * 1024 * 1024;
    if (size > 0 && size > maxBytes) {
        const reasons = [...heuristic.reasons, `Файл больше лимита (${Math.round(size / 1024 / 1024)} МБ > ${settings.store.maxAttachmentSizeMb} МБ), SHA-256 не вычислялся`];
        const largeResult: AttachmentScanResult = {
            id,
            filename,
            url,
            size,
            status: elevateStatus(heuristic.level, "warning"),
            reasons,
            tooLarge: true,
            scannedAt: Date.now()
        };
        notifyAttachment(id, largeResult);
        return Promise.resolve(largeResult);
    }

    const initial: AttachmentScanResult = {
        id,
        filename,
        url,
        size,
        status: heuristic.level === "danger" ? "danger" : "scanning",
        reasons: [...heuristic.reasons],
        scannedAt: Date.now()
    };
    notifyAttachment(id, initial);

    const task = runWithConcurrency(async () => {
        const native = getNative();
        const reasons = [...heuristic.reasons];
        let level: ThreatLevel = heuristic.level;
        const vtKey = settings.store.virusTotalApiKey.trim();
        const abuseKey = settings.store.abuseChAuthKey.trim();

        const cachedPrev = attachmentCache.get(id);
        let sha256 = cachedPrev?.sha256;
        let vt: VirusTotalSummary | undefined;
        let malwareBazaar: MalwareBazaarSummary | undefined;
        let tooLarge = false;
        let error: string | undefined;

        if (native) {
            try {
                if (sha256 && options.force && native.checkHashReputation) {
                    const rep = await native.checkHashReputation(sha256, vtKey, abuseKey);
                    vt = rep.vt;
                    malwareBazaar = rep.malwareBazaar;
                } else if (native.scanAttachment) {
                    const res = await native.scanAttachment(url, maxBytes, vtKey, abuseKey);
                    sha256 = res.sha256;
                    tooLarge = Boolean(res.tooLarge);
                    vt = res.vt;
                    malwareBazaar = res.malwareBazaar;
                    error = res.error;
                }
            } catch (err) {
                error = err instanceof Error ? err.message : "Ошибка сканирования";
            }
        }

        if (tooLarge) {
            level = elevateStatus(level, "warning");
            reasons.push(`Файл превышает лимит ${settings.store.maxAttachmentSizeMb} МБ — SHA-256 не вычислен`);
        }

        if (malwareBazaar?.found) {
            level = elevateStatus(level, "danger");
            reasons.push(`MalwareBazaar: обнаружена вредоносная сигнатура${malwareBazaar.signature ? ` (${malwareBazaar.signature})` : ""}`);
        }

        if (vt?.malicious && vt.malicious >= 2) {
            level = elevateStatus(level, "danger");
            reasons.push(`VirusTotal: ${vt.malicious} детектов по SHA-256`);
        } else if (vt?.malicious === 1) {
            level = elevateStatus(level, "warning");
            reasons.push("VirusTotal: 1 детект по SHA-256 (возможен ложный детект)");
        } else if (vt?.suspicious && vt.suspicious > 0) {
            level = elevateStatus(level, "warning");
            const fpNote = vt.suspicious <= 3 ? " (возможен ложный детект)" : "";
            reasons.push(`VirusTotal: ${vt.suspicious} подозрительных срабатываний${fpNote}`);
        }

        const finalResult: AttachmentScanResult = {
            id,
            filename,
            url,
            size,
            status: level,
            reasons,
            sha256,
            tooLarge,
            vt,
            malwareBazaar,
            error,
            scannedAt: Date.now()
        };

        notifyAttachment(id, finalResult);
        return finalResult;
    }).finally(() => {
        attachmentInFlight.delete(id);
    });

    attachmentInFlight.set(id, task);
    return task;
}
