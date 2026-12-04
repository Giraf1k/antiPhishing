/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { createHash } from "crypto";
import { type IpcMainInvokeEvent } from "electron";

export interface BlocklistMatch {
    matched: boolean;
    domain?: string;
    source?: string;
}

export interface BlocklistStats {
    totalDomains: number;
    sources: Record<string, number>;
    updatedAt: number;
    loading: boolean;
}

export interface RedirectResult {
    finalUrl: string;
    chain: string[];
    redirected: boolean;
    error?: string;
}

export interface VirusTotalSummary {
    found: boolean;
    malicious: number;
    suspicious: number;
    harmless: number;
    undetected: number;
    scope?: "url" | "domain" | "file";
    submitted?: boolean;
    guiUrl?: string;
    rateLimited?: boolean;
    error?: string;
}

export interface UrlHausSummary {
    found: boolean;
    threat?: string;
    tags?: string[];
    urlStatus?: string;
    reference?: string;
    error?: string;
}

export interface MalwareBazaarSummary {
    found: boolean;
    signature?: string;
    tags?: string[];
    fileType?: string;
    error?: string;
}

export interface AttachmentNativeScanResult {
    sha256?: string;
    size?: number;
    tooLarge?: boolean;
    vt?: VirusTotalSummary;
    malwareBazaar?: MalwareBazaarSummary;
    error?: string;
}

const ALLOWED_ORIGINS = new Set([
    "https://discord.com",
    "https://canary.discord.com",
    "https://ptb.discord.com"
]);

const ALLOWED_ATTACHMENT_HOSTS = new Set([
    "cdn.discordapp.com",
    "media.discordapp.net"
]);

// Multi-tenant / user-content platforms where a single malicious URL must not flag the entire host
const SHARED_HOSTING_DOMAINS = new Set([
    "github.com",
    "raw.githubusercontent.com",
    "gist.github.com",
    "gitlab.com",
    "bitbucket.org",
    "drive.google.com",
    "docs.google.com",
    "sites.google.com",
    "storage.googleapis.com",
    "google.com",
    "discord.com",
    "discordapp.com",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "dropbox.com",
    "dropboxusercontent.com",
    "onedrive.live.com",
    "mega.nz",
    "mediafire.com",
    "pastebin.com",
    "t.me",
    "telegram.org",
    "youtube.com",
    "youtu.be",
    "reddit.com",
    "twitch.tv",
    "steampowered.com",
    "steamcommunity.com",
    "wikipedia.org",
    "tenor.com",
    "giphy.com",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "firebaseapp.com",
    "web.app",
    "amazonaws.com",
    "cloudfront.net",
    "azureedge.net",
    "blogspot.com",
    "wordpress.com",
    "vk.com",
    "catbox.moe",
    "gofile.io",
    "pixeldrain.com"
]);

const BLOCKLIST_TTL_MS = 6 * 60 * 60 * 1000;
const VT_DOMAIN_CACHE_TTL_MS = 30 * 60 * 1000;
const REQUEST_TIMEOUT_MS = 6000;
const FEED_TIMEOUT_MS = 15000;
const MAX_REDIRECT_HOPS = 5;

let blocklistMap = new Map<string, string>();
let blocklistSources: Record<string, number> = {};
let blocklistUpdatedAt = 0;
let blocklistPromise: Promise<BlocklistStats> | null = null;
const vtDomainCache = new Map<string, { value: VirusTotalSummary; at: number; }>();

function isTrustedSender(event: IpcMainInvokeEvent): boolean {
    if (event.sender.isDestroyed()) return false;
    const frame = event.senderFrame;
    return frame != null && frame === event.sender.mainFrame && ALLOWED_ORIGINS.has(frame.origin);
}

function isPrivateHost(hostname: string): boolean {
    const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local")) return true;
    if (h === "::1" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")) return true;

    const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
    if (!ipv4) return false;

    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
}

function parseSafeHttpUrl(rawUrl: string): URL | null {
    try {
        const parsed = new URL(rawUrl);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
        if (!parsed.hostname || isPrivateHost(parsed.hostname)) return null;
        return parsed;
    } catch {
        return null;
    }
}

function normalizeDomain(raw: string): string {
    return raw.trim().toLowerCase().replace(/^\.+|\.+$/g, "").replace(/^www\./, "");
}

function getDomainSuffixes(hostname: string): string[] {
    const clean = normalizeDomain(hostname);
    if (!clean) return [];

    const parts = clean.split(".");
    const suffixes: string[] = [clean];
    // Проверяем домен и его родительские уровни (до eTLD+1)
    for (let i = 1; i <= parts.length - 2; i++) {
        suffixes.push(parts.slice(i).join("."));
    }
    return suffixes;
}

function addDomainsFromLines(target: Map<string, string>, text: string, sourceName: string): number {
    let added = 0;
    for (const rawLine of text.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith("#") || line.startsWith("!")) continue;
        const token = line.split(/\s+/)[0];
        const domain = normalizeDomain(token.replace(/^https?:\/\//i, "").split("/")[0].split(":")[0]);
        if (!domain || !domain.includes(".")) continue;
        if (!target.has(domain)) {
            target.set(domain, sourceName);
            added++;
        }
    }
    return added;
}

async function loadBlocklistsInternal(force = false): Promise<BlocklistStats> {
    if (!force && blocklistUpdatedAt > 0 && Date.now() - blocklistUpdatedAt < BLOCKLIST_TTL_MS && blocklistMap.size > 0) {
        return {
            totalDomains: blocklistMap.size,
            sources: blocklistSources,
            updatedAt: blocklistUpdatedAt,
            loading: false
        };
    }

    if (blocklistPromise) return blocklistPromise;

    blocklistPromise = (async () => {
        const nextMap = new Map<string, string>();
        const nextSources: Record<string, number> = {};

        const feeds: Array<{ name: string; url: string; json?: boolean; headers?: Record<string, string>; }> = [
            {
                name: "SinkingYachts (Discord Phish)",
                url: "https://phish.sinking.yachts/v2/all",
                json: true,
                headers: { "X-Identity": "Vencord-AntiPhishing/1.0" }
            },
            {
                name: "Discord-AntiScam",
                url: "https://raw.githubusercontent.com/Discord-AntiScam/scam-links/main/list.txt"
            },
            {
                name: "Phishing.Database",
                url: "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt"
            }
        ];

        await Promise.allSettled(feeds.map(async feed => {
            try {
                const res = await fetch(feed.url, {
                    headers: {
                        "User-Agent": "Vencord-AntiPhishing/1.0",
                        ...feed.headers
                    },
                    signal: AbortSignal.timeout(FEED_TIMEOUT_MS)
                });
                if (!res.ok) return;

                if (feed.json) {
                    const arr = await res.json();
                    if (!Array.isArray(arr)) return;
                    let added = 0;
                    for (const item of arr) {
                        if (typeof item !== "string") continue;
                        const domain = normalizeDomain(item);
                        if (domain && domain.includes(".") && !nextMap.has(domain)) {
                            nextMap.set(domain, feed.name);
                            added++;
                        }
                    }
                    nextSources[feed.name] = added;
                } else {
                    const text = await res.text();
                    nextSources[feed.name] = addDomainsFromLines(nextMap, text, feed.name);
                }
            } catch { }
        }));

        if (nextMap.size > 0 || force) {
            blocklistMap = nextMap;
            blocklistSources = nextSources;
        }
        blocklistUpdatedAt = Date.now();
        return {
            totalDomains: blocklistMap.size,
            sources: blocklistSources,
            updatedAt: blocklistUpdatedAt,
            loading: false
        };
    })().finally(() => {
        blocklistPromise = null;
    });

    return blocklistPromise;
}

export async function refreshBlocklists(event: IpcMainInvokeEvent, force = false): Promise<BlocklistStats> {
    if (!isTrustedSender(event)) {
        return { totalDomains: 0, sources: {}, updatedAt: 0, loading: false };
    }
    return loadBlocklistsInternal(Boolean(force));
}

export function getBlocklistStats(event: IpcMainInvokeEvent): BlocklistStats {
    if (!isTrustedSender(event)) {
        return { totalDomains: 0, sources: {}, updatedAt: 0, loading: false };
    }
    return {
        totalDomains: blocklistMap.size,
        sources: blocklistSources,
        updatedAt: blocklistUpdatedAt,
        loading: blocklistPromise !== null
    };
}

export async function checkBlocklistDomains(event: IpcMainInvokeEvent, hostnames: string[]): Promise<BlocklistMatch> {
    if (!isTrustedSender(event)) return { matched: false };

    if (blocklistPromise) {
        await blocklistPromise;
    } else if (blocklistMap.size === 0 && !blocklistUpdatedAt) {
        await loadBlocklistsInternal(false);
    }

    for (const host of hostnames) {
        for (const suffix of getDomainSuffixes(host)) {
            const source = blocklistMap.get(suffix);
            if (source) {
                return { matched: true, domain: suffix, source };
            }
        }
    }

    return { matched: false };
}

export async function resolveRedirects(event: IpcMainInvokeEvent, rawUrl: string): Promise<RedirectResult> {
    if (!isTrustedSender(event)) {
        return { finalUrl: rawUrl, chain: [rawUrl], redirected: false, error: "Untrusted sender" };
    }

    const startUrl = parseSafeHttpUrl(rawUrl);
    if (!startUrl) {
        return { finalUrl: rawUrl, chain: [rawUrl], redirected: false, error: "Unsafe or invalid URL" };
    }

    const chain: string[] = [startUrl.href];
    let current = startUrl;

    for (let hop = 0; hop < MAX_REDIRECT_HOPS; hop++) {
        try {
            let res = await fetch(current.href, {
                method: "HEAD",
                redirect: "manual",
                headers: { "User-Agent": "Mozilla/5.0 (compatible; LinkPreview/1.0)" },
                signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
            });

            if (res.status === 405 || res.status === 501) {
                const controller = new AbortController();
                const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
                try {
                    res = await fetch(current.href, {
                        method: "GET",
                        redirect: "manual",
                        headers: { "User-Agent": "Mozilla/5.0 (compatible; LinkPreview/1.0)" },
                        signal: controller.signal
                    });
                } finally {
                    clearTimeout(timer);
                    await res.body?.cancel().catch(() => { });
                }
            } else {
                await res.body?.cancel().catch(() => { });
            }

            if (res.status < 300 || res.status >= 400) break;

            const location = res.headers.get("location");
            if (!location) break;

            const nextUrl = parseSafeHttpUrl(new URL(location, current.href).href);
            if (!nextUrl) {
                return { finalUrl: current.href, chain, redirected: chain.length > 1, error: "Redirect to unsafe target" };
            }

            if (chain.includes(nextUrl.href)) break;
            chain.push(nextUrl.href);
            current = nextUrl;
        } catch (err) {
            return {
                finalUrl: current.href,
                chain,
                redirected: isMeaningfulRedirect(startUrl, current),
                error: err instanceof Error ? err.message : "Redirect check failed"
            };
        }
    }

    return {
        finalUrl: current.href,
        chain,
        redirected: isMeaningfulRedirect(startUrl, current)
    };
}

function isMeaningfulRedirect(from: URL, to: URL): boolean {
    const fromHost = normalizeDomain(from.hostname);
    const toHost = normalizeDomain(to.hostname);
    return fromHost !== toHost;
}

function toBase64Url(value: string): string {
    return Buffer.from(value, "utf8")
        .toString("base64")
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");
}

function parseVtStats(stats: any, scope: VirusTotalSummary["scope"], submitted = false, guiUrl?: string): VirusTotalSummary {
    return {
        found: true,
        malicious: Number(stats?.malicious ?? 0),
        suspicious: Number(stats?.suspicious ?? 0),
        harmless: Number(stats?.harmless ?? 0),
        undetected: Number(stats?.undetected ?? 0),
        scope,
        submitted,
        guiUrl
    };
}

function sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
}

async function queryVirusTotalDomain(hostname: string, apiKey: string): Promise<VirusTotalSummary> {
    const cleanHost = normalizeDomain(hostname);
    const cached = vtDomainCache.get(cleanHost);
    if (cached && Date.now() - cached.at < VT_DOMAIN_CACHE_TTL_MS) {
        return cached.value;
    }

    try {
        const res = await fetch(`https://www.virustotal.com/api/v3/domains/${encodeURIComponent(cleanHost)}`, {
            headers: { "x-apikey": apiKey },
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
        });

        if (res.status === 404) {
            return { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, scope: "domain" };
        }
        if (res.status === 429) {
            return { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, scope: "domain", rateLimited: true, error: "VirusTotal rate limit (429)" };
        }
        if (!res.ok) {
            return { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, scope: "domain", error: `HTTP ${res.status}` };
        }

        const data = await res.json();
        const guiUrl = `https://www.virustotal.com/gui/domain/${encodeURIComponent(cleanHost)}`;
        const summary = parseVtStats(data?.data?.attributes?.last_analysis_stats, "domain", false, guiUrl);
        vtDomainCache.set(cleanHost, { value: summary, at: Date.now() });
        if (vtDomainCache.size > 200) {
            const oldest = vtDomainCache.keys().next().value;
            if (oldest !== undefined) vtDomainCache.delete(oldest);
        }
        return summary;
    } catch (err) {
        return {
            found: false,
            malicious: 0,
            suspicious: 0,
            harmless: 0,
            undetected: 0,
            scope: "domain",
            error: err instanceof Error ? err.message : "VT domain request failed"
        };
    }
}

async function queryVirusTotalUrl(parsed: URL, apiKey: string): Promise<VirusTotalSummary> {
    const urlId = toBase64Url(parsed.href);
    try {
        const res = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
            headers: { "x-apikey": apiKey },
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
        });

        if (res.status === 404) {
            // Конкретный URL ещё не сканировали в VT — проверяем репутацию домена (read-only)
            return queryVirusTotalDomain(parsed.hostname, apiKey);
        }
        if (res.status === 429) {
            return { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, rateLimited: true, error: "VirusTotal rate limit (429)" };
        }
        if (!res.ok) {
            return { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, error: `HTTP ${res.status}` };
        }

        const data = await res.json();
        const vtUrlId: string | undefined = typeof data?.data?.id === "string" ? data.data.id : undefined;
        const guiUrl = vtUrlId ? `https://www.virustotal.com/gui/url/${encodeURIComponent(vtUrlId)}` : undefined;
        return parseVtStats(data?.data?.attributes?.last_analysis_stats, "url", false, guiUrl);
    } catch (err) {
        return {
            found: false,
            malicious: 0,
            suspicious: 0,
            harmless: 0,
            undetected: 0,
            error: err instanceof Error ? err.message : "VT request failed"
        };
    }
}

async function submitAndPollVirusTotalUrl(parsed: URL, apiKey: string): Promise<VirusTotalSummary> {
    try {
        const submitRes = await fetch("https://www.virustotal.com/api/v3/urls", {
            method: "POST",
            headers: {
                "x-apikey": apiKey,
                "Content-Type": "application/x-www-form-urlencoded"
            },
            body: new URLSearchParams({ url: parsed.href }).toString(),
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
        });

        if (submitRes.status === 429) {
            return { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, rateLimited: true, error: "VirusTotal rate limit (429)" };
        }
        if (!submitRes.ok) {
            return { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, error: `HTTP ${submitRes.status}` };
        }

        const submitData = await submitRes.json();
        const analysisId: string | undefined = submitData?.data?.id;
        if (!analysisId) {
            return { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, error: "VT analysis ID missing" };
        }

        // VT analysisId format: "u-<64hex_sha256>-<timestamp>"
        const vtUrlSha = /^u-([a-f0-9]{64})-/i.exec(analysisId)?.[1];
        const guiUrl = vtUrlSha
            ? `https://www.virustotal.com/gui/url/${vtUrlSha}`
            : `https://www.virustotal.com/gui/url-analysis/${encodeURIComponent(analysisId)}`;

        for (let attempt = 0; attempt < 4; attempt++) {
            await sleep(attempt === 0 ? 2500 : 3500);
            const pollRes = await fetch(`https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(analysisId)}`, {
                headers: { "x-apikey": apiKey },
                signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
            });

            if (pollRes.status === 429) {
                return { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, submitted: true, guiUrl, rateLimited: true, error: "Scan submitted, VT rate limit (429)" };
            }
            if (!pollRes.ok) continue;

            const pollData = await pollRes.json();
            const attrs = pollData?.data?.attributes;
            if (attrs?.status === "completed" && attrs?.stats) {
                return parseVtStats(attrs.stats, "url", true, guiUrl);
            }
        }

        return {
            found: false,
            malicious: 0,
            suspicious: 0,
            harmless: 0,
            undetected: 0,
            submitted: true,
            guiUrl,
            error: "Scan queued on VT — check status again in ~15s"
        };
    } catch (err) {
        return {
            found: false,
            malicious: 0,
            suspicious: 0,
            harmless: 0,
            undetected: 0,
            error: err instanceof Error ? err.message : "VT submit failed"
        };
    }
}

async function queryVirusTotalHash(sha256: string, apiKey: string): Promise<VirusTotalSummary> {
    try {
        const res = await fetch(`https://www.virustotal.com/api/v3/files/${encodeURIComponent(sha256)}`, {
            headers: { "x-apikey": apiKey },
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
        });

        if (res.status === 404) {
            return { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0 };
        }
        if (res.status === 429) {
            return { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, rateLimited: true, error: "VirusTotal rate limit (429)" };
        }
        if (!res.ok) {
            return { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, error: `HTTP ${res.status}` };
        }

        const data = await res.json();
        return parseVtStats(data?.data?.attributes?.last_analysis_stats, "file");
    } catch (err) {
        return {
            found: false,
            malicious: 0,
            suspicious: 0,
            harmless: 0,
            undetected: 0,
            error: err instanceof Error ? err.message : "VT hash lookup failed"
        };
    }
}

async function queryMalwareBazaarHash(sha256: string, authKey: string): Promise<MalwareBazaarSummary> {
    try {
        const body = new URLSearchParams({ query: "get_info", hash: sha256 });
        const res = await fetch("https://mb-api.abuse.ch/api/v1/", {
            method: "POST",
            headers: {
                "Content-Type": "application/x-www-form-urlencoded",
                "Auth-Key": authKey
            },
            body: body.toString(),
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
        });

        if (!res.ok) {
            return { found: false, error: `HTTP ${res.status}` };
        }

        const data = await res.json();
        if (data?.query_status === "ok" && Array.isArray(data?.data) && data.data.length > 0) {
            const sample = data.data[0];
            return {
                found: true,
                signature: sample.signature || undefined,
                tags: Array.isArray(sample.tags) ? sample.tags : undefined,
                fileType: sample.file_type || undefined
            };
        }

        return { found: false };
    } catch (err) {
        return { found: false, error: err instanceof Error ? err.message : "MalwareBazaar failed" };
    }
}

export async function checkUrlVirusTotal(event: IpcMainInvokeEvent, rawUrl: string, apiKey: string): Promise<VirusTotalSummary> {
    if (!isTrustedSender(event) || !apiKey?.trim()) {
        return { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, error: "No API key" };
    }
    const safe = parseSafeHttpUrl(rawUrl);
    if (!safe) {
        return { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, error: "Invalid URL" };
    }
    return queryVirusTotalUrl(safe, apiKey.trim());
}

export async function submitUrlVirusTotal(event: IpcMainInvokeEvent, rawUrl: string, apiKey: string): Promise<VirusTotalSummary> {
    if (!isTrustedSender(event) || !apiKey?.trim()) {
        return { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, error: "No API key" };
    }
    const safe = parseSafeHttpUrl(rawUrl);
    if (!safe) {
        return { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, error: "Invalid URL" };
    }
    return submitAndPollVirusTotalUrl(safe, apiKey.trim());
}

function isSharedHostingDomain(hostname: string): boolean {
    const clean = normalizeDomain(hostname);
    if (!clean) return false;
    if (SHARED_HOSTING_DOMAINS.has(clean)) return true;

    const parts = clean.split(".");
    for (let i = 1; i <= parts.length - 2; i++) {
        if (SHARED_HOSTING_DOMAINS.has(parts.slice(i).join("."))) return true;
    }
    return false;
}

export async function checkUrlHaus(event: IpcMainInvokeEvent, rawUrl: string, authKey: string, urlOnly = false): Promise<UrlHausSummary> {
    if (!isTrustedSender(event) || !authKey?.trim()) {
        return { found: false, error: "No Auth-Key" };
    }

    const safe = parseSafeHttpUrl(rawUrl);
    if (!safe) return { found: false, error: "Invalid URL" };

    const headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Auth-Key": authKey.trim()
    };

    try {
        const urlRes = await fetch("https://urlhaus-api.abuse.ch/v1/url/", {
            method: "POST",
            headers,
            body: new URLSearchParams({ url: safe.href }).toString(),
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
        });

        if (urlRes.ok) {
            const data = await urlRes.json();
            if (data?.query_status === "ok") {
                return {
                    found: true,
                    threat: data.threat || "malware_download",
                    tags: Array.isArray(data.tags) ? data.tags : undefined,
                    urlStatus: data.url_status,
                    reference: data.urlhaus_reference
                };
            }
        }

        if (urlOnly || isSharedHostingDomain(safe.hostname)) {
            return { found: false };
        }

        const hostRes = await fetch("https://urlhaus-api.abuse.ch/v1/host/", {
            method: "POST",
            headers,
            body: new URLSearchParams({ host: safe.hostname }).toString(),
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
        });

        if (hostRes.ok) {
            const data = await hostRes.json();
            if (data?.query_status === "ok" && Number(data?.url_count ?? 0) > 0) {
                const activeUrls = Array.isArray(data.urls)
                    ? data.urls.filter((u: any) => u?.url_status === "online")
                    : [];
                if (activeUrls.length > 0 || data.blacklists?.spamhaus_dbl === "abused_legit_malware" || data.blacklists?.surbl === "listed") {
                    return {
                        found: true,
                        threat: activeUrls[0]?.threat || "malicious_host",
                        tags: Array.isArray(activeUrls[0]?.tags) ? activeUrls[0].tags : undefined,
                        urlStatus: activeUrls.length > 0 ? "online" : "listed",
                        reference: data.urlhaus_reference
                    };
                }
            }
        }

        return { found: false };
    } catch (err) {
        return { found: false, error: err instanceof Error ? err.message : "URLhaus failed" };
    }
}

export async function scanAttachment(
    event: IpcMainInvokeEvent,
    rawUrl: string,
    maxBytes: number,
    vtApiKey: string,
    abuseChKey: string
): Promise<AttachmentNativeScanResult> {
    if (!isTrustedSender(event)) {
        return { error: "Untrusted sender" };
    }

    const parsed = parseSafeHttpUrl(rawUrl);
    if (!parsed || !ALLOWED_ATTACHMENT_HOSTS.has(parsed.hostname.toLowerCase())) {
        return { error: "Unsupported attachment host" };
    }

    const safeMaxBytes = Math.min(Math.max(1024 * 1024, maxBytes), 100 * 1024 * 1024);

    try {
        const res = await fetch(parsed.href, {
            signal: AbortSignal.timeout(30_000)
        });

        if (!res.ok) {
            return { error: `HTTP ${res.status}` };
        }

        const contentLength = Number(res.headers.get("content-length") ?? 0);
        if (contentLength > safeMaxBytes) {
            await res.body?.cancel().catch(() => { });
            return { tooLarge: true, size: contentLength };
        }

        const hash = createHash("sha256");
        let totalBytes = 0;

        if (res.body) {
            const reader = res.body.getReader();
            while (true) {
                const { done, value } = await reader.read();
                if (done) break;
                if (!value) continue;

                totalBytes += value.byteLength;
                if (totalBytes > safeMaxBytes) {
                    await reader.cancel().catch(() => { });
                    return { tooLarge: true, size: totalBytes };
                }
                hash.update(value);
            }
        } else {
            const buf = Buffer.from(await res.arrayBuffer());
            totalBytes = buf.byteLength;
            if (totalBytes > safeMaxBytes) {
                return { tooLarge: true, size: totalBytes };
            }
            hash.update(buf);
        }

        const sha256 = hash.digest("hex");
        const result: AttachmentNativeScanResult = { sha256, size: totalBytes };

        const [vt, mb] = await Promise.all([
            vtApiKey?.trim() ? queryVirusTotalHash(sha256, vtApiKey.trim()) : Promise.resolve(undefined),
            abuseChKey?.trim() ? queryMalwareBazaarHash(sha256, abuseChKey.trim()) : Promise.resolve(undefined)
        ]);

        if (vt) result.vt = vt;
        if (mb) result.malwareBazaar = mb;
        return result;
    } catch (err) {
        return { error: err instanceof Error ? err.message : "Attachment scan failed" };
    }
}

export async function checkHashReputation(
    event: IpcMainInvokeEvent,
    sha256: string,
    vtApiKey: string,
    abuseChKey: string
): Promise<{ vt?: VirusTotalSummary; malwareBazaar?: MalwareBazaarSummary; }> {
    if (!isTrustedSender(event) || !/^[a-f0-9]{64}$/i.test(sha256)) {
        return {};
    }

    const [vt, malwareBazaar] = await Promise.all([
        vtApiKey?.trim() ? queryVirusTotalHash(sha256, vtApiKey.trim()) : Promise.resolve(undefined),
        abuseChKey?.trim() ? queryMalwareBazaarHash(sha256, abuseChKey.trim()) : Promise.resolve(undefined)
    ]);

    return { vt, malwareBazaar };
}
