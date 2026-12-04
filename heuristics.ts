/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

export type ThreatLevel = "safe" | "redirect" | "warning" | "danger";

export interface UrlHeuristicResult {
    level: ThreatLevel;
    reasons: string[];
    isTrusted: boolean;
    isShortener: boolean;
    skipRedirect: boolean;
}

export interface AttachmentHeuristicResult {
    level: ThreatLevel;
    reasons: string[];
    isMedia: boolean;
    isExecutable: boolean;
    isArchive: boolean;
}

const TRUSTED_DOMAINS = new Set([
    "discord.com",
    "discordapp.com",
    "discord.gg",
    "discord.new",
    "discord.gift",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "youtube.com",
    "youtu.be",
    "github.com",
    "gist.github.com",
    "raw.githubusercontent.com",
    "gitlab.com",
    "google.com",
    "docs.google.com",
    "drive.google.com",
    "wikipedia.org",
    "tenor.com",
    "giphy.com",
    "steampowered.com",
    "steamcommunity.com",
    "twitch.tv",
    "reddit.com",
    "x.com",
    "twitter.com",
    "spotify.com",
    "open.spotify.com",
    "t.me",
    "telegram.org",
    "stackoverflow.com",
    "npmjs.com",
    "virustotal.com"
]);

const IP_LOGGER_DOMAINS = new Set([
    "grabify.link",
    "iplogger.org",
    "iplogger.ru",
    "iplogger.com",
    "iplogger.co",
    "2no.co",
    "yip.su",
    "blasze.tk",
    "blasze.com",
    "ps3cfw.com",
    "stopify.co",
    "bmwforum.co",
    "leancoding.co",
    "spottyfly.com",
    "screenshare.host",
    "imageshare.best",
    "screenshot.best",
    "gamingfun.me",
    "catsnthing.com",
    "mypic.icu",
    "lovebird.guru",
    "trulove.guru",
    "dateing.club",
    "shrekis.life",
    "headshot.monster",
    "gaming-at-my.best",
    "progaming.monster",
    "yourmy.monster",
    "curiouscat.club",
    "fortnight.space",
    "fortnitechat.site",
    "joinmy.site",
    "mymassive.store"
]);

const SHORTENER_DOMAINS = new Set([
    "bit.ly",
    "bitly.com",
    "tinyurl.com",
    "t.co",
    "cutt.ly",
    "rb.gy",
    "is.gd",
    "v.gd",
    "shorturl.at",
    "clck.ru",
    "rebrand.ly",
    "ow.ly",
    "buff.ly",
    "goo.gl",
    "t.ly",
    "tiny.cc",
    "s.id",
    "lnkd.in",
    "shrtco.de",
    "vk.cc",
    "u.to",
    "soo.gd",
    "qps.ru",
    "s.team",
    "spotify.link"
]);

const BRAND_TARGETS: Array<{ domain: string; label: string; official: string[]; }> = [
    { domain: "discord.com", label: "Discord", official: ["discord.com", "discordapp.com", "discord.gg", "discord.gift", "discord.new", "discord.media", "discordstatus.com"] },
    { domain: "discordapp.com", label: "Discord", official: ["discord.com", "discordapp.com", "discord.gg", "discord.gift", "discord.new", "discord.media", "discordstatus.com"] },
    { domain: "steamcommunity.com", label: "Steam", official: ["steamcommunity.com", "steampowered.com", "steamstatic.com", "s.team"] },
    { domain: "steampowered.com", label: "Steam", official: ["steamcommunity.com", "steampowered.com", "steamstatic.com", "s.team"] },
    { domain: "roblox.com", label: "Roblox", official: ["roblox.com", "rbxcdn.com"] },
    { domain: "telegram.org", label: "Telegram", official: ["telegram.org", "t.me", "telegram.me"] },
    { domain: "epicgames.com", label: "Epic Games", official: ["epicgames.com"] },
    { domain: "paypal.com", label: "PayPal", official: ["paypal.com", "paypal.me"] }
];

const PHISHING_KEYWORDS = [
    "free-nitro",
    "freenitro",
    "nitro-gift",
    "nitrogift",
    "discord-nitro",
    "discordnitro",
    "discord-gift",
    "steam-gift",
    "steamgift",
    "gift-nitro",
    "airdrop-nitro",
    "hypesquad-gift",
    "steam-tradeoffer",
    "discord-app-nitro"
];

const EXECUTABLE_EXTENSIONS = new Set([
    "exe", "msi", "scr", "bat", "cmd", "ps1", "vbs", "vbe",
    "js", "jse", "wsf", "wsh", "jar", "dll", "com", "pif",
    "hta", "lnk", "reg", "apk", "sh", "deb", "rpm", "appimage",
    "dmg", "pkg", "iso", "img", "docm", "xlsm", "pptm"
]);

const ARCHIVE_EXTENSIONS = new Set([
    "zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "cab"
]);

const MEDIA_EXTENSIONS = new Set([
    "png", "jpg", "jpeg", "gif", "webp", "avif", "bmp", "ico", "svg",
    "mp4", "mov", "webm", "mkv", "avi",
    "mp3", "ogg", "wav", "flac", "m4a", "opus"
]);

const DECOY_EXTENSIONS = new Set([
    "png", "jpg", "jpeg", "gif", "webp", "pdf", "txt", "doc", "docx",
    "xls", "xlsx", "ppt", "pptx", "mp4", "mp3", "mov", "avi", "zip", "rar"
]);

const RLO_REGEX = /[\u202A-\u202E\u2066-\u2069]/;
const IPV4_REGEX = /^(\d{1,3}\.){3}\d{1,3}$/;

export function normalizeHostname(host: string): string {
    return host.trim().toLowerCase().replace(/^\.+|\.+$/g, "").replace(/^www\./, "");
}

export function matchesDomainSet(hostname: string, set: Set<string>): boolean {
    const clean = normalizeHostname(hostname);
    if (!clean) return false;
    if (set.has(clean)) return true;

    const parts = clean.split(".");
    for (let i = 1; i <= parts.length - 2; i++) {
        if (set.has(parts.slice(i).join("."))) return true;
    }
    return false;
}

export function getRegistrableDomain(hostname: string): string {
    const clean = normalizeHostname(hostname);
    const parts = clean.split(".");
    if (parts.length <= 2) return clean;
    return parts.slice(-2).join(".");
}

function levenshtein(a: string, b: string): number {
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;

    const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
        let diag = prev[0];
        prev[0] = i;
        for (let j = 1; j <= b.length; j++) {
            const tmp = prev[j];
            const cost = a[i - 1] === b[j - 1] ? 0 : 1;
            prev[j] = Math.min(prev[j] + 1, prev[j - 1] + 1, diag + cost);
            diag = tmp;
        }
    }
    return prev[b.length];
}

function elevateLevel(current: ThreatLevel, next: ThreatLevel): ThreatLevel {
    const order: Record<ThreatLevel, number> = { safe: 0, redirect: 1, warning: 2, danger: 3 };
    return order[next] > order[current] ? next : current;
}

export function extractDomainFromVisibleText(text?: string): string | null {
    if (!text) return null;
    const trimmed = text.trim();
    const match = trimmed.match(/^(?:https?:\/\/)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:\/|$|\s)/i);
    if (!match) return null;
    const candidate = normalizeHostname(match[1]);
    // Отсекаем обычные имена файлов вроде "archive.zip" или "image.png"
    const tld = candidate.split(".").pop() ?? "";
    if (MEDIA_EXTENSIONS.has(tld) || ARCHIVE_EXTENSIONS.has(tld) || EXECUTABLE_EXTENSIONS.has(tld)) {
        return null;
    }
    return candidate;
}

export function parseCustomDomainList(raw: string): Set<string> {
    const result = new Set<string>();
    for (const part of raw.split(/[\s,;]+/)) {
        const clean = normalizeHostname(part.replace(/^https?:\/\//i, "").split("/")[0]);
        if (clean && clean.includes(".")) result.add(clean);
    }
    return result;
}

export function analyzeUrlHeuristics(
    rawUrl: string,
    visibleText?: string,
    customWhitelist: Set<string> = new Set(),
    customBlacklist: Set<string> = new Set()
): UrlHeuristicResult {
    let parsed: URL;
    try {
        parsed = new URL(rawUrl);
    } catch {
        return { level: "warning", reasons: ["Некорректный формат URL"], isTrusted: false, isShortener: false, skipRedirect: true };
    }

    const host = normalizeHostname(parsed.hostname);
    const rootDomain = getRegistrableDomain(host);
    const reasons: string[] = [];
    let level: ThreatLevel = "safe";
    let skipRedirect = false;

    const isWhitelisted = matchesDomainSet(host, customWhitelist);
    const isTrusted = isWhitelisted || matchesDomainSet(host, TRUSTED_DOMAINS);
    const isShortener = matchesDomainSet(host, SHORTENER_DOMAINS);

    if (matchesDomainSet(host, customBlacklist)) {
        level = elevateLevel(level, "danger");
        reasons.push(`Домен в вашем чёрном списке (${host})`);
        skipRedirect = true;
    }

    if (parsed.username || parsed.password) {
        level = elevateLevel(level, "danger");
        reasons.push("Ссылка содержит учётные данные (@) — частый приём маскировки фишинга");
        skipRedirect = true;
    }

    // Проверка маскированных ссылок: текст выглядит как один домен, а href ведёт на другой
    const visibleDomain = extractDomainFromVisibleText(visibleText);
    if (visibleDomain && getRegistrableDomain(visibleDomain) !== rootDomain) {
        level = elevateLevel(level, "danger");
        reasons.push(`Маскировка ссылки: текст указывает на ${visibleDomain}, а реальный адрес — ${host}`);
    }

    if (matchesDomainSet(host, IP_LOGGER_DOMAINS)) {
        level = elevateLevel(level, "danger");
        reasons.push(`Известный IP-логгер (${host})`);
        skipRedirect = true;
    }

    if (!isTrusted) {
        if (host.includes("xn--")) {
            level = elevateLevel(level, "danger");
            reasons.push(`Punycode / IDN домен (${host}) — возможна подмена символов (гомограф)`);
        }

        if (IPV4_REGEX.test(host) || host.startsWith("[")) {
            const pathExt = parsed.pathname.split(".").pop()?.toLowerCase() ?? "";
            if (EXECUTABLE_EXTENSIONS.has(pathExt)) {
                level = elevateLevel(level, "danger");
                reasons.push(`Прямая загрузка исполняемого файла (.${pathExt}) с IP-адреса`);
                skipRedirect = true;
            } else {
                level = elevateLevel(level, "warning");
                reasons.push("Ссылка ведёт напрямую на IP-адрес вместо домена");
            }
        }

        for (const brand of BRAND_TARGETS) {
            if (brand.official.some(official => host === official || host.endsWith(`.${official}`))) continue;

            const dist = levenshtein(rootDomain, brand.domain);
            if (dist > 0 && dist <= 2) {
                level = elevateLevel(level, "danger");
                reasons.push(`Похож на подделку ${brand.label} (${rootDomain} ≈ ${brand.domain})`);
                skipRedirect = true;
                break;
            }
        }

        const loweredHostAndPath = `${host}${parsed.pathname}`.toLowerCase();
        const matchedKeyword = PHISHING_KEYWORDS.find(kw => loweredHostAndPath.includes(kw));
        if (matchedKeyword) {
            level = elevateLevel(level, "danger");
            reasons.push(`Подозрительный фишинг-паттерн в адресе («${matchedKeyword}»)`);
            skipRedirect = true;
        }

        const pathExt = parsed.pathname.split("/").pop()?.split(".").pop()?.toLowerCase() ?? "";
        if (EXECUTABLE_EXTENSIONS.has(pathExt)) {
            level = elevateLevel(level, "warning");
            reasons.push(`Прямая ссылка на исполняемый файл (.${pathExt})`);
        }
    }

    if (isShortener && level === "safe") {
        level = "redirect";
        reasons.push(`Сокращатель ссылок (${host})`);
    }

    return { level, reasons, isTrusted, isShortener, skipRedirect };
}

export function analyzeAttachmentFilename(filename: string): AttachmentHeuristicResult {
    const reasons: string[] = [];
    let level: ThreatLevel = "safe";

    if (RLO_REGEX.test(filename)) {
        level = "danger";
        reasons.push("Обнаружен скрытый Unicode-символ RLO (подмена расширения файла)");
    }

    const cleanName = filename.replace(RLO_REGEX, "").trim().toLowerCase();
    const parts = cleanName.split(".").filter(Boolean);
    const ext = parts.length > 1 ? parts[parts.length - 1] : "";
    const prevExt = parts.length > 2 ? parts[parts.length - 2] : "";

    const isExecutable = EXECUTABLE_EXTENSIONS.has(ext);
    const isArchive = ARCHIVE_EXTENSIONS.has(ext);
    const isMedia = MEDIA_EXTENSIONS.has(ext) && !isExecutable;

    if (isExecutable && DECOY_EXTENSIONS.has(prevExt)) {
        level = "danger";
        reasons.push(`Маскировка двойным расширением (.${prevExt}.${ext})`);
    } else if (isExecutable) {
        level = elevateLevel(level, "warning");
        reasons.push(`Исполняемый файл или скрипт (.${ext})`);
    } else if (isArchive) {
        reasons.push(`Архив (.${ext}) — проверьте содержимое перед запуском`);
    }

    return { level, reasons, isMedia, isExecutable, isArchive };
}
