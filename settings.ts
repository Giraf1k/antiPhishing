/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { definePluginSettings } from "@api/Settings";
import { OptionType } from "@utils/types";

let onLanguageChange: (() => void) | null = null;

export function setOnLanguageChange(cb: (() => void) | null) {
    onLanguageChange = cb;
}

export const settings = definePluginSettings({
    language: {
        type: OptionType.SELECT,
        description: "Interface language / Язык интерфейса",
        options: [
            { label: "English", value: "en", default: true },
            { label: "Русский", value: "ru" }
        ],
        onChange: () => {
            onLanguageChange?.();
        }
    },
    enableLocalBlocklists: {
        type: OptionType.BOOLEAN,
        description: "Use local phishing blocklists (SinkingYachts, Discord-AntiScam, Phishing.Database)",
        default: true
    },
    checkRedirects: {
        type: OptionType.SELECT,
        description: "Background redirect resolution (HEAD requests)",
        options: [
            { label: "All external links (except trusted domains)", value: "all", default: true },
            { label: "URL shorteners only", value: "shorteners" },
            { label: "Disabled", value: "off" }
        ]
    },
    warnOnDangerousClick: {
        type: OptionType.BOOLEAN,
        description: "Show confirmation warning before opening dangerous links (red diamond)",
        default: true
    },
    warnOnRedirectClick: {
        type: OptionType.BOOLEAN,
        description: "Show confirmation warning before opening redirect/warning links (yellow triangle)",
        default: false
    },
    scanAttachmentsMode: {
        type: OptionType.SELECT,
        description: "Automatic SHA-256 attachment scanning",
        options: [
            { label: "Non-media files only (executables, archives, scripts, documents)", value: "non_media", default: true },
            { label: "All attachments within size limit", value: "all" },
            { label: "Manual only (on click)", value: "manual" }
        ]
    },
    maxAttachmentSizeMb: {
        type: OptionType.NUMBER,
        description: "Maximum attachment size for background SHA-256 hashing (MB)",
        default: 25
    },
    virusTotalApiKey: {
        type: OptionType.STRING,
        description: "VirusTotal v3 API key (optional; for URL and SHA-256 lookups)",
        default: "",
        placeholder: "Paste your x-apikey from virustotal.com"
    },
    virusTotalAutoScanUrls: {
        type: OptionType.BOOLEAN,
        description: "Automatically query external URLs on VirusTotal (free tier limit: 4 requests/min)",
        default: false
    },
    abuseChAuthKey: {
        type: OptionType.STRING,
        description: "abuse.ch Auth-Key (optional; free key from auth.abuse.ch for URLhaus & MalwareBazaar)",
        default: "",
        placeholder: "Paste your abuse.ch Auth-Key"
    },
    customBlacklist: {
        type: OptionType.STRING,
        description: "Custom blacklisted domains (comma-separated)",
        default: "",
        placeholder: "evil.com, scam.xyz"
    },
    customWhitelist: {
        type: OptionType.STRING,
        description: "Custom trusted domains (comma-separated; skips redirect and heuristic checks)",
        default: "",
        placeholder: "my-site.com, company.internal"
    }
});
