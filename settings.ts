/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { definePluginSettings } from "@api/Settings";
import { OptionType } from "@utils/types";

export const settings = definePluginSettings({
    enableLocalBlocklists: {
        type: OptionType.BOOLEAN,
        description: "Использовать локальные базы фишинга (SinkingYachts, Discord-AntiScam, Phishing.Database)",
        default: true
    },
    checkRedirects: {
        type: OptionType.SELECT,
        description: "Фоновая проверка редиректов (HEAD-запросы)",
        options: [
            { label: "Все внешние ссылки (кроме доверенных)", value: "all", default: true },
            { label: "Только сокращатели ссылок", value: "shorteners" },
            { label: "Выключено", value: "off" }
        ]
    },
    warnOnDangerousClick: {
        type: OptionType.BOOLEAN,
        description: "Показывать предупреждение перед переходом по опасной ссылке (красный ромбик)",
        default: true
    },
    warnOnRedirectClick: {
        type: OptionType.BOOLEAN,
        description: "Показывать предупреждение перед переходом по ссылке с редиректом (жёлтый треугольник)",
        default: false
    },
    scanAttachmentsMode: {
        type: OptionType.SELECT,
        description: "Автопроверка SHA-256 вложений",
        options: [
            { label: "Только не-медиа файлы (exe, архивы, скрипты, документы)", value: "non_media", default: true },
            { label: "Все вложения в пределах лимита размера", value: "all" },
            { label: "Только вручную по клику", value: "manual" }
        ]
    },
    maxAttachmentSizeMb: {
        type: OptionType.NUMBER,
        description: "Максимальный размер вложения для фонового расчёта SHA-256 (МБ)",
        default: 25
    },
    virusTotalApiKey: {
        type: OptionType.STRING,
        description: "API-ключ VirusTotal v3 (необязательно; для проверки URL и SHA-256 файлов)",
        default: "",
        placeholder: "Вставьте x-apikey с virustotal.com"
    },
    virusTotalAutoScanUrls: {
        type: OptionType.BOOLEAN,
        description: "Автоматически проверять внешние ссылки в VirusTotal (учитывайте лимит 4 запроса/мин на бесплатном тарифе)",
        default: false
    },
    abuseChAuthKey: {
        type: OptionType.STRING,
        description: "Auth-Key от abuse.ch (необязательно; бесплатный ключ с auth.abuse.ch для URLhaus и MalwareBazaar)",
        default: "",
        placeholder: "Вставьте Auth-Key от abuse.ch"
    },
    customBlacklist: {
        type: OptionType.STRING,
        description: "Свои заблокированные домены (через запятую)",
        default: "",
        placeholder: "evil.com, scam.xyz"
    },
    customWhitelist: {
        type: OptionType.STRING,
        description: "Доверенные домены (через запятую, не проверяются на редиректы и эвристики)",
        default: "",
        placeholder: "my-site.com, company.internal"
    }
});
