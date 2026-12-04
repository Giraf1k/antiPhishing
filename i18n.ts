/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import { settings } from "./settings";

export type PluginLanguage = "en" | "ru";

const STRINGS = {
    en: {
        // Statuses
        statusSafe: "Clean",
        statusRedirect: "Redirect",
        statusWarning: "Warning",
        statusDanger: "Dangerous / Suspicious",
        statusScanning: "Scanning...",

        // Units
        unitBytes: "B",
        unitKb: "KB",
        unitMb: "MB",

        // Heuristics
        reasonInvalidUrl: "Invalid URL format",
        reasonCustomBlacklist: (host: string) => `Domain is in your custom blacklist (${host})`,
        reasonCredentialsInUrl: "URL contains embedded credentials (@) — common phishing trick",
        reasonMaskedLink: (visible: string, actual: string) => `Masked link: visible text shows ${visible}, but actual destination is ${actual}`,
        reasonIpLogger: (host: string) => `Known IP logger (${host})`,
        reasonPunycode: (host: string) => `Punycode / IDN domain (${host}) — possible homograph spoofing`,
        reasonIpExecutable: (ext: string) => `Direct executable download (.${ext}) from an IP address`,
        reasonDirectIp: "Link points directly to an IP address instead of a domain",
        reasonTyposquat: (label: string, domain: string, brand: string) => `Looks like a fake ${label} domain (${domain} ≈ ${brand})`,
        reasonPhishingKeyword: (kw: string) => `Suspicious phishing keyword in URL ("${kw}")`,
        reasonDirectExecutable: (ext: string) => `Direct link to an executable file (.${ext})`,
        reasonShortener: (host: string) => `URL shortener (${host})`,
        reasonRlo: "Hidden Unicode RLO character detected (extension spoofing)",
        reasonDoubleExt: (prev: string, ext: string) => `Double extension spoofing (.${prev}.${ext})`,
        reasonExecutableFile: (ext: string) => `Executable file or script (.${ext})`,
        reasonArchiveFile: (ext: string) => `Archive (.${ext}) — verify contents before running`,

        // Scanner
        reasonBlocklist: (source: string, domain: string) => `Listed in phishing database (${source}: ${domain})`,
        reasonRedirect: (hops: number, finalHost: string) => `Redirect (${hops} hop${hops === 1 ? "" : "s"}) → ${finalHost}`,
        reasonFinalPrefix: (reason: string) => `Final destination: ${reason}`,
        reasonRedirectPhish: (source: string, domain: string) => `Redirect leads to a phishing domain (${source}: ${domain})`,
        reasonUrlHaus: (threat: string, tags: string) => `URLhaus: threat detected (${threat})${tags}`,
        scopeDomainSuffix: " (domain)",
        fpNote: " (possible false positive)",
        reasonVtMaliciousUrl: (scope: string, mal: number, total: number) => `VirusTotal${scope}: ${mal}/${total} engines flagged as malicious`,
        reasonVtLowUrl: (scope: string, mal: number, total: number, fp: string) => `VirusTotal${scope}: ${mal}/${total} detections${fp}`,
        reasonVtSuspiciousUrl: (scope: string, sus: number, total: number, fp: string) => `VirusTotal${scope}: ${sus}/${total} engines flagged as suspicious${fp}`,
        reasonAttachmentTooLargeSkip: (sizeMb: number, limitMb: number) => `File exceeds size limit (${sizeMb} MB > ${limitMb} MB), SHA-256 skipped`,
        reasonAttachmentTooLarge: (limitMb: number) => `File exceeds ${limitMb} MB limit — SHA-256 not computed`,
        reasonMalwareBazaar: (sig?: string) => `MalwareBazaar: malicious signature detected${sig ? ` (${sig})` : ""}`,
        reasonVtFileMalicious: (mal: number) => `VirusTotal: ${mal} detections by SHA-256`,
        reasonVtFileOne: "VirusTotal: 1 detection by SHA-256 (possible false positive)",
        reasonVtFileSuspicious: (sus: number, fp: string) => `VirusTotal: ${sus} suspicious detections${fp}`,
        errorRestartNative: "Restart Discord completely to load the updated native module",
        errorScanGeneric: "Scan failed",

        // Tooltips & badges
        tooltipChecking: (domain: string) => `AntiPhishing: checking ${domain}...`,
        tooltipCheckingGeneric: "AntiPhishing: checking link...",
        tooltipTrusted: "Trusted domain",
        tooltipClickReport: "Click for detailed report",

        // Modals (URL)
        urlModalTitle: "Link Scan Report",
        btnRescan: "Rescan",
        btnCheckVt: "Check on VT",
        btnSubmitVt: "Submit URL to VT",
        btnCheckVtStatus: "Check VT status",
        btnScanningVt: "Scanning on VT...",
        btnOpenVt: "Open on VirusTotal",
        btnClose: "Close",
        trustedTag: "Trusted domain",
        labelOriginalUrl: "Original URL",
        labelRedirectChain: (hops: number) => `Redirect chain (${hops})`,
        labelReasons: "Findings & reasons",
        labelSources: "Verification sources",
        engineLocalDb: "Local phishing lists",
        engineLocalFound: (source: string) => `Matched (${source})`,
        engineDisabled: "Disabled",
        engineUrlHaus: "URLhaus (abuse.ch)",
        engineThreat: (threat: string) => `Threat: ${threat}`,
        engineNotChecked: "Not checked",
        engineNoAuthKey: "No Auth-Key",
        engineNoApiKey: "No API key",
        engineVtStats: (mal: number, sus: number, harmless: number, isDomain: boolean) =>
            `${mal} malicious / ${sus} suspicious / ${harmless} clean${isDomain ? " (domain)" : ""}`,
        engineVtNotFound: "Not in VT database",
        engineVtManualHint: "Click \"Check on VT\"",

        // Warning modal
        warnDangerTitle: "Dangerous link blocked",
        warnRedirectTitle: "Warning: redirect detected",
        btnCancel: "Cancel",
        btnProceedAnyway: "Open anyway",
        labelDestination: "Destination URL",
        labelFinalDestination: "Final URL after redirect",
        labelWhyFlagged: "Why this link was flagged",

        // Modals (Attachment)
        fileModalTitle: "File Scan Report",
        btnRecheckHash: "Recheck hash",
        btnScanSha256: "Compute SHA-256",
        btnCopySha256: "Copy SHA-256",
        toastShaCopied: "SHA-256 copied!",
        labelFile: "File",
        hashComputing: "Computing...",
        hashSkippedLarge: "Skipped (exceeds size limit)",
        hashNotComputed: "Not computed",
        labelAvEngines: "Antivirus databases",
        engineVtFileNotFound: "Hash not found on VT",
        engineMalwareFound: (sig?: string) => `Malware: ${sig ?? "matched"}`,
        labelError: (err: string) => `Error: ${err}`,

        // Attachment pill
        pillVtDetects: (count: number) => `VT: ${count} detections`,
        pillMbThreat: (sig?: string) => `MalwareBazaar: ${sig ?? "threat"}`,
        pillClickSha: "Click to compute SHA-256",
        pillTooltipHash: (hash: string) => `SHA-256: ${hash} (click for report)`,
        pillTooltipScan: "Click to scan file",

        // Settings header
        legendRedirectWarn: "Redirect / Warning",
        legendDanger: "Dangerous",
        statsLoadedDomains: "Domains loaded in local lists",
        btnRefreshingLists: "Updating lists...",
        btnRefreshLists: "Update local lists",
        btnClearCache: "Clear scan cache",
        toastListsUpdated: (count: string) => `Lists updated: ${count} domains`,
        toastListsFailed: "Failed to update phishing lists",
        toastCacheCleared: "Scan cache cleared"
    },
    ru: {
        // Statuses
        statusSafe: "Чисто",
        statusRedirect: "Редирект",
        statusWarning: "Внимание",
        statusDanger: "Опасно / Подозрительно",
        statusScanning: "Проверка...",

        // Units
        unitBytes: "Б",
        unitKb: "КБ",
        unitMb: "МБ",

        // Heuristics
        reasonInvalidUrl: "Некорректный формат URL",
        reasonCustomBlacklist: (host: string) => `Домен в вашем чёрном списке (${host})`,
        reasonCredentialsInUrl: "Ссылка содержит учётные данные (@) — частый приём маскировки фишинга",
        reasonMaskedLink: (visible: string, actual: string) => `Маскировка ссылки: текст указывает на ${visible}, а реальный адрес — ${actual}`,
        reasonIpLogger: (host: string) => `Известный IP-логгер (${host})`,
        reasonPunycode: (host: string) => `Punycode / IDN домен (${host}) — возможна подмена символов (гомограф)`,
        reasonIpExecutable: (ext: string) => `Прямая загрузка исполняемого файла (.${ext}) с IP-адреса`,
        reasonDirectIp: "Ссылка ведёт напрямую на IP-адрес вместо домена",
        reasonTyposquat: (label: string, domain: string, brand: string) => `Похож на подделку ${label} (${domain} ≈ ${brand})`,
        reasonPhishingKeyword: (kw: string) => `Подозрительный фишинг-паттерн в адресе («${kw}»)`,
        reasonDirectExecutable: (ext: string) => `Прямая ссылка на исполняемый файл (.${ext})`,
        reasonShortener: (host: string) => `Сокращатель ссылок (${host})`,
        reasonRlo: "Обнаружен скрытый Unicode-символ RLO (подмена расширения файла)",
        reasonDoubleExt: (prev: string, ext: string) => `Маскировка двойным расширением (.${prev}.${ext})`,
        reasonExecutableFile: (ext: string) => `Исполняемый файл или скрипт (.${ext})`,
        reasonArchiveFile: (ext: string) => `Архив (.${ext}) — проверьте содержимое перед запуском`,

        // Scanner
        reasonBlocklist: (source: string, domain: string) => `Найден в базе фишинга ${source}: ${domain}`,
        reasonRedirect: (hops: number, finalHost: string) => `Редирект (${hops} перех.) → ${finalHost}`,
        reasonFinalPrefix: (reason: string) => `Конечный адрес: ${reason}`,
        reasonRedirectPhish: (source: string, domain: string) => `Редирект ведёт на фишинговый домен (${source}: ${domain})`,
        reasonUrlHaus: (threat: string, tags: string) => `URLhaus: обнаружена угроза (${threat})${tags}`,
        scopeDomainSuffix: " (по домену)",
        fpNote: " (возможен ложный детект)",
        reasonVtMaliciousUrl: (scope: string, mal: number, total: number) => `VirusTotal${scope}: ${mal}/${total} антивирусов пометили как опасную`,
        reasonVtLowUrl: (scope: string, mal: number, total: number, fp: string) => `VirusTotal${scope}: ${mal}/${total} срабатываний${fp}`,
        reasonVtSuspiciousUrl: (scope: string, sus: number, total: number, fp: string) => `VirusTotal${scope}: ${sus}/${total} антивирусов сочли подозрительной${fp}`,
        reasonAttachmentTooLargeSkip: (sizeMb: number, limitMb: number) => `Файл больше лимита (${sizeMb} МБ > ${limitMb} МБ), SHA-256 не вычислялся`,
        reasonAttachmentTooLarge: (limitMb: number) => `Файл превышает лимит ${limitMb} МБ — SHA-256 не вычислен`,
        reasonMalwareBazaar: (sig?: string) => `MalwareBazaar: обнаружена вредоносная сигнатура${sig ? ` (${sig})` : ""}`,
        reasonVtFileMalicious: (mal: number) => `VirusTotal: ${mal} детектов по SHA-256`,
        reasonVtFileOne: "VirusTotal: 1 детект по SHA-256 (возможен ложный детект)",
        reasonVtFileSuspicious: (sus: number, fp: string) => `VirusTotal: ${sus} подозрительных срабатываний${fp}`,
        errorRestartNative: "Перезапустите Discord полностью для обновления native-модуля",
        errorScanGeneric: "Ошибка сканирования",

        // Tooltips & badges
        tooltipChecking: (domain: string) => `AntiPhishing: проверка ${domain}...`,
        tooltipCheckingGeneric: "AntiPhishing: проверка ссылки...",
        tooltipTrusted: "Доверенный домен",
        tooltipClickReport: "Нажмите для подробного отчёта",

        // Modals (URL)
        urlModalTitle: "Отчёт проверки ссылки",
        btnRescan: "Перепроверить",
        btnCheckVt: "Проверить в VT",
        btnSubmitVt: "Отправить URL на скан VT",
        btnCheckVtStatus: "Проверить готовность VT",
        btnScanningVt: "Сканирование в VT...",
        btnOpenVt: "Открыть в VirusTotal",
        btnClose: "Закрыть",
        trustedTag: "Доверенный домен",
        labelOriginalUrl: "Исходная ссылка",
        labelRedirectChain: (hops: number) => `Цепочка редиректов (${hops})`,
        labelReasons: "Причины и находки",
        labelSources: "Источники проверки",
        engineLocalDb: "Локальные базы фишинга",
        engineLocalFound: (source: string) => `Найдено (${source})`,
        engineDisabled: "Выкл",
        engineUrlHaus: "URLhaus (abuse.ch)",
        engineThreat: (threat: string) => `Угроза: ${threat}`,
        engineNotChecked: "Не проверялось",
        engineNoAuthKey: "Нет Auth-Key",
        engineNoApiKey: "Нет API-ключа",
        engineVtStats: (mal: number, sus: number, harmless: number, isDomain: boolean) =>
            `${mal} опасн. / ${sus} подозр. / ${harmless} чисто${isDomain ? " (по домену)" : ""}`,
        engineVtNotFound: "Нет в базе VT",
        engineVtManualHint: "По нажатию «Проверить в VT»",

        // Warning modal
        warnDangerTitle: "Опасная ссылка заблокирована",
        warnRedirectTitle: "Внимание: обнаружен редирект",
        btnCancel: "Отмена",
        btnProceedAnyway: "Всё равно открыть",
        labelDestination: "Адрес перехода",
        labelFinalDestination: "Конечный адрес после редиректа",
        labelWhyFlagged: "Почему ссылка отмечена",

        // Modals (Attachment)
        fileModalTitle: "Отчёт проверки файла",
        btnRecheckHash: "Перепроверить хеш",
        btnScanSha256: "Проверить SHA-256",
        btnCopySha256: "Скопировать SHA-256",
        toastShaCopied: "SHA-256 скопирован!",
        labelFile: "Файл",
        hashComputing: "Вычисляется...",
        hashSkippedLarge: "Пропущено (превышен лимит размера)",
        hashNotComputed: "Не вычислен",
        labelAvEngines: "Антивирусные базы",
        engineVtFileNotFound: "Хеш не найден в VT",
        engineMalwareFound: (sig?: string) => `Вредонос: ${sig ?? "найден"}`,
        labelError: (err: string) => `Ошибка: ${err}`,

        // Attachment pill
        pillVtDetects: (count: number) => `VT: ${count} детектов`,
        pillMbThreat: (sig?: string) => `MalwareBazaar: ${sig ?? "угроза"}`,
        pillClickSha: "Нажмите для SHA-256",
        pillTooltipHash: (hash: string) => `SHA-256: ${hash} (клик для отчёта)`,
        pillTooltipScan: "Нажмите для проверки файла",

        // Settings header
        legendRedirectWarn: "Редирект / Внимание",
        legendDanger: "Опасно",
        statsLoadedDomains: "Загружено доменов в локальных базах",
        btnRefreshingLists: "Обновление баз...",
        btnRefreshLists: "Обновить локальные базы",
        btnClearCache: "Очистить кэш проверок",
        toastListsUpdated: (count: string) => `Базы обновлены: ${count} доменов`,
        toastListsFailed: "Не удалось обновить базы",
        toastCacheCleared: "Кэш проверок очищен"
    }
} as const;

export function getLang(): PluginLanguage {
    return settings.store.language === "ru" ? "ru" : "en";
}

export function t() {
    return STRINGS[getLang()];
}
