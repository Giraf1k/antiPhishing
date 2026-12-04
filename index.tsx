/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import "./style.css";

import ErrorBoundary from "@components/ErrorBoundary";
import definePlugin from "@utils/types";
import { React, showToast, useEffect, useState } from "@webpack/common";

import { t } from "./i18n";
import {
    AttachmentGuardAccessory,
    getStatusLabel,
    openLinkWarningModal,
    openUrlReportModal,
    StatusShapeIcon
} from "./modals";
import type { BlocklistStats } from "./native";
import {
    clearScanCaches,
    fetchBlocklistStats,
    getCachedUrlScan,
    getUrlCacheKey,
    initBlocklists,
    type ScanStatus,
    scanUrl,
    subscribeUrlScan,
    type UrlScanResult
} from "./scanner";
import { setOnLanguageChange, settings } from "./settings";

const SVG_NS = "http://www.w3.org/2000/svg";
const LINK_SELECTOR = [
    '[id^="message-content-"] a[href^="http"]',
    '[class*="embedDescription"] a[href^="http"]',
    '[class*="embedTitle"] a[href^="http"]',
    '[class*="embedFieldValue"] a[href^="http"]'
].join(", ");

const INTERNAL_DISCORD_LINK_RE = /^https?:\/\/(?:(?:ptb|canary)\.)?discord(?:app)?\.com\/channels\//i;

let observer: MutationObserver | null = null;
let rafId: number | null = null;
let blocklistInterval: ReturnType<typeof setInterval> | null = null;
const activeUnsubscribers = new Map<HTMLElement, () => void>();
const bypassOnceAnchors = new WeakSet<HTMLAnchorElement>();

function createBadgeSvg(status: ScanStatus): SVGSVGElement {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("width", "11");
    svg.setAttribute("height", "11");
    svg.setAttribute("viewBox", "0 0 14 14");
    svg.setAttribute("aria-hidden", "true");
    svg.classList.add("vc-ap-svg");

    if (status === "danger") {
        const poly = document.createElementNS(SVG_NS, "polygon");
        poly.setAttribute("points", "7,1 13,7 7,13 1,7");
        poly.setAttribute("fill", "#f23f43");
        poly.setAttribute("stroke", "rgba(0,0,0,0.35)");
        poly.setAttribute("stroke-width", "0.9");
        svg.appendChild(poly);
        return svg;
    }

    if (status === "redirect" || status === "warning") {
        const poly = document.createElementNS(SVG_NS, "polygon");
        poly.setAttribute("points", "7,1.4 13,12.2 1,12.2");
        poly.setAttribute("fill", "#f0b232");
        poly.setAttribute("stroke", "rgba(0,0,0,0.35)");
        poly.setAttribute("stroke-width", "0.9");
        poly.setAttribute("stroke-linejoin", "round");
        svg.appendChild(poly);
        return svg;
    }

    if (status === "safe") {
        const circle = document.createElementNS(SVG_NS, "circle");
        circle.setAttribute("cx", "7");
        circle.setAttribute("cy", "7");
        circle.setAttribute("r", "5.2");
        circle.setAttribute("fill", "#23a55a");
        circle.setAttribute("stroke", "rgba(0,0,0,0.3)");
        circle.setAttribute("stroke-width", "0.9");
        svg.appendChild(circle);
        return svg;
    }

    svg.classList.add("vc-ap-pulse");
    const circle = document.createElementNS(SVG_NS, "circle");
    circle.setAttribute("cx", "7");
    circle.setAttribute("cy", "7");
    circle.setAttribute("r", "4.6");
    circle.setAttribute("fill", "#80848e");
    svg.appendChild(circle);
    return svg;
}

function buildTooltip(result: UrlScanResult): string {
    const str = t();
    const label = getStatusLabel(result.status);
    if (result.status === "scanning") {
        return str.tooltipChecking(result.domain);
    }

    const details: string[] = [];
    if (result.reasons.length > 0) {
        details.push(result.reasons.slice(0, 2).join("; "));
    } else if (result.isTrusted) {
        details.push(str.tooltipTrusted);
    }

    if (result.vt?.found) {
        details.push(`VT: ${result.vt.malicious}/${result.vt.malicious + result.vt.suspicious + result.vt.harmless + result.vt.undetected}`);
    }

    const suffix = details.length ? ` — ${details.join(" | ")}` : "";
    return `AntiPhishing: ${label}${suffix}\n${str.tooltipClickReport}`;
}

function updateBadgeElement(badge: HTMLElement, result: UrlScanResult) {
    badge.className = `vc-ap-badge vc-ap-badge-${result.status}`;
    badge.title = buildTooltip(result);
    badge.replaceChildren(createBadgeSvg(result.status));
}

function decorateAnchor(anchor: HTMLAnchorElement) {
    if (anchor.dataset.vcApBound === "1") return;
    if (anchor.querySelector("img, video, canvas")) return;

    const href = anchor.getAttribute("href") ?? "";
    if (!/^https?:\/\//i.test(href) || INTERNAL_DISCORD_LINK_RE.test(href)) return;

    const visibleText = (anchor.textContent ?? "").trim();
    const key = getUrlCacheKey(href, visibleText);

    anchor.dataset.vcApBound = "1";
    anchor.dataset.vcApKey = key;

    const badge = document.createElement("span");
    badge.className = "vc-ap-badge vc-ap-badge-scanning";
    badge.setAttribute("role", "button");
    badge.setAttribute("tabindex", "0");
    badge.title = t().tooltipCheckingGeneric;
    badge.appendChild(createBadgeSvg("scanning"));

    const openReport = (e: Event) => {
        e.preventDefault();
        e.stopPropagation();
        const latest = getCachedUrlScan(key);
        if (latest) {
            openUrlReportModal(latest, visibleText);
        } else {
            void scanUrl(href, visibleText).then(res => openUrlReportModal(res, visibleText));
        }
    };

    badge.addEventListener("click", openReport);
    badge.addEventListener("keydown", e => {
        if (e.key === "Enter" || e.key === " ") openReport(e);
    });

    anchor.insertAdjacentElement("afterend", badge);

    const unsub = subscribeUrlScan(key, res => {
        if (!badge.isConnected) {
            unsub();
            activeUnsubscribers.delete(badge);
            return;
        }
        updateBadgeElement(badge, res);
    });
    activeUnsubscribers.set(badge, unsub);

    const cached = getCachedUrlScan(key);
    if (cached) {
        updateBadgeElement(badge, cached);
    } else {
        void scanUrl(href, visibleText);
    }
}

function cleanupDetachedSubscriptions() {
    for (const [badge, unsub] of activeUnsubscribers) {
        if (!badge.isConnected) {
            unsub();
            activeUnsubscribers.delete(badge);
        }
    }
}

function clearAllRenderedBadges() {
    for (const [badge, unsub] of activeUnsubscribers) {
        unsub();
        badge.remove();
    }
    activeUnsubscribers.clear();

    for (const anchor of document.querySelectorAll<HTMLAnchorElement>('a[data-vc-ap-bound="1"]')) {
        delete anchor.dataset.vcApBound;
        delete anchor.dataset.vcApKey;
    }
}

function scanVisibleLinks() {
    cleanupDetachedSubscriptions();
    const anchors = document.querySelectorAll<HTMLAnchorElement>(LINK_SELECTOR);
    for (const anchor of anchors) {
        decorateAnchor(anchor);
    }
}

function scheduleDomScan() {
    if (rafId !== null) return;
    rafId = requestAnimationFrame(() => {
        rafId = null;
        scanVisibleLinks();
    });
}

function handleDocumentClick(e: MouseEvent) {
    if (e.button !== 0) return;
    const target = e.target as HTMLElement | null;
    if (!target || target.closest(".vc-ap-badge")) return;

    const anchor = target.closest<HTMLAnchorElement>('a[data-vc-ap-bound="1"]');
    if (!anchor) return;

    if (bypassOnceAnchors.has(anchor)) {
        bypassOnceAnchors.delete(anchor);
        return;
    }

    const key = anchor.dataset.vcApKey;
    if (!key) return;
    const result = getCachedUrlScan(key);
    if (!result) return;

    const shouldBlockDanger = result.status === "danger" && settings.store.warnOnDangerousClick;
    const shouldBlockRedirect = (result.status === "redirect" || result.status === "warning") && settings.store.warnOnRedirectClick;

    if (!shouldBlockDanger && !shouldBlockRedirect) return;

    e.preventDefault();
    e.stopPropagation();

    openLinkWarningModal(result, () => {
        if (VencordNative?.native?.openExternal) {
            VencordNative.native.openExternal(result.url);
        } else {
            bypassOnceAnchors.add(anchor);
            anchor.click();
        }
    });
}

const SettingsHeader = ErrorBoundary.wrap(() => {
    const [stats, setStats] = useState<BlocklistStats | null>(null);
    const [refreshing, setRefreshing] = useState(false);
    const str = t();

    useEffect(() => {
        void fetchBlocklistStats().then(setStats);
    }, []);

    return (
        <div className="vc-ap-modal-body" style={{ marginBottom: 16 }}>
            <div className="vc-ap-status-banner">
                <StatusShapeIcon status="safe" size={12} />
                <span>{str.statusSafe}</span>
                <span style={{ opacity: 0.4 }}>|</span>
                <StatusShapeIcon status="redirect" size={12} />
                <span>{str.legendRedirectWarn}</span>
                <span style={{ opacity: 0.4 }}>|</span>
                <StatusShapeIcon status="danger" size={12} />
                <span>{str.legendDanger}</span>
            </div>

            <div className="vc-ap-engines">
                <div className="vc-ap-engine-row">
                    <span>{str.statsLoadedDomains}</span>
                    <span>
                        {stats ? stats.totalDomains.toLocaleString() : "—"}
                    </span>
                </div>
                {stats && Object.entries(stats.sources).map(([name, count]) => (
                    <div key={name} className="vc-ap-engine-row">
                        <span>• {name}</span>
                        <span>{count.toLocaleString()}</span>
                    </div>
                ))}
            </div>

            <div style={{ display: "flex", gap: 8 }}>
                <button
                    type="button"
                    className="vc-ap-attach-pill"
                    disabled={refreshing}
                    onClick={async () => {
                        setRefreshing(true);
                        const updated = await initBlocklists(true);
                        setStats(updated);
                        setRefreshing(false);
                        showToast({
                            text: updated
                                ? str.toastListsUpdated(updated.totalDomains.toLocaleString())
                                : str.toastListsFailed,
                            variant: updated ? "success" : "critical"
                        });
                    }}
                >
                    {refreshing ? str.btnRefreshingLists : str.btnRefreshLists}
                </button>
                <button
                    type="button"
                    className="vc-ap-attach-pill"
                    onClick={() => {
                        clearScanCaches();
                        showToast({ text: str.toastCacheCleared, variant: "success" });
                    }}
                >
                    {str.btnClearCache}
                </button>
            </div>
        </div>
    );
}, { noop: true });

export default definePlugin({
    name: "AntiPhishing",
    description: "Link and attachment (SHA-256) security scanner with local phishing lists, heuristics, redirect expansion, URLhaus, MalwareBazaar, and VirusTotal status badges.",
    authors: [{ name: "Giraf1k", id: 831099667050922035n }],
    dependencies: ["MessageAccessoriesAPI"],
    settings,
    settingsAboutComponent: () => <SettingsHeader />,

    renderMessageAccessory(props) {
        return <AttachmentGuardAccessory message={props.message} />;
    },

    start() {
        setOnLanguageChange(() => {
            clearScanCaches();
            clearAllRenderedBadges();
            scheduleDomScan();
        });

        void initBlocklists(false);
        blocklistInterval = setInterval(() => {
            void initBlocklists(false);
        }, 6 * 60 * 60 * 1000);

        document.addEventListener("click", handleDocumentClick, true);

        observer = new MutationObserver(scheduleDomScan);
        observer.observe(document.body, { childList: true, subtree: true });

        scanVisibleLinks();
    },

    stop() {
        setOnLanguageChange(null);
        document.removeEventListener("click", handleDocumentClick, true);

        if (observer) {
            observer.disconnect();
            observer = null;
        }
        if (rafId !== null) {
            cancelAnimationFrame(rafId);
            rafId = null;
        }
        if (blocklistInterval) {
            clearInterval(blocklistInterval);
            blocklistInterval = null;
        }

        clearAllRenderedBadges();
    }
});
