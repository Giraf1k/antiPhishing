/*
 * Vencord, a Discord client mod
 * Copyright (c) 2026 Vendicated and contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import ErrorBoundary from "@components/ErrorBoundary";
import { copyWithToast } from "@utils/discord";
import { isTruthy } from "@utils/guards";
import { Modal, openModal, React, Tooltip, useEffect, useState } from "@webpack/common";

import { t } from "./i18n";
import {
    type AttachmentScanResult,
    getCachedAttachmentScan,
    scanAttachmentItem,
    type ScanStatus,
    scanUrl,
    shouldAutoRenderAttachment,
    subscribeAttachmentScan,
    subscribeUrlScan,
    type UrlScanResult
} from "./scanner";
import { settings } from "./settings";

export function StatusShapeIcon({ status, size = 12 }: { status: ScanStatus; size?: number; }) {
    if (status === "danger") {
        return (
            <svg width={size} height={size} viewBox="0 0 14 14" aria-hidden="true" className="vc-ap-svg">
                <polygon points="7,1 13,7 7,13 1,7" fill="#f23f43" stroke="rgba(0,0,0,0.35)" strokeWidth="0.9" />
            </svg>
        );
    }

    if (status === "redirect" || status === "warning") {
        return (
            <svg width={size} height={size} viewBox="0 0 14 14" aria-hidden="true" className="vc-ap-svg">
                <polygon points="7,1.4 13,12.2 1,12.2" fill="#f0b232" stroke="rgba(0,0,0,0.35)" strokeWidth="0.9" strokeLinejoin="round" />
            </svg>
        );
    }

    if (status === "safe") {
        return (
            <svg width={size} height={size} viewBox="0 0 14 14" aria-hidden="true" className="vc-ap-svg">
                <circle cx="7" cy="7" r="5.2" fill="#23a55a" stroke="rgba(0,0,0,0.3)" strokeWidth="0.9" />
            </svg>
        );
    }

    return (
        <svg width={size} height={size} viewBox="0 0 14 14" aria-hidden="true" className="vc-ap-svg vc-ap-pulse">
            <circle cx="7" cy="7" r="4.6" fill="#80848e" />
        </svg>
    );
}

export function getStatusLabel(status: ScanStatus): string {
    const str = t();
    switch (status) {
        case "safe": return str.statusSafe;
        case "redirect": return str.statusRedirect;
        case "warning": return str.statusWarning;
        case "danger": return str.statusDanger;
        default: return str.statusScanning;
    }
}

function formatBytes(bytes: number): string {
    const str = t();
    if (!bytes || bytes <= 0) return "—";
    if (bytes < 1024) return `${bytes} ${str.unitBytes}`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} ${str.unitKb}`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} ${str.unitMb}`;
}

function openExternalUrl(url: string) {
    if (VencordNative?.native?.openExternal) {
        VencordNative.native.openExternal(url);
    } else {
        window.open(url, "_blank", "noopener,noreferrer");
    }
}

async function getVirusTotalUrlPage(url: string, guiUrl?: string): Promise<string> {
    if (guiUrl) return guiUrl;

    try {
        const canonical = new URL(url).href;
        const data = new TextEncoder().encode(canonical);
        const hashBuffer = await crypto.subtle.digest("SHA-256", data);
        const sha256 = Array.from(new Uint8Array(hashBuffer))
            .map(b => b.toString(16).padStart(2, "0"))
            .join("");
        return `https://www.virustotal.com/gui/url/${sha256}`;
    } catch {
        return `https://www.virustotal.com/gui/search/${encodeURIComponent(url)}`;
    }
}

function UrlReportBody({ initialResult, visibleText, transitionState, onClose }: { initialResult: UrlScanResult; visibleText?: string; transitionState: number; onClose: () => void; }) {
    const [result, setResult] = useState<UrlScanResult>(initialResult);
    const [submitting, setSubmitting] = useState(false);
    const str = t();

    useEffect(() => {
        return subscribeUrlScan(initialResult.key, setResult);
    }, [initialResult.key]);

    const hasVtKey = Boolean(settings.store.virusTotalApiKey.trim());
    const canSubmitExactUrl = hasVtKey && Boolean(result.vt) && (!result.vt?.found || result.vt?.scope === "domain") && !result.vt?.submitted;
    const vtButtonText = submitting
        ? str.btnScanningVt
        : !hasVtKey
            ? str.btnRescan
            : canSubmitExactUrl
                ? str.btnSubmitVt
                : result.vt?.submitted && !result.vt.found
                    ? str.btnCheckVtStatus
                    : str.btnCheckVt;

    return (
        <Modal
            transitionState={transitionState}
            onClose={onClose}
            title={str.urlModalTitle}
            size="md"
            actions={[
                {
                    text: vtButtonText,
                    variant: "secondary",
                    disabled: submitting,
                    onClick: () => {
                        setSubmitting(true);
                        void scanUrl(result.url, visibleText, {
                            force: true,
                            forceVt: hasVtKey && !canSubmitExactUrl,
                            submitVt: canSubmitExactUrl
                        }).finally(() => setSubmitting(false));
                    }
                },
                {
                    text: str.btnOpenVt,
                    variant: "secondary",
                    onClick: () => {
                        void getVirusTotalUrlPage(result.finalUrl || result.url, result.vt?.guiUrl).then(openExternalUrl);
                    }
                },
                {
                    text: str.btnClose,
                    variant: "primary",
                    onClick: onClose
                }
            ]}
        >
            <div className="vc-ap-modal-body">
                <div className={`vc-ap-status-banner vc-ap-status-${result.status}`}>
                    <StatusShapeIcon status={result.status} size={16} />
                    <strong>{getStatusLabel(result.status)}</strong>
                    {result.isTrusted && <span className="vc-ap-pill-tag">{str.trustedTag}</span>}
                </div>

                <div className="vc-ap-section">
                    <div className="vc-ap-label">{str.labelOriginalUrl}</div>
                    <div className="vc-ap-code-box">{result.url}</div>
                </div>

                {result.redirectChain.length > 1 && (
                    <div className="vc-ap-section">
                        <div className="vc-ap-label">{str.labelRedirectChain(result.redirectChain.length - 1)}</div>
                        <div className="vc-ap-code-box">
                            {result.redirectChain.map((hop, idx) => (
                                <div key={`${idx}-${hop}`} className="vc-ap-hop">
                                    {idx === 0 ? "→ " : `${idx}. `}{hop}
                                </div>
                            ))}
                        </div>
                    </div>
                )}

                {result.reasons.length > 0 && (
                    <div className="vc-ap-section">
                        <div className="vc-ap-label">{str.labelReasons}</div>
                        <ul className="vc-ap-list">
                            {result.reasons.map((reason, idx) => (
                                <li key={idx}>{reason}</li>
                            ))}
                        </ul>
                    </div>
                )}

                <div className="vc-ap-section">
                    <div className="vc-ap-label">{str.labelSources}</div>
                    <div className="vc-ap-engines">
                        <div className="vc-ap-engine-row">
                            <span>{str.engineLocalDb}</span>
                            <span>{result.blocklist?.matched ? str.engineLocalFound(result.blocklist.source ?? "") : settings.store.enableLocalBlocklists ? str.statusSafe : str.engineDisabled}</span>
                        </div>
                        <div className="vc-ap-engine-row">
                            <span>{str.engineUrlHaus}</span>
                            <span>
                                {result.urlhaus
                                    ? result.urlhaus.found
                                        ? str.engineThreat(result.urlhaus.threat ?? "malware")
                                        : result.urlhaus.error ?? str.statusSafe
                                    : settings.store.abuseChAuthKey.trim() ? str.engineNotChecked : str.engineNoAuthKey}
                            </span>
                        </div>
                        <div className="vc-ap-engine-row">
                            <span>VirusTotal</span>
                            <span>
                                {result.vt
                                    ? result.vt.found
                                        ? str.engineVtStats(result.vt.malicious, result.vt.suspicious, result.vt.harmless, result.vt.scope === "domain")
                                        : result.vt.error ?? str.engineVtNotFound
                                    : hasVtKey ? str.engineVtManualHint : str.engineNoApiKey}
                            </span>
                        </div>
                    </div>
                </div>
            </div>
        </Modal>
    );
}

export function openUrlReportModal(result: UrlScanResult, visibleText?: string) {
    openModal(props => (
        <ErrorBoundary>
            <UrlReportBody initialResult={result} visibleText={visibleText} transitionState={props.transitionState} onClose={props.onClose} />
        </ErrorBoundary>
    ));
}

export function openLinkWarningModal(result: UrlScanResult, onProceed: () => void) {
    const isDanger = result.status === "danger";
    const str = t();

    openModal(props => (
        <ErrorBoundary>
            <Modal
                {...props}
                title={isDanger ? str.warnDangerTitle : str.warnRedirectTitle}
                size="md"
                actions={[
                    {
                        text: str.btnCancel,
                        variant: "primary",
                        onClick: props.onClose
                    },
                    {
                        text: str.btnProceedAnyway,
                        variant: "critical-secondary",
                        onClick: () => {
                            props.onClose();
                            onProceed();
                        }
                    }
                ]}
            >
                <div className="vc-ap-modal-body">
                    <div className={`vc-ap-status-banner vc-ap-status-${result.status}`}>
                        <StatusShapeIcon status={result.status} size={16} />
                        <strong>{getStatusLabel(result.status)}</strong>
                    </div>

                    <div className="vc-ap-section">
                        <div className="vc-ap-label">{str.labelDestination}</div>
                        <div className="vc-ap-code-box">{result.url}</div>
                    </div>

                    {result.finalUrl && result.finalUrl !== result.url && (
                        <div className="vc-ap-section">
                            <div className="vc-ap-label">{str.labelFinalDestination}</div>
                            <div className="vc-ap-code-box">{result.finalUrl}</div>
                        </div>
                    )}

                    {result.reasons.length > 0 && (
                        <div className="vc-ap-section">
                            <div className="vc-ap-label">{str.labelWhyFlagged}</div>
                            <ul className="vc-ap-list">
                                {result.reasons.map((r, i) => <li key={i}>{r}</li>)}
                            </ul>
                        </div>
                    )}
                </div>
            </Modal>
        </ErrorBoundary>
    ));
}

function AttachmentReportBody({ initialResult, transitionState, onClose }: { initialResult: AttachmentScanResult; transitionState: number; onClose: () => void; }) {
    const [result, setResult] = useState<AttachmentScanResult>(initialResult);
    const str = t();

    useEffect(() => {
        return subscribeAttachmentScan(initialResult.id, setResult);
    }, [initialResult.id]);

    return (
        <Modal
            transitionState={transitionState}
            onClose={onClose}
            title={str.fileModalTitle}
            size="md"
            actions={[
                {
                    text: result.sha256 ? str.btnRecheckHash : str.btnScanSha256,
                    variant: "secondary",
                    onClick: () => {
                        void scanAttachmentItem({
                            id: result.id,
                            filename: result.filename,
                            url: result.url,
                            size: result.size
                        }, { force: true });
                    }
                },
                result.sha256 && {
                    text: str.btnCopySha256,
                    variant: "secondary",
                    onClick: () => copyWithToast(result.sha256!, str.toastShaCopied)
                },
                result.sha256 && {
                    text: str.btnOpenVt,
                    variant: "secondary",
                    onClick: () => openExternalUrl(`https://www.virustotal.com/gui/file/${result.sha256}`)
                },
                {
                    text: str.btnClose,
                    variant: "primary",
                    onClick: onClose
                }
            ].filter(isTruthy)}
        >
            <div className="vc-ap-modal-body">
                <div className={`vc-ap-status-banner vc-ap-status-${result.status}`}>
                    <StatusShapeIcon status={result.status} size={16} />
                    <strong>{getStatusLabel(result.status)}</strong>
                    <span className="vc-ap-pill-tag">{formatBytes(result.size)}</span>
                </div>

                <div className="vc-ap-section">
                    <div className="vc-ap-label">{str.labelFile}</div>
                    <div className="vc-ap-code-box">{result.filename}</div>
                </div>

                <div className="vc-ap-section">
                    <div className="vc-ap-label">SHA-256</div>
                    <div className="vc-ap-code-box">
                        {result.sha256 ?? (result.status === "scanning" ? str.hashComputing : result.tooLarge ? str.hashSkippedLarge : str.hashNotComputed)}
                    </div>
                </div>

                {result.reasons.length > 0 && (
                    <div className="vc-ap-section">
                        <div className="vc-ap-label">{str.labelReasons}</div>
                        <ul className="vc-ap-list">
                            {result.reasons.map((r, i) => <li key={i}>{r}</li>)}
                        </ul>
                    </div>
                )}

                <div className="vc-ap-section">
                    <div className="vc-ap-label">{str.labelAvEngines}</div>
                    <div className="vc-ap-engines">
                        <div className="vc-ap-engine-row">
                            <span>VirusTotal (SHA-256)</span>
                            <span>
                                {result.vt
                                    ? result.vt.found
                                        ? str.engineVtStats(result.vt.malicious, result.vt.suspicious, result.vt.harmless, false)
                                        : result.vt.error ?? str.engineVtFileNotFound
                                    : settings.store.virusTotalApiKey.trim() ? str.engineNotChecked : str.engineNoApiKey}
                            </span>
                        </div>
                        <div className="vc-ap-engine-row">
                            <span>MalwareBazaar (abuse.ch)</span>
                            <span>
                                {result.malwareBazaar
                                    ? result.malwareBazaar.found
                                        ? str.engineMalwareFound(result.malwareBazaar.signature)
                                        : result.malwareBazaar.error ?? str.statusSafe
                                    : settings.store.abuseChAuthKey.trim() ? str.engineNotChecked : str.engineNoAuthKey}
                            </span>
                        </div>
                    </div>
                </div>

                {result.error && (
                    <div className="vc-ap-error">{str.labelError(result.error)}</div>
                )}
            </div>
        </Modal>
    );
}

export function openAttachmentReportModal(result: AttachmentScanResult) {
    openModal(props => (
        <ErrorBoundary>
            <AttachmentReportBody initialResult={result} transitionState={props.transitionState} onClose={props.onClose} />
        </ErrorBoundary>
    ));
}

function AttachmentBadgeItem({ attachment }: { attachment: { id: string; filename: string; url: string; size?: number; }; }) {
    const [result, setResult] = useState<AttachmentScanResult | undefined>(() => getCachedAttachmentScan(attachment.id));
    const str = t();

    useEffect(() => {
        const unsub = subscribeAttachmentScan(attachment.id, setResult);
        void scanAttachmentItem(attachment);
        return unsub;
    }, [attachment.id, attachment.url, attachment.filename]);

    const status: ScanStatus = result?.status ?? "scanning";
    const shortHash = result?.sha256 ? `${result.sha256.slice(0, 10)}…` : null;

    let subtitle = getStatusLabel(status);
    if (result?.vt?.found && result.vt.malicious > 0) {
        subtitle = str.pillVtDetects(result.vt.malicious);
    } else if (result?.malwareBazaar?.found) {
        subtitle = str.pillMbThreat(result.malwareBazaar.signature);
    } else if (result?.manualPending) {
        subtitle = str.pillClickSha;
    } else if (shortHash && status === "safe") {
        subtitle = `SHA-256: ${shortHash}`;
    } else if (result?.reasons[0]) {
        subtitle = result.reasons[0];
    }

    const tooltipText = result?.reasons.length
        ? `${getStatusLabel(status)}: ${result.reasons.join("; ")}`
        : result?.sha256
            ? str.pillTooltipHash(result.sha256)
            : str.pillTooltipScan;

    return (
        <Tooltip text={tooltipText}>
            {tooltipProps => (
                <button
                    {...tooltipProps}
                    type="button"
                    className={`vc-ap-attach-pill vc-ap-attach-${status}`}
                    onClick={e => {
                        e.stopPropagation();
                        if (result?.manualPending) {
                            void scanAttachmentItem(attachment, { force: true });
                        }
                        if (result) openAttachmentReportModal(result);
                    }}
                >
                    <StatusShapeIcon status={status} size={11} />
                    <span className="vc-ap-attach-name">{attachment.filename}</span>
                    <span className="vc-ap-attach-sep">•</span>
                    <span className="vc-ap-attach-meta">{subtitle}</span>
                </button>
            )}
        </Tooltip>
    );
}

export const AttachmentGuardAccessory = ErrorBoundary.wrap(({ message }: { message?: any; }) => {
    const attachments: Array<{ id: string; filename: string; url: string; size?: number; }> = message?.attachments ?? [];
    if (!attachments.length) return null;

    const visible = attachments.filter(att => att?.id && att?.url && att?.filename && shouldAutoRenderAttachment(att.filename));
    if (!visible.length) return null;

    return (
        <div className="vc-ap-attach-list">
            {visible.map(att => (
                <AttachmentBadgeItem key={att.id} attachment={att} />
            ))}
        </div>
    );
}, { noop: true });
