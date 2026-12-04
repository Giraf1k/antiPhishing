**English** | [Русский](README.ru.md)

# AntiPhishing (Vencord Userplugin)

A link and attachment (SHA-256) security scanner for [Vencord](https://vencord.dev/) that displays inline status badges right next to links and beneath file attachments.

## Status Badges

- **Green circle** — clean (`safe`).
- **Yellow triangle** — redirect, URL shortener, executable file, or low/possible false-positive detection (`redirect` / `warning`).
- **Red diamond** — phishing, IP logger, masked link spoofing, RLO/double file extension, or confirmed malware detection (`danger`).
- **Pulsing gray circle** — background scan in progress.

Clicking any badge opens a detailed report modal (full redirect chain, flagged reasons, engine verdicts, SHA-256 copy button, manual VirusTotal URL submission, and direct link to the VirusTotal report page).

## Features

- **Interface language toggle:** `English` (default) / `Русский` in plugin settings.
- **Works out of the box without API keys:**
  - Local phishing blocklists (`phish.sinking.yachts`, `Discord-AntiScam`, `Phishing.Database`), cached in the Electron main process for 6 hours.
  - Instant local heuristics: known IP loggers (never probed for redirects), masked link mismatches (`[discord.com](https://evil.xyz)`), Punycode (`xn--`), brand typosquatting, credentials (`@`) in URLs, and raw IP URLs.
  - Safe redirect resolution (`HEAD`, up to 5 hops, SSRF filter blocking private/loopback IPs) with full re-checking of the final destination.
  - Attachment guard via `MessageAccessoriesAPI`: detects Unicode RLO (`\u202e`), double extension spoofing (`.pdf.exe`, `.png.scr`, etc.), risky executable formats, and streams Discord CDN attachments to compute **SHA-256** locally within a configurable size limit.
- **Optional external threat intelligence APIs:**
  - **VirusTotal v3** (`x-apikey`) — checks URLs (automatically falling back to domain reputation if an exact URL hasn't been scanned yet, plus a manual **Submit URL to VT** action) and file SHA-256 hashes, with false-positive thresholds (`1–2` detections warn instead of hard-blocking).
  - **URLhaus & MalwareBazaar** — powered by a single free `Auth-Key` from [auth.abuse.ch](https://auth.abuse.ch/).
- **Click protection & performance:**
  - Confirmation modal before opening dangerous links (and optionally redirects).
  - Custom whitelist and blacklist domains.
  - In-memory caching and in-flight deduplication so identical links aren't scanned repeatedly.

## Installation

Make sure you have a source build of [Vencord](https://docs.vencord.dev/installing/custom-plugins/) set up.

```bash
cd /path/to/Vencord/src/userplugins
git clone git@github.com:Giraf1k/antiPhishing.git
# or via HTTPS:
# git clone https://github.com/Giraf1k/antiPhishing.git
```

Build Vencord (and run `pnpm inject` if you haven't injected yet):

```bash
cd /path/to/Vencord
pnpm build --dev
```

> **Important:** This plugin includes a `native.ts` Electron main-process module. After installing or updating, **fully quit Discord** (exit from the system tray / `Ctrl+Q`, not `Ctrl+R`) and launch it again, then enable **AntiPhishing** in `Settings → Vencord → Plugins`.

## Updating

```bash
cd /path/to/Vencord/src/userplugins/antiPhishing
git pull
cd /path/to/Vencord
pnpm build --dev
```

## License

[GPL-3.0-or-later](LICENSE)
