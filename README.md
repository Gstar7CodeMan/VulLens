# VulnLens — Global Threat Radar & Predictive Secure Coding Workbench

**100% browser-local, zero-backend open-source SOC workbench for live multi-source vulnerability intelligence (OSV, NIST NVD 2.0, CISA KEV), ServiceNow VIT reconciliation, build-drift detection, and OWASP Top 10:2021 secure coding remediation.**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Zero Backend](https://img.shields.io/badge/Architecture-100%25_Browser--Local-10B981.svg)](#strict-zero-backend--public-hosting-security)
[![CSP Hardened](https://img.shields.io/badge/CSP-Strict_Connect--Src-38BDF8.svg)](#strict-zero-backend--public-hosting-security)
[![TypeScript](https://img.shields.io/badge/TypeScript-React_19-3178C6.svg)](https://www.typescriptlang.org/)
[![Audited by Antigravity](https://img.shields.io/badge/Security-Audited_by_Antigravity-111113.svg)](#strict-zero-backend--public-hosting-security)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-A78BFA.svg)](./CONTRIBUTING.md)

---

## Strict Zero-Backend & Public-Hosting Security

VulnLens is architected to be hosted safely on static public infrastructure (such as **GitHub Pages**) with zero server components, zero credentials, and zero data exfiltration:

- **Strict Content Security Policy (CSP)**: `index.html` enforces a strict CSP allowing `connect-src` **only** to `'self'`, `https://api.osv.dev`, `https://api.deps.dev`, `https://storage.googleapis.com`, `https://services.nvd.nist.gov`, `https://www.cisa.gov`, `https://raw.githubusercontent.com`, `https://api.github.com`, and `https://api.first.org`.
- **Zero External CDN Dependencies**: All UI fonts (`@fontsource/plus-jakarta-sans`, `@fontsource/jetbrains-mono`) and assets are bundled locally by Vite.
- **Untrusted Input Hardening**: External CVE descriptions, package names, and uploaded ServiceNow CSV fields are rendered strictly through React text nodes (zero `dangerouslySetInnerHTML`), external URLs are scheme-validated, and CSV exports neutralize formula-injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).
- **Browser-Local IndexedDB Storage**: Workspaces, custom Tech Stack Profiles, radar caches, OSV advisories keyed by `(id, modified)`, and local triage notes persist strictly in IndexedDB with one-click **Export (.json)**, **Import (.json)**, and **Wipe Local Data**.
- **Air-Gap Kill-Switch**: Toggling **Air-Gap** immediately halts auto-refresh timers and blocks all external `fetch()`, `XMLHttpRequest`, and `sendBeacon` calls at the browser guard layer, logging every blocked attempt in **Privacy & Audit**.
- **Independent Security & Architecture Review**: Audited by **Antigravity** (CSP, Air-Gap egress guard, external link sanitization, and zero-vulnerability dependency check).

---

## Key Capabilities

### 1. Global Live Vulnerability Radar
- **Intelligence Source Toggle**: Switch between `Unified (OSV + NVD + CISA KEV)`, `OSV.dev Advisories`, `NIST NVD 2.0`, and `CISA KEV Only`.
- **Custom Tech-Stack Profiler**: Filter live vulnerabilities across `npm`, `PyPI`, `Maven`, `Go`, `crates.io`, `NuGet`, `Debian`, and `Alpine` using built-in or user-created profiles (e.g., *Java + Spring + Docker*, *TypeScript + Node + React*, *Python Data / API*) saved to IndexedDB.
- **Configurable Auto-Refresh Engine**: Choose `Manual`, `Every 5m`, `Every 15m`, or `Every 30m` with a live countdown timer, last-synced timestamp, manual **Refresh Now**, and graceful CORS fallbacks.
- **Public Feed Ingestion**: Reads OSV GCS change-logs (`storage.googleapis.com/osv-vulnerabilities/{Ecosystem}/modified_id.csv` and `/{ID}.json`), NIST NVD 2.0 (`services.nvd.nist.gov/rest/json/cves/2.0`), and CISA KEV JSON.

### 2. Multi-Source Local Repo & Enterprise Dump Correlator
- One-click **Load Sample Enterprise Repo + ServiceNow VIT Dump** sandbox for instant evaluation.
- Drag-and-drop or paste `package.json`, `package-lock.json` (v1/v2/v3), `pom.xml` (resolving `<properties>`), `build.gradle`, `requirements.txt`, `Dockerfile`, ServiceNow VIT CSV/JSON, and JFrog Xray / Prisma Cloud JSON exports.
- Batches parsed coordinates to `POST https://api.osv.dev/v1/querybatch` (preserving exact array index mapping and `next_page_token` pagination) and classifies findings into:
  - `PREDICTED_EARLY` — Flagged ahead of ServiceNow VIT creation
  - `ACTIVE_VIT` — Confirmed in both codebase manifest and ServiceNow VIT
  - `BUILD_DRIFT` — Patched in Git manifest, still stale in JFrog/Prisma or ServiceNow VIT
  - `BASE_IMAGE_RISK` — EOL, deprecated, or unpinned `Dockerfile` `FROM` tag

### 3. Modular OWASP Top 10:2021 & Secure Coding Comparator
- Community-maintainable JSON rule packs under [`src/rules/`](./src/rules):
  - `java-spring.json`
  - `typescript-node.json`
  - `python-api.json`
  - `dockerfile.json`
  - `cloud-iac.json`
  - `owasp-cwe-map.json`
- Side-by-side **Vulnerable Code vs. Secure Fix** diffs plus copy-ready version-bump diffs.

### 4. Executive Security Reporting & AppSec Ticket Exporters
- **Executive Vulnerability Intelligence Reports (PDF & JSON)**: Generate boardroom-ready multi-page **Executive PDF** reports and schema-versioned **Executive JSON** reports 100% locally in the browser—covering overall risk grade & posture score, CISA KEV & SLA aging metrics, prioritized remediation queue, OWASP Top 10/ASVS breakdown, profile-matched Global Threat Radar advisories, and a zero-exfiltration privacy attestation.
- Slide-over detail drawer with **CVSS**, **EPSS exploit probability**, **OWASP Top 10:2021 + ASVS 4.0** mapping, affected version ranges, and local IndexedDB triage notes.
- One-click **Copy GitHub Issue**, **Copy Azure DevOps Work Item**, **Action Plan (.md)**, **CSV (Formula-Safe)**, and **Email Summary Draft** exports.

---

## Quick Start

```bash
git clone https://github.com/<your-org>/vulnlens.git
cd vulnlens
npm install
npm run dev
```

### Build & Verify

```bash
npm run lint   # TypeScript type-checking
npm run build  # Static production bundle in dist/ (GitHub Pages ready)
```

---

## Contributing

Contributions are welcome — especially new rules in `src/rules/*.json`, additional manifest parsers, and scanner adapters. See [`CONTRIBUTING.md`](./CONTRIBUTING.md) for guidelines.

## License

Licensed under the [Apache License 2.0](./LICENSE).
