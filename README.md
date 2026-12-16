# VulnLens — Browser-Local Security Workbench & Global Threat Radar

**100% browser-local, zero-backend open-source vulnerability intelligence workbench uniting JFrog Xray, GitHub Advisories (GHSA), NIST NVD 2.0, OSV, CISA KEV, ServiceNow VIT reconciliation, Library Version Advisor, and OWASP Top 10:2021 hardened code fixes.**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Zero Backend](https://img.shields.io/badge/Architecture-100%25_Browser--Local-10B981.svg)](#strict-zero-backend--public-hosting-security)
[![CSP Hardened](https://img.shields.io/badge/CSP-Strict_Connect--Src-38BDF8.svg)](#strict-zero-backend--public-hosting-security)
[![TypeScript](https://img.shields.io/badge/TypeScript-React_19-3178C6.svg)](https://www.typescriptlang.org/)
[![Audited by Antigravity](https://img.shields.io/badge/Security-Audited_by_Antigravity-111113.svg)](#strict-zero-backend--public-hosting-security)
[![Security Policy](https://img.shields.io/badge/Security-Policy-0071E3.svg)](./SECURITY.md)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-A78BFA.svg)](./CONTRIBUTING.md)

---

## Strict Zero-Backend & Public-Hosting Security

VulnLens is architected to be hosted safely on static public infrastructure (such as **GitHub Pages**) with zero server components, zero credentials, and zero data exfiltration:

- **Strict Content Security Policy (CSP)**: `index.html` enforces a strict CSP allowing `connect-src` **only** to `'self'`, `https://api.osv.dev`, `https://api.deps.dev`, `https://storage.googleapis.com`, `https://services.nvd.nist.gov`, `https://www.cisa.gov`, `https://raw.githubusercontent.com`, `https://api.github.com`, and `https://api.first.org`.
- **Zero External CDN Dependencies**: All UI fonts (`@fontsource/plus-jakarta-sans`, `@fontsource/jetbrains-mono`) and assets are bundled locally by Vite.
- **Untrusted Input Hardening**: External CVE descriptions, package names, and uploaded ServiceNow CSV fields are rendered strictly through React text nodes (zero `dangerouslySetInnerHTML`), external URLs are scheme-validated (`https:`/`http:` only), XML `DOCTYPE`/`ENTITY` payloads are blocked, and CSV exports neutralize formula-injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).
- **Browser-Local IndexedDB Storage**: Workspaces, custom Tech Stack Profiles, radar caches, OSV advisories keyed by `(id, modified)`, and local triage notes persist strictly in IndexedDB with one-click **Export (.json)**, **Import (.json)**, and **Wipe Local Data**.
- **Verifiable Air-Gap Kill-Switch**: Toggling **Air-Gap** immediately halts auto-refresh timers and blocks all external `fetch()`, `XMLHttpRequest`, and `sendBeacon` calls at the browser guard layer, logging every blocked attempt in **Privacy & Audit**.
- **Built-In 5-Point System Verification**: Run **Verify** anytime inside the app to test offline correlation, Air-Gap blocking, live OSV connectivity, CVSS alert rules, and URL sanitization + playbook integrity.
- **Security & Architecture Review**: Audited by **Antigravity** (CSP alignment, Air-Gap egress guard, defense-in-depth URL sanitization, and zero-vulnerability dependency check).

---

## Workspace Pages & Capabilities

### 1. Home & Role Profiles
- Clean entry point explaining how VulnLens bridges **JFrog Xray**, **GitHub**, **ServiceNow VITs**, and live CVE feeds—with one-click role entry for **Developer**, **Security Eng**, **Architect**, **Product Owner**, and **Manager**.

### 2. Repo Queue & ServiceNow VIT Reconciliation
- One-click **Load Sample Enterprise Repo** sandbox (`pom.xml`, `package.json`, `requirements.txt`, `Dockerfile`, ServiceNow VIT CSV, JFrog Xray JSON) for instant evaluation.
- Drag-and-drop or paste `package.json`, `package-lock.json` (v1/v2/v3), `pom.xml`, `build.gradle`, `requirements.txt`, `Dockerfile`, ServiceNow VIT CSV/JSON, and JFrog Xray / Prisma Cloud JSON exports locally.
- Classifies every finding into `PREDICTED_EARLY`, `ACTIVE_VIT`, `BUILD_DRIFT`, or `BASE_IMAGE_RISK` with **First Found & Age**, SLA tracking, CISA KEV flags, Manager executive pivot matrices, and exports (**Executive PDF**, **Executive JSON**, **SARIF 2.1.0**, **CycloneDX 1.5 SBOM + VEX**, **Action Plan Markdown**, and **Formula-Safe CSV**).

### 3. Global Threat Radar (OSS, Cloud & IaC)
- Live multi-source advisories from **GitHub Security Advisories (GHSA)**, **NIST NVD 2.0**, **OSV.dev**, and **CISA KEV** with `First Found / Published` timestamps and automatic cross-highlighting against your uploaded repository.
- Covers **Cloud / IaC** (HashiCorp, Azure, AWS, Kubernetes, Terraform) alongside `Maven`, `npm`, `PyPI`, `Go`, `crates.io`, `NuGet`, `Debian`, and `Alpine`, with customizable Tech Stack Profiles and configurable refresh cadence.

### 4. Library Version Advisor
- Check any Maven, npm, PyPI, Go, Rust, or NuGet library against Open Source Insights (`api.deps.dev`) and OSV to pick a verified clean upgrade version, inspect release history, review supply-chain guardrails, and copy manifest snippets before editing build files.

### 5. Hardened Code Fixes & Staging Checks
- Community-maintainable JSON rule packs under [`src/rules/`](./src/rules):
  - `java-spring.json`
  - `typescript-node.json`
  - `python-api.json`
  - `dockerfile.json`
  - `cloud-iac.json`
  - `owasp-cwe-map.json`
- Side-by-side **Vulnerable Code vs. Hardened Fix** diffs plus benign staging verification checklists.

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

## Open-Source Governance & Security

- **Security Policy & Private Disclosure**: See [`SECURITY.md`](./SECURITY.md)
- **Contributing Guidelines**: See [`CONTRIBUTING.md`](./CONTRIBUTING.md)
- **Code of Conduct**: See [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md)
- **Automated Updates & Scanning**: Configured via [`.github/dependabot.yml`](./.github/dependabot.yml), [`.github/workflows/ci.yml`](./.github/workflows/ci.yml), [`.github/workflows/codeql.yml`](./.github/workflows/codeql.yml), and [`.github/workflows/deploy-pages.yml`](./.github/workflows/deploy-pages.yml).

## License

Licensed under the [Apache License 2.0](./LICENSE).
