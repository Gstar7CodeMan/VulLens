#!/usr/bin/env node
/**
 * VulnLens Zero-Dependency GitHub Actions CI Scanner
 * Runs on GitHub's free Ubuntu runner (Node 20+) with zero external packages.
 * Scans local pom.xml, package.json, requirements.txt, and Dockerfile manifests,
 * queries public OSV.dev batch API + CISA KEV catalog, writes a Markdown Job Summary
 * + drag-and-drop VulnLens Workspace (.json), and enforces a CVSS threshold gate.
 */

import fs from 'node:fs';
import path from 'node:path';

const MAX_MANIFEST_BYTES = 15 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 15_000;

const args = process.argv.slice(2);
function getArg(flag, fallback) {
  const idx = args.indexOf(flag);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : fallback;
}

const WORKSPACE_CWD = fs.realpathSync(process.cwd());
const ROOT_DIR = fs.realpathSync(path.resolve(getArg('--root', '.')));
const REMOTE_REPO = getArg('--repo', process.env.VULNLENS_REPO || '').trim();
const REMOTE_BRANCH = getArg('--branch', '').trim();
const GITHUB_PAT = (process.env.GITHUB_PAT || process.env.GH_TOKEN || '').trim();
const rawThreshold = parseFloat(getArg('--threshold', process.env.CVSS_THRESHOLD || '8.0'));
const CVSS_THRESHOLD = Number.isFinite(rawThreshold)
  ? Math.min(10, Math.max(0, rawThreshold))
  : 8.0;

function resolveSafeOutputPath(rawPath, baseDir) {
  if (typeof rawPath !== 'string' || rawPath.includes('\0') || rawPath.trim().length === 0) {
    throw new Error('Invalid output file path.');
  }
  const resolved = path.resolve(baseDir, rawPath);
  if (resolved !== baseDir && !resolved.startsWith(baseDir + path.sep)) {
    throw new Error(`Blocked output path outside workspace directory: ${rawPath}`);
  }
  return resolved;
}

const OUT_WORKSPACE = resolveSafeOutputPath(
  getArg('--out-workspace', 'vulnlens-ci-workspace.json'),
  WORKSPACE_CWD
);
const OUT_SUMMARY = resolveSafeOutputPath(
  getArg('--out-summary', 'vulnlens-ci-summary.md'),
  WORKSPACE_CWD
);
const FAIL_ON_BREACH = !args.includes('--no-fail');

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'target', 'build', '.venv', 'rust-engine']);

function escapeMarkdownCell(val) {
  return String(val ?? '')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    .replace(/[\r\n]+/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/`/g, '\\`')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]')
    .trim();
}

function sanitizeExternalUrl(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null;
    return parsed.href;
  } catch {
    return null;
  }
}

function sanitizeReferences(refs) {
  if (!Array.isArray(refs)) return [];
  const clean = [];
  for (const item of refs) {
    if (!item || typeof item !== 'object') continue;
    const safeUrl = sanitizeExternalUrl(item.url);
    if (!safeUrl) continue;
    clean.push({
      type: typeof item.type === 'string' ? item.type.slice(0, 40) : 'ADVISORY',
      url: safeUrl,
    });
  }
  return clean;
}

function extractXmlTagBlocks(xml, tagName) {
  const blocks = [];
  const lower = xml.toLowerCase();
  const openTag = `<${tagName.toLowerCase()}>`;
  const closeTag = `</${tagName.toLowerCase()}>`;
  let cursor = 0;
  while (cursor < lower.length) {
    const start = lower.indexOf(openTag, cursor);
    if (start === -1) break;
    const bodyStart = start + openTag.length;
    const end = lower.indexOf(closeTag, bodyStart);
    if (end === -1) break;
    blocks.push(xml.slice(bodyStart, end));
    cursor = end + closeTag.length;
  }
  return blocks;
}

function extractSimpleXmlValue(block, tagName) {
  const values = extractXmlTagBlocks(block, tagName);
  if (values.length === 0) return undefined;
  const val = values[0].trim();
  return val.includes('<') ? undefined : val;
}

function walkManifests(dir, found = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name) || entry.isSymbolicLink()) continue;
    const full = path.resolve(dir, entry.name);
    if (!full.startsWith(ROOT_DIR + path.sep)) continue;
    if (entry.isDirectory()) {
      walkManifests(full, found);
    } else if (
      entry.name === 'pom.xml' ||
      entry.name === 'package.json' ||
      entry.name === 'requirements.txt' ||
      entry.name === 'Dockerfile' ||
      entry.name.startsWith('Dockerfile.')
    ) {
      found.push(full);
    }
  }
  return found;
}

function cleanVer(v) {
  return String(v || '').trim().replace(/^[\^~>=<vV\s]+/, '');
}


function parseManifestContent(rel, content, sizeBytes = Buffer.byteLength(content, 'utf8')) {
  const base = path.basename(rel);
  const packages = [];

  if (base === 'package.json') {
    try {
      const json = JSON.parse(content);
      for (const [scopeKey, scope] of [
        ['dependencies', 'runtime'],
        ['devDependencies', 'dev'],
      ]) {
        const deps = json[scopeKey] && typeof json[scopeKey] === 'object' ? json[scopeKey] : {};
        for (const [name, raw] of Object.entries(deps)) {
          const version = cleanVer(raw);
          if (version && !version.startsWith('file:') && !version.startsWith('workspace:')) {
            packages.push({
              id: `ci-npm-${name}-${version}`,
              ecosystem: 'npm',
              name,
              version,
              rawVersion: String(raw),
              scope,
              sourceFile: rel,
              sourceType: 'package.json',
            });
          }
        }
      }
    } catch {
      // ignore invalid JSON
    }
  } else if (base === 'requirements.txt') {
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.split('#')[0].trim();
      if (!line || line.length > 2000) continue;
      const match = line.match(/^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=)\s*([^\s,;]+)/);
      if (match) {
        packages.push({
          id: `ci-pypi-${match[1]}-${match[2]}`,
          ecosystem: 'PyPI',
          name: match[1],
          version: cleanVer(match[2]),
          scope: 'runtime',
          sourceFile: rel,
          sourceType: 'requirements.txt',
        });
      }
    }
  } else if (base === 'pom.xml') {
    if (/<!\s*(DOCTYPE|ENTITY)\b/i.test(content)) {
      throw new Error(`Blocked XML input containing DOCTYPE or ENTITY declarations: ${rel}`);
    }
    const props = new Map();
    const propsBlocks = extractXmlTagBlocks(content, 'properties');
    if (propsBlocks.length > 0) {
      for (const m of propsBlocks[0].matchAll(/<([A-Za-z0-9._-]+)>([^<]+)<\/\1>/g)) {
        props.set(m[1], m[2].trim());
      }
    }
    for (const block of extractXmlTagBlocks(content, 'dependency')) {
      const g = extractSimpleXmlValue(block, 'groupId');
      const a = extractSimpleXmlValue(block, 'artifactId');
      const rawV = extractSimpleXmlValue(block, 'version');
      const sc = extractSimpleXmlValue(block, 'scope')?.toLowerCase();
      if (!g || !a || !rawV) continue;
      const propMatch = rawV.match(/^\$\{([^}]+)\}$/);
      const mapped = propMatch ? props.get(propMatch[1]) : undefined;
      const version = cleanVer(mapped ?? rawV);
      packages.push({
        id: `ci-mvn-${g}-${a}-${version}`,
        ecosystem: 'Maven',
        name: `${g}:${a}`,
        version,
        rawVersion: rawV,
        scope: sc === 'test' || sc === 'provided' ? 'dev' : 'runtime',
        sourceFile: rel,
        sourceType: 'pom.xml',
      });
    }
  }

  return {
    doc: {
      id: `ci-doc-${rel.replace(/[^a-z0-9]/gi, '_')}`,
      filename: rel,
      fileType: base.startsWith('Dockerfile') ? 'Dockerfile' : base,
      sizeBytes,
      uploadedAt: new Date().toISOString(),
      itemCount: packages.length,
      summary: `${packages.length} packages scanned by GitHub Actions`,
      rawContent: content,
    },
    packages,
  };
}

function parseManifest(fullPath) {
  const rel = path.relative(ROOT_DIR, fullPath);
  const stat = fs.statSync(fullPath);
  if (stat.size > MAX_MANIFEST_BYTES) {
    console.warn(`[VulnLens CI] Skipping oversized manifest (${stat.size} bytes): ${rel}`);
    return {
      doc: {
        id: `ci-doc-${rel.replace(/[^a-z0-9]/gi, '_')}`,
        filename: rel,
        fileType: path.basename(fullPath).startsWith('Dockerfile') ? 'Dockerfile' : path.basename(fullPath),
        sizeBytes: stat.size,
        uploadedAt: new Date().toISOString(),
        itemCount: 0,
        summary: 'Skipped oversized manifest (>15 MB limit)',
        rawContent: '',
      },
      packages: [],
    };
  }
  const content = fs.readFileSync(fullPath, 'utf8');
  return parseManifestContent(rel, content, stat.size);
}

async function fetchRemoteGitHubManifests(repoSpec, branchOverride) {
  const clean = repoSpec.replace(/^https?:\/\/(www\.)?github\.com\//i, '').replace(/\.git$/i, '').replace(/\/+$/, '');
  const parts = clean.split('/').filter(Boolean);
  if (parts.length < 2 || !/^[A-Za-z0-9_.-]+$/.test(parts[0]) || !/^[A-Za-z0-9_.-]+$/.test(parts[1])) {
    throw new Error('Invalid --repo value. Use owner/repo format.');
  }
  const [owner, repo] = parts;
  const headers = {
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
  };
  if (GITHUB_PAT) {
    if (!/^[\x21-\x7E]{1,256}$/.test(GITHUB_PAT)) {
      throw new Error('GITHUB_PAT environment variable contains invalid characters or whitespace.');
    }
    headers.Authorization = `Bearer ${GITHUB_PAT}`;
  }

  const repoRes = await fetch(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`, {
    headers,
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (repoRes.status === 401) {
    throw new Error('GitHub rejected GITHUB_PAT (HTTP 401). Check token expiration and read-only Contents scope.');
  }
  if (!repoRes.ok) {
    throw new Error(`GitHub repo lookup failed for ${owner}/${repo} (HTTP ${repoRes.status}).`);
  }
  const repoMeta = await repoRes.json();
  const branch = branchOverride || repoMeta.default_branch || 'main';
  const encodedBranch = branch.split('/').map(encodeURIComponent).join('/');

  const treeRes = await fetch(
    `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees/${encodedBranch}?recursive=1`,
    { headers, signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) }
  );
  if (!treeRes.ok) {
    throw new Error(`GitHub tree lookup failed for ${owner}/${repo}@${branch} (HTTP ${treeRes.status}).`);
  }
  const treeData = await treeRes.json();
  const supported = (treeData.tree || []).filter((entry) => {
    if (entry.type !== 'blob' || typeof entry.path !== 'string') return false;
    const segs = entry.path.split('/');
    if (segs.some((s) => SKIP_DIRS.has(s))) return false;
    const base = segs[segs.length - 1];
    return base === 'pom.xml' || base === 'package.json' || base === 'requirements.txt' || base === 'Dockerfile' || base.startsWith('Dockerfile.');
  });

  const results = [];
  for (const entry of supported.slice(0, 12)) {
    const encodedPath = entry.path.split('/').map(encodeURIComponent).join('/');
    const fileRes = await fetch(
      `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${encodedPath}?ref=${encodeURIComponent(branch)}`,
      {
        headers: { ...headers, Accept: 'application/vnd.github.raw+json' },
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      }
    );
    if (!fileRes.ok) continue;
    const content = await fileRes.text();
    if (Buffer.byteLength(content, 'utf8') > MAX_MANIFEST_BYTES) continue;
    results.push({ rel: `${owner}/${repo}/${entry.path}`, content });
  }
  return results;
}

async function queryOsvBatch(pkgs) {
  const queryable = pkgs.filter((p) => p.ecosystem === 'npm' || p.ecosystem === 'PyPI' || p.ecosystem === 'Maven');
  if (queryable.length === 0) return [];

  const body = {
    queries: queryable.map((p) => ({
      version: p.version,
      package: { name: p.name, ecosystem: p.ecosystem },
    })),
  };

  const res = await fetch('https://api.osv.dev/v1/querybatch', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (!res.ok) {
    throw new Error(`OSV querybatch failed with HTTP ${res.status}`);
  }
  const data = await res.json();
  const hits = [];

  for (let i = 0; i < (data.results || []).length; i++) {
    const vulns = data.results[i]?.vulns || [];
    for (const v of vulns) {
      hits.push({ pkg: queryable[i], id: v.id, modified: v.modified });
    }
  }

  // Hydrate unique vulnerability IDs
  const uniqueIds = [...new Set(hits.map((h) => h.id))];
  const detailsById = new Map();
  for (const id of uniqueIds.slice(0, 60)) {
    const vRes = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, {
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (vRes.ok) {
      detailsById.set(id, await vRes.json());
    }
  }

  return hits.map((h) => ({ pkg: h.pkg, adv: detailsById.get(h.id) })).filter((x) => Boolean(x.adv));
}

function estimateCvss(adv) {
  const dbScore = adv?.database_specific?.cvss_score;
  if (typeof dbScore === 'number') return Number(dbScore.toFixed(1));
  const sev = String(adv?.database_specific?.severity || '').toUpperCase();
  if (sev === 'CRITICAL') return 9.4;
  if (sev === 'HIGH') return 7.8;
  if (sev === 'MODERATE' || sev === 'MEDIUM') return 5.8;
  return 4.5;
}

async function main() {
  const documents = [];
  const allPackages = [];

  if (REMOTE_REPO) {
    console.log(
      `[VulnLens CI] Fetching manifests from GitHub repo ${REMOTE_REPO} (${GITHUB_PAT ? 'PAT authenticated' : 'unauthenticated'})...`
    );
    const remoteFiles = await fetchRemoteGitHubManifests(REMOTE_REPO, REMOTE_BRANCH);
    for (const rf of remoteFiles) {
      const { doc, packages } = parseManifestContent(rf.rel, rf.content);
      documents.push(doc);
      allPackages.push(...packages);
    }
    console.log(`[VulnLens CI] Scanned ${remoteFiles.length} remote manifest(s), ${allPackages.length} packages.`);
  } else {
    const files = walkManifests(ROOT_DIR);
    for (const f of files) {
      const { doc, packages } = parseManifest(f);
      documents.push(doc);
      allPackages.push(...packages);
    }
    console.log(`[VulnLens CI] Scanned ${files.length} manifest(s), ${allPackages.length} packages.`);
  }

  const rawHits = await queryOsvBatch(allPackages);
  const nowMs = Date.now();
  const findings = rawHits.map(({ pkg, adv }) => {
    const cveId = (adv.aliases || []).find((a) => a.startsWith('CVE-')) || adv.id;
    const cvssScore = estimateCvss(adv);
    const severity = cvssScore >= 9.0 ? 'CRITICAL' : cvssScore >= 7.0 ? 'HIGH' : cvssScore >= 4.0 ? 'MEDIUM' : 'LOW';
    const publishedAt = (adv.published || adv.modified || new Date().toISOString()).slice(0, 10);
    const agingDays = Math.max(0, Math.floor((nowMs - Date.parse(publishedAt)) / (1000 * 60 * 60 * 24)));
    let fixedVersion;
    const pkgMajor = String(pkg.version || '').split('.')[0];
    let fallbackFixed;
    for (const aff of adv.affected || []) {
      const affName = String(aff.package?.name || '').toLowerCase();
      const affEco = String(aff.package?.ecosystem || '').toLowerCase();
      if (affName !== pkg.name.toLowerCase()) continue;
      if (affEco && affEco !== pkg.ecosystem.toLowerCase()) continue;
      for (const r of aff.ranges || []) {
        const rangeFixed = (r.events || []).filter((ev) => ev.fixed).map((ev) => ev.fixed);
        if (rangeFixed.length === 0) continue;
        const candidate = rangeFixed[rangeFixed.length - 1];
        if (!fallbackFixed) fallbackFixed = candidate;
        if (pkgMajor && String(candidate).split('.')[0] === pkgMajor) {
          fixedVersion = candidate;
          break;
        }
      }
      if (fixedVersion) break;
    }
    if (!fixedVersion) fixedVersion = fallbackFixed;
    return {
      id: `ci-${pkg.ecosystem}-${cveId}-${pkg.name}`.replace(/[^a-z0-9_-]/gi, '_'),
      advisoryId: adv.id,
      cveId,
      aliases: adv.aliases || [],
      title: adv.summary || `${pkg.name} vulnerability (${cveId})`,
      summary: adv.details || adv.summary || '',
      ecosystem: pkg.ecosystem,
      packageName: pkg.name,
      scope: pkg.scope,
      manifestVersion: pkg.version,
      fixedVersion,
      manifestSource: pkg.sourceFile,
      lifecycleState: 'PREDICTED_EARLY',
      severity,
      cvssScore,
      cweIds: adv.database_specific?.cwe_ids || ['CWE-1035'],
      owaspCategory: 'A06:2021',
      owaspName: 'Vulnerable and Outdated Components',
      advisorySource: 'OSV_LIVE',
      references: sanitizeReferences(adv.references),
      firstFoundAt: publishedAt,
      firstFoundSource: 'OSV Published',
      publishedAt,
      agingDays,
      fixEffort: fixedVersion ? 'Quick Patch' : 'Manual Review',
    };
  });

  const breached = findings.filter((f) => f.cvssScore >= CVSS_THRESHOLD);

  const workspace = {
    version: '2.2.0',
    exportedAt: new Date().toISOString(),
    workspaceName: `GitHub CI Scan (${path.basename(ROOT_DIR)})`,
    networkMode: 'LIVE_OSV',
    alertCvssThreshold: CVSS_THRESHOLD,
    documents,
    packages: allPackages,
    vitRecords: [],
    artifactRecords: [],
    findings,
    triageNotes: {},
  };

  fs.writeFileSync(OUT_WORKSPACE, JSON.stringify(workspace, null, 2));

  const md = [
    `## VulnLens CI Predictive Vulnerability Report`,
    ``,
    `- **Manifests Scanned:** ${documents.length} (${allPackages.length} packages)`,
    `- **Total Advisories Matched:** ${findings.length}`,
    `- **Policy Gate (CVSS >= ${CVSS_THRESHOLD.toFixed(1)}):** ${breached.length === 0 ? 'PASSED' : `BREACHED (${breached.length} finding(s))`}`,
    ``,
    `| Severity | CVSS | CVE | Package | Current -> Fixed | Published & Age | Source |`,
    `| --- | --- | --- | --- | --- | --- | --- |`,
    ...findings.map(
      (f) =>
        `| **${escapeMarkdownCell(f.severity)}** | ${f.cvssScore.toFixed(1)} | \`${escapeMarkdownCell(f.cveId)}\` | \`${escapeMarkdownCell(f.packageName)}\` | \`${escapeMarkdownCell(f.manifestVersion)}\` -> \`${escapeMarkdownCell(f.fixedVersion || 'Verify')}\` | ${escapeMarkdownCell(f.firstFoundAt)} (${f.agingDays}d old) | \`${escapeMarkdownCell(f.manifestSource)}\` |`
    ),
    ``,
    `> Download the **\`vulnlens-ci-report\`** artifact and import \`vulnlens-ci-workspace.json\` into the VulnLens web workbench for interactive triage.`,
  ].join('\n');

  fs.writeFileSync(OUT_SUMMARY, md);
  console.log(`[VulnLens CI] Findings: ${findings.length}, Breached (>= ${CVSS_THRESHOLD}): ${breached.length}`);

  if (FAIL_ON_BREACH && breached.length > 0) {
    console.error(`[VulnLens CI] Failing build: ${breached.length} finding(s) >= CVSS ${CVSS_THRESHOLD.toFixed(1)}.`);
    process.exit(1);
  }
}

main().catch((err) => {
  const rawMsg = err instanceof Error ? err.message : String(err);
  const safeMsg = GITHUB_PAT ? rawMsg.split(GITHUB_PAT).join('[REDACTED_PAT]') : rawMsg;
  console.error('[VulnLens CI] Scan error:', safeMsg);
  process.exit(1);
});
