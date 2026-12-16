import { BUNDLED_CISA_KEV_CATALOG } from '@/src/data/cisa-kev-snapshot';
import {
  buildBundledRadarSnapshot,
  ECOSYSTEM_WATCHLIST_PACKAGES,
  KEYWORD_TO_OSV_PACKAGES,
} from '@/src/data/radar-snapshot';
import { loadRadarFeedFromDb, saveRadarFeedToDb } from '@/src/lib/indexeddb';
import { AirGapBlockedError, guardedFetch } from '@/src/lib/network-guard';
import { sanitizeReferences } from '@/src/lib/sanitize';
import { extractFixedVersionFromEvents } from '@/src/lib/semver';
import { findMatchingRule, mapCweToOwasp } from '@/src/rules';
import type {
  CisaKevCatalog,
  CisaKevEntry,
  IntelligenceSource,
  NetworkMode,
  OsvAdvisory,
  ParsedPackage,
  RadarEcosystem,
  RadarVulnerability,
  Severity,
} from '@/src/types/vulnlens';

export interface SourceFetchStatus {
  source: 'OSV' | 'NVD' | 'CISA_KEV';
  state: 'live' | 'cached' | 'cors_fallback' | 'offline';
  count: number;
  detail: string;
}

export interface RadarSyncResult {
  items: RadarVulnerability[];
  syncedAt: string;
  statuses: SourceFetchStatus[];
}

export interface LiveGlobalSearchResult {
  readonly query: string;
  readonly items: RadarVulnerability[];
  readonly totalOsvMatches: number;
  readonly totalNvdMatches: number;
  readonly summary: string;
}

const VALID_RADAR_ECOSYSTEMS = new Set<RadarEcosystem>([
  'npm',
  'PyPI',
  'Maven',
  'Go',
  'crates.io',
  'NuGet',
  'Debian',
  'Alpine',
]);

function estimateEpss(
  severity: Severity,
  hasKev: boolean
): { epssScore: number; epssPercentile: number } {
  if (hasKev) return { epssScore: 0.91, epssPercentile: 99.5 };
  if (severity === 'CRITICAL') return { epssScore: 0.64, epssPercentile: 97.8 };
  if (severity === 'HIGH') return { epssScore: 0.28, epssPercentile: 91.2 };
  if (severity === 'MEDIUM') return { epssScore: 0.09, epssPercentile: 76.5 };
  return { epssScore: 0.02, epssPercentile: 41.0 };
}

function severityFromCvss(score: number): Severity {
  if (score >= 9.0) return 'CRITICAL';
  if (score >= 7.0) return 'HIGH';
  if (score >= 4.0) return 'MEDIUM';
  return 'LOW';
}

function inferRadarEcosystemFromText(text: string): RadarEcosystem {
  const lower = text.toLowerCase();
  if (
    lower.includes('maven') ||
    lower.includes('spring') ||
    lower.includes('apache') ||
    lower.includes('java') ||
    lower.includes('tomcat') ||
    lower.includes('jackson') ||
    lower.includes('log4j')
  ) {
    return 'Maven';
  }
  if (
    lower.includes('npm') ||
    lower.includes('node') ||
    lower.includes('javascript') ||
    lower.includes('react') ||
    lower.includes('next.js') ||
    lower.includes('express')
  ) {
    return 'npm';
  }
  if (
    lower.includes('python') ||
    lower.includes('pypi') ||
    lower.includes('django') ||
    lower.includes('flask') ||
    lower.includes('fastapi')
  ) {
    return 'PyPI';
  }
  if (lower.includes('golang') || lower.includes(' go ')) return 'Go';
  if (lower.includes('rust') || lower.includes('cargo') || lower.includes('crate')) return 'crates.io';
  if (lower.includes('.net') || lower.includes('nuget') || lower.includes('asp.net')) return 'NuGet';
  if (lower.includes('alpine')) return 'Alpine';
  return 'Debian';
}

function normalizeOsvEcosystem(raw?: string, fallback: RadarEcosystem = 'Maven'): RadarEcosystem {
  if (!raw) return fallback;
  if (VALID_RADAR_ECOSYSTEMS.has(raw as RadarEcosystem)) return raw as RadarEcosystem;
  const lower = raw.toLowerCase();
  if (lower.startsWith('debian')) return 'Debian';
  if (lower.startsWith('alpine')) return 'Alpine';
  if (lower === 'npm') return 'npm';
  if (lower === 'pypi') return 'PyPI';
  if (lower === 'maven') return 'Maven';
  if (lower === 'go') return 'Go';
  if (lower === 'crates.io') return 'crates.io';
  if (lower === 'nuget') return 'NuGet';
  return fallback;
}

function mapOsvAdvisoryToRadar(
  adv: OsvAdvisory,
  fallbackEco: RadarEcosystem,
  fallbackPkg: string,
  kevMap: Map<string, CisaKevEntry>
): RadarVulnerability {
  const cveId = (adv.aliases?.find((a) => a.startsWith('CVE-')) || adv.id).toUpperCase();
  const aff =
    adv.affected?.find((a) => a.package?.name?.toLowerCase() === fallbackPkg.toLowerCase()) ||
    adv.affected?.[0];
  const eco = normalizeOsvEcosystem(aff?.package?.ecosystem, fallbackEco);
  const pkgName = aff?.package?.name || fallbackPkg;
  const events = aff?.ranges?.[0]?.events || [];
  const introduced = events.find((e) => e.introduced)?.introduced || '0';
  const fixed = extractFixedVersionFromEvents(events);
  const affectedRange = fixed ? `>= ${introduced}, < ${fixed}` : `>= ${introduced}`;
  const dbSev = adv.database_specific?.severity?.toUpperCase();
  const cvssScore =
    typeof adv.database_specific?.cvss_score === 'number'
      ? adv.database_specific.cvss_score
      : dbSev === 'CRITICAL'
      ? 9.4
      : dbSev === 'HIGH'
      ? 7.8
      : dbSev === 'MODERATE' || dbSev === 'MEDIUM'
      ? 5.8
      : 4.5;
  const severity = severityFromCvss(cvssScore);
  const cweIds =
    Array.isArray(adv.database_specific?.cwe_ids) && adv.database_specific.cwe_ids.length > 0
      ? adv.database_specific.cwe_ids
      : ['CWE-1035'];
  const mapped = mapCweToOwasp(cweIds);
  const kevEntry = kevMap.get(cveId);
  const epss = estimateEpss(severity, Boolean(kevEntry));
  const rule = findMatchingRule({ packageName: pkgName, cveId, cweIds, ecosystem: eco });

  return {
    id: `osv-live-${eco}-${adv.id}`,
    cveId,
    advisoryId: adv.id,
    source: 'OSV',
    title: adv.summary || `${pkgName} advisory (${cveId})`,
    summary: adv.details || adv.summary || 'Advisory fetched live from OSV.dev public API.',
    ecosystem: eco,
    packageName: pkgName,
    affectedRange,
    fixedVersion: fixed,
    severity,
    cvssScore: Number(cvssScore.toFixed(1)),
    epssScore: epss.epssScore,
    epssPercentile: epss.epssPercentile,
    cweIds,
    ...mapped,
    publishedAt: adv.published || adv.modified || new Date().toISOString(),
    modifiedAt: adv.modified || adv.published || new Date().toISOString(),
    kevEntry,
    references: sanitizeReferences(adv.references),
    matchedRuleId: rule?.id,
  };
}

/**
 * Queries OSV.dev's CORS-friendly /v1/querybatch + /v1/vulns/{id} API across the active
 * Tech Stack Profile watchlist AND any packages parsed from the user's uploaded manifests.
 */
async function fetchOsvLiveWatchlistFeed(
  ecosystems: RadarEcosystem[],
  kevMap: Map<string, CisaKevEntry>,
  repoPackages: ParsedPackage[] = [],
  maxHydrate = 24
): Promise<{ items: RadarVulnerability[]; totalDiscovered: number; status: SourceFetchStatus }> {
  const queryTargets: Array<{ ecosystem: RadarEcosystem; name: string }> = [];
  const seenTarget = new Set<string>();

  const addTarget = (eco: RadarEcosystem, name: string) => {
    const key = `${eco}::${name.toLowerCase()}`;
    if (seenTarget.has(key)) return;
    seenTarget.add(key);
    queryTargets.push({ ecosystem: eco, name });
  };

  // Prioritize the user's own uploaded repo packages first so impacted advisories surface immediately
  for (const pkg of repoPackages.slice(0, 12)) {
    if (VALID_RADAR_ECOSYSTEMS.has(pkg.ecosystem as RadarEcosystem)) {
      addTarget(pkg.ecosystem as RadarEcosystem, pkg.name);
    }
  }

  // Add enterprise watchlist packages for the active Tech Stack Profile ecosystems
  const targetEcos = ecosystems.length > 0 ? ecosystems : (['Maven', 'npm', 'PyPI'] as RadarEcosystem[]);
  const perEcoLimit = targetEcos.length <= 2 ? 6 : targetEcos.length <= 4 ? 4 : 3;
  for (const eco of targetEcos) {
    const list = ECOSYSTEM_WATCHLIST_PACKAGES[eco] || [];
    for (const pkgName of list.slice(0, perEcoLimit)) {
      addTarget(eco, pkgName);
    }
  }

  if (queryTargets.length === 0) {
    return {
      items: [],
      totalDiscovered: 0,
      status: {
        source: 'OSV',
        state: 'offline',
        count: 0,
        detail: 'No ecosystems selected',
      },
    };
  }

  try {
    const batchRes = await guardedFetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        queries: queryTargets.map((t) => ({
          package: { name: t.name, ecosystem: t.ecosystem },
        })),
      }),
    });

    if (!batchRes.ok) {
      return {
        items: [],
        totalDiscovered: 0,
        status: {
          source: 'OSV',
          state: 'cors_fallback',
          count: 0,
          detail: `OSV API HTTP ${batchRes.status} — using local snapshot`,
        },
      };
    }

    const batchJson = (await batchRes.json()) as {
      results?: Array<{ vulns?: Array<{ id: string; modified?: string }> }>;
    };

    const candidates = new Map<
      string,
      { id: string; modified: string; eco: RadarEcosystem; pkg: string }
    >();

    (batchJson.results || []).forEach((resEntry, idx) => {
      const target = queryTargets[idx];
      if (!target || !Array.isArray(resEntry.vulns)) return;
      for (const v of resEntry.vulns) {
        if (!v?.id) continue;
        const mod = v.modified || '';
        const prev = candidates.get(v.id);
        if (!prev || mod > prev.modified) {
          candidates.set(v.id, { id: v.id, modified: mod, eco: target.ecosystem, pkg: target.name });
        }
      }
    });

    const totalDiscovered = candidates.size;
    // Balance hydration round-robin across watched packages (prioritizing repo & app frameworks
    // so high-volume OS packages like Debian openssl don't crowd out Spring/Maven/npm advisories)
    const perTarget = new Map<string, Array<{ id: string; modified: string; eco: RadarEcosystem; pkg: string }>>();
    for (const c of candidates.values()) {
      const k = `${c.eco}::${c.pkg.toLowerCase()}`;
      const list = perTarget.get(k) || [];
      list.push(c);
      perTarget.set(k, list);
    }
    for (const list of perTarget.values()) {
      list.sort((a, b) => b.modified.localeCompare(a.modified));
    }

    const orderedBuckets = queryTargets
      .map((t) => perTarget.get(`${t.ecosystem}::${t.name.toLowerCase()}`) || [])
      .filter((b) => b.length > 0);

    const newest: Array<{ id: string; modified: string; eco: RadarEcosystem; pkg: string }> = [];
    let round = 0;
    while (newest.length < maxHydrate) {
      let addedAny = false;
      for (const bucket of orderedBuckets) {
        if (round < bucket.length && newest.length < maxHydrate) {
          newest.push(bucket[round]);
          addedAny = true;
        }
      }
      if (!addedAny) break;
      round += 1;
    }

    const hydrated: RadarVulnerability[] = [];
    const chunkSize = 8;
    for (let i = 0; i < newest.length; i += chunkSize) {
      const chunk = newest.slice(i, i + chunkSize);
      const settled = await Promise.allSettled(
        chunk.map(async (entry) => {
          const r = await guardedFetch(
            `https://api.osv.dev/v1/vulns/${encodeURIComponent(entry.id)}`,
            { method: 'GET' }
          );
          if (!r.ok) return null;
          const adv = (await r.json()) as OsvAdvisory;
          return mapOsvAdvisoryToRadar(adv, entry.eco, entry.pkg, kevMap);
        })
      );
      for (const s of settled) {
        if (s.status === 'fulfilled' && s.value) {
          hydrated.push(s.value);
        }
      }
    }

    return {
      items: hydrated,
      totalDiscovered,
      status: {
        source: 'OSV',
        state: hydrated.length > 0 ? 'live' : 'cors_fallback',
        count: hydrated.length,
        detail:
          hydrated.length > 0
            ? `Live OSV.dev: ${hydrated.length} latest hydrated (${totalDiscovered} tracked across ${queryTargets.length} packages)`
            : 'OSV API unavailable — serving local snapshot',
      },
    };
  } catch (err) {
    if (err instanceof AirGapBlockedError) throw err;
    return {
      items: [],
      totalDiscovered: 0,
      status: {
        source: 'OSV',
        state: 'cors_fallback',
        count: 0,
        detail: 'Network fallback to bundled OSV snapshot',
      },
    };
  }
}

interface NvdCveResponse {
  totalResults?: number;
  vulnerabilities?: Array<{
    cve?: {
      id?: string;
      published?: string;
      lastModified?: string;
      descriptions?: Array<{ lang?: string; value?: string }>;
      weaknesses?: Array<{ description?: Array<{ value?: string }> }>;
      metrics?: {
        cvssMetricV40?: Array<{ cvssData?: { baseScore?: number } }>;
        cvssMetricV31?: Array<{ cvssData?: { baseScore?: number } }>;
        cvssMetricV30?: Array<{ cvssData?: { baseScore?: number } }>;
      };
      references?: Array<{ url?: string }>;
    };
  }>;
}

function mapNvdResponseToRadar(
  data: NvdCveResponse,
  kevMap: Map<string, CisaKevEntry>,
  preferredEco?: RadarEcosystem
): RadarVulnerability[] {
  const items: RadarVulnerability[] = [];
  for (const entry of data.vulnerabilities || []) {
    const cve = entry.cve;
    if (!cve?.id) continue;
    const desc =
      cve.descriptions?.find((d) => d.lang === 'en')?.value ||
      cve.descriptions?.[0]?.value ||
      'NIST NVD 2.0 vulnerability record.';
    const score =
      cve.metrics?.cvssMetricV40?.[0]?.cvssData?.baseScore ??
      cve.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ??
      cve.metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore ??
      7.0;
    const severity = severityFromCvss(score);
    const cweIds = (cve.weaknesses || [])
      .flatMap((w) => w.description || [])
      .map((d) => d.value || '')
      .filter((v) => v.startsWith('CWE-'));
    const finalCwes = cweIds.length > 0 ? cweIds : ['CWE-1035'];
    const mapped = mapCweToOwasp(finalCwes);
    const kevEntry = kevMap.get(cve.id.toUpperCase());
    const epss = estimateEpss(severity, Boolean(kevEntry));
    const ecosystem = preferredEco || inferRadarEcosystemFromText(desc);

    items.push({
      id: `nvd-live-${cve.id}`,
      cveId: cve.id.toUpperCase(),
      advisoryId: cve.id.toUpperCase(),
      source: 'NVD',
      title: desc.length > 110 ? `${desc.slice(0, 107)}...` : desc,
      summary: desc,
      ecosystem,
      packageName: cve.id.toUpperCase(),
      affectedRange: 'See NVD CPE configuration',
      severity,
      cvssScore: Number(score.toFixed(1)),
      epssScore: epss.epssScore,
      epssPercentile: epss.epssPercentile,
      cweIds: finalCwes,
      ...mapped,
      publishedAt: cve.published || new Date().toISOString(),
      modifiedAt: cve.lastModified || new Date().toISOString(),
      kevEntry,
      references: sanitizeReferences(
        (cve.references || []).slice(0, 4).map((r) => ({ type: 'ADVISORY', url: r.url }))
      ),
    });
  }
  return items;
}

async function fetchNvd2Feed(
  kevMap: Map<string, CisaKevEntry>,
  keyword?: string
): Promise<{ items: RadarVulnerability[]; totalResults: number; status: SourceFetchStatus }> {
  try {
    let url: string;
    if (keyword) {
      const trimmed = keyword.trim();
      url = /^CVE-\d{4}-\d{4,}$/i.test(trimmed)
        ? `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(trimmed.toUpperCase())}`
        : `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(trimmed)}&resultsPerPage=20`;
    } else {
      // Query recent CVEs published in the last 30 days (avoids NVD returning 1999 records by default)
      const end = new Date();
      const start = new Date(Date.now() - 30 * 24 * 3600 * 1000);
      const fmt = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, '.000Z');
      url = `https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${encodeURIComponent(fmt(start))}&pubEndDate=${encodeURIComponent(fmt(end))}&resultsPerPage=16`;
    }

    const res = await guardedFetch(url, {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });
    if (!res.ok) {
      return {
        items: [],
        totalResults: 0,
        status: {
          source: 'NVD',
          state: 'cors_fallback',
          count: 0,
          detail: `NVD HTTP ${res.status} — using cached/bundled snapshot`,
        },
      };
    }

    const data = (await res.json()) as NvdCveResponse;
    const items = mapNvdResponseToRadar(data, kevMap);
    const totalResults = data.totalResults ?? items.length;

    return {
      items,
      totalResults,
      status: {
        source: 'NVD',
        state: 'live',
        count: items.length,
        detail: `Live NIST NVD 2.0 (${items.length} shown of ${totalResults.toLocaleString()})`,
      },
    };
  } catch (err) {
    if (err instanceof AirGapBlockedError) throw err;
    return {
      items: [],
      totalResults: 0,
      status: {
        source: 'NVD',
        state: 'cors_fallback',
        count: 0,
        detail: 'NVD CORS/rate-limit fallback — serving cached snapshot',
      },
    };
  }
}

async function fetchCisaKevLive(
  fallbackCatalog: CisaKevCatalog
): Promise<{ catalog: CisaKevCatalog; status: SourceFetchStatus }> {
  try {
    const res = await guardedFetch(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      { method: 'GET', headers: { Accept: 'application/json' } }
    );
    if (!res.ok) {
      return {
        catalog: fallbackCatalog,
        status: {
          source: 'CISA_KEV',
          state: 'cors_fallback',
          count: fallbackCatalog.vulnerabilities.length,
          detail: `CISA HTTP ${res.status} — using local KEV v${fallbackCatalog.catalogVersion}`,
        },
      };
    }
    const liveCatalog = (await res.json()) as CisaKevCatalog;
    if (Array.isArray(liveCatalog?.vulnerabilities) && liveCatalog.vulnerabilities.length > 0) {
      return {
        catalog: liveCatalog,
        status: {
          source: 'CISA_KEV',
          state: 'live',
          count: liveCatalog.vulnerabilities.length,
          detail: `Live CISA KEV v${liveCatalog.catalogVersion}`,
        },
      };
    }
  } catch (err) {
    if (err instanceof AirGapBlockedError) throw err;
  }

  return {
    catalog: fallbackCatalog,
    status: {
      source: 'CISA_KEV',
      state: 'cors_fallback',
      count: fallbackCatalog.vulnerabilities.length,
      detail: `CORS fallback -> local CISA KEV v${fallbackCatalog.catalogVersion}`,
    },
  };
}

/**
 * On-demand live global lookup for ANY framework keyword (e.g. "spring", "jackson", "next"),
 * exact package coordinate (e.g. "org.springframework:spring-webmvc"), or CVE/GHSA ID.
 * Queries live OSV.dev + NIST NVD 2.0 in parallel (strictly blocked in Air-Gapped mode).
 */
export async function searchGlobalThreatsLive(params: {
  query: string;
  ecosystem?: RadarEcosystem | 'ALL';
  networkMode: NetworkMode;
  customKevCatalog?: CisaKevCatalog | null;
}): Promise<LiveGlobalSearchResult> {
  const trimmed = params.query.trim();
  const activeKev = params.customKevCatalog || BUNDLED_CISA_KEV_CATALOG;
  const kevMap = new Map<string, CisaKevEntry>(
    activeKev.vulnerabilities.map((e) => [e.cveID.toUpperCase(), e])
  );

  if (!trimmed) {
    return {
      query: '',
      items: [],
      totalOsvMatches: 0,
      totalNvdMatches: 0,
      summary: 'Enter a package, framework (e.g. spring), or CVE ID to search live feeds.',
    };
  }

  if (params.networkMode === 'AIR_GAPPED') {
    const q = trimmed.toLowerCase();
    const localMatches = buildBundledRadarSnapshot().filter((item) =>
      [item.cveId, item.advisoryId, item.packageName, item.title, item.summary, item.ecosystem]
        .join(' ')
        .toLowerCase()
        .includes(q)
    );
    return {
      query: trimmed,
      items: localMatches,
      totalOsvMatches: localMatches.length,
      totalNvdMatches: 0,
      summary: `Air-Gap Mode: ${localMatches.length} offline snapshot match${localMatches.length === 1 ? '' : 'es'} for "${trimmed}". Switch to Live Mode to query OSV.dev & NIST NVD globally.`,
    };
  }

  const lower = trimmed.toLowerCase();
  const isDirectId = /^(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9-]+|GO-\d{4}-\d+|RUSTSEC-\d{4}-\d+)$/i.test(
    trimmed
  );

  // 1. Live OSV search
  const osvPromise = (async (): Promise<{ items: RadarVulnerability[]; total: number }> => {
    try {
      if (isDirectId) {
        const res = await guardedFetch(
          `https://api.osv.dev/v1/vulns/${encodeURIComponent(trimmed.toUpperCase())}`,
          { method: 'GET' }
        );
        if (!res.ok) return { items: [], total: 0 };
        const adv = (await res.json()) as OsvAdvisory;
        return {
          items: [mapOsvAdvisoryToRadar(adv, 'Maven', trimmed.toUpperCase(), kevMap)],
          total: 1,
        };
      }

      // Resolve keyword or direct package coordinate to OSV queries
      const targets: Array<{ ecosystem: RadarEcosystem; name: string }> = [];
      const seen = new Set<string>();
      const pushTarget = (ecosystem: RadarEcosystem, name: string) => {
        const key = `${ecosystem}::${name.toLowerCase()}`;
        if (seen.has(key)) return;
        seen.add(key);
        targets.push({ ecosystem, name });
      };

      // Check keyword map (exact or prefix/substring match like "spring")
      for (const [kw, pkgs] of Object.entries(KEYWORD_TO_OSV_PACKAGES)) {
        if (lower === kw || lower.includes(kw) || kw.includes(lower)) {
          pkgs.forEach((p) => pushTarget(p.ecosystem, p.name));
        }
      }

      // Also query the typed string directly as a package name
      if (trimmed.includes(':')) {
        pushTarget('Maven', trimmed);
      } else if (params.ecosystem && params.ecosystem !== 'ALL') {
        pushTarget(params.ecosystem, trimmed);
      } else if (targets.length === 0) {
        pushTarget('npm', trimmed);
        pushTarget('PyPI', trimmed);
        pushTarget('Go', trimmed);
        pushTarget('crates.io', trimmed);
      }

      if (targets.length === 0) return { items: [], total: 0 };

      const batchRes = await guardedFetch('https://api.osv.dev/v1/querybatch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          queries: targets.slice(0, 10).map((t) => ({
            package: { name: t.name, ecosystem: t.ecosystem },
          })),
        }),
      });
      if (!batchRes.ok) return { items: [], total: 0 };

      const batchJson = (await batchRes.json()) as {
        results?: Array<{ vulns?: Array<{ id: string; modified?: string }> }>;
      };

      const candidates = new Map<
        string,
        { id: string; modified: string; eco: RadarEcosystem; pkg: string }
      >();
      (batchJson.results || []).forEach((entry, idx) => {
        const target = targets[idx];
        if (!target || !Array.isArray(entry.vulns)) return;
        for (const v of entry.vulns) {
          if (!v?.id) continue;
          const mod = v.modified || '';
          const prev = candidates.get(v.id);
          if (!prev || mod > prev.modified) {
            candidates.set(v.id, {
              id: v.id,
              modified: mod,
              eco: target.ecosystem,
              pkg: target.name,
            });
          }
        }
      });

      const newest = Array.from(candidates.values())
        .sort((a, b) => b.modified.localeCompare(a.modified))
        .slice(0, 24);

      const items: RadarVulnerability[] = [];
      for (let i = 0; i < newest.length; i += 8) {
        const chunk = newest.slice(i, i + 8);
        const settled = await Promise.allSettled(
          chunk.map(async (c) => {
            const r = await guardedFetch(
              `https://api.osv.dev/v1/vulns/${encodeURIComponent(c.id)}`,
              { method: 'GET' }
            );
            if (!r.ok) return null;
            const adv = (await r.json()) as OsvAdvisory;
            return mapOsvAdvisoryToRadar(adv, c.eco, c.pkg, kevMap);
          })
        );
        for (const s of settled) {
          if (s.status === 'fulfilled' && s.value) items.push(s.value);
        }
      }

      return { items, total: candidates.size };
    } catch (err) {
      if (err instanceof AirGapBlockedError) throw err;
      return { items: [], total: 0 };
    }
  })();

  // 2. Live NVD 2.0 keyword / CVE lookup in parallel
  const nvdPromise = fetchNvd2Feed(kevMap, trimmed);

  const [osvResult, nvdResult] = await Promise.all([osvPromise, nvdPromise]);
  const merged = deduplicateRadarItems([...osvResult.items, ...nvdResult.items]);

  const parts: string[] = [];
  if (osvResult.total > 0) parts.push(`${osvResult.total.toLocaleString()} in OSV.dev`);
  if (nvdResult.totalResults > 0) parts.push(`${nvdResult.totalResults.toLocaleString()} in NVD`);

  const summary =
    merged.length > 0
      ? `Live global search for "${trimmed}": showing ${merged.length} highest-priority & newest advisories (${parts.join(' · ') || 'live feeds'}).`
      : `No live OSV or NVD advisories matched "${trimmed}". Try a package name (e.g. org.springframework:spring-webmvc, axios, django) or CVE ID.`;

  return {
    query: trimmed,
    items: merged,
    totalOsvMatches: osvResult.total,
    totalNvdMatches: nvdResult.totalResults,
    summary,
  };
}

export async function syncGlobalThreatRadar(params: {
  source: IntelligenceSource;
  networkMode: NetworkMode;
  ecosystems: RadarEcosystem[];
  repoPackages?: ParsedPackage[];
  customKevCatalog?: CisaKevCatalog | null;
}): Promise<RadarSyncResult> {
  const activeFallbackKev = params.customKevCatalog || BUNDLED_CISA_KEV_CATALOG;
  const bundled = buildBundledRadarSnapshot();
  const cached = await loadRadarFeedFromDb();

  // Air-Gapped mode: zero outbound calls, serve IndexedDB cache + bundled radar snapshot
  if (params.networkMode === 'AIR_GAPPED') {
    const merged = deduplicateRadarItems([...(cached?.items || []), ...bundled]);
    return {
      items: merged,
      syncedAt: cached?.syncedAt || new Date().toISOString(),
      statuses: [
        {
          source: 'OSV',
          state: 'offline',
          count: merged.filter((i) => i.source === 'OSV').length,
          detail: 'Air-Gapped: local cache + bundled snapshot',
        },
        {
          source: 'NVD',
          state: 'offline',
          count: merged.filter((i) => i.source === 'NVD').length,
          detail: 'Air-Gapped: local cache + bundled snapshot',
        },
        {
          source: 'CISA_KEV',
          state: 'offline',
          count: activeFallbackKev.vulnerabilities.length,
          detail: `Air-Gapped: CISA KEV v${activeFallbackKev.catalogVersion}`,
        },
      ],
    };
  }

  // Live mode: fetch requested sources gracefully via guardedFetch
  const statuses: SourceFetchStatus[] = [];
  let effectiveKevCatalog = activeFallbackKev;

  if (params.source === 'UNIFIED' || params.source === 'CISA_KEV') {
    const kevRes = await fetchCisaKevLive(activeFallbackKev);
    effectiveKevCatalog = kevRes.catalog;
    statuses.push(kevRes.status);
  }

  const kevMap = new Map<string, CisaKevEntry>();
  effectiveKevCatalog.vulnerabilities.forEach((entry) => {
    kevMap.set(entry.cveID.toUpperCase(), entry);
  });

  const liveItems: RadarVulnerability[] = [];

  if (params.source === 'UNIFIED' || params.source === 'OSV') {
    const osvRes = await fetchOsvLiveWatchlistFeed(
      params.ecosystems.length > 0 ? params.ecosystems : ['Maven', 'npm', 'PyPI'],
      kevMap,
      params.repoPackages || []
    );
    liveItems.push(...osvRes.items);
    statuses.push(osvRes.status);
  }

  if (params.source === 'UNIFIED' || params.source === 'NVD') {
    const nvdRes = await fetchNvd2Feed(kevMap);
    liveItems.push(...nvdRes.items);
    statuses.push(nvdRes.status);
  }

  // Project recent CISA KEV entries
  const kevItems: RadarVulnerability[] = effectiveKevCatalog.vulnerabilities
    .slice(0, 15)
    .map((entry) => {
      const cwes = entry.cwes && entry.cwes.length > 0 ? entry.cwes : ['CWE-1035'];
      const mapped = mapCweToOwasp(cwes);
      const eco = inferRadarEcosystemFromText(
        `${entry.vendorProject} ${entry.product} ${entry.shortDescription}`
      );
      const rule = findMatchingRule({ cveId: entry.cveID, cweIds: cwes, ecosystem: eco });
      return {
        id: `kev-radar-${entry.cveID}`,
        cveId: entry.cveID.toUpperCase(),
        advisoryId: entry.cveID.toUpperCase(),
        source: 'CISA_KEV',
        title: entry.vulnerabilityName,
        summary: entry.shortDescription,
        ecosystem: eco,
        packageName: `${entry.vendorProject} ${entry.product}`,
        affectedRange: 'See CISA KEV remediation advisory',
        severity: entry.knownRansomwareCampaignUse === 'Known' ? 'CRITICAL' : 'HIGH',
        cvssScore: entry.knownRansomwareCampaignUse === 'Known' ? 9.8 : 8.6,
        epssScore: 0.93,
        epssPercentile: 99.6,
        cweIds: cwes,
        ...mapped,
        publishedAt: `${entry.dateAdded}T00:00:00.000Z`,
        modifiedAt: `${entry.dateAdded}T00:00:00.000Z`,
        kevEntry: entry,
        references: sanitizeReferences(
          (entry.notes || '')
            .split(';')
            .map((part) => ({ type: 'ADVISORY', url: part.trim() }))
        ),
        matchedRuleId: rule?.id,
      };
    });

  // Respect intelligenceSource toggle when merging bundled items
  const sourceFilteredBundled =
    params.source === 'UNIFIED'
      ? bundled
      : params.source === 'CISA_KEV'
      ? bundled.filter((b) => Boolean(b.kevEntry))
      : bundled.filter((b) => b.source === params.source);

  const sourceFilteredKev =
    params.source === 'UNIFIED' || params.source === 'CISA_KEV' ? kevItems : [];

  const merged = deduplicateRadarItems([
    ...liveItems,
    ...sourceFilteredKev,
    ...sourceFilteredBundled,
  ]);
  const syncedAt = new Date().toISOString();
  await saveRadarFeedToDb(merged, syncedAt);

  return {
    items: merged,
    syncedAt,
    statuses,
  };
}

function deduplicateRadarItems(items: RadarVulnerability[]): RadarVulnerability[] {
  const seen = new Map<string, RadarVulnerability>();
  for (const item of items) {
    const key = `${item.cveId.toUpperCase()}::${item.ecosystem.toLowerCase()}::${item.packageName.toLowerCase()}`;
    if (!seen.has(key)) {
      seen.set(key, item);
    } else {
      const existing = seen.get(key)!;
      if (!existing.kevEntry && item.kevEntry) {
        seen.set(key, { ...existing, kevEntry: item.kevEntry });
      }
    }
  }

  const sevWeight: Record<Severity, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
  return Array.from(seen.values()).sort((a, b) => {
    const kevDiff = Number(Boolean(b.kevEntry)) - Number(Boolean(a.kevEntry));
    if (kevDiff !== 0) return kevDiff;
    const sevDiff = sevWeight[b.severity] - sevWeight[a.severity];
    if (sevDiff !== 0) return sevDiff;
    if (b.cvssScore !== a.cvssScore) return b.cvssScore - a.cvssScore;
    return b.modifiedAt.localeCompare(a.modifiedAt);
  });
}
