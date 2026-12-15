import { BUNDLED_CISA_KEV_CATALOG } from '@/src/data/cisa-kev-snapshot';
import { buildBundledRadarSnapshot } from '@/src/data/radar-snapshot';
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

function estimateEpss(severity: Severity, hasKev: boolean): { epssScore: number; epssPercentile: number } {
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
  if (lower.includes('maven') || lower.includes('spring') || lower.includes('apache') || lower.includes('java')) {
    return 'Maven';
  }
  if (lower.includes('npm') || lower.includes('node') || lower.includes('javascript') || lower.includes('react')) {
    return 'npm';
  }
  if (lower.includes('python') || lower.includes('pypi') || lower.includes('django') || lower.includes('flask')) {
    return 'PyPI';
  }
  if (lower.includes('golang') || lower.includes(' go ')) return 'Go';
  if (lower.includes('rust') || lower.includes('cargo')) return 'crates.io';
  if (lower.includes('.net') || lower.includes('nuget') || lower.includes('microsoft')) return 'NuGet';
  if (lower.includes('alpine')) return 'Alpine';
  return 'Debian';
}

async function fetchOsvGcsEcosystemFeed(
  ecosystems: RadarEcosystem[],
  kevMap: Map<string, CisaKevEntry>
): Promise<{ items: RadarVulnerability[]; status: SourceFetchStatus }> {
  const targetEcos = ecosystems.slice(0, 3);
  const collected: RadarVulnerability[] = [];

  try {
    for (const eco of targetEcos) {
      const csvUrl = `https://storage.googleapis.com/osv-vulnerabilities/${encodeURIComponent(eco)}/modified_id.csv`;
      const csvRes = await guardedFetch(csvUrl, { method: 'GET' });
      if (!csvRes.ok) continue;

      const text = await csvRes.text();
      const lines = text
        .trim()
        .split(/\r?\n/)
        .filter((l) => l.includes(','));
      // Take the 4 most recently modified entries from the tail of modified_id.csv
      const recent = lines.slice(-4).reverse();

      const fetched = await Promise.allSettled(
        recent.map(async (line) => {
          const [modifiedTs, vulnId] = line.split(',').map((s) => s.trim());
          if (!vulnId) return null;
          const jsonUrl = `https://storage.googleapis.com/osv-vulnerabilities/${encodeURIComponent(eco)}/${encodeURIComponent(vulnId)}.json`;
          const res = await guardedFetch(jsonUrl, { method: 'GET' });
          if (!res.ok) return null;
          const adv = (await res.json()) as OsvAdvisory;
          return { adv, modifiedTs };
        })
      );

      for (const r of fetched) {
        if (r.status !== 'fulfilled' || !r.value) continue;
        const { adv, modifiedTs } = r.value;
        const cveId = (adv.aliases?.find((a) => a.startsWith('CVE-')) || adv.id).toUpperCase();
        const aff = adv.affected?.[0];
        const pkgName = aff?.package?.name || `${eco.toLowerCase()}-package`;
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
            : 4.3;
        const severity = severityFromCvss(cvssScore);
        const cweIds = adv.database_specific?.cwe_ids || ['CWE-1035'];
        const mapped = mapCweToOwasp(cweIds);
        const kevEntry = kevMap.get(cveId);
        const epss = estimateEpss(severity, Boolean(kevEntry));
        const rule = findMatchingRule({ packageName: pkgName, cveId, cweIds, ecosystem: eco });

        collected.push({
          id: `osv-gcs-${eco}-${adv.id}`,
          cveId,
          advisoryId: adv.id,
          source: 'OSV',
          title: adv.summary || `${pkgName} advisory (${cveId})`,
          summary: adv.details || adv.summary || 'Advisory fetched live from OSV public GCS feed.',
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
          publishedAt: adv.published || modifiedTs || new Date().toISOString(),
          modifiedAt: adv.modified || modifiedTs || new Date().toISOString(),
          kevEntry,
          references: sanitizeReferences(adv.references),
          matchedRuleId: rule?.id,
        });
      }
    }

    if (collected.length > 0) {
      return {
        items: collected,
        status: {
          source: 'OSV',
          state: 'live',
          count: collected.length,
          detail: `Live OSV GCS change-logs (${targetEcos.join(', ')})`,
        },
      };
    }

    return {
      items: [],
      status: {
        source: 'OSV',
        state: 'cors_fallback',
        count: 0,
        detail: 'OSV GCS feed unavailable — using local snapshot',
      },
    };
  } catch (err) {
    if (err instanceof AirGapBlockedError) throw err;
    return {
      items: [],
      status: {
        source: 'OSV',
        state: 'cors_fallback',
        count: 0,
        detail: 'CORS/network fallback to bundled OSV snapshot',
      },
    };
  }
}

async function fetchNvd2Feed(
  kevMap: Map<string, CisaKevEntry>
): Promise<{ items: RadarVulnerability[]; status: SourceFetchStatus }> {
  try {
    const res = await guardedFetch(
      'https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=12',
      { method: 'GET', headers: { Accept: 'application/json' } }
    );
    if (!res.ok) {
      return {
        items: [],
        status: {
          source: 'NVD',
          state: 'cors_fallback',
          count: 0,
          detail: `NVD HTTP ${res.status} — using cached/bundled snapshot`,
        },
      };
    }

    const data = (await res.json()) as {
      vulnerabilities?: Array<{
        cve?: {
          id?: string;
          published?: string;
          lastModified?: string;
          descriptions?: Array<{ lang?: string; value?: string }>;
          weaknesses?: Array<{ description?: Array<{ value?: string }> }>;
          metrics?: {
            cvssMetricV31?: Array<{ cvssData?: { baseScore?: number } }>;
            cvssMetricV30?: Array<{ cvssData?: { baseScore?: number } }>;
          };
          references?: Array<{ url?: string }>;
        };
      }>;
    };

    const items: RadarVulnerability[] = [];
    for (const entry of data.vulnerabilities || []) {
      const cve = entry.cve;
      if (!cve?.id) continue;
      const desc =
        cve.descriptions?.find((d) => d.lang === 'en')?.value ||
        cve.descriptions?.[0]?.value ||
        'NIST NVD 2.0 vulnerability record.';
      const score =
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
      const ecosystem = inferRadarEcosystemFromText(desc);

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

    return {
      items,
      status: {
        source: 'NVD',
        state: 'live',
        count: items.length,
        detail: `Live NIST NVD 2.0 (${items.length} recent CVEs)`,
      },
    };
  } catch (err) {
    if (err instanceof AirGapBlockedError) throw err;
    return {
      items: [],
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
      detail: `CORS fallback → local CISA KEV v${fallbackCatalog.catalogVersion}`,
    },
  };
}

export async function syncGlobalThreatRadar(params: {
  source: IntelligenceSource;
  networkMode: NetworkMode;
  ecosystems: RadarEcosystem[];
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
    const osvRes = await fetchOsvGcsEcosystemFeed(
      params.ecosystems.length > 0 ? params.ecosystems : ['npm', 'PyPI', 'Maven'],
      kevMap
    );
    liveItems.push(...osvRes.items);
    statuses.push(osvRes.status);
  }

  if (params.source === 'UNIFIED' || params.source === 'NVD') {
    const nvdRes = await fetchNvd2Feed(kevMap);
    liveItems.push(...nvdRes.items);
    statuses.push(nvdRes.status);
  }

  // Also project top recent CISA KEV entries if CISA_KEV live succeeded
  const kevItems: RadarVulnerability[] = effectiveKevCatalog.vulnerabilities
    .slice(0, 10)
    .map((entry) => {
      const cwes = entry.cwes && entry.cwes.length > 0 ? entry.cwes : ['CWE-1035'];
      const mapped = mapCweToOwasp(cwes);
      const eco = inferRadarEcosystemFromText(`${entry.vendorProject} ${entry.product} ${entry.shortDescription}`);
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

  const merged = deduplicateRadarItems([...liveItems, ...bundled, ...kevItems]);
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
    const key = `${item.cveId.toUpperCase()}::${item.ecosystem.toLowerCase()}`;
    if (!seen.has(key)) {
      seen.set(key, item);
    } else {
      // Preserve KEV enrichment if merging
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
    return b.cvssScore - a.cvssScore;
  });
}
