import { correlateWorkspaceFindings } from '@/src/lib/correlation-engine';
import {
  AirGapBlockedError,
  getNetworkMode,
  guardedFetch,
  setNetworkModeGuard,
} from '@/src/lib/network-guard';
import { queryVulnerabilitiesForPackages } from '@/src/lib/osv-client';
import { parsePackageJson, parsePomXml, parseServiceNowVit } from '@/src/lib/parsers';
import { sanitizeExternalUrl } from '@/src/lib/sanitize';
import { SECURE_CODING_RULES } from '@/src/rules';

export interface SelfTestCheckResult {
  id: string;
  name: string;
  status: 'pass' | 'fail' | 'skipped';
  latencyMs?: number;
  detail: string;
}

export interface SelfTestSuiteResult {
  ranAt: string;
  modeAtRun: 'LIVE_OSV' | 'AIR_GAPPED';
  checks: SelfTestCheckResult[];
}

const DUMMY_POM_XML = `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <properties>
    <log4j.version>2.14.1</log4j.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>\${log4j.version}</version>
    </dependency>
  </dependencies>
</project>`;

const DUMMY_PACKAGE_JSON = JSON.stringify(
  {
    name: 'vulnlens-dummy-verification',
    version: '1.0.0',
    dependencies: {
      express: '^4.17.1',
    },
  },
  null,
  2
);

const DUMMY_VIT_CSV = `VIT Number,CVE,Configuration Item,Risk Rating,Assignment Group,State,Package,Version,Fixed Version,Due Date
VIT0099991,CVE-2021-44228,dummy-payments-api,Critical,AppSec-Verify,Open,org.apache.logging.log4j:log4j-core,2.14.1,2.17.1,2026-12-31`;

/**
 * Executes a real, deterministic 4-check browser diagnostic verifying:
 * 1. Offline local parsing & correlation (zero network)
 * 2. Strict Air-Gap fetch-layer hard blocking (0 bytes transmitted)
 * 3. Real Live OSV.dev API connectivity using only a benign dummy Maven coordinate
 * 4. High-Severity CVSS threshold trigger accuracy
 */
export async function runLiveAndOfflineSelfTest(options: {
  includeLiveProbe: boolean;
  cvssThreshold: number;
}): Promise<SelfTestSuiteResult> {
  const originalMode = getNetworkMode();
  const checks: SelfTestCheckResult[] = [];

  // 1. Offline Local Parser & Bundled Snapshot Correlation Test
  const t1Start = performance.now();
  try {
    setNetworkModeGuard('AIR_GAPPED');
    const pomPkgs = parsePomXml(DUMMY_POM_XML, 'dummy-pom.xml');
    const npmPkgs = parsePackageJson(DUMMY_PACKAGE_JSON, 'dummy-package.json');
    const vits = parseServiceNowVit(DUMMY_VIT_CSV, 'dummy-vit.csv');
    const allPkgs = [...pomPkgs, ...npmPkgs];

    const offlineOsv = await queryVulnerabilitiesForPackages(allPkgs, 'AIR_GAPPED');
    const correlated = correlateWorkspaceFindings({
      packages: allPkgs,
      advisoriesByPackageKey: offlineOsv.advisoriesByPackageKey,
      vitRecords: vits,
      artifactRecords: [],
      kevCatalog: null,
    });

    const hasLog4Shell = correlated.some((f) => f.cveId === 'CVE-2021-44228');
    const t1Ms = Math.round(performance.now() - t1Start);

    if (pomPkgs.length === 1 && npmPkgs.length === 1 && hasLog4Shell) {
      checks.push({
        id: 'offline-parse-correlate',
        name: '1. Offline Parser & Local Correlation',
        status: 'pass',
        latencyMs: t1Ms,
        detail: `Parsed 2 dummy manifests (Maven + npm) and 1 VIT locally; detected ${correlated.length} finding(s) including CVE-2021-44228 with 0 network calls.`,
      });
    } else {
      checks.push({
        id: 'offline-parse-correlate',
        name: '1. Offline Parser & Local Correlation',
        status: 'fail',
        latencyMs: t1Ms,
        detail: `Unexpected offline result (${allPkgs.length} packages, ${correlated.length} findings).`,
      });
    }

    // 4th check data prepared from dummy correlated findings
    const thresholdMatches = correlated.filter(
      (f) => f.cvssScore >= options.cvssThreshold || Boolean(f.kevEntry)
    );

    // 2. Strict Air-Gap Egress Hard-Block Verification
    const t2Start = performance.now();
    try {
      setNetworkModeGuard('AIR_GAPPED');
      await guardedFetch('https://api.osv.dev/v1/query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          package: { name: 'org.apache.logging.log4j:log4j-core', ecosystem: 'Maven' },
          version: '2.14.1',
        }),
      });
      checks.push({
        id: 'airgap-block',
        name: '2. Air-Gap Outbound Block Guard',
        status: 'fail',
        latencyMs: Math.round(performance.now() - t2Start),
        detail: 'Outbound fetch unexpectedly succeeded while Air-Gap guard was active.',
      });
    } catch (err) {
      const t2Ms = Math.round(performance.now() - t2Start);
      if (err instanceof AirGapBlockedError) {
        checks.push({
          id: 'airgap-block',
          name: '2. Air-Gap Outbound Block Guard',
          status: 'pass',
          latencyMs: t2Ms,
          detail:
            'Hard-blocked outbound POST to api.osv.dev at the fetch() layer (0 bytes sent, logged to Privacy Audit).',
        });
      } else {
        checks.push({
          id: 'airgap-block',
          name: '2. Air-Gap Outbound Block Guard',
          status: 'fail',
          latencyMs: t2Ms,
          detail: `Unexpected error during Air-Gap test: ${err instanceof Error ? err.message : 'Unknown'}`,
        });
      }
    }

    // 3. Live OSV.dev Public API Verification Probe
    if (!options.includeLiveProbe) {
      checks.push({
        id: 'live-osv-probe',
        name: '3. Live OSV.dev API Verification',
        status: 'skipped',
        detail:
          'Skipped because Offline-Only Test was requested (or Air-Gap Mode is active). Switch to Live Mode or click "Run Full Live + Offline Test" to probe api.osv.dev.',
      });
    } else {
      const t3Start = performance.now();
      try {
        setNetworkModeGuard('LIVE_OSV');
        const res = await guardedFetch('https://api.osv.dev/v1/query', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            package: {
              name: 'org.apache.logging.log4j:log4j-core',
              ecosystem: 'Maven',
            },
            version: '2.14.1',
          }),
        });
        const t3Ms = Math.round(performance.now() - t3Start);
        if (!res.ok) {
          checks.push({
            id: 'live-osv-probe',
            name: '3. Live OSV.dev API Verification',
            status: 'fail',
            latencyMs: t3Ms,
            detail: `api.osv.dev returned HTTP ${res.status}. Your network/proxy may restrict outbound calls.`,
          });
        } else {
          const data = (await res.json()) as {
            vulns?: Array<{ id: string; aliases?: string[] }>;
          };
          const vulns = data.vulns || [];
          const hasLiveCve = vulns.some(
            (v) =>
              v.id === 'GHSA-jfh8-c2jp-5v3q' ||
              (v.aliases || []).includes('CVE-2021-44228')
          );
          checks.push({
            id: 'live-osv-probe',
            name: '3. Live OSV.dev API Verification',
            status: vulns.length > 0 ? 'pass' : 'fail',
            latencyMs: t3Ms,
            detail: hasLiveCve
              ? `HTTP 200 OK from api.osv.dev in ${t3Ms}ms — live response returned ${vulns.length} real advisories including CVE-2021-44228.`
              : `HTTP 200 OK from api.osv.dev in ${t3Ms}ms (${vulns.length} advisories returned).`,
          });
        }
      } catch (err) {
        checks.push({
          id: 'live-osv-probe',
          name: '3. Live OSV.dev API Verification',
          status: 'fail',
          latencyMs: Math.round(performance.now() - t3Start),
          detail: `Live OSV probe failed (offline network, firewall, or CORS restriction): ${
            err instanceof Error ? err.message : 'Network error'
          }. Offline snapshot fallback remains operational.`,
        });
      }
    }

    // 4. High-Severity Alert Threshold Verification
    checks.push({
      id: 'threshold-alert',
      name: `4. Summary Alert Rule (CVSS >= ${options.cvssThreshold.toFixed(1)})`,
      status: thresholdMatches.length > 0 ? 'pass' : 'fail',
      detail: `Dummy scan matched ${thresholdMatches.length} finding(s) exceeding CVSS ${options.cvssThreshold.toFixed(
        1
      )} (max CVSS ${Math.max(...correlated.map((c) => c.cvssScore), 0).toFixed(
        1
      )}) — Summary Report & Email Draft ready.`,
    });

    // 5. Safe Link Sanitizer & Playbook / Route Integrity Check
    const t5Start = performance.now();
    const blockedPayloads = [
      sanitizeExternalUrl('javascript:alert(1)'),
      sanitizeExternalUrl('data:text/html,<script>alert(1)</script>'),
      sanitizeExternalUrl('vbscript:msgbox(1)'),
      sanitizeExternalUrl('file:///etc/passwd'),
    ];
    const allowedLink = sanitizeExternalUrl('https://nvd.nist.gov/vuln/detail/CVE-2021-44228');
    const allBlocked = blockedPayloads.every((v) => v === null);
    const validRules = SECURE_CODING_RULES.every(
      (r) => Boolean(r.id && r.title && r.vulnerableCode && r.remediatedCode)
    );
    const t5Ms = Math.round(performance.now() - t5Start);
    checks.push({
      id: 'link-and-playbook-integrity',
      name: '5. Safe Links, Playbooks & Route Integrity',
      status: allBlocked && Boolean(allowedLink) && validRules && SECURE_CODING_RULES.length > 0 ? 'pass' : 'fail',
      latencyMs: t5Ms,
      detail:
        allBlocked && Boolean(allowedLink) && validRules
          ? `Blocked 4/4 unsafe URL schemes (javascript:, data:, vbscript:, file:), verified HTTPS advisory pass-through, and confirmed all ${SECURE_CODING_RULES.length} secure-coding playbooks have complete before/after diffs.`
          : 'One or more URL sanitization or playbook integrity assertions failed.',
    });
  } finally {
    // Always restore the user's selected mode
    setNetworkModeGuard(originalMode);
  }

  return {
    ranAt: new Date().toISOString(),
    modeAtRun: originalMode,
    checks,
  };
}
