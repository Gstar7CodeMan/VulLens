import assert from 'node:assert/strict';
import fs from 'node:fs';
import { describe, it } from 'node:test';

import { correlateWorkspaceFindings } from '@/src/lib/correlation-engine';
import { parseSingleDocument } from '@/src/lib/document-service';
import { parseGitHubRepoInput } from '@/src/lib/github-scanner';
import {
  AirGapBlockedError,
  guardedFetch,
  setNetworkModeGuard,
} from '@/src/lib/network-guard';
import {
  detectSourceFileType,
  parsePurl,
  safeJsonParse,
  stripJsoncCommentsAndTrailingCommas,
} from '@/src/lib/parsers';

describe('VulnLens v2.5 — Parsers, SBOM & Scanner Ingestion (100% Offline)', () => {
  it('parses all 10 new v2.5 formats via parseSingleDocument with auto-detection', () => {
    const cases = [
      {
        name: 'go.mod',
        expectedType: 'go.mod',
        content: `module example.com/app\ngo 1.22\nrequire (\n  github.com/gin-gonic/gin v1.9.1\n  golang.org/x/net v0.17.0 // indirect\n)\n`,
        verify: (b) => {
          assert.equal(b.packages.length, 2);
          assert.equal(b.packages[0].ecosystem, 'Go');
          assert.equal(b.packages[0].scope, 'runtime');
          assert.equal(b.packages[1].scope, 'dev');
        },
      },
      {
        name: 'Cargo.lock',
        expectedType: 'Cargo.lock',
        content: `version = 3\n[[package]]\nname = "serde"\nversion = "1.0.197"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n[[package]]\nname = "tokio"\nversion = "1.36.0"\n`,
        verify: (b) => {
          assert.equal(b.packages.length, 2);
          assert.equal(b.packages[0].ecosystem, 'crates.io');
          assert.equal(b.packages[0].name, 'serde');
        },
      },
      {
        name: 'poetry.lock',
        expectedType: 'poetry.lock',
        content: `[[package]]\nname = "Requests"\nversion = "2.31.0"\n[[package]]\nname = "pytest"\nversion = "8.0.0"\ngroups = ["dev"]\n`,
        verify: (b) => {
          assert.equal(b.packages.length, 2);
          assert.equal(b.packages[0].ecosystem, 'PyPI');
          assert.equal(b.packages[0].name, 'requests');
          assert.equal(b.packages[0].scope, 'runtime');
          assert.equal(b.packages[1].scope, 'dev');
        },
      },
      {
        name: 'pnpm-lock.yaml',
        expectedType: 'pnpm-lock.yaml',
        content: `lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-abc}\n  '/@babel/core@7.24.0(react@18.2.0)':\n    resolution: {integrity: sha512-def}\n  /axios/1.6.8:\n    resolution: {integrity: sha512-ghi}\n`,
        verify: (b) => {
          assert.equal(b.packages.length, 3);
          assert.ok(b.packages.some((p) => p.name === '@babel/core' && p.version === '7.24.0'));
          assert.ok(b.packages.some((p) => p.name === 'axios' && p.version === '1.6.8'));
        },
      },
      {
        name: 'bun.lock',
        expectedType: 'bun.lock',
        content: `{\n  // Leading comment\n  "lockfileVersion": 1,\n  "packages": {\n    "react": ["react@19.0.0", "https://registry.npmjs.org/react, }", {}, "sha512-x"],\n    "@types/node": ["@types/node@22.1.0", "", {}, "sha512-y"], /* block */\n  },\n}\n`,
        verify: (b) => {
          assert.equal(b.packages.length, 2);
          assert.ok(b.packages.some((p) => p.name === 'react' && p.version === '19.0.0'));
          assert.ok(b.packages.some((p) => p.name === '@types/node' && p.version === '22.1.0'));
        },
      },
      {
        name: 'bom.json',
        expectedType: 'cyclonedx-sbom',
        content: JSON.stringify({
          bomFormat: 'CycloneDX',
          specVersion: '1.5',
          components: [{ name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20' }],
          vulnerabilities: [
            {
              id: 'CVE-2021-23337',
              ratings: [{ severity: 'high', score: 7.2 }],
              affects: [
                {
                  ref: 'pkg:npm/lodash@4.17.20',
                  versions: [{ version: '4.17.21', status: 'unaffected' }],
                },
              ],
            },
          ],
        }),
        verify: (b) => {
          assert.equal(b.packages.length, 1);
          assert.equal(b.artifacts.length, 1);
          assert.equal(b.artifacts[0].scanner, 'CycloneDX VEX');
          assert.equal(b.artifacts[0].fixedVersion, '4.17.21');
        },
      },
      {
        name: 'sbom.spdx.json',
        expectedType: 'spdx-sbom',
        content: JSON.stringify({
          spdxVersion: 'SPDX-2.3',
          packages: [
            {
              name: 'openssl',
              versionInfo: '3.0.11',
              externalRefs: [
                { referenceType: 'purl', referenceLocator: 'pkg:deb/debian/openssl@3.0.11' },
              ],
            },
          ],
        }),
        verify: (b) => {
          assert.equal(b.packages.length, 1);
          assert.equal(b.packages[0].ecosystem, 'Debian');
        },
      },
      {
        name: 'trivy-report.json',
        expectedType: 'trivy-json',
        content: JSON.stringify({
          SchemaVersion: 2,
          Results: [
            {
              Target: 'package-lock.json',
              Type: 'npm',
              Vulnerabilities: [
                {
                  VulnerabilityID: 'CVE-2024-1234',
                  PkgName: 'axios',
                  InstalledVersion: '1.5.0',
                  FixedVersion: '1.6.0, 1.7.0',
                  Severity: 'HIGH',
                },
              ],
            },
          ],
        }),
        verify: (b) => {
          assert.equal(b.packages.length, 1);
          assert.equal(b.artifacts.length, 1);
          assert.equal(b.artifacts[0].scanner, 'Trivy');
          assert.equal(b.artifacts[0].fixedVersion, '1.6.0');
        },
      },
      {
        name: 'grype-report.json',
        expectedType: 'grype-json',
        content: JSON.stringify({
          descriptor: { name: 'grype' },
          matches: [
            {
              vulnerability: {
                id: 'CVE-2023-45857',
                severity: 'Medium',
                fix: { versions: ['1.6.0'] },
              },
              artifact: {
                name: 'axios',
                version: '1.5.0',
                type: 'npm',
                purl: 'pkg:npm/axios@1.5.0',
              },
            },
          ],
        }),
        verify: (b) => {
          assert.equal(b.packages.length, 1);
          assert.equal(b.artifacts.length, 1);
          assert.equal(b.artifacts[0].scanner, 'Grype');
        },
      },
      {
        name: 'results.sarif',
        expectedType: 'sarif',
        content: JSON.stringify({
          version: '2.1.0',
          runs: [
            {
              tool: {
                driver: {
                  name: 'CodeQL',
                  rules: [{ id: 'js/sql-injection', properties: { 'security-severity': '9.1' } }],
                },
              },
              results: [
                {
                  ruleId: 'js/sql-injection',
                  level: 'error',
                  message: { text: 'Query built from untrusted input (CVE-2024-9999)' },
                  locations: [
                    { physicalLocation: { artifactLocation: { uri: 'src/db.ts' } } },
                  ],
                },
              ],
            },
          ],
        }),
        verify: (b) => {
          assert.equal(b.artifacts.length, 1);
          assert.equal(b.artifacts[0].scanner, 'SARIF');
          assert.equal(b.artifacts[0].severity, 'CRITICAL');
          assert.equal(b.artifacts[0].cveId, 'CVE-2024-9999');
        },
      },
    ];

    for (const tc of cases) {
      const res = parseSingleDocument(tc.name, tc.content);
      assert.equal(res.ok, true, `Expected ${tc.name} to parse cleanly`);
      if (res.ok) {
        assert.equal(res.value.doc.fileType, tc.expectedType);
        tc.verify(res.value);
      }
    }
  });

  it('parses the repository bun.lock cleanly', () => {
    if (!fs.existsSync('bun.lock')) return;
    const raw = fs.readFileSync('bun.lock', 'utf8');
    const res = parseSingleDocument('bun.lock', raw);
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.value.doc.fileType, 'bun.lock');
      assert.ok(res.value.packages.length > 20, 'Expected real bun.lock to contain >20 packages');
    }
  });

  it('strips JSONC comments and trailing commas without corrupting string literals', () => {
    const jsonc = `{
      // single line comment
      "note": "keep // comment and , } inside string",
      "arr": [1, 2, /* trailing */ ],
    }`;
    const cleaned = stripJsoncCommentsAndTrailingCommas(jsonc);
    const parsed = safeJsonParse(cleaned);
    assert.equal(parsed.note, 'keep // comment and , } inside string');
    assert.deepEqual(parsed.arr, [1, 2]);
  });

  it('decodes Maven, npm, Go, and Rust PURLs accurately', () => {
    assert.deepEqual(parsePurl('pkg:maven/org.yaml/snakeyaml@1.33'), {
      ecosystem: 'Maven',
      name: 'org.yaml:snakeyaml',
      version: '1.33',
    });
    assert.deepEqual(parsePurl('pkg:golang/github.com/gin-gonic/gin@v1.9.1'), {
      ecosystem: 'Go',
      name: 'github.com/gin-gonic/gin',
      version: '1.9.1',
    });
    assert.deepEqual(parsePurl('pkg:cargo/tokio@1.36.0'), {
      ecosystem: 'crates.io',
      name: 'tokio',
      version: '1.36.0',
    });
  });

  it('correlates offline Trivy & Go/Rust findings with manifest upgrade diffs', () => {
    const goRes = parseSingleDocument(
      'go.mod',
      'module example.com/svc\ngo 1.22\nrequire github.com/gin-gonic/gin v1.9.0\n'
    );
    const trivyRes = parseSingleDocument(
      'trivy-report.json',
      JSON.stringify({
        SchemaVersion: 2,
        Results: [
          {
            Target: 'go.mod',
            Type: 'gomod',
            Vulnerabilities: [
              {
                VulnerabilityID: 'CVE-2023-29401',
                PkgName: 'github.com/gin-gonic/gin',
                InstalledVersion: '1.9.0',
                FixedVersion: '1.9.1',
                Severity: 'HIGH',
              },
            ],
          },
        ],
      })
    );
    assert.equal(goRes.ok, true);
    assert.equal(trivyRes.ok, true);
    if (goRes.ok && trivyRes.ok) {
      const findings = correlateWorkspaceFindings({
        packages: goRes.value.packages,
        vitRecords: [],
        artifactRecords: trivyRes.value.artifacts,
        advisoriesByPackageKey: new Map(),
      });
      assert.ok(findings.length >= 1, 'Expected at least 1 correlated Go finding');
      const ginFinding = findings.find((f) => f.cveId === 'CVE-2023-29401');
      assert.ok(ginFinding, 'Expected CVE-2023-29401 from offline Trivy report');
      assert.equal(ginFinding.manifestDiff?.filename, 'go.mod');
      assert.ok(
        ginFinding.manifestDiff?.after?.includes('1.9.1'),
        'Expected go.mod upgrade diff snippet'
      );
    }
  });

  it('parses universal XML (.csproj, CycloneDX XML, OWASP DC), YAML, Scanner JSON, and generic CSV', () => {
    const csproj = `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.1" /></ItemGroup></Project>`;
    const csRes = parseSingleDocument('Api.csproj', csproj);
    assert.equal(csRes.ok, true);
    if (csRes.ok) {
      assert.equal(csRes.value.doc.fileType, 'csproj');
      assert.equal(csRes.value.packages.length, 1);
      assert.equal(csRes.value.packages[0].ecosystem, 'NuGet');
      assert.equal(csRes.value.packages[0].name, 'Newtonsoft.Json');
    }

    const cdxXml = `<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components><component bom-ref="c1"><name>lodash</name><version>4.17.20</version><purl>pkg:npm/lodash@4.17.20</purl></component></components><vulnerabilities><vulnerability><id>CVE-2021-23337</id><ratings><rating><severity>high</severity></rating></ratings><affects><target><ref>c1</ref></target></affects></vulnerability></vulnerabilities></bom>`;
    const cdxXmlRes = parseSingleDocument('bom.xml', cdxXml);
    assert.equal(cdxXmlRes.ok, true);
    if (cdxXmlRes.ok) {
      assert.equal(cdxXmlRes.value.doc.fileType, 'cyclonedx-xml');
      assert.equal(cdxXmlRes.value.packages.length, 1);
      assert.equal(cdxXmlRes.value.artifacts.length, 1);
    }

    const owaspXml = `<?xml version="1.0"?><analysis xmlns="https://jeremylong.github.io/DependencyCheck/dependency-check.2.5.xsd"><dependencies><dependency><fileName>snakeyaml-1.33.jar</fileName><identifiers><package><id>pkg:maven/org.yaml/snakeyaml@1.33</id></package></identifiers><vulnerabilities><vulnerability><name>CVE-2022-1471</name><severity>CRITICAL</severity></vulnerability></vulnerabilities></dependency></dependencies></analysis>`;
    const odcRes = parseSingleDocument('dependency-check-report.xml', owaspXml);
    assert.equal(odcRes.ok, true);
    if (odcRes.ok) {
      assert.equal(odcRes.value.doc.fileType, 'owasp-dc-xml');
      assert.equal(odcRes.value.packages.length, 1);
      assert.equal(odcRes.value.artifacts.length, 1);
      assert.equal(odcRes.value.artifacts[0].scanner, 'OWASP Dependency-Check');
    }

    const composeYaml = `services:\n  api:\n    image: node:18-alpine\n  db:\n    image: "postgres:15.4"\n`;
    const yamlRes = parseSingleDocument('docker-compose.yml', composeYaml);
    assert.equal(yamlRes.ok, true);
    if (yamlRes.ok) {
      assert.equal(yamlRes.value.doc.fileType, 'container-yaml');
      assert.equal(yamlRes.value.packages.length, 2);
      assert.equal(yamlRes.value.packages[0].ecosystem, 'Docker');
    }

    const npmAudit = JSON.stringify({
      auditReportVersion: 2,
      vulnerabilities: {
        axios: {
          severity: 'high',
          range: '<1.6.0',
          via: [{ source: 1094567, severity: 'high', url: 'https://github.com/advisories/GHSA-wf5p-g6vw-rhxx' }],
          fixAvailable: { name: 'axios', version: '1.6.0' },
        },
      },
    });
    const npmAuditRes = parseSingleDocument('npm-audit.json', npmAudit);
    assert.equal(npmAuditRes.ok, true);
    if (npmAuditRes.ok) {
      assert.equal(npmAuditRes.value.doc.fileType, 'scanner-json');
      assert.equal(npmAuditRes.value.artifacts.length, 1);
      assert.equal(npmAuditRes.value.artifacts[0].scanner, 'npm audit');
      assert.equal(npmAuditRes.value.artifacts[0].cveId, 'GHSA-WF5P-G6VW-RHXX');
    }

    const snykJson = JSON.stringify({
      projectName: 'payments-api',
      packageManager: 'npm',
      vulnerabilities: [
        {
          id: 'SNYK-JS-LODASH-1018905',
          packageName: 'lodash',
          version: '4.17.20',
          severity: 'high',
          fixedIn: ['4.17.21'],
          identifiers: { CVE: ['CVE-2021-23337'] },
        },
      ],
    });
    const snykRes = parseSingleDocument('snyk-report.json', snykJson);
    assert.equal(snykRes.ok, true);
    if (snykRes.ok) {
      assert.equal(snykRes.value.doc.fileType, 'scanner-json');
      assert.equal(snykRes.value.artifacts[0].scanner, 'Snyk');
      assert.equal(snykRes.value.artifacts[0].cveId, 'CVE-2021-23337');
    }

    const genericCsv = `Ticket,CVE_ID,Pkg_Name,Installed_Version,Fixed_Version,Severity,Team,Repository\nSEC-104,CVE-2023-45857,axios,1.5.0,1.6.0,High,Platform,checkout-api\n`;
    const csvRes = parseSingleDocument('jira-security-export.csv', genericCsv);
    assert.equal(csvRes.ok, true);
    if (csvRes.ok) {
      assert.equal(csvRes.value.vits.length, 1);
      assert.equal(csvRes.value.vits[0].vitNumber, 'SEC-104');
      assert.equal(csvRes.value.vits[0].cveId, 'CVE-2023-45857');
      assert.equal(csvRes.value.vits[0].assignmentGroup, 'Platform');
    }

    const tfLock = `provider "registry.terraform.io/hashicorp/aws" {\n  version     = "5.31.0"\n  constraints = "~> 5.31"\n}\n`;
    const tfLockRes = parseSingleDocument('.terraform.lock.hcl', tfLock);
    assert.equal(tfLockRes.ok, true);
    if (tfLockRes.ok) {
      assert.equal(tfLockRes.value.doc.fileType, 'terraform-hcl');
      assert.equal(tfLockRes.value.packages.length, 1);
      assert.equal(tfLockRes.value.packages[0].ecosystem, 'Cloud / IaC');
      assert.equal(tfLockRes.value.packages[0].name, 'hashicorp/aws');
      assert.equal(tfLockRes.value.packages[0].version, '5.31.0');
    }

    const tfMain = `terraform {\n  required_providers {\n    azurerm = {\n      source  = "hashicorp/azurerm"\n      version = "~> 3.80.0"\n    }\n  }\n}\nmodule "vpc" {\n  source  = "terraform-aws-modules/vpc/aws"\n  version = "5.4.0"\n}\nmodule "local_mod" {\n  source = "./modules/net"\n}\n`;
    const tfMainRes = parseSingleDocument('versions.tf', tfMain);
    assert.equal(tfMainRes.ok, true);
    if (tfMainRes.ok) {
      assert.equal(tfMainRes.value.doc.fileType, 'terraform-hcl');
      assert.equal(tfMainRes.value.packages.length, 2);
      assert.equal(tfMainRes.value.packages[0].name, 'hashicorp/azurerm');
      assert.equal(tfMainRes.value.packages[1].name, 'terraform-aws-modules/vpc/aws');
    }
  });
});

describe('VulnLens v2.5 — Security Safeguards & Network Guard', () => {
  it('strips prototype-pollution keys and rejects non-object JSON roots', () => {
    const polluted = safeJsonParse('{"__proto__":{"polluted":true},"constructor":{"x":1},"ok":42}');
    assert.equal(polluted.ok, 42);
    assert.equal(Object.prototype.hasOwnProperty.call(polluted, '__proto__'), false);
    assert.equal(({}).polluted, undefined);

    const badRoot = parseSingleDocument('package.json', '[]');
    assert.equal(badRoot.ok, false);
  });

  it('rejects XML DOCTYPE / ENTITY payloads in pom.xml', () => {
    const xxe = `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><project></project>`;
    const res = parseSingleDocument('pom.xml', xxe);
    assert.equal(res.ok, false);
  });

  it('validates GitHub repo inputs and rejects unsafe hosts or traversal', () => {
    assert.deepEqual(parseGitHubRepoInput('gin-gonic/gin'), {
      owner: 'gin-gonic',
      repo: 'gin',
      branch: undefined,
    });
    assert.deepEqual(
      parseGitHubRepoInput('https://github.com/expressjs/express/tree/master'),
      { owner: 'expressjs', repo: 'express', branch: 'master' }
    );

    const rejected = [
      '',
      'https://evil.com/owner/repo',
      'owner/../repo',
      'https://github.com/only-owner',
      'javascript:alert(1)',
      'http://169.254.169.254/latest/meta-data',
      'https://github.com/owner/repo/tree/main/../../etc',
    ];
    for (const input of rejected) {
      assert.throws(() => parseGitHubRepoInput(input), `Should reject ${input}`);
    }
  });

  it('enforces Strict Air-Gapped Mode and read-only path-safe GitHub egress', async () => {
    setNetworkModeGuard('AIR_GAPPED');
    await assert.rejects(
      () => guardedFetch('https://api.github.com/repos/expressjs/express'),
      AirGapBlockedError
    );

    setNetworkModeGuard('LIVE_OSV');
    await assert.rejects(
      () => guardedFetch('https://api.github.com/repos/expressjs/express', { method: 'POST' }),
      AirGapBlockedError
    );
    await assert.rejects(
      () => guardedFetch('https://raw.githubusercontent.com/expressjs/express/master/../../etc/passwd'),
      AirGapBlockedError
    );
    await assert.rejects(
      () => guardedFetch('https://raw.githubusercontent.com/expressjs/express/master/%2E%2E/secret'),
      AirGapBlockedError
    );
    await assert.rejects(
      () => guardedFetch('https://evil.example.com/payload.json'),
      AirGapBlockedError
    );
  });

  it('auto-detects legacy formats alongside v2.5 formats without regressions', () => {
    assert.equal(detectSourceFileType('Dockerfile', 'FROM node:20-alpine\n'), 'Dockerfile');
    assert.equal(detectSourceFileType('requirements.txt', 'requests==2.31.0\n'), 'requirements.txt');
    assert.equal(detectSourceFileType('pom.xml', '<project></project>'), 'pom.xml');
    assert.equal(detectSourceFileType('build.gradle', 'implementation "org.yaml:snakeyaml:1.33"'), 'build.gradle');
  });
});
