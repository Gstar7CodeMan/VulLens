import { assertSafeXmlInput, generateSafeId } from '@/src/lib/sanitize';
import {
  tryParseDockerfileWithWasm,
  tryParsePomWithWasm,
  tryParseRequirementsWithWasm,
} from '@/src/lib/wasm-bridge';
import type {
  ArtifactScanRecord,
  CisaKevCatalog,
  Ecosystem,
  ParsedPackage,
  ServiceNowVitRecord,
  Severity,
  SourceFileType,
} from '@/src/types/vulnlens';

const MAX_LOCKFILE_DEPTH = 32;
const MAX_PARSED_PACKAGES = 10_000;

function uid(prefix: string): string {
  return generateSafeId(prefix);
}

export function cleanSemver(raw: string): string {
  const trimmed = raw.trim();
  // Strip npm/pip operators: ^, ~, >=, <=, ==, >, <, =, v
  return trimmed.replace(/^[\^~>=<!=\s]+/, '').replace(/^v(?=\d)/i, '').split(/\s+/)[0] || trimmed;
}

export function normalizeSeverity(raw?: string): Severity {
  const upper = (raw || '').toUpperCase().trim();
  if (upper.includes('CRIT') || upper === '1' || upper === '1 - CRITICAL') return 'CRITICAL';
  if (upper.includes('HIGH') || upper === '2' || upper === '2 - HIGH') return 'HIGH';
  if (upper.includes('MED') || upper.includes('MOD') || upper === '3' || upper === '3 - MEDIUM') return 'MEDIUM';
  return 'LOW';
}

export function detectSourceFileType(filename: string, content: string): SourceFileType {
  const lower = filename.toLowerCase();
  const trimmed = content.trim();

  if (lower.endsWith('pom.xml') || trimmed.startsWith('<?xml') || trimmed.includes('<project')) {
    return 'pom.xml';
  }
  if (lower.includes('build.gradle')) {
    return 'build.gradle';
  }
  if (lower.endsWith('package-lock.json')) {
    return 'package-lock.json';
  }
  if (lower.endsWith('package.json')) {
    return 'package.json';
  }
  if (lower.includes('requirements') && lower.endsWith('.txt')) {
    return 'requirements.txt';
  }
  if (lower.includes('dockerfile') || /^FROM\s+\S+/im.test(trimmed)) {
    return 'Dockerfile';
  }
  if (lower.includes('kev') || lower.includes('known_exploited')) {
    return 'cisa-kev';
  }

  // Inspect JSON payloads
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && Array.isArray(parsed.vulnerabilities) && parsed.catalogVersion) {
        return 'cisa-kev';
      }
      if (
        parsed &&
        (parsed.scanner === 'JFrog Xray' ||
          (Array.isArray(parsed.vulnerabilities) &&
            parsed.vulnerabilities.some((v: Record<string, unknown>) => v.components)))
      ) {
        return 'jfrog-xray';
      }
      if (
        parsed &&
        (parsed.scanner === 'Prisma Cloud' ||
          (Array.isArray(parsed.results) &&
            parsed.results.some((r: Record<string, unknown>) => r.vulnerabilities || r.packages)))
      ) {
        return 'prisma-cloud';
      }
      if (parsed && (parsed.lockfileVersion || (parsed.packages && parsed.name))) {
        return 'package-lock.json';
      }
      if (parsed && (parsed.dependencies || parsed.devDependencies)) {
        return 'package.json';
      }
      if (
        Array.isArray(parsed) ||
        (parsed && Array.isArray(parsed.records)) ||
        (parsed && Array.isArray(parsed.result))
      ) {
        return 'servicenow-vit';
      }
    } catch {
      // fall through
    }
  }

  // Check CSV for ServiceNow VIT headers
  const firstLine = trimmed.split(/\r?\n/)[0]?.toLowerCase() || '';
  if (
    lower.endsWith('.csv') ||
    firstLine.includes('vit') ||
    firstLine.includes('configuration item') ||
    firstLine.includes('assignment group') ||
    firstLine.includes('risk rating')
  ) {
    return 'servicenow-vit';
  }

  // Check Gradle DSL syntax
  if (/(implementation|api|runtimeOnly|testImplementation)\s*\(?\s*['"][^'"]+:[^'"]+:[^'"]+['"]/.test(trimmed)) {
    return 'build.gradle';
  }

  return 'requirements.txt';
}

// 1. Maven pom.xml parser with <properties> resolution (delegates to Rust/WASM when loaded)
export function parsePomXml(content: string, filename = 'pom.xml'): ParsedPackage[] {
  assertSafeXmlInput(content);
  const wasmResult = tryParsePomWithWasm(content, filename);
  if (wasmResult && wasmResult.length > 0) return wasmResult;
  if (typeof DOMParser === 'undefined') {
    return parsePomRegexFallback(content, filename);
  }
  const packages: ParsedPackage[] = [];
  try {
    const parser = new DOMParser();
    const doc = parser.parseFromString(content, 'application/xml');
    const parseError = doc.querySelector('parsererror');
    if (parseError) {
      return parsePomRegexFallback(content, filename);
    }

    const props = new Map<string, string>();
    const projectVersion =
      doc.querySelector('project > version')?.textContent?.trim() ||
      doc.querySelector('parent > version')?.textContent?.trim();
    if (projectVersion) {
      props.set('project.version', projectVersion);
      props.set('pom.version', projectVersion);
    }

    const propNodes = doc.querySelectorAll('properties > *');
    propNodes.forEach((node) => {
      if (node.tagName && node.textContent) {
        props.set(node.tagName.trim(), node.textContent.trim());
      }
    });

    const resolveProp = (val: string): { resolved: string; fromProp?: string } => {
      let current = val.trim();
      let fromProp: string | undefined;
      for (let i = 0; i < 4; i++) {
        const match = current.match(/\$\{([^}]+)\}/);
        if (!match) break;
        const key = match[1].trim();
        const mapped = props.get(key);
        if (mapped !== undefined) {
          fromProp = fromProp || `\${${key}}`;
          current = current.replace(match[0], mapped);
        } else {
          break;
        }
      }
      return { resolved: current, fromProp };
    };

    const depNodes = doc.querySelectorAll('dependencies > dependency');
    depNodes.forEach((dep) => {
      if (packages.length >= MAX_PARSED_PACKAGES) return;
      const groupId = dep.querySelector('groupId')?.textContent?.trim();
      const artifactId = dep.querySelector('artifactId')?.textContent?.trim();
      const rawVer = dep.querySelector('version')?.textContent?.trim();
      const rawScope = dep.querySelector('scope')?.textContent?.trim().toLowerCase() || 'compile';

      if (!groupId || !artifactId || !rawVer) return;
      const { resolved, fromProp } = resolveProp(rawVer);
      if (!resolved || resolved.includes('${')) return;

      const scope: 'runtime' | 'dev' =
        rawScope === 'test' || rawScope === 'provided' ? 'dev' : 'runtime';

      packages.push({
        id: uid('mvn'),
        ecosystem: 'Maven',
        name: `${groupId}:${artifactId}`,
        version: resolved,
        rawVersion: rawVer,
        scope,
        sourceFile: filename,
        sourceType: 'pom.xml',
        resolvedFromProperty: fromProp,
      });
    });

    if (packages.length === 0 && content.includes('<dependency')) {
      return parsePomRegexFallback(content, filename);
    }
    return packages;
  } catch {
    return parsePomRegexFallback(content, filename);
  }
}

function parsePomRegexFallback(content: string, filename: string): ParsedPackage[] {
  const props = new Map<string, string>();
  const propsBlock = content.match(/<properties>([\s\S]*?)<\/properties>/i);
  if (propsBlock) {
    const propRegex = /<([a-zA-Z0-9._-]+)>([^<]+)<\/\1>/g;
    let m: RegExpExecArray | null;
    while ((m = propRegex.exec(propsBlock[1])) !== null) {
      props.set(m[1].trim(), m[2].trim());
    }
  }

  const packages: ParsedPackage[] = [];
  const depRegex = /<dependency>([\s\S]*?)<\/dependency>/gi;
  let dm: RegExpExecArray | null;
  while ((dm = depRegex.exec(content)) !== null && packages.length < MAX_PARSED_PACKAGES) {
    const block = dm[1];
    const g = block.match(/<groupId>([^<]+)<\/groupId>/i)?.[1]?.trim();
    const a = block.match(/<artifactId>([^<]+)<\/artifactId>/i)?.[1]?.trim();
    const vRaw = block.match(/<version>([^<]+)<\/version>/i)?.[1]?.trim();
    const sc = block.match(/<scope>([^<]+)<\/scope>/i)?.[1]?.trim().toLowerCase() || 'compile';
    if (!g || !a || !vRaw) continue;
    let resolved = vRaw;
    let fromProp: string | undefined;
    const pm = vRaw.match(/\$\{([^}]+)\}/);
    const mapped = pm ? props.get(pm[1]) : undefined;
    if (pm && mapped !== undefined) {
      resolved = mapped;
      fromProp = pm[0];
    }
    packages.push({
      id: uid('mvn'),
      ecosystem: 'Maven',
      name: `${g}:${a}`,
      version: resolved,
      rawVersion: vRaw,
      scope: sc === 'test' || sc === 'provided' ? 'dev' : 'runtime',
      sourceFile: filename,
      sourceType: 'pom.xml',
      resolvedFromProperty: fromProp,
    });
  }
  return packages;
}

// 2. Gradle build.gradle / build.gradle.kts parser
export function parseBuildGradle(content: string, filename = 'build.gradle'): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  const vars = new Map<string, string>();

  // Capture ext / val / def version declarations
  const varRegex = /(?:val|def|ext\.)?\s*([a-zA-Z0-9_]+)\s*=\s*['"]([^'"]+)['"]/g;
  let vm: RegExpExecArray | null;
  while ((vm = varRegex.exec(content)) !== null) {
    vars.set(vm[1], vm[2]);
  }

  const lines = content.split(/\r?\n/);
  const depRegex =
    /\b(implementation|api|runtimeOnly|compileOnly|testImplementation|testRuntimeOnly|annotationProcessor)\s*\(?\s*['"]([^:'"]+):([^:'"]+):([^'"]+)['"]\s*\)?/;

  lines.forEach((line, idx) => {
    if (packages.length >= MAX_PARSED_PACKAGES) return;
    const trimmed = line.trim();
    if (trimmed.startsWith('//') || trimmed.startsWith('*')) return;
    const match = trimmed.match(depRegex);
    if (!match) return;
    const [, config, group, artifact, rawVer] = match;
    let version = rawVer.trim();
    let fromProp: string | undefined;
    const refMatch = version.match(/\$\{?([a-zA-Z0-9_]+)\}?/);
    const mappedVar = refMatch ? vars.get(refMatch[1]) : undefined;
    if (refMatch && mappedVar !== undefined) {
      fromProp = refMatch[0];
      version = version.replace(refMatch[0], mappedVar);
    }
    const isDev =
      config.startsWith('test') || config === 'compileOnly' || config === 'annotationProcessor';

    packages.push({
      id: uid('grd'),
      ecosystem: 'Maven',
      name: `${group}:${artifact}`,
      version,
      rawVersion: rawVer,
      scope: isDev ? 'dev' : 'runtime',
      sourceFile: filename,
      sourceType: 'build.gradle',
      lineNumber: idx + 1,
      resolvedFromProperty: fromProp,
    });
  });

  return packages;
}

// 3. package.json parser (separates runtime dependencies vs devDependencies)
export function parsePackageJson(content: string, filename = 'package.json'): ParsedPackage[] {
  const parsed = JSON.parse(content) as {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
    optionalDependencies?: Record<string, string>;
  };

  const packages: ParsedPackage[] = [];
  const addDeps = (deps: Record<string, string> | undefined, scope: 'runtime' | 'dev') => {
    if (!deps) return;
    for (const [name, rawVer] of Object.entries(deps)) {
      if (!rawVer || rawVer.startsWith('workspace:') || rawVer.startsWith('file:')) continue;
      packages.push({
        id: uid('npm'),
        ecosystem: 'npm',
        name,
        version: cleanSemver(rawVer),
        rawVersion: rawVer,
        scope,
        sourceFile: filename,
        sourceType: 'package.json',
      });
    }
  };

  addDeps(parsed.dependencies, 'runtime');
  addDeps(parsed.optionalDependencies, 'runtime');
  addDeps(parsed.devDependencies, 'dev');
  return packages;
}

// 4. package-lock.json parser (v1, v2, v3)
export function parsePackageLockJson(
  content: string,
  filename = 'package-lock.json'
): ParsedPackage[] {
  const parsed = JSON.parse(content) as {
    lockfileVersion?: number;
    packages?: Record<string, { version?: string; dev?: boolean; name?: string }>;
    dependencies?: Record<
      string,
      { version?: string; dev?: boolean; dependencies?: Record<string, unknown> }
    >;
  };

  const seen = new Set<string>();
  const packages: ParsedPackage[] = [];

  // Lockfile v2 / v3
  if (parsed.packages && typeof parsed.packages === 'object') {
    for (const [pkgPath, meta] of Object.entries(parsed.packages)) {
      if (!pkgPath || !meta?.version) continue;
      const parts = pkgPath.split('node_modules/');
      const name = meta.name || parts[parts.length - 1];
      if (!name) continue;
      const key = `${name}@${meta.version}`;
      if (seen.has(key)) continue;
      seen.add(key);

      packages.push({
        id: uid('lock'),
        ecosystem: 'npm',
        name,
        version: cleanSemver(meta.version),
        rawVersion: meta.version,
        scope: meta.dev ? 'dev' : 'runtime',
        sourceFile: filename,
        sourceType: 'package-lock.json',
      });
    }
    return packages;
  }

  // Lockfile v1 recursive tree (depth & count bounded against stack-overflow DoS)
  const walkV1 = (
    deps: Record<string, { version?: string; dev?: boolean; dependencies?: Record<string, unknown> }>,
    depth: number
  ) => {
    if (depth > MAX_LOCKFILE_DEPTH || packages.length >= MAX_PARSED_PACKAGES) return;
    for (const [name, meta] of Object.entries(deps)) {
      if (packages.length >= MAX_PARSED_PACKAGES) break;
      if (meta?.version) {
        const key = `${name}@${meta.version}`;
        if (!seen.has(key)) {
          seen.add(key);
          packages.push({
            id: uid('lock'),
            ecosystem: 'npm',
            name,
            version: cleanSemver(meta.version),
            rawVersion: meta.version,
            scope: meta.dev ? 'dev' : 'runtime',
            sourceFile: filename,
            sourceType: 'package-lock.json',
          });
        }
      }
      if (meta?.dependencies && typeof meta.dependencies === 'object') {
        walkV1(
          meta.dependencies as Record<
            string,
            { version?: string; dev?: boolean; dependencies?: Record<string, unknown> }
          >,
          depth + 1
        );
      }
    }
  };

  if (parsed.dependencies) {
    walkV1(parsed.dependencies, 0);
  }
  return packages;
}

// 5. requirements.txt parser (delegates to Rust/WASM when loaded)
export function parseRequirementsTxt(
  content: string,
  filename = 'requirements.txt'
): ParsedPackage[] {
  const wasmResult = tryParseRequirementsWithWasm(content, filename);
  if (wasmResult && wasmResult.length > 0) return wasmResult;
  const packages: ParsedPackage[] = [];
  const lines = content.split(/\r?\n/);

  lines.forEach((rawLine, idx) => {
    const line = rawLine.split('#')[0].trim();
    if (!line || line.startsWith('-') || line.startsWith('http')) return;
    const match = line.match(/^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(==|>=|<=|~=|!=|>|<)\s*([^\s;,]+)/);
    if (!match) return;
    const [, name, op, ver] = match;
    packages.push({
      id: uid('py'),
      ecosystem: 'PyPI',
      name: name.toLowerCase(),
      version: cleanSemver(ver),
      rawVersion: `${op}${ver}`,
      scope: filename.toLowerCase().includes('dev') || filename.toLowerCase().includes('test')
        ? 'dev'
        : 'runtime',
      sourceFile: filename,
      sourceType: 'requirements.txt',
      lineNumber: idx + 1,
    });
  });

  return packages;
}

// 6. Dockerfile parser (delegates to Rust/WASM when loaded)
export function parseDockerfile(content: string, filename = 'Dockerfile'): ParsedPackage[] {
  const wasmResult = tryParseDockerfileWithWasm(content, filename);
  if (wasmResult && wasmResult.length > 0) return wasmResult;
  const packages: ParsedPackage[] = [];
  const args = new Map<string, string>();
  const lines = content.split(/\r?\n/);

  lines.forEach((rawLine, idx) => {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) return;

    const argMatch = line.match(/^ARG\s+([A-Za-z0-9_]+)=(.+)$/i);
    if (argMatch) {
      args.set(argMatch[1], argMatch[2].replace(/^['"]|['"]$/g, '').trim());
      return;
    }

    const fromMatch = line.match(
      /^FROM\s+(?:--platform=\S+\s+)?([^\s]+)(?:\s+AS\s+([A-Za-z0-9._-]+))?/i
    );
    if (!fromMatch) return;

    let imageRef = fromMatch[1].trim();
    const stageName = fromMatch[2]?.trim();

    // Resolve ${ARG} or $ARG using safe Map lookup (prevents prototype key injection)
    imageRef = imageRef.replace(/\$\{?([A-Za-z0-9_]+)\}?/g, (full, k: string) => args.get(k) ?? full);
    if (imageRef.toLowerCase() === 'scratch') return;

    // Strip digest if present for clean tag parsing
    const [withoutDigest] = imageRef.split('@');
    const lastSlash = withoutDigest.lastIndexOf('/');
    const lastColon = withoutDigest.lastIndexOf(':');
    let imageName = withoutDigest;
    let tag = 'latest';
    if (lastColon > lastSlash) {
      imageName = withoutDigest.slice(0, lastColon);
      tag = withoutDigest.slice(lastColon + 1);
    }

    packages.push({
      id: uid('dkr'),
      ecosystem: 'Docker',
      name: imageName,
      version: tag,
      rawVersion: imageRef,
      scope: 'runtime',
      sourceFile: filename,
      sourceType: 'Dockerfile',
      lineNumber: idx + 1,
      stageName,
    });
  });

  return packages;
}

// RFC 4180 CSV parser
function parseCsvRows(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];
    if (inQuotes) {
      if (ch === '"' && next === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field.trim());
      field = '';
    } else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && next === '\n') i++;
      row.push(field.trim());
      if (row.some((cell) => cell.length > 0)) {
        rows.push(row);
      }
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field.trim());
    if (row.some((cell) => cell.length > 0)) rows.push(row);
  }
  return rows;
}

function inferEcosystem(pkgName: string): Ecosystem | undefined {
  if (!pkgName) return undefined;
  if (pkgName.includes(':')) return 'Maven';
  return undefined;
}

// 7. ServiceNow VIT CSV or JSON parser
export function parseServiceNowVit(
  content: string,
  filename = 'servicenow-vit.csv'
): ServiceNowVitRecord[] {
  const trimmed = content.trim();
  const records: ServiceNowVitRecord[] = [];

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    const parsed = JSON.parse(trimmed);
    const items: Record<string, unknown>[] = Array.isArray(parsed)
      ? parsed
      : Array.isArray(parsed.records)
      ? parsed.records
      : Array.isArray(parsed.result)
      ? parsed.result
      : [];

    items.forEach((item, idx) => {
      const getVal = (...keys: string[]) => {
        for (const k of keys) {
          const found = Object.keys(item).find(
            (ik) => ik.toLowerCase().replace(/[^a-z0-9]/g, '') === k.toLowerCase().replace(/[^a-z0-9]/g, '')
          );
          if (found && item[found] != null) return String(item[found]).trim();
        }
        return '';
      };

      const cveId = getVal('vulnerability', 'cve', 'cve_id', 'cveid', 'external_id').toUpperCase();
      const vitNumber = getVal('number', 'vit', 'vit_number', 'id') || `VIT-${idx + 1}`;
      const pkg = getVal('package', 'component', 'software', 'library', 'package_name');
      if (!cveId && !pkg) return;

      records.push({
        id: uid('vit'),
        vitNumber,
        cveId: cveId || 'UNKNOWN-CVE',
        configurationItem: getVal('configuration_item', 'cmdb_ci', 'ci', 'host', 'asset') || 'Unassigned CI',
        riskRating: normalizeSeverity(getVal('risk_rating', 'severity', 'priority', 'risk')),
        assignmentGroup: getVal('assignment_group', 'group', 'owner_group', 'team') || 'Unassigned',
        state: getVal('state', 'status') || 'Open',
        packageName: pkg,
        ecosystem: inferEcosystem(pkg),
        detectedVersion: cleanSemver(getVal('detected_version', 'version', 'installed_version', 'current_version')),
        fixedVersion: cleanSemver(getVal('fixed_version', 'remediation_version', 'patched_version')) || undefined,
        dueDate: getVal('due_date', 'remediation_target', 'sla_due') || undefined,
        firstFound: getVal('first_found', 'opened_at', 'created') || undefined,
        sourceFile: filename,
      });
    });

    return records;
  }

  const rows = parseCsvRows(trimmed);
  if (rows.length < 2) return records;

  const headers = rows[0].map((h) => h.toLowerCase().replace(/[^a-z0-9]/g, ''));
  const colIdx = (...candidates: string[]) => {
    for (const c of candidates) {
      const norm = c.toLowerCase().replace(/[^a-z0-9]/g, '');
      const idx = headers.findIndex((h) => h === norm || h.includes(norm));
      if (idx !== -1) return idx;
    }
    return -1;
  };

  const iNum = colIdx('number', 'vitnumber', 'vit', 'id');
  const iCve = colIdx('vulnerability', 'cve', 'cveid');
  const iCi = colIdx('configurationitem', 'cmdbci', 'ci', 'asset');
  const iRisk = colIdx('riskrating', 'severity', 'risk', 'priority');
  const iGroup = colIdx('assignmentgroup', 'group', 'team');
  const iState = colIdx('state', 'status');
  const iPkg = colIdx('package', 'component', 'library', 'software');
  const iVer = colIdx('detectedversion', 'installedversion', 'version');
  const iFix = colIdx('fixedversion', 'patchedversion', 'targetversion');
  const iDue = colIdx('duedate', 'remediationtarget', 'sla');
  const iFirst = colIdx('firstfound', 'opened', 'created');

  for (let r = 1; r < rows.length; r++) {
    const row = rows[r];
    const get = (i: number) => (i >= 0 && i < row.length ? row[i].trim() : '');
    const cveId = get(iCve).toUpperCase();
    const pkg = get(iPkg);
    if (!cveId && !pkg) continue;

    records.push({
      id: uid('vit'),
      vitNumber: get(iNum) || `VIT-ROW-${r}`,
      cveId: cveId || 'UNKNOWN-CVE',
      configurationItem: get(iCi) || 'Unassigned CI',
      riskRating: normalizeSeverity(get(iRisk)),
      assignmentGroup: get(iGroup) || 'Unassigned',
      state: get(iState) || 'Open',
      packageName: pkg,
      ecosystem: inferEcosystem(pkg),
      detectedVersion: cleanSemver(get(iVer)),
      fixedVersion: cleanSemver(get(iFix)) || undefined,
      dueDate: get(iDue) || undefined,
      firstFound: get(iFirst) || undefined,
      sourceFile: filename,
    });
  }

  return records;
}

// 8. JFrog Xray & Prisma Cloud JSON parser
export function parseArtifactScanJson(
  content: string,
  filename = 'artifact-scan.json'
): ArtifactScanRecord[] {
  const parsed = JSON.parse(content);
  const records: ArtifactScanRecord[] = [];

  // JFrog Xray structure
  if (Array.isArray(parsed.vulnerabilities)) {
    const artifactName = String(parsed.artifact || parsed.summary?.artifact || filename);
    for (const vuln of parsed.vulnerabilities) {
      const cveId = String(vuln.cves?.[0]?.cve || vuln.cve || vuln.issue_id || '').toUpperCase();
      const severity = normalizeSeverity(vuln.severity);
      const components = vuln.components as Record<string, { fixed_versions?: string[] }> | undefined;
      if (!components) continue;

      for (const [compKey, compMeta] of Object.entries(components)) {
        // Format examples: gav://org.yaml:snakeyaml:1.33, npm://lodash:4.17.15, pypi://urllib3:2.0.7
        const protoMatch = compKey.match(/^([a-z0-9+.-]+):\/\/(.+)$/i);
        const scheme = protoMatch?.[1]?.toLowerCase() || '';
        const body = protoMatch?.[2] || compKey;

        let ecosystem: Ecosystem = 'Maven';
        let packageName = body;
        let version = '';

        if (scheme === 'gav' || scheme === 'maven') {
          ecosystem = 'Maven';
          const parts = body.split(':');
          if (parts.length >= 3) {
            packageName = `${parts[0]}:${parts[1]}`;
            version = parts[2];
          }
        } else if (scheme === 'npm') {
          ecosystem = 'npm';
          const lastColon = body.lastIndexOf(':');
          if (lastColon > 0) {
            packageName = body.slice(0, lastColon);
            version = body.slice(lastColon + 1);
          }
        } else if (scheme === 'pypi') {
          ecosystem = 'PyPI';
          const lastColon = body.lastIndexOf(':');
          if (lastColon > 0) {
            packageName = body.slice(0, lastColon).toLowerCase();
            version = body.slice(lastColon + 1);
          }
        } else if (scheme === 'docker') {
          ecosystem = 'Docker';
          const lastColon = body.lastIndexOf(':');
          if (lastColon > 0) {
            packageName = body.slice(0, lastColon);
            version = body.slice(lastColon + 1);
          }
        }

        records.push({
          id: uid('art'),
          scanner: 'JFrog Xray',
          artifactName,
          packageName,
          ecosystem,
          detectedVersion: cleanSemver(version),
          cveId: cveId || undefined,
          fixedVersion: compMeta?.fixed_versions?.[0]
            ? cleanSemver(compMeta.fixed_versions[0])
            : undefined,
          severity,
          sourceFile: filename,
        });
      }
    }
    return records;
  }

  // Prisma Cloud Twistcli JSON structure
  if (Array.isArray(parsed.results)) {
    for (const result of parsed.results) {
      const artifactName = String(result.name || result.id || filename);
      const vulns = Array.isArray(result.vulnerabilities) ? result.vulnerabilities : [];
      for (const v of vulns) {
        const pkgType = String(v.packageType || v.type || '').toLowerCase();
        const ecosystem: Ecosystem =
          pkgType.includes('jar') || pkgType.includes('java') || pkgType.includes('maven')
            ? 'Maven'
            : pkgType.includes('node') || pkgType.includes('npm')
            ? 'npm'
            : pkgType.includes('python') || pkgType.includes('pypi')
            ? 'PyPI'
            : 'Docker';

        records.push({
          id: uid('prisma'),
          scanner: 'Prisma Cloud',
          artifactName,
          packageName: String(v.packageName || v.package || 'unknown'),
          ecosystem,
          detectedVersion: cleanSemver(String(v.packageVersion || v.version || '')),
          cveId: v.id ? String(v.id).toUpperCase() : undefined,
          fixedVersion: v.fixedVersion ? cleanSemver(String(v.fixedVersion)) : undefined,
          severity: normalizeSeverity(v.severity),
          baseImage: result.baseImage,
          sourceFile: filename,
        });
      }
    }
  }

  return records;
}

// 9. Official CISA KEV JSON parser
export function parseCisaKevJson(content: string): CisaKevCatalog {
  const parsed = JSON.parse(content) as Partial<CisaKevCatalog>;
  if (!parsed || !Array.isArray(parsed.vulnerabilities)) {
    throw new Error('Invalid CISA KEV JSON: missing "vulnerabilities" array.');
  }
  return {
    title: parsed.title || 'CISA Catalog of Known Exploited Vulnerabilities',
    catalogVersion: parsed.catalogVersion || new Date().toISOString().slice(0, 10),
    dateReleased: parsed.dateReleased || new Date().toISOString(),
    count: parsed.count ?? parsed.vulnerabilities.length,
    vulnerabilities: parsed.vulnerabilities,
  };
}
