/**
 * Document ingestion service implementing a clean Strategy/Registry pattern
 * and discriminated Result types per architecture-patterns & typescript-coding-standards.
 */

import {
  detectSourceFileType,
  parseArtifactScanJson,
  parseBuildGradle,
  parseCisaKevJson,
  parseDockerfile,
  parsePackageJson,
  parsePackageLockJson,
  parsePomXml,
  parseRequirementsTxt,
  parseServiceNowVit,
} from '@/src/lib/parsers';
import { generateSafeId, MAX_LOCAL_FILE_BYTES } from '@/src/lib/sanitize';
import type {
  ArtifactScanRecord,
  CisaKevCatalog,
  IngestedDocument,
  ParsedPackage,
  ServiceNowVitRecord,
  SourceFileType,
} from '@/src/types/vulnlens';

export interface ParsedDocumentBundle {
  readonly doc: IngestedDocument;
  readonly packages: ParsedPackage[];
  readonly vits: ServiceNowVitRecord[];
  readonly artifacts: ArtifactScanRecord[];
  readonly kevCatalog?: CisaKevCatalog;
}

export type ParseResult<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: string };

interface ParserStrategyOutput {
  packages?: ParsedPackage[];
  vits?: ServiceNowVitRecord[];
  artifacts?: ArtifactScanRecord[];
  kevCatalog?: CisaKevCatalog;
  summary: string;
}

type DocumentParserStrategy = (content: string, filename: string) => ParserStrategyOutput;

const PARSER_STRATEGIES: Readonly<Record<SourceFileType, DocumentParserStrategy>> = {
  'pom.xml': (content, filename) => {
    const packages = parsePomXml(content, filename);
    return { packages, summary: `${packages.length} Maven dependencies parsed` };
  },
  'build.gradle': (content, filename) => {
    const packages = parseBuildGradle(content, filename);
    return { packages, summary: `${packages.length} Gradle dependencies parsed` };
  },
  'package.json': (content, filename) => {
    const packages = parsePackageJson(content, filename);
    const runtimeCount = packages.filter((p) => p.scope === 'runtime').length;
    const devCount = packages.length - runtimeCount;
    return {
      packages,
      summary: `${packages.length} npm packages (${runtimeCount} runtime, ${devCount} dev)`,
    };
  },
  'package-lock.json': (content, filename) => {
    const packages = parsePackageLockJson(content, filename);
    return { packages, summary: `${packages.length} lockfile packages parsed` };
  },
  'requirements.txt': (content, filename) => {
    const packages = parseRequirementsTxt(content, filename);
    return { packages, summary: `${packages.length} PyPI requirements parsed` };
  },
  Dockerfile: (content, filename) => {
    const packages = parseDockerfile(content, filename);
    return {
      packages,
      summary: `${packages.length} Docker FROM base image${packages.length === 1 ? '' : 's'} extracted`,
    };
  },
  'servicenow-vit': (content, filename) => {
    const vits = parseServiceNowVit(content, filename);
    return { vits, summary: `${vits.length} ServiceNow VIT records parsed` };
  },
  'jfrog-xray': (content, filename) => {
    const artifacts = parseArtifactScanJson(content, filename);
    return { artifacts, summary: `${artifacts.length} built artifact vulnerability records parsed` };
  },
  'prisma-cloud': (content, filename) => {
    const artifacts = parseArtifactScanJson(content, filename);
    return { artifacts, summary: `${artifacts.length} built artifact vulnerability records parsed` };
  },
  'cisa-kev': (content) => {
    const kevCatalog = parseCisaKevJson(content);
    return {
      kevCatalog,
      summary: `CISA KEV v${kevCatalog.catalogVersion} (${kevCatalog.vulnerabilities.length} CVEs)`,
    };
  },
};

export function parseSingleDocument(
  filename: string,
  content: string,
  explicitType?: SourceFileType
): ParseResult<ParsedDocumentBundle> {
  try {
    const sizeBytes = new Blob([content]).size;
    if (sizeBytes > MAX_LOCAL_FILE_BYTES) {
      return {
        ok: false,
        error: `File exceeds the 15 MB local parsing limit (${(sizeBytes / (1024 * 1024)).toFixed(1)} MB).`,
      };
    }

    const fileType = explicitType || detectSourceFileType(filename, content);
    const strategy = PARSER_STRATEGIES[fileType];
    const output = strategy(content, filename);

    const packages = output.packages ?? [];
    const vits = output.vits ?? [];
    const artifacts = output.artifacts ?? [];
    const kevCatalog = output.kevCatalog;

    const doc: IngestedDocument = {
      id: generateSafeId('doc'),
      filename: filename.slice(0, 200),
      fileType,
      sizeBytes,
      uploadedAt: new Date().toISOString(),
      itemCount:
        packages.length || vits.length || artifacts.length || kevCatalog?.vulnerabilities.length || 0,
      summary: output.summary,
      rawContent: content,
    };

    return {
      ok: true,
      value: { doc, packages, vits, artifacts, kevCatalog },
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Unable to parse document',
    };
  }
}

export function formatCountdown(seconds: number): string {
  const safeSeconds = Math.max(0, Math.floor(seconds));
  const m = Math.floor(safeSeconds / 60);
  const s = safeSeconds % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}
