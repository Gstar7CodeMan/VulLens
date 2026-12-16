import type {
  CorrelatedFinding,
  IntelligenceSource,
  NetworkMode,
  RefreshIntervalMinutes,
  ThemeMode,
  TriageNote,
  UserRole,
  WorkspaceSnapshot,
} from '@/src/types/vulnlens';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const ALLOWED_ROLES = new Set<UserRole>(['dev', 'architect', 'po', 'manager', 'seceng']);
const ALLOWED_THEMES = new Set<ThemeMode>(['light', 'dark']);
const ALLOWED_SOURCES = new Set<IntelligenceSource>(['UNIFIED', 'GHSA', 'OSV', 'NVD', 'CISA_KEV']);
const ALLOWED_INTERVALS = new Set<RefreshIntervalMinutes>([0, 5, 15, 30]);

export const MAX_LOCAL_FILE_BYTES = 15 * 1024 * 1024; // 15 MB per file
export const MAX_BATCH_UPLOAD_FILES = 25;

/**
 * Generates collision-resistant IDs using Web Crypto (avoids weak Math.random()).
 */
export function generateSafeId(prefix: string): string {
  if (typeof crypto !== 'undefined') {
    if (typeof crypto.randomUUID === 'function') {
      return `${prefix}-${crypto.randomUUID().slice(0, 12)}`;
    }
    if (typeof crypto.getRandomValues === 'function') {
      const bytes = new Uint8Array(6);
      crypto.getRandomValues(bytes);
      const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
      return `${prefix}-${hex}`;
    }
  }
  return `${prefix}-${Date.now().toString(36)}`;
}

/**
 * Blocks XML DOCTYPE / ENTITY expansion payloads (Billion Laughs / XXE) before DOMParser.
 */
export function assertSafeXmlInput(xml: string): void {
  if (/<!\s*(DOCTYPE|ENTITY)\b/i.test(xml)) {
    throw new Error('Blocked XML input containing DOCTYPE or ENTITY declarations.');
  }
}

/**
 * Strictly validates external URLs from untrusted advisory feeds or imported workspaces.
 * Blocks javascript:, data:, vbscript:, file:, and malformed URLs.
 */
export function sanitizeExternalUrl(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return null;
    }
    return parsed.href;
  } catch {
    return null;
  }
}

export function sanitizeReferences(
  refs: unknown
): Array<{ type: string; url: string }> {
  if (!Array.isArray(refs)) return [];
  const clean: Array<{ type: string; url: string }> = [];
  for (const item of refs) {
    if (!item || typeof item !== 'object') continue;
    const rec = item as Record<string, unknown>;
    const safeUrl = sanitizeExternalUrl(rec.url);
    if (!safeUrl) continue;
    clean.push({
      type: typeof rec.type === 'string' ? rec.type.slice(0, 40) : 'ADVISORY',
      url: safeUrl,
    });
  }
  return clean;
}

export function sanitizeTriageNotesMap(raw: unknown): Record<string, TriageNote> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const result: Record<string, TriageNote> = {};
  for (const [key, val] of Object.entries(raw as Record<string, unknown>)) {
    if (FORBIDDEN_KEYS.has(key) || !val || typeof val !== 'object') continue;
    const note = val as Record<string, unknown>;
    result[key] = {
      findingId: typeof note.findingId === 'string' ? note.findingId : key,
      status:
        note.status === 'IN_PROGRESS' ||
        note.status === 'MITIGATED' ||
        note.status === 'ACCEPTED_RISK' ||
        note.status === 'FALSE_POSITIVE'
          ? note.status
          : 'OPEN',
      owner: typeof note.owner === 'string' ? note.owner.slice(0, 120) : undefined,
      note: typeof note.note === 'string' ? note.note.slice(0, 4000) : '',
      updatedAt:
        typeof note.updatedAt === 'string' ? note.updatedAt : new Date().toISOString(),
    };
  }
  return result;
}

export function sanitizeImportedWorkspace(content: string): Partial<WorkspaceSnapshot> {
  if (content.length > 15 * 1024 * 1024) {
    throw new Error('Workspace file exceeds the 15 MB local import limit.');
  }
  const parsed = JSON.parse(content) as Record<string, unknown>;
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.documents)) {
    throw new Error('Invalid VulnLens workspace JSON file.');
  }

  const networkMode: NetworkMode =
    parsed.networkMode === 'AIR_GAPPED' ? 'AIR_GAPPED' : 'LIVE_OSV';
  const userRole =
    typeof parsed.userRole === 'string' && ALLOWED_ROLES.has(parsed.userRole as UserRole)
      ? (parsed.userRole as UserRole)
      : undefined;
  const themeMode =
    typeof parsed.themeMode === 'string' && ALLOWED_THEMES.has(parsed.themeMode as ThemeMode)
      ? (parsed.themeMode as ThemeMode)
      : undefined;
  const intelligenceSource =
    typeof parsed.intelligenceSource === 'string' &&
    ALLOWED_SOURCES.has(parsed.intelligenceSource as IntelligenceSource)
      ? (parsed.intelligenceSource as IntelligenceSource)
      : undefined;
  const refreshIntervalMinutes =
    typeof parsed.refreshIntervalMinutes === 'number' &&
    ALLOWED_INTERVALS.has(parsed.refreshIntervalMinutes as RefreshIntervalMinutes)
      ? (parsed.refreshIntervalMinutes as RefreshIntervalMinutes)
      : undefined;
  const alertCvssThreshold =
    typeof parsed.alertCvssThreshold === 'number' &&
    parsed.alertCvssThreshold >= 0 &&
    parsed.alertCvssThreshold <= 10
      ? Number(parsed.alertCvssThreshold.toFixed(1))
      : undefined;

  const rawFindings = Array.isArray(parsed.findings)
    ? (parsed.findings as CorrelatedFinding[])
    : [];
  const findings: CorrelatedFinding[] = rawFindings.map((f) => ({
    ...f,
    references: sanitizeReferences(f.references),
  }));

  return {
    networkMode,
    userRole,
    themeMode,
    intelligenceSource,
    refreshIntervalMinutes,
    alertCvssThreshold,
    activeProfileId:
      typeof parsed.activeProfileId === 'string' ? parsed.activeProfileId : undefined,
    customProfiles: Array.isArray(parsed.customProfiles)
      ? (parsed.customProfiles as WorkspaceSnapshot['customProfiles'])
      : undefined,
    documents: parsed.documents as WorkspaceSnapshot['documents'],
    packages: Array.isArray(parsed.packages)
      ? (parsed.packages as WorkspaceSnapshot['packages'])
      : [],
    vitRecords: Array.isArray(parsed.vitRecords)
      ? (parsed.vitRecords as WorkspaceSnapshot['vitRecords'])
      : [],
    artifactRecords: Array.isArray(parsed.artifactRecords)
      ? (parsed.artifactRecords as WorkspaceSnapshot['artifactRecords'])
      : [],
    findings,
    triageNotes: sanitizeTriageNotesMap(parsed.triageNotes),
    customKevCatalog: (parsed.customKevCatalog as WorkspaceSnapshot['customKevCatalog']) || null,
  };
}
