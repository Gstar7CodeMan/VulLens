// Lightweight ecosystem-aware version comparator (Maven, npm SemVer, PyPI PEP 440)
export function compareVersions(aRaw: string, bRaw: string): number {
  const norm = (s: string) =>
    s
      .trim()
      .replace(/^[\^~>=<v]+/i, '')
      .replace(/\.Final$/i, '')
      .replace(/\.RELEASE$/i, '')
      .replace(/-RELEASE$/i, '');

  const a = norm(aRaw);
  const b = norm(bRaw);
  if (a === b) return 0;

  const [aMain, aPre] = a.split('-', 2);
  const [bMain, bPre] = b.split('-', 2);

  const aParts = aMain.split('.').map((p) => {
    const n = parseInt(p, 10);
    return Number.isNaN(n) ? p : n;
  });
  const bParts = bMain.split('.').map((p) => {
    const n = parseInt(p, 10);
    return Number.isNaN(n) ? p : n;
  });

  const maxLen = Math.max(aParts.length, bParts.length);
  for (let i = 0; i < maxLen; i++) {
    const av = aParts[i] ?? 0;
    const bv = bParts[i] ?? 0;
    if (typeof av === 'number' && typeof bv === 'number') {
      if (av !== bv) return av > bv ? 1 : -1;
    } else {
      const cmp = String(av).localeCompare(String(bv));
      if (cmp !== 0) return cmp > 0 ? 1 : -1;
    }
  }

  // No pre-release > pre-release (e.g. 2.0.0 > 2.0.0-beta1)
  if (!aPre && bPre) return 1;
  if (aPre && !bPre) return -1;
  if (aPre && bPre) return aPre.localeCompare(bPre);
  return 0;
}

export function isVersionAffectedByRange(
  version: string,
  events: Array<{ introduced?: string; fixed?: string; last_affected?: string }>
): boolean {
  let affected = false;
  for (const ev of events) {
    if (ev.introduced !== undefined) {
      if (ev.introduced === '0' || compareVersions(version, ev.introduced) >= 0) {
        affected = true;
      }
    }
    if (ev.fixed !== undefined && affected) {
      if (compareVersions(version, ev.fixed) >= 0) {
        affected = false;
      }
    }
    if (ev.last_affected !== undefined && affected) {
      if (compareVersions(version, ev.last_affected) > 0) {
        affected = false;
      }
    }
  }
  return affected;
}

export function extractFixedVersionFromEvents(
  events: Array<{ introduced?: string; fixed?: string }>
): string | undefined {
  const fixedList = events
    .map((e) => e.fixed)
    .filter((f): f is string => Boolean(f));
  if (fixedList.length === 0) return undefined;
  fixedList.sort(compareVersions);
  return fixedList[fixedList.length - 1];
}
