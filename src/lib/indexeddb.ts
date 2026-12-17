import { sanitizeTriageNotesMap } from '@/src/lib/sanitize';
import type {
  OsvAdvisory,
  RadarVulnerability,
  TriageNote,
  WorkspaceSnapshot,
} from '@/src/types/vulnlens';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const DB_NAME = 'vulnlens_local_workbench_v1';
const DB_VERSION = 2;

const STORE_WORKSPACE = 'workspace';
const STORE_OSV_CACHE = 'osv_cache';
const STORE_TRIAGE_NOTES = 'triage_notes';
const STORE_RADAR_CACHE = 'radar_cache';

interface CachedOsvRecord {
  cacheKey: string; // `${id}::${modified}`
  id: string;
  modified: string;
  cachedAt: string;
  advisory: OsvAdvisory;
}

export interface CachedRadarSnapshot {
  key: string;
  syncedAt: string;
  items: RadarVulnerability[];
}

let dbPromise: Promise<IDBDatabase> | null = null;

function openDb(): Promise<IDBDatabase> {
  if (dbPromise) return dbPromise;

  dbPromise = new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      dbPromise = null;
      reject(new Error('IndexedDB is unavailable in this browser context.'));
      return;
    }
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_WORKSPACE)) {
        db.createObjectStore(STORE_WORKSPACE, { keyPath: 'key' });
      }
      if (!db.objectStoreNames.contains(STORE_OSV_CACHE)) {
        const store = db.createObjectStore(STORE_OSV_CACHE, { keyPath: 'cacheKey' });
        store.createIndex('by_id', 'id', { unique: false });
      }
      if (!db.objectStoreNames.contains(STORE_TRIAGE_NOTES)) {
        db.createObjectStore(STORE_TRIAGE_NOTES, { keyPath: 'findingId' });
      }
      if (!db.objectStoreNames.contains(STORE_RADAR_CACHE)) {
        db.createObjectStore(STORE_RADAR_CACHE, { keyPath: 'key' });
      }
    };
    req.onsuccess = () => {
      const db = req.result;
      // Release handle gracefully if another tab upgrades or deletes the DB
      db.onversionchange = () => {
        db.close();
        dbPromise = null;
      };
      db.onclose = () => {
        dbPromise = null;
      };
      resolve(db);
    };
    req.onerror = () => {
      dbPromise = null;
      reject(req.error ?? new Error('Failed to open IndexedDB'));
    };
    req.onblocked = () => {
      dbPromise = null;
      reject(new Error('IndexedDB open blocked by another active browser tab.'));
    };
  });

  return dbPromise;
}

export async function saveWorkspaceToDb(snapshot: WorkspaceSnapshot): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction([STORE_WORKSPACE, STORE_TRIAGE_NOTES], 'readwrite');
    tx.objectStore(STORE_WORKSPACE).put({ key: 'active', snapshot });
    const noteStore = tx.objectStore(STORE_TRIAGE_NOTES);
    Object.values(snapshot.triageNotes || {}).forEach((note) => {
      noteStore.put(note);
    });
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function loadWorkspaceFromDb(): Promise<WorkspaceSnapshot | null> {
  try {
    const db = await openDb();
    return await new Promise((resolve, reject) => {
      const tx = db.transaction([STORE_WORKSPACE, STORE_TRIAGE_NOTES], 'readonly');
      const wsReq = tx.objectStore(STORE_WORKSPACE).get('active');
      const notesReq = tx.objectStore(STORE_TRIAGE_NOTES).getAll();
      tx.oncomplete = () => {
        const record = wsReq.result as { key: string; snapshot: WorkspaceSnapshot } | undefined;
        if (!record?.snapshot) {
          resolve(null);
          return;
        }
        const notesList = (notesReq.result as TriageNote[]) || [];
        const mergedNotes: Record<string, TriageNote> = sanitizeTriageNotesMap(
          record.snapshot.triageNotes
        );
        for (const n of notesList) {
          if (
            n &&
            typeof n.findingId === 'string' &&
            n.findingId.length > 0 &&
            !FORBIDDEN_KEYS.has(n.findingId)
          ) {
            mergedNotes[n.findingId] = n;
          }
        }
        resolve({ ...record.snapshot, triageNotes: mergedNotes });
      };
      tx.onerror = () => reject(tx.error);
    });
  } catch {
    return null;
  }
}

export async function saveTriageNoteToDb(note: TriageNote): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_TRIAGE_NOTES, 'readwrite');
    tx.objectStore(STORE_TRIAGE_NOTES).put(note);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function saveRadarFeedToDb(items: RadarVulnerability[], syncedAt: string): Promise<void> {
  try {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_RADAR_CACHE, 'readwrite');
      const payload: CachedRadarSnapshot = {
        key: 'latest',
        syncedAt,
        items,
      };
      tx.objectStore(STORE_RADAR_CACHE).put(payload);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  } catch {
    // Non-fatal in private browsing
  }
}

export async function loadRadarFeedFromDb(): Promise<CachedRadarSnapshot | null> {
  try {
    const db = await openDb();
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_RADAR_CACHE, 'readonly');
      const req = tx.objectStore(STORE_RADAR_CACHE).get('latest');
      req.onsuccess = () => resolve((req.result as CachedRadarSnapshot) || null);
      req.onerror = () => reject(req.error);
    });
  } catch {
    return null;
  }
}

export async function getCachedOsvAdvisory(
  id: string,
  modified: string
): Promise<OsvAdvisory | null> {
  try {
    const db = await openDb();
    const cacheKey = `${id}::${modified}`;
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_OSV_CACHE, 'readonly');
      const req = tx.objectStore(STORE_OSV_CACHE).get(cacheKey);
      req.onsuccess = () => {
        const result = req.result as CachedOsvRecord | undefined;
        resolve(result ? { ...result.advisory, source: 'OSV_CACHE' } : null);
      };
      req.onerror = () => reject(req.error);
    });
  } catch {
    return null;
  }
}

export async function putCachedOsvAdvisory(advisory: OsvAdvisory): Promise<void> {
  try {
    const db = await openDb();
    const modified = advisory.modified || 'unknown';
    const record: CachedOsvRecord = {
      cacheKey: `${advisory.id}::${modified}`,
      id: advisory.id,
      modified,
      cachedAt: new Date().toISOString(),
      advisory,
    };
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_OSV_CACHE, 'readwrite');
      tx.objectStore(STORE_OSV_CACHE).put(record);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  } catch {
    // Non-fatal if browser blocks storage in private mode
  }
}

export async function getStorageStats(): Promise<{
  osvCachedCount: number;
  triageNotesCount: number;
  radarCachedCount: number;
  estimatedBytes: number;
}> {
  try {
    const db = await openDb();
    const [osvCachedCount, triageNotesCount, radarCachedCount] = await Promise.all([
      new Promise<number>((resolve) => {
        const tx = db.transaction(STORE_OSV_CACHE, 'readonly');
        const req = tx.objectStore(STORE_OSV_CACHE).count();
        req.onsuccess = () => resolve(req.result || 0);
        req.onerror = () => resolve(0);
      }),
      new Promise<number>((resolve) => {
        const tx = db.transaction(STORE_TRIAGE_NOTES, 'readonly');
        const req = tx.objectStore(STORE_TRIAGE_NOTES).count();
        req.onsuccess = () => resolve(req.result || 0);
        req.onerror = () => resolve(0);
      }),
      new Promise<number>((resolve) => {
        const tx = db.transaction(STORE_RADAR_CACHE, 'readonly');
        const req = tx.objectStore(STORE_RADAR_CACHE).get('latest');
        req.onsuccess = () => {
          const snap = req.result as CachedRadarSnapshot | undefined;
          resolve(snap?.items?.length || 0);
        };
        req.onerror = () => resolve(0);
      }),
    ]);

    let estimatedBytes = 0;
    if (navigator.storage && typeof navigator.storage.estimate === 'function') {
      const est = await navigator.storage.estimate();
      estimatedBytes = est.usage || 0;
    }

    return { osvCachedCount, triageNotesCount, radarCachedCount, estimatedBytes };
  } catch {
    return { osvCachedCount: 0, triageNotesCount: 0, radarCachedCount: 0, estimatedBytes: 0 };
  }
}

export async function wipeAllLocalStorage(): Promise<void> {
  try {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(
        [STORE_WORKSPACE, STORE_OSV_CACHE, STORE_TRIAGE_NOTES, STORE_RADAR_CACHE],
        'readwrite'
      );
      tx.objectStore(STORE_WORKSPACE).clear();
      tx.objectStore(STORE_OSV_CACHE).clear();
      tx.objectStore(STORE_TRIAGE_NOTES).clear();
      tx.objectStore(STORE_RADAR_CACHE).clear();
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  } catch {
    if (dbPromise) {
      try {
        const staleDb = await dbPromise;
        staleDb.close();
      } catch {
        // ignore close errors on rejected promise
      }
      dbPromise = null;
    }
    if (typeof indexedDB !== 'undefined') {
      indexedDB.deleteDatabase(DB_NAME);
    }
  }
  try {
    window.localStorage.clear();
    window.sessionStorage.clear();
  } catch {
    // ignore storage errors
  }
}
