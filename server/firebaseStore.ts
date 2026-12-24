import crypto from 'crypto';
import { initializeApp, getApps, getApp, FirebaseApp } from 'firebase/app';
import {
  getFirestore,
  Firestore,
  doc,
  getDoc,
  setDoc,
  deleteDoc,
  getDocs,
  collection
} from 'firebase/firestore';

export const FIREBASE_CONFIG = {
  apiKey: process.env.FIREBASE_API_KEY?.trim() || '',
  authDomain: process.env.FIREBASE_AUTH_DOMAIN?.trim() || '',
  projectId: process.env.FIREBASE_PROJECT_ID?.trim() || '',
  storageBucket: process.env.FIREBASE_STORAGE_BUCKET?.trim() || '',
  messagingSenderId: process.env.FIREBASE_MESSAGING_SENDER_ID?.trim() || '',
  appId: process.env.FIREBASE_APP_ID?.trim() || '',
  measurementId: process.env.FIREBASE_MEASUREMENT_ID?.trim() || '',
  databaseURL: process.env.FIREBASE_DATABASE_URL?.trim() || ''
};

const isFirebaseConfigured = Boolean(FIREBASE_CONFIG.apiKey && FIREBASE_CONFIG.projectId);
const FIRESTORE_PROBE_URL = isFirebaseConfigured
  ? `https://firestore.googleapis.com/v1/projects/${FIREBASE_CONFIG.projectId}/databases/(default)/documents/parmar_sessions/__probe__?key=${FIREBASE_CONFIG.apiKey}`
  : '';
const RTDB_BASE_URL = FIREBASE_CONFIG.databaseURL;

let firebaseAppInstance: FirebaseApp | null = null;
let firestoreInstance: Firestore | null = null;

function getFirebaseServices(): { app: FirebaseApp; firestore: Firestore } {
  if (!isFirebaseConfigured) {
    throw new Error('Firebase is not configured');
  }
  if (!firebaseAppInstance) {
    firebaseAppInstance = getApps().length > 0 ? getApp() : initializeApp(FIREBASE_CONFIG);
  }
  if (!firestoreInstance) {
    firestoreInstance = getFirestore(firebaseAppInstance);
  }
  return { app: firebaseAppInstance, firestore: firestoreInstance };
}

// Cache Firestore service availability so PERMISSION_DENIED on disabled API never blocks requests
let firestoreAvailableCache: { available: boolean; checkedAt: number } | null = null;
let firestoreProbePromise: Promise<boolean> | null = null;

async function isFirestoreServiceAvailable(): Promise<boolean> {
  if (!isFirebaseConfigured || !FIRESTORE_PROBE_URL) return false;
  const now = Date.now();
  if (firestoreAvailableCache && now - firestoreAvailableCache.checkedAt < 2 * 60 * 1000) {
    return firestoreAvailableCache.available;
  }
  if (firestoreProbePromise) return firestoreProbePromise;

  firestoreProbePromise = (async () => {
    try {
      const res = await fetch(FIRESTORE_PROBE_URL, {
        method: 'GET',
        signal: AbortSignal.timeout(3500)
      });
      // 200 (found) or 404 (not found) means Firestore API & database are enabled & reachable;
      // 403 Permission denied on the service means Firestore API is not enabled/accessible yet.
      const available = res.status === 200 || res.status === 404;
      firestoreAvailableCache = { available, checkedAt: Date.now() };
      return available;
    } catch {
      firestoreAvailableCache = { available: false, checkedAt: Date.now() };
      return false;
    } finally {
      firestoreProbePromise = null;
    }
  })();

  return firestoreProbePromise;
}

function stripUndefined<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((item) => (item === undefined ? null : stripUndefined(item))) as unknown as T;
  }
  if (value && typeof value === 'object') {
    const out: Record<string, any> = {};
    for (const [k, v] of Object.entries(value as Record<string, any>)) {
      if (v !== undefined) {
        out[k] = stripUndefined(v);
      }
    }
    return out as T;
  }
  return value;
}

function encodeRtdbKey(rawKey: string): string {
  return encodeURIComponent(String(rawKey || '').trim()).replace(/\./g, '%2E');
}

async function rtdbGet<T = any>(pathKey: string, timeoutMs = 15000): Promise<T | null> {
  if (!RTDB_BASE_URL) return null;
  try {
    const res = await fetch(`${RTDB_BASE_URL}/${pathKey}.json`, {
      method: 'GET',
      signal: AbortSignal.timeout(timeoutMs)
    });
    if (!res.ok) return null;
    const data = await res.json().catch(() => null);
    return data ?? null;
  } catch {
    return null;
  }
}

async function rtdbPut(pathKey: string, value: any, timeoutMs = 20000): Promise<boolean> {
  if (!RTDB_BASE_URL) return false;
  try {
    const clean = stripUndefined(value);
    const res = await fetch(`${RTDB_BASE_URL}/${pathKey}.json`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(clean),
      signal: AbortSignal.timeout(timeoutMs)
    });
    return res.ok;
  } catch {
    return false;
  }
}

async function rtdbPatch(pathKey: string, value: Record<string, any>, timeoutMs = 15000): Promise<boolean> {
  if (!RTDB_BASE_URL) return false;
  try {
    const clean = stripUndefined(value);
    const res = await fetch(`${RTDB_BASE_URL}/${pathKey}.json`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(clean),
      signal: AbortSignal.timeout(timeoutMs)
    });
    return res.ok;
  } catch {
    return false;
  }
}

async function rtdbDelete(pathKey: string): Promise<boolean> {
  if (!RTDB_BASE_URL) return false;
  try {
    const res = await fetch(`${RTDB_BASE_URL}/${pathKey}.json`, {
      method: 'DELETE',
      signal: AbortSignal.timeout(8000)
    });
    return res.ok;
  } catch {
    return false;
  }
}

async function cloudGetDoc<T = any>(collectionName: string, docId: string, timeoutMs = 15000): Promise<T | null> {
  const safeDocId = String(docId || '').trim();
  if (!safeDocId) return null;

  if (await isFirestoreServiceAvailable()) {
    try {
      const { firestore } = getFirebaseServices();
      const snap = await Promise.race([
        getDoc(doc(firestore, collectionName, safeDocId)),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), Math.min(timeoutMs, 10000)))
      ]);
      if (snap && snap.exists()) {
        return snap.data() as T;
      }
    } catch {
      // Fallback to RTDB below
    }
  }

  return rtdbGet<T>(`${collectionName}/${encodeRtdbKey(safeDocId)}`, timeoutMs);
}

async function cloudSetDoc(
  collectionName: string,
  docId: string,
  data: Record<string, any>,
  timeoutMs = 20000
): Promise<boolean> {
  const safeDocId = String(docId || '').trim();
  if (!safeDocId) return false;
  const cleanData = stripUndefined(data);

  let firestoreOk = false;
  if (await isFirestoreServiceAvailable()) {
    try {
      const { firestore } = getFirebaseServices();
      await Promise.race([
        setDoc(doc(firestore, collectionName, safeDocId), cleanData, { merge: true }),
        new Promise<void>((_, reject) => setTimeout(() => reject(new Error('timeout')), Math.min(timeoutMs, 12000)))
      ]);
      firestoreOk = true;
    } catch {
      // Fallback to RTDB below
    }
  }

  const rtdbOk = await rtdbPut(`${collectionName}/${encodeRtdbKey(safeDocId)}`, cleanData, timeoutMs);
  return firestoreOk || rtdbOk;
}

async function cloudDeleteDoc(collectionName: string, docId: string): Promise<boolean> {
  const safeDocId = String(docId || '').trim();
  if (!safeDocId) return false;

  let firestoreOk = false;
  if (await isFirestoreServiceAvailable()) {
    try {
      const { firestore } = getFirebaseServices();
      await Promise.race([
        deleteDoc(doc(firestore, collectionName, safeDocId)),
        new Promise<void>((_, reject) => setTimeout(() => reject(new Error('timeout')), 5000))
      ]);
      firestoreOk = true;
    } catch {
      // Fallback below
    }
  }

  const rtdbOk = await rtdbDelete(`${collectionName}/${encodeRtdbKey(safeDocId)}`);
  return firestoreOk || rtdbOk;
}

async function cloudGetCollectionMap<T = any>(collectionName: string, timeoutMs = 25000): Promise<Record<string, T>> {
  if (await isFirestoreServiceAvailable()) {
    try {
      const { firestore } = getFirebaseServices();
      const snap = await Promise.race([
        getDocs(collection(firestore, collectionName)),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), Math.min(timeoutMs, 12000)))
      ]);
      if (snap) {
        const out: Record<string, T> = {};
        snap.forEach((d) => {
          out[d.id] = d.data() as T;
        });
        if (Object.keys(out).length > 0) return out;
      }
    } catch {
      // Fallback to RTDB below
    }
  }

  const rtdbMap = await rtdbGet<Record<string, T>>(collectionName, timeoutMs);
  if (rtdbMap && typeof rtdbMap === 'object' && !Array.isArray(rtdbMap)) {
    const out: Record<string, T> = {};
    for (const [k, v] of Object.entries(rtdbMap)) {
      if (v && typeof v === 'object') {
        try {
          out[decodeURIComponent(k)] = v;
        } catch {
          out[k] = v;
        }
      }
    }
    return out;
  }
  return {};
}

export interface PersistedUserProfile {
  userid: string;
  phone: string;
  email: string;
  name: string;
  accountType: 'parmar' | 'account';
  username?: string;
}

export interface PersistedAccountRecord {
  upstreamUserId: string;
  upstreamToken: string;
  refreshToken: string;
  tokenExpiresAt?: number;
  deviceId?: string;
  identifier?: string;
  encryptedCredential?: string;
  hasSavedPassword?: boolean;
  username?: string;
  usernameKey?: string;
  enrolledBatchIds?: string[];
  user: PersistedUserProfile;
  updatedAt: number;
}

export interface PersistedPinAccountRecord {
  username: string;
  usernameKey: string;
  pin: string;
  upstreamUserId: string;
  upstreamToken: string;
  refreshToken: string;
  tokenExpiresAt?: number;
  deviceId?: string;
  user: PersistedUserProfile;
  createdAt: number;
  updatedAt: number;
}

export interface PersistedDeviceStudyKeyRecord {
  deviceId: string;
  passId: string;
  expiresAt: number;
  verifiedAt: number;
  updatedAt: number;
}

export interface PersistedSessionRecord {
  sessionId: string;
  sessionTokenHash: string;
  userId: string;
  upstreamUserId?: string;
  upstreamToken?: string;
  refreshToken?: string;
  tokenExpiresAt?: number;
  deviceId?: string;
  username?: string;
  user: PersistedUserProfile;
  createdAt: number;
  expiresAt: number;
  updatedAt: number;
}

export function normalizePinUsername(raw: unknown): { username: string; usernameKey: string } | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!/^[a-zA-Z0-9_.-]{2,40}$/.test(trimmed)) return null;
  return {
    username: trimmed,
    usernameKey: trimmed.toLowerCase()
  };
}

export function isValidPinInput(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false;
  const trimmed = raw.trim();
  return trimmed.length >= 4 && trimmed.length <= 16 && !/\s/.test(trimmed);
}

export function verifyPinConstantTime(storedPin: string, candidatePin: string): boolean {
  const hashA = crypto.createHash('sha256').update(String(storedPin || '')).digest();
  const hashB = crypto.createHash('sha256').update(String(candidatePin || '')).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

export function hashSessionToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function isValidDocIdSegment(raw: unknown): boolean {
  return typeof raw === 'string' && /^[a-zA-Z0-9_.:@-]{1,128}$/.test(raw.trim());
}

export async function saveCloudAccountTokens(record: PersistedAccountRecord): Promise<boolean> {
  if (!isValidDocIdSegment(record.upstreamUserId)) return false;
  const existing = await cloudGetDoc<PersistedAccountRecord>('parmar_accounts', record.upstreamUserId);
  const merged: PersistedAccountRecord = {
    ...(existing || {}),
    ...record,
    identifier: record.identifier || existing?.identifier,
    refreshToken: record.refreshToken || existing?.refreshToken || '',
    encryptedCredential: record.encryptedCredential || existing?.encryptedCredential,
    hasSavedPassword: Boolean(record.hasSavedPassword || existing?.hasSavedPassword || record.encryptedCredential || existing?.encryptedCredential),
    username: record.username || existing?.username,
    usernameKey: record.usernameKey || existing?.usernameKey,
    enrolledBatchIds:
      record.enrolledBatchIds && record.enrolledBatchIds.length > 0
        ? Array.from(new Set([...(existing?.enrolledBatchIds || []), ...record.enrolledBatchIds]))
        : existing?.enrolledBatchIds || [],
    updatedAt: Date.now()
  };
  const saved = await cloudSetDoc('parmar_accounts', record.upstreamUserId, merged);
  cachedCloudAccounts = null;

  if (merged.usernameKey) {
    const existingPin = await cloudGetDoc<PersistedPinAccountRecord>('parmar_pin_accounts', merged.usernameKey);
    if (existingPin && existingPin.upstreamUserId === record.upstreamUserId) {
      await cloudSetDoc('parmar_pin_accounts', merged.usernameKey, {
        ...existingPin,
        upstreamToken: merged.upstreamToken,
        refreshToken: merged.refreshToken || existingPin.refreshToken || '',
        ...(merged.tokenExpiresAt ? { tokenExpiresAt: merged.tokenExpiresAt } : {}),
        ...(merged.deviceId ? { deviceId: merged.deviceId } : {}),
        user: { ...existingPin.user, ...merged.user, username: existingPin.username },
        updatedAt: Date.now()
      });
    }
  }

  return saved;
}

export async function getCloudAccountByUserId(
  upstreamUserId: string
): Promise<PersistedAccountRecord | null> {
  if (!isValidDocIdSegment(upstreamUserId)) return null;
  return cloudGetDoc<PersistedAccountRecord>('parmar_accounts', upstreamUserId.trim());
}

export async function getCloudAccountByIdentifier(
  identifier: string
): Promise<PersistedAccountRecord | null> {
  const cleanId = String(identifier || '').trim().toLowerCase();
  if (!cleanId) return null;
  const allAccounts = await cloudGetCollectionMap<PersistedAccountRecord>('parmar_accounts');
  let bestMatch: PersistedAccountRecord | null = null;
  for (const acc of Object.values(allAccounts)) {
    if (!acc || (!acc.upstreamToken && !acc.encryptedCredential)) continue;
    const accId = String(acc.identifier || '').trim().toLowerCase();
    const accEmail = String(acc.user?.email || '').trim().toLowerCase();
    const accPhone = String(acc.user?.phone || '').trim().toLowerCase();
    if (accId === cleanId || accEmail === cleanId || accPhone === cleanId) {
      if (!bestMatch || (acc.updatedAt || 0) > (bestMatch.updatedAt || 0)) {
        bestMatch = acc;
      }
    }
  }
  return bestMatch;
}

let cachedCloudAccounts: { data: PersistedAccountRecord[]; expiresAt: number } | null = null;

export function invalidateCloudAccountsCache(): void {
  cachedCloudAccounts = null;
}

export async function loadAllCloudAccounts(force = false): Promise<PersistedAccountRecord[]> {
  if (!force && cachedCloudAccounts && Date.now() < cachedCloudAccounts.expiresAt) {
    return cachedCloudAccounts.data;
  }

  const byUserId = new Map<string, PersistedAccountRecord>();
  const ingest = (map: Record<string, PersistedAccountRecord> | null | undefined) => {
    if (!map || typeof map !== 'object') return;
    for (const [k, acc] of Object.entries(map)) {
      if (!acc || typeof acc !== 'object' || (!acc.upstreamToken && !acc.encryptedCredential)) continue;
      const uid = String(acc.upstreamUserId || k || '').trim();
      if (!uid) continue;
      const existing = byUserId.get(uid);
      if (!existing || (acc.updatedAt || 0) >= (existing.updatedAt || 0)) {
        byUserId.set(uid, {
          ...(existing || {}),
          ...acc,
          upstreamUserId: uid,
          identifier: acc.identifier || existing?.identifier,
          encryptedCredential: acc.encryptedCredential || existing?.encryptedCredential,
          hasSavedPassword: Boolean(
            acc.hasSavedPassword || existing?.hasSavedPassword || acc.encryptedCredential || existing?.encryptedCredential
          ),
          refreshToken: acc.refreshToken || existing?.refreshToken || '',
          enrolledBatchIds: Array.from(
            new Set([...(existing?.enrolledBatchIds || []), ...(acc.enrolledBatchIds || [])])
          )
        });
      } else if (existing) {
        existing.enrolledBatchIds = Array.from(
          new Set([...(existing.enrolledBatchIds || []), ...(acc.enrolledBatchIds || [])])
        );
        if (!existing.encryptedCredential && acc.encryptedCredential) {
          existing.encryptedCredential = acc.encryptedCredential;
          existing.hasSavedPassword = true;
        }
        if (!existing.identifier && acc.identifier) {
          existing.identifier = acc.identifier;
        }
      }
    }
  };

  const [primaryMap, rtdbMap] = await Promise.all([
    cloudGetCollectionMap<PersistedAccountRecord>('parmar_accounts').catch(() => ({})),
    RTDB_BASE_URL ? rtdbGet<Record<string, PersistedAccountRecord>>('parmar_accounts').catch(() => null) : Promise.resolve(null)
  ]);

  ingest(rtdbMap);
  ingest(primaryMap);

  const list = Array.from(byUserId.values()).sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  cachedCloudAccounts = { data: list, expiresAt: Date.now() + 2 * 60 * 1000 };
  return list;
}

export async function getCloudPinAccount(
  usernameInput: string
): Promise<PersistedPinAccountRecord | null> {
  const norm = normalizePinUsername(usernameInput);
  if (!norm) return null;
  return cloudGetDoc<PersistedPinAccountRecord>('parmar_pin_accounts', norm.usernameKey);
}

export async function saveCloudPinAccount(
  record: PersistedPinAccountRecord
): Promise<boolean> {
  const norm = normalizePinUsername(record.username);
  if (!norm) return false;
  const savedPin = await cloudSetDoc('parmar_pin_accounts', norm.usernameKey, {
    ...record,
    username: norm.username,
    usernameKey: norm.usernameKey,
    updatedAt: Date.now()
  });

  if (isValidDocIdSegment(record.upstreamUserId)) {
    const existingAcc = await cloudGetDoc<PersistedAccountRecord>('parmar_accounts', record.upstreamUserId);
    await cloudSetDoc('parmar_accounts', record.upstreamUserId, {
      ...(existingAcc || {
        upstreamUserId: record.upstreamUserId,
        upstreamToken: record.upstreamToken,
        refreshToken: record.refreshToken || '',
        user: record.user
      }),
      upstreamToken: record.upstreamToken || existingAcc?.upstreamToken || '',
      refreshToken: record.refreshToken || existingAcc?.refreshToken || '',
      ...(record.tokenExpiresAt ? { tokenExpiresAt: record.tokenExpiresAt } : {}),
      ...(record.deviceId ? { deviceId: record.deviceId } : {}),
      username: norm.username,
      usernameKey: norm.usernameKey,
      user: { ...(existingAcc?.user || record.user), username: norm.username },
      updatedAt: Date.now()
    });
    cachedCloudAccounts = null;
  }

  return savedPin;
}

export async function saveCloudSession(session: PersistedSessionRecord): Promise<boolean> {
  if (!/^[a-f0-9]{16,96}$/.test(session.sessionId)) return false;
  return cloudSetDoc('parmar_sessions', session.sessionId, {
    ...session,
    updatedAt: Date.now()
  });
}

export async function getCloudSession(sessionId: string): Promise<PersistedSessionRecord | null> {
  if (!/^[a-f0-9]{16,96}$/.test(sessionId)) return null;
  return cloudGetDoc<PersistedSessionRecord>('parmar_sessions', sessionId);
}

export async function deleteCloudSession(sessionId: string): Promise<boolean> {
  if (!/^[a-f0-9]{16,96}$/.test(sessionId)) return false;
  return cloudDeleteDoc('parmar_sessions', sessionId);
}

export async function saveCloudDeviceStudyKey(
  deviceId: string,
  record: { passId: string; expiresAt: number; verifiedAt: number }
): Promise<boolean> {
  const cleanDevice = deviceId.trim();
  const docId = `dev_${cleanDevice}`;
  if (
    !isValidDocIdSegment(cleanDevice) ||
    !isValidDocIdSegment(docId) ||
    !record.passId ||
    !Number.isFinite(record.expiresAt) ||
    record.expiresAt <= Date.now()
  ) {
    return false;
  }

  const payload: PersistedDeviceStudyKeyRecord = {
    deviceId: cleanDevice,
    passId: record.passId,
    expiresAt: record.expiresAt,
    verifiedAt: record.verifiedAt,
    updatedAt: Date.now()
  };

  return cloudSetDoc('parmar_study_keys', docId, payload);
}

export async function getCloudDeviceStudyKey(
  deviceId: string
): Promise<PersistedDeviceStudyKeyRecord | null> {
  const cleanDevice = deviceId.trim();
  const docId = `dev_${cleanDevice}`;
  if (!isValidDocIdSegment(cleanDevice) || !isValidDocIdSegment(docId)) {
    return null;
  }
  const docData = await cloudGetDoc<PersistedDeviceStudyKeyRecord>('parmar_study_keys', docId);
  const now = Date.now();
  if (
    !docData ||
    typeof docData.passId !== 'string' ||
    !docData.passId ||
    !Number.isFinite(docData.expiresAt) ||
    docData.expiresAt <= now
  ) {
    return null;
  }
  return docData;
}

export async function deleteCloudDeviceStudyKey(deviceId: string): Promise<boolean> {
  const cleanDevice = deviceId.trim();
  const docId = `dev_${cleanDevice}`;
  if (!isValidDocIdSegment(cleanDevice) || !isValidDocIdSegment(docId)) {
    return false;
  }
  return cloudDeleteDoc('parmar_study_keys', docId);
}

export async function saveCloudBatch(
  courseId: string,
  batchRecord: {
    course: any;
    tree: any[];
    videoStreams: Record<string, any>;
    syncedAt: number;
    treeSyncedAt?: number;
  }
): Promise<boolean> {
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(courseId)) return false;
  const streamEntries = Object.entries(batchRecord.videoStreams || {});

  const [batchOk, streamsOk] = await Promise.all([
    cloudSetDoc(
      'parmar_batches',
      courseId,
      {
        courseId,
        course: batchRecord.course,
        tree: batchRecord.tree || [],
        syncedAt: batchRecord.syncedAt || Date.now(),
        ...(batchRecord.treeSyncedAt ? { treeSyncedAt: batchRecord.treeSyncedAt } : {})
      },
      25000
    ),
    cloudSetDoc(
      'parmar_batch_streams',
      courseId,
      {
        courseId,
        streams: streamEntries,
        updatedAt: Date.now()
      },
      25000
    )
  ]);

  return batchOk || streamsOk;
}

export async function loadAllCloudBatches(): Promise<
  Record<
    string,
    {
      course: any;
      tree: any[];
      videoStreams: Record<string, any>;
      syncedAt: number;
      treeSyncedAt?: number;
    }
  >
> {
  let [batchesMap, streamsMap] = await Promise.all([
    cloudGetCollectionMap<any>('parmar_batches', 25000),
    cloudGetCollectionMap<any>('parmar_batch_streams', 25000)
  ]);

  // Retry once on cold-start transient timeout so re-hosted deployments never boot with empty batches
  if (Object.keys(batchesMap).length === 0) {
    batchesMap = await cloudGetCollectionMap<any>('parmar_batches', 30000);
  }
  if (Object.keys(streamsMap).length === 0) {
    streamsMap = await cloudGetCollectionMap<any>('parmar_batch_streams', 30000);
  }

  const result: Record<
    string,
    {
      course: any;
      tree: any[];
      videoStreams: Record<string, any>;
      syncedAt: number;
      treeSyncedAt?: number;
    }
  > = {};

  for (const [cid, bDoc] of Object.entries(batchesMap)) {
    if (!bDoc || !bDoc.course || !/^[a-zA-Z0-9_-]{1,64}$/.test(cid)) continue;
    const sDoc = streamsMap[cid];
    const videoStreams: Record<string, any> = {};
    if (Array.isArray(sDoc?.streams)) {
      for (const pair of sDoc.streams) {
        if (Array.isArray(pair) && pair.length === 2 && typeof pair[0] === 'string' && pair[1]) {
          videoStreams[pair[0]] = pair[1];
        }
      }
    } else if (sDoc?.videoStreams && typeof sDoc.videoStreams === 'object') {
      Object.assign(videoStreams, sDoc.videoStreams);
    }

    result[cid] = {
      course: bDoc.course,
      tree: Array.isArray(bDoc.tree) ? bDoc.tree : [],
      videoStreams,
      syncedAt: Number(bDoc.syncedAt) || Date.now(),
      ...(Number(bDoc.treeSyncedAt) > 0 ? { treeSyncedAt: Number(bDoc.treeSyncedAt) } : {})
    };
  }

  return result;
}

export async function loadSingleCloudBatch(courseId: string): Promise<{
  course: any;
  tree: any[];
  videoStreams: Record<string, any>;
  syncedAt: number;
  treeSyncedAt?: number;
} | null> {
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(courseId)) return null;
  const [bDoc, sDoc] = await Promise.all([
    cloudGetDoc<any>('parmar_batches', courseId, 15000),
    cloudGetDoc<any>('parmar_batch_streams', courseId, 15000)
  ]);
  if (!bDoc || !bDoc.course) return null;

  const videoStreams: Record<string, any> = {};
  if (Array.isArray(sDoc?.streams)) {
    for (const pair of sDoc.streams) {
      if (Array.isArray(pair) && pair.length === 2 && typeof pair[0] === 'string' && pair[1]) {
        videoStreams[pair[0]] = pair[1];
      }
    }
  } else if (sDoc?.videoStreams && typeof sDoc.videoStreams === 'object') {
    Object.assign(videoStreams, sDoc.videoStreams);
  }

  return {
    course: bDoc.course,
    tree: Array.isArray(bDoc.tree) ? bDoc.tree : [],
    videoStreams,
    syncedAt: Number(bDoc.syncedAt) || Date.now(),
    ...(Number(bDoc.treeSyncedAt) > 0 ? { treeSyncedAt: Number(bDoc.treeSyncedAt) } : {})
  };
}

// Permanent public catalog snapshot (all batch thumbnails, exam logos, titles & metadata)
export async function saveCloudCatalog(courses: any[]): Promise<boolean> {
  if (!Array.isArray(courses) || courses.length === 0) return false;
  return cloudSetDoc(
    'parmar_catalog',
    'all',
    {
      courses,
      total: courses.length,
      updatedAt: Date.now()
    },
    20000
  );
}

export async function loadCloudCatalog(): Promise<{ courses: any[]; updatedAt: number } | null> {
  const docData = await cloudGetDoc<{ courses?: any[]; updatedAt?: number }>('parmar_catalog', 'all', 15000);
  if (!docData || !Array.isArray(docData.courses) || docData.courses.length === 0) {
    return null;
  }
  return {
    courses: docData.courses,
    updatedAt: Number(docData.updatedAt) || 0
  };
}

// Permanent live & recent recorded live classes (thumbnails, video assets, PDF links)
export async function saveCloudLiveClasses(classes: any[]): Promise<boolean> {
  if (!Array.isArray(classes) || classes.length === 0) return false;
  return cloudSetDoc(
    'parmar_live_classes',
    'latest',
    {
      classes,
      total: classes.length,
      updatedAt: Date.now()
    },
    20000
  );
}

export async function loadCloudLiveClasses(): Promise<{ classes: any[]; updatedAt: number } | null> {
  const docData = await cloudGetDoc<{ classes?: any[]; updatedAt?: number }>(
    'parmar_live_classes',
    'latest',
    15000
  );
  if (!docData || !Array.isArray(docData.classes) || docData.classes.length === 0) {
    return null;
  }
  return {
    classes: docData.classes,
    updatedAt: Number(docData.updatedAt) || 0
  };
}

// Permanent daily updates (Current Affairs, Study Magazines, thumbnail photos & PDF links)
export async function saveCloudDailyUpdates(payload: {
  currentAffairs: any[];
  magazines: any[];
  notices?: any[];
}): Promise<boolean> {
  const hasItems =
    (Array.isArray(payload.currentAffairs) && payload.currentAffairs.length > 0) ||
    (Array.isArray(payload.magazines) && payload.magazines.length > 0);
  if (!hasItems) return false;
  return cloudSetDoc(
    'parmar_daily_updates',
    'latest',
    {
      currentAffairs: Array.isArray(payload.currentAffairs) ? payload.currentAffairs : [],
      magazines: Array.isArray(payload.magazines) ? payload.magazines : [],
      notices: Array.isArray(payload.notices) ? payload.notices : [],
      updatedAt: Date.now()
    },
    20000
  );
}

export async function loadCloudDailyUpdates(): Promise<{
  currentAffairs: any[];
  magazines: any[];
  notices: any[];
  updatedAt: number;
} | null> {
  const docData = await cloudGetDoc<any>('parmar_daily_updates', 'latest', 15000);
  if (!docData || typeof docData !== 'object') return null;
  const currentAffairs = Array.isArray(docData.currentAffairs) ? docData.currentAffairs : [];
  const magazines = Array.isArray(docData.magazines) ? docData.magazines : [];
  const notices = Array.isArray(docData.notices) ? docData.notices : [];
  if (currentAffairs.length === 0 && magazines.length === 0 && notices.length === 0) return null;
  return {
    currentAffairs,
    magazines,
    notices,
    updatedAt: Number(docData.updatedAt) || 0
  };
}

// Permanent fallback video stream store for assets not yet attached to a stored batch (e.g. live classes)
export async function saveCloudExtraStream(assetKey: string, streamEntry: any): Promise<boolean> {
  const cleanKey = String(assetKey || '').trim();
  if (!cleanKey || !streamEntry || typeof streamEntry !== 'object') return false;
  const hashKey = crypto.createHash('sha256').update(cleanKey).digest('hex').slice(0, 32);
  const payload = stripUndefined({
    assetKey: cleanKey,
    stream: streamEntry,
    updatedAt: Date.now()
  });

  if (RTDB_BASE_URL) {
    return rtdbPatch('parmar_extra_streams', { [hashKey]: payload }, 15000);
  }
  return cloudSetDoc('parmar_extra_streams', hashKey, payload, 15000);
}

export async function loadAllCloudExtraStreams(): Promise<Record<string, any>> {
  const map = await cloudGetCollectionMap<any>('parmar_extra_streams', 20000);
  const result: Record<string, any> = {};
  for (const val of Object.values(map)) {
    if (val && typeof val.assetKey === 'string' && val.stream && typeof val.stream === 'object') {
      result[val.assetKey] = val.stream;
    }
  }
  return result;
}

// Server-side-only encrypted PDF decryption metadata (never exposed to browser clients)
export async function saveCloudPdfMetaPatch(
  entries: Record<string, { url: string; version: string; key: string }>
): Promise<boolean> {
  const keys = Object.keys(entries);
  if (keys.length === 0) return false;
  if (RTDB_BASE_URL) {
    return rtdbPatch('parmar_pdf_meta', entries, 15000);
  }
  let ok = false;
  for (const [hashKey, meta] of Object.entries(entries)) {
    const saved = await cloudSetDoc('parmar_pdf_meta', hashKey, meta, 10000);
    if (saved) ok = true;
  }
  return ok;
}

export async function loadCloudPdfMeta(): Promise<
  Array<{ url: string; version: string; key: string }>
> {
  const map = await cloudGetCollectionMap<any>('parmar_pdf_meta', 20000);
  const out: Array<{ url: string; version: string; key: string }> = [];
  for (const val of Object.values(map)) {
    if (
      val &&
      typeof val.url === 'string' &&
      (val.version === '1' || val.version === '2') &&
      typeof val.key === 'string' &&
      val.key
    ) {
      out.push({ url: val.url, version: val.version, key: val.key });
    }
  }
  return out;
}
