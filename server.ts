import 'dotenv/config';
import express from 'express';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import net from 'net';
import { Readable } from 'node:stream';
import { AsyncLocalStorage } from 'node:async_hooks';
import { fileURLToPath } from 'url';
import {
  saveCloudAccountTokens,
  getCloudAccountByUserId,
  getCloudAccountByIdentifier,
  loadAllCloudAccounts,
  invalidateCloudAccountsCache,
  getCloudPinAccount,
  saveCloudPinAccount,
  saveCloudSession,
  getCloudSession,
  deleteCloudSession,
  saveCloudDeviceStudyKey,
  getCloudDeviceStudyKey,
  saveCloudBatch,
  loadAllCloudBatches,
  loadSingleCloudBatch,
  saveCloudCatalog,
  loadCloudCatalog,
  saveCloudLiveClasses,
  loadCloudLiveClasses,
  saveCloudDailyUpdates,
  loadCloudDailyUpdates,
  saveCloudExtraStream,
  loadAllCloudExtraStreams,
  saveCloudPdfMetaPatch,
  loadCloudPdfMeta,
  normalizePinUsername,
  isValidPinInput,
  verifyPinConstantTime,
  hashSessionToken,
  type PersistedAccountRecord
} from './server/firebaseStore';
import {
  STUDY_KEY_DURATION_MS,
  STUDY_KEY_VERIFY_URL,
  isValidStudyKey
} from './server/studyKeys';
import { installAntiAiProxyShield } from './server/antiAiProxyShield';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.set('trust proxy', 1);
installAntiAiProxyShield(app);
const PORT = 3000;

const PARMAR_API_BASE = 'https://parmaracademyapi.classx.co.in';
const PARMAR_FALLBACK_THUMB =
  'https://appx-content-v2.classx.co.in/website-pages/parmaracademy_db/2026-11-13-0_18730709082363617.png';
const APPX_DEFAULT_KEY = Buffer.from('638udh3829162018', 'utf8');
const APPX_DEFAULT_IV = Buffer.from('fedcba9876543210', 'utf8');
const SESSION_COOKIE_NAME = 'l2r_sid';
const STUDY_KEY_COOKIE_NAME = 'l2r_sk_pass';
const SESSION_TTL_MS = 10 * 365 * 24 * 60 * 60 * 1000;
const SESSION_COOKIE_MAX_AGE_SEC = 400 * 24 * 60 * 60;
const SESSION_SECRET = process.env.SESSION_SECRET?.trim() || crypto.randomBytes(32).toString('hex');
const STREAM_SEAL_KEY = crypto.createHash('sha256').update(`l2r-stream-seal:${SESSION_SECRET}`).digest();
const CRED_SEAL_KEY = crypto.createHash('sha256').update(`l2r-cred-seal:${SESSION_SECRET}`).digest();

function sealLoginCredential(identifier: string, password: string): string {
  const payload = JSON.stringify({
    i: identifier.trim(),
    p: password.trim(),
    t: Date.now()
  });
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', CRED_SEAL_KEY, iv);
  const enc = Buffer.concat([cipher.update(payload, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, enc]).toString('base64url');
}

function unsealLoginCredential(sealed?: string | null): { identifier: string; password: string } | null {
  if (!sealed || typeof sealed !== 'string') return null;
  try {
    const raw = Buffer.from(sealed, 'base64url');
    if (raw.length < 29) return null;
    const iv = raw.subarray(0, 12);
    const tag = raw.subarray(12, 28);
    const enc = raw.subarray(28);
    const decipher = crypto.createDecipheriv('aes-256-gcm', CRED_SEAL_KEY, iv);
    decipher.setAuthTag(tag);
    const jsonStr = Buffer.concat([decipher.update(enc), decipher.final()]).toString('utf8');
    const parsed = JSON.parse(jsonStr);
    if (typeof parsed?.i === 'string' && parsed.i && typeof parsed?.p === 'string' && parsed.p) {
      return { identifier: parsed.i, password: parsed.p };
    }
  } catch {
    // ignore invalid or differently keyed ciphertext
  }
  return null;
}

interface ClientGuardBinding {
  uaHash: string;
  host: string;
}

const clientGuardContext = new AsyncLocalStorage<ClientGuardBinding>();

const STATIC_ALLOWED_HOSTS: Set<string> = (() => {
  const hosts = new Set<string>();
  const addUrlOrHost = (raw?: string) => {
    const clean = normalizeHostHeader(raw);
    if (!clean) return;
    hosts.add(clean);
    if (clean.startsWith('ais-dev-')) {
      hosts.add(`ais-pre-${clean.slice('ais-dev-'.length)}`);
    } else if (clean.startsWith('ais-pre-')) {
      hosts.add(`ais-dev-${clean.slice('ais-pre-'.length)}`);
    }
  };
  addUrlOrHost(process.env.APP_URL);
  addUrlOrHost(process.env.VERCEL_URL);
  addUrlOrHost(process.env.URL);
  addUrlOrHost(process.env.SITE_URL);
  return hosts;
})();

function normalizeHostHeader(raw: unknown): string {
  const first = String(raw || '').split(',')[0].trim().toLowerCase();
  return first.replace(/^https?:\/\//i, '').split('/')[0].trim().replace(/:(80|443)$/, '');
}

function addHostWithSibling(target: Set<string>, rawHost: string): void {
  const clean = normalizeHostHeader(rawHost);
  if (!clean) return;
  target.add(clean);
  if (clean.startsWith('ais-dev-')) {
    target.add(`ais-pre-${clean.slice('ais-dev-'.length)}`);
  } else if (clean.startsWith('ais-pre-')) {
    target.add(`ais-dev-${clean.slice('ais-pre-'.length)}`);
  }
}

function getAllowedAppHosts(req: express.Request): Set<string> {
  const allowed = new Set<string>(STATIC_ALLOWED_HOSTS);
  const host = normalizeHostHeader(req.headers.host);
  const isLocalSidecar = Boolean(host && /^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(host));
  if (host) {
    addHostWithSibling(allowed, host);
  }

  const rawFwd = String(req.headers['x-forwarded-host'] || '');
  if (rawFwd) {
    for (const part of rawFwd.split(',')) {
      const fwdHost = normalizeHostHeader(part);
      if (!fwdHost) continue;
      const isTrustedCloudHost =
        /\.(run\.app|a\.run\.app|web\.app|firebaseapp\.com|vercel\.app|netlify\.app)$/i.test(fwdHost);
      if (isLocalSidecar || isTrustedCloudHost || fwdHost === host) {
        addHostWithSibling(allowed, fwdHost);
      }
    }
  }
  return allowed;
}

function getRequestExpectedHost(req: express.Request): string {
  const fwdHost = normalizeHostHeader(req.headers['x-forwarded-host']);
  const host = normalizeHostHeader(req.headers.host);
  return fwdHost || host;
}

function getClientUaHash(req: express.Request): string {
  const ua = String(req.headers['user-agent'] || '').trim();
  if (!ua) return '';
  return crypto.createHash('sha256').update(ua).digest('hex').slice(0, 16);
}

function extractClientBinding(req: express.Request): ClientGuardBinding {
  const allowed = getAllowedAppHosts(req);
  const clientHost = normalizeHostHeader(req.headers['x-client-host']);
  const expected = getRequestExpectedHost(req);
  const boundHost = clientHost && allowed.has(clientHost) ? clientHost : expected;
  return {
    uaHash: getClientUaHash(req),
    host: boundHost
  };
}

function sealStreamProxyUrl(
  rawUrl: string,
  options?: { sk?: string; res?: string; ext?: string; ttlMs?: number }
): string {
  const binding = clientGuardContext.getStore();
  const payload = JSON.stringify({
    u: rawUrl,
    ...(options?.sk ? { k: options.sk } : {}),
    ...(binding?.uaHash ? { ua: binding.uaHash } : {}),
    ...(binding?.host ? { h: binding.host } : {}),
    exp: Date.now() + (options?.ttlMs ?? 4 * 60 * 60 * 1000)
  });
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', STREAM_SEAL_KEY, iv);
  const enc = Buffer.concat([cipher.update(payload, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  const pt = Buffer.concat([iv, tag, enc]).toString('base64url');

  const params = new URLSearchParams();
  if (options?.res) params.set('res', options.res);
  if (options?.ext) params.set('ext', options.ext);
  params.set('pt', pt);
  return `/api/stream-proxy?${params.toString()}`;
}

function unsealStreamProxyToken(
  token: string
): { url: string; sk?: string; uaHash?: string; host?: string; exp: number } | null {
  try {
    const raw = Buffer.from(token, 'base64url');
    if (raw.length < 29) return null;
    const iv = raw.subarray(0, 12);
    const tag = raw.subarray(12, 28);
    const enc = raw.subarray(28);
    const decipher = crypto.createDecipheriv('aes-256-gcm', STREAM_SEAL_KEY, iv);
    decipher.setAuthTag(tag);
    const jsonStr = Buffer.concat([decipher.update(enc), decipher.final()]).toString('utf8');
    const parsed = JSON.parse(jsonStr);
    if (!parsed || typeof parsed.u !== 'string' || typeof parsed.exp !== 'number') return null;
    if (Date.now() > parsed.exp) return null;
    return {
      url: parsed.u,
      ...(typeof parsed.k === 'string' && parsed.k ? { sk: parsed.k } : {}),
      ...(typeof parsed.ua === 'string' && parsed.ua ? { uaHash: parsed.ua } : {}),
      ...(typeof parsed.h === 'string' && parsed.h ? { host: parsed.h } : {}),
      exp: parsed.exp
    };
  } catch {
    return null;
  }
}

function verifyAntiProxyRequest(
  req: express.Request,
  options?: { requireClientHost?: boolean }
): { ok: boolean; status: number; reason?: string } {
  const allowedHosts = getAllowedAppHosts(req);
  const secFetchSite = String(req.headers['sec-fetch-site'] || '').trim().toLowerCase();
  const secFetchMode = String(req.headers['sec-fetch-mode'] || '').trim().toLowerCase();

  if (secFetchSite === 'cross-site') {
    return { ok: false, status: 403, reason: 'Cross-site proxy access is blocked.' };
  }
  if (secFetchMode === 'navigate') {
    return { ok: false, status: 403, reason: 'Direct navigation to protected media is disabled.' };
  }

  // Reject explicit third-party edge/worker proxy forwarding headers
  if (
    req.headers['cf-worker'] ||
    req.headers['x-proxy-url'] ||
    req.headers['x-proxy-by'] ||
    req.headers['x-rewrite-url']
  ) {
    return { ok: false, status: 403, reason: 'External proxy relay is blocked.' };
  }

  const clientHost = normalizeHostHeader(req.headers['x-client-host']);
  if (clientHost && allowedHosts.size > 0 && !allowedHosts.has(clientHost)) {
    return { ok: false, status: 403, reason: 'Reverse proxy host mismatch blocked.' };
  }

  if (options?.requireClientHost && (!clientHost || (allowedHosts.size > 0 && !allowedHosts.has(clientHost)))) {
    return { ok: false, status: 403, reason: 'Direct API scraping or proxying is blocked.' };
  }

  const originHeader = String(req.headers.origin || '').trim();
  let normalizedOriginHost = '';
  if (originHeader && originHeader !== 'null') {
    try {
      normalizedOriginHost = normalizeHostHeader(new URL(originHeader).host);
      if (allowedHosts.size > 0 && !allowedHosts.has(normalizedOriginHost)) {
        return { ok: false, status: 403, reason: 'Cross-origin access is blocked.' };
      }
    } catch {
      return { ok: false, status: 403, reason: 'Invalid origin header.' };
    }
  } else if (originHeader === 'null') {
    return { ok: false, status: 403, reason: 'Sandboxed origin is blocked.' };
  }

  const isVerifiedSameOriginFetch = Boolean(
    secFetchSite === 'same-origin' &&
      clientHost &&
      allowedHosts.has(clientHost) &&
      (!normalizedOriginHost || allowedHosts.has(normalizedOriginHost))
  );

  const refererHeader = String(req.headers.referer || '').trim();
  let hasValidReferer = false;
  if (refererHeader) {
    try {
      const refHost = normalizeHostHeader(new URL(refererHeader).host);
      if (allowedHosts.size > 0 && !allowedHosts.has(refHost) && !isVerifiedSameOriginFetch) {
        return { ok: false, status: 403, reason: 'External hotlink referer is blocked.' };
      }
      hasValidReferer = allowedHosts.has(refHost) || isVerifiedSameOriginFetch;
    } catch {
      if (!isVerifiedSameOriginFetch) {
        return { ok: false, status: 403, reason: 'Invalid referer header.' };
      }
    }
  }

  // Require real same-origin browser context (blocks curl, bots, VLC, and header-stripping proxies)
  const hasBrowserSameOrigin =
    secFetchSite === 'same-origin' ||
    secFetchSite === 'same-site' ||
    hasValidReferer ||
    Boolean(clientHost && allowedHosts.has(clientHost));
  if (!hasBrowserSameOrigin) {
    return { ok: false, status: 403, reason: 'Proxy or non-browser media access is blocked.' };
  }

  return { ok: true, status: 200 };
}

const DATA_DIR = path.resolve(__dirname, 'data');
const SYNCED_DB_PATH = path.resolve(DATA_DIR, 'synced_batches.json');

const APPX_BASE_HEADERS: Record<string, string> = {
  'Client-Service': 'Appx',
  'Auth-Key': 'appxapi',
  source: 'website',
  Origin: 'https://parmaracademy.in',
  Referer: 'https://parmaracademy.in/'
};

app.use(express.json({ limit: '4mb' }));
app.use((req, _res, next) => {
  clientGuardContext.run(extractClientBinding(req), next);
});

interface NormalizedCourse {
  id: string;
  name: string;
  title?: string;
  group?: string;
  enrollments?: number;
  total_folders?: number;
  total_videos?: number;
  total_pdfs?: number;
  total_tests?: number;
  total_content?: number;
  api_url?: string;
  thumbnail?: string;
  examLogo?: string;
  teacherName?: string;
  isPaid?: boolean;
  price?: number;
  mrp?: number;
  enrolled?: boolean;
  synced?: boolean;
  unlockedForAll?: boolean;
  syncedByUserId?: string;
  ownerUserIds?: string[];
  description?: string;
  features?: string[];
  validity?: string;
}

interface ResolvedStreamCandidate {
  stream_type: 'hls' | 'mp4' | 'youtube' | 'direct';
  url: string;
  quality?: string;
}

interface StoredVideoStream {
  title: string;
  ytFlag: number;
  candidates: ResolvedStreamCandidate[];
  updatedAt: number;
  verifiedAt?: number;
  resolvedFromDetails?: boolean;
  cookieHeader?: string;
  freeFlag?: string;
  thumbnail?: string;
  duration?: string;
  dateAndTime?: string;
  pdfLink?: string;
  isDemo?: boolean;
}

interface StoredBatchRecord {
  course: NormalizedCourse;
  tree: any[];
  videoStreams: Record<string, StoredVideoStream>;
  syncedAt: number;
  treeSyncedAt?: number;
}

const COURSE_TREE_CHECK_TTL_MS = 30 * 60 * 1000;
const FOLDER_LIVE_CHECK_TTL_MS = 10 * 60 * 1000;
const DAILY_BATCH_MAX_STALE_MS = 3 * 60 * 60 * 1000;
const DAILY_AUTO_SYNC_INTERVAL_MS = 3 * 60 * 60 * 1000;
const DAILY_UPDATES_AUTO_REFRESH_MS = 45 * 60 * 1000;
const folderLiveCheckAt = new Map<string, number>();

interface SyncedDatabase {
  updatedAt: number;
  batches: Record<string, StoredBatchRecord>;
}

interface CacheEntry<T> {
  data: T;
  expiresAt: number;
}

interface StreamProxyAuthContext {
  cookieHeader?: string;
  expiresAt: number;
}

interface SessionUserProfile {
  userid: string;
  phone: string;
  email: string;
  name: string;
  accountType: 'parmar' | 'account';
  username?: string;
}

interface ServerAuthSession {
  sessionId: string;
  sessionToken: string;
  userId: string;
  upstreamToken?: string;
  refreshToken?: string;
  tokenExpiresAt?: number;
  deviceId?: string;
  username?: string;
  upstreamUserId?: string;
  user: SessionUserProfile;
  createdAt: number;
  expiresAt: number;
}

interface EncryptedPdfMeta {
  version: '1' | '2';
  key: string;
}

const publicCoursesCache = {
  value: null as CacheEntry<NormalizedCourse[]> | null
};
const courseDetailCache = new Map<string, CacheEntry<any>>();
const folderDetailCache = new Map<string, CacheEntry<any>>();
const courseLiveCache = new Map<string, CacheEntry<{ liveItems: any[]; prevLiveItems: any[] }>>();
const inflightCourseDetails = new Map<string, Promise<{ statusCode: number; data: any }>>();
const inflightFolderDetails = new Map<string, Promise<{ statusCode: number; data: any }>>();
const inflightVideoResolutions = new Map<string, Promise<{ statusCode: number; payload: any }>>();
const videoStreamCache = new Map<string, StoredVideoStream & { expiresAt: number }>();
const workingRefererByHost = new Map<string, { referer: string; expiresAt: number }>();
const m3u8RewriteCache = new Map<string, { body: string; expiresAt: number }>();
const streamProxyAuthMap = new Map<string, StreamProxyAuthContext>();
const encryptedPdfMetaMap = new Map<string, EncryptedPdfMeta>();
const pdfRefMap = new Map<string, string>();
const videoAssetRefMap = new Map<string, string>();
const decryptedPdfCache = new Map<string, { buf: Buffer; expiresAt: number }>();
const liveClassesCache = {
  value: null as CacheEntry<any> | null
};
const dailyUpdatesCache = {
  value: null as CacheEntry<any> | null
};
const extraStreamsStore: Record<string, StoredVideoStream> = {};
const persistedLiveClassesFallback: { classes: any[]; updatedAt: number } = {
  classes: [],
  updatedAt: 0
};
const persistedDailyUpdatesFallback: { data: any | null; updatedAt: number } = {
  data: null,
  updatedAt: 0
};
const pendingPdfMetaPatch = new Map<string, { url: string; version: string; key: string }>();
let pdfMetaFlushTimer: NodeJS.Timeout | null = null;
function queuePdfMetaPersist(url: string, version: string, key: string): void {
  const canonUrl = canonicalizePdfUrl(url) || url;
  const hashKey = crypto.createHash('sha256').update(canonUrl).digest('hex').slice(0, 32);
  pendingPdfMetaPatch.set(hashKey, { url: canonUrl, version, key });
  if (pdfMetaFlushTimer) return;
  pdfMetaFlushTimer = setTimeout(() => {
    pdfMetaFlushTimer = null;
    if (pendingPdfMetaPatch.size === 0) return;
    const patch: Record<string, { url: string; version: string; key: string }> = {};
    for (const [k, v] of pendingPdfMetaPatch.entries()) {
      patch[k] = v;
    }
    pendingPdfMetaPatch.clear();
    void saveCloudPdfMetaPatch(patch).catch(() => false);
  }, 1500);
}
const sessionStore = new Map<string, ServerAuthSession>();

function reconcileTreeWithStoredStreams(
  nodes: any[],
  videoStreams: Record<string, StoredVideoStream> | undefined,
  courseId: string
): any[] {
  if (!Array.isArray(nodes) || nodes.length === 0) return Array.isArray(nodes) ? nodes : [];
  const streamEntries = Object.entries(videoStreams || {});
  if (streamEntries.length === 0) return nodes;

  const byTopicKey = new Map<string, Array<any>>();
  const bySubjectKey = new Map<string, Array<any>>();
  const streamByAsset = new Map<string, StoredVideoStream>();

  for (const [assetKey, entry] of streamEntries) {
    if (!assetKey.startsWith(`parmar:${courseId}:`)) continue;
    streamByAsset.set(assetKey, entry);
    const parts = assetKey.split(':');
    const videoId = parts[2] || '';
    const subjectId = parts[3] || '';
    const topicId = parts[4] || '';
    if (!videoId || videoId === 'demo') continue;
    const videoObj = {
      title: entry.title || 'Lecture',
      asset: assetKey,
      ...(/\blive\b|लाइव/i.test(entry.title || '') ? { isLive: true } : {}),
      ...(entry.isDemo ? { isDemo: true } : {}),
      ...(entry.thumbnail ? { thumbnail: entry.thumbnail } : {}),
      ...(entry.duration ? { duration: entry.duration } : {}),
      ...(entry.dateAndTime ? { dateAndTime: entry.dateAndTime } : {}),
      ...(entry.pdfLink ? { pdfLink: entry.pdfLink } : {})
    };
    if (subjectId && subjectId !== '0' && topicId && topicId !== '0' && topicId !== '-1') {
      const tKey = `top_${subjectId}_${topicId}`;
      const list = byTopicKey.get(tKey) || [];
      list.push(videoObj);
      byTopicKey.set(tKey, list);
    } else if (subjectId && subjectId !== '0') {
      const sKey = `sub_${subjectId}`;
      const list = bySubjectKey.get(sKey) || [];
      list.push(videoObj);
      bySubjectKey.set(sKey, list);
    }
  }

  const attachVideos = (existing: any[], additions: any[]) => {
    const out = Array.isArray(existing) ? [...existing] : [];
    const seen = new Set(out.map((v) => String(v?.asset || '').trim()).filter(Boolean));
    for (const add of additions) {
      if (!seen.has(add.asset)) {
        seen.add(add.asset);
        out.push(add);
      }
    }
    return out;
  };

  const enrichVideo = (v: any) => {
    if (!v || !v.asset) return v;
    const entry = streamByAsset.get(String(v.asset).trim());
    if (!entry) return v;
    return {
      ...v,
      ...(!v.thumbnail && entry.thumbnail ? { thumbnail: entry.thumbnail } : {}),
      ...(!v.duration && entry.duration ? { duration: entry.duration } : {}),
      ...(!v.dateAndTime && entry.dateAndTime ? { dateAndTime: entry.dateAndTime } : {}),
      ...(!v.pdfLink && entry.pdfLink ? { pdfLink: entry.pdfLink } : {}),
      ...(!v.isDemo && entry.isDemo ? { isDemo: true } : {})
    };
  };

  const attachedAssets = new Set<string>();
  const walk = (list: any[]): any[] =>
    list.map((node) => {
      if (!node || typeof node !== 'object') return node;
      const children = Array.isArray(node.children) ? walk(node.children) : [];
      let videos = Array.isArray(node.videos) ? node.videos : [];
      const nodeId = String(node.id || '');
      if (byTopicKey.has(nodeId)) {
        videos = attachVideos(videos, byTopicKey.get(nodeId)!);
      } else if (bySubjectKey.has(nodeId) && children.length === 0) {
        videos = attachVideos(videos, bySubjectKey.get(nodeId)!);
      }
      videos = videos.map(enrichVideo);
      for (const v of videos) {
        if (v?.asset) attachedAssets.add(String(v.asset).trim());
      }
      const pdfs = Array.isArray(node.pdfs) ? node.pdfs : [];
      const derivedThumb =
        node.thumbnail ||
        videos.find((v: any) => v?.thumbnail)?.thumbnail ||
        children.find((c: any) => c?.thumbnail)?.thumbnail;
      return {
        ...node,
        ...(derivedThumb ? { thumbnail: derivedThumb } : {}),
        children,
        videos,
        pdfs,
        total_items: children.length + videos.length + pdfs.length
      };
    });

  const reconciled = walk(nodes);

  // Attach any remaining course streams whose folder was not yet present in the tree
  const orphanVideos: Array<{ title: string; asset: string; isLive?: boolean }> = [];
  for (const [assetKey, entry] of streamEntries) {
    if (!assetKey.startsWith(`parmar:${courseId}:`)) continue;
    const parts = assetKey.split(':');
    const videoId = parts[2] || '';
    if (!videoId || videoId === 'demo' || attachedAssets.has(assetKey)) continue;
    attachedAssets.add(assetKey);
    orphanVideos.push({
      title: entry.title || 'Lecture',
      asset: assetKey,
      ...(/\blive\b|लाइव/i.test(entry.title || '') ? { isLive: true } : {})
    });
  }

  if (orphanVideos.length > 0) {
    const bucketId = `parmar_lectures_${courseId}`;
    const existingIdx = reconciled.findIndex((n) => String(n?.id || '') === bucketId);
    if (existingIdx >= 0) {
      const existingNode = reconciled[existingIdx];
      const mergedVideos = attachVideos(existingNode.videos || [], orphanVideos);
      reconciled[existingIdx] = {
        ...existingNode,
        videos: mergedVideos,
        total_items: (existingNode.children?.length || 0) + mergedVideos.length + (existingNode.pdfs?.length || 0)
      };
    } else {
      reconciled.push({
        id: bucketId,
        name: 'Batch Lectures',
        children: [],
        videos: orphanVideos,
        pdfs: [],
        tests: [],
        total_items: orphanVideos.length
      });
    }
  }

  return reconciled;
}

function isPublicOnlyTree(nodes: any[]): boolean {
  if (!Array.isArray(nodes) || nodes.length === 0) return true;
  return nodes.every((node) => {
    const id = String(node?.id || '');
    return (
      id.startsWith('parmar_free_videos_') ||
      id.startsWith('parmar_free_pdfs_') ||
      id.startsWith('parmar_overview_') ||
      id.startsWith('parmar_public_folder_')
    );
  });
}

function normalizeLectureTitleForMatch(rawTitle: unknown): string {
  return String(rawTitle || '')
    .trim()
    .toLowerCase()
    .replace(/\s+/g, ' ');
}

function isGenericLectureTitle(normTitle: string): boolean {
  if (!normTitle || normTitle.length < 10) return true;
  return /^(?:lecture|class|part|day|mock|test|session|chapter|unit|episode|video|demo|notes|pdf)\s*[-:#.]?\s*\d+(?:\s*(?:part|lec)\s*\d+)?$/i.test(
    normTitle
  );
}

interface IndexedStreamMatch {
  entry: StoredVideoStream;
  courseId: string;
  assetKey: string;
}

let streamFallbackIndexBuiltAt = -1;
let streamByVideoIdIndex = new Map<string, IndexedStreamMatch>();
let streamByTitleIndex = new Map<string, IndexedStreamMatch[]>();

function ensureStreamFallbackIndex(): void {
  if (streamFallbackIndexBuiltAt === syncedDb.updatedAt && streamByVideoIdIndex.size > 0) {
    return;
  }
  const byVid = new Map<string, IndexedStreamMatch>();
  const byTitle = new Map<string, IndexedStreamMatch[]>();

  for (const [cid, batch] of Object.entries(syncedDb.batches || {})) {
    const streams = batch?.videoStreams || {};
    for (const [assetKey, entry] of Object.entries(streams)) {
      if (!entry) continue;
      const cleanCands = sanitizeStreamCandidates(entry.candidates || []);
      if (cleanCands.length === 0) continue;

      const normalizedEntry: StoredVideoStream = { ...entry, candidates: cleanCands };
      const parts = assetKey.split(':');
      const vid = parts[0] === 'parmar' ? parts[2] || '' : '';
      if (vid && vid !== 'demo') {
        const prev = byVid.get(vid);
        if (!prev || cleanCands.length > prev.entry.candidates.length || (entry.updatedAt || 0) > (prev.entry.updatedAt || 0)) {
          byVid.set(vid, { entry: normalizedEntry, courseId: cid, assetKey });
        }
      }

      const normTitle = normalizeLectureTitleForMatch(entry.title);
      if (normTitle) {
        const list = byTitle.get(normTitle) || [];
        list.push({ entry: normalizedEntry, courseId: cid, assetKey });
        byTitle.set(normTitle, list);
      }
    }
  }

  // Also index tree video durations/titles when missing on stream entry
  for (const [cid, batch] of Object.entries(syncedDb.batches || {})) {
    const walkTree = (nodes: any[]) => {
      for (const n of nodes || []) {
        for (const v of n?.videos || []) {
          const assetKey = String(v?.asset || '').trim();
          const entry = batch?.videoStreams?.[assetKey];
          if (!entry) continue;
          const cleanCands = sanitizeStreamCandidates(entry.candidates || []);
          if (cleanCands.length === 0) continue;
          const normTitle = normalizeLectureTitleForMatch(v?.title || entry.title);
          if (normTitle && !entry.duration && v?.duration) {
            const hits = byTitle.get(normTitle);
            const hit = hits?.find((h) => h.assetKey === assetKey && h.courseId === cid);
            if (hit) {
              hit.entry = { ...hit.entry, duration: v.duration };
            }
          }
        }
        if (Array.isArray(n?.children) && n.children.length > 0) {
          walkTree(n.children);
        }
      }
    };
    walkTree(batch?.tree || []);
  }

  streamByVideoIdIndex = byVid;
  streamByTitleIndex = byTitle;
  streamFallbackIndexBuiltAt = syncedDb.updatedAt;
}

function findLocalFallbackStream(
  courseId: string,
  assetKey: string,
  titleHint?: string,
  durationHint?: string
): { match: IndexedStreamMatch; matchType: 'videoId' | 'titleDuration' | 'title' } | null {
  ensureStreamFallbackIndex();

  const parts = assetKey.split(':');
  const videoId = parts[0] === 'parmar' ? parts[2] || '' : '';
  if (videoId && videoId !== 'demo') {
    const vidHit = streamByVideoIdIndex.get(videoId);
    if (vidHit && vidHit.entry.candidates.length > 0) {
      return { match: vidHit, matchType: 'videoId' };
    }
  }

  const targetEntry = syncedDb.batches[courseId]?.videoStreams?.[assetKey];
  const normTitle = normalizeLectureTitleForMatch(titleHint || targetEntry?.title);
  if (!normTitle) return null;

  const titleHits = streamByTitleIndex.get(normTitle);
  if (!titleHits || titleHits.length === 0) return null;

  const cleanDur = String(durationHint || targetEntry?.duration || '').trim();
  if (cleanDur) {
    const exactDurHit = titleHits.find(
      (h) => h.entry.duration && String(h.entry.duration).trim() === cleanDur
    );
    if (exactDurHit) {
      return { match: exactDurHit, matchType: 'titleDuration' };
    }
  }

  if (isGenericLectureTitle(normTitle)) return null;

  // Prefer hits from batches sharing subject/exam domain keywords (e.g., GK, Maths, Computer, English)
  const targetCourseName = String(syncedDb.batches[courseId]?.course?.name || '').toLowerCase();
  const domainKeywords = ['gk', 'maths', 'math', 'reasoning', 'english', 'computer', 'pc', 'blitz', 'mains'];
  const targetDomains = domainKeywords.filter((kw) => targetCourseName.includes(kw));
  if (targetDomains.length > 0) {
    const sameDomainHit = titleHits.find((h) => {
      const hitCourseName = String(syncedDb.batches[h.courseId]?.course?.name || '').toLowerCase();
      return targetDomains.some((kw) => hitCourseName.includes(kw));
    });
    if (sameDomainHit) {
      return { match: sameDomainHit, matchType: 'title' };
    }
  }

  return { match: titleHits[0], matchType: 'title' };
}

// Persistent in-memory + disk-backed datastore for all synced Parmar batches
let syncedDb: SyncedDatabase = loadSyncedDb();

function loadSyncedDb(): SyncedDatabase {
  try {
    if (fs.existsSync(SYNCED_DB_PATH)) {
      const raw = JSON.parse(fs.readFileSync(SYNCED_DB_PATH, 'utf-8'));
      if (raw && typeof raw === 'object' && raw.batches && typeof raw.batches === 'object') {
        for (const [cid, record] of Object.entries<any>(raw.batches)) {
          if (record && Array.isArray(record.tree) && record.videoStreams) {
            record.tree = reconcileTreeWithStoredStreams(record.tree, record.videoStreams, cid);
          }
          if (record?.course) {
            // Heal legacy entries that marked demo-only or partially-loaded trees as synced
            if (isPublicOnlyTree(record.tree || []) || treeHasUnloadedFolders(record.tree || [])) {
              record.course.synced = false;
            }
          }
        }
        return {
          updatedAt: Number(raw.updatedAt) || Date.now(),
          batches: raw.batches
        };
      }
    }
  } catch {
    // fallback to clean store
  }
  return { updatedAt: Date.now(), batches: {} };
}

function saveSyncedDb(): void {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmpPath = `${SYNCED_DB_PATH}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(syncedDb), 'utf-8');
    fs.renameSync(tmpPath, SYNCED_DB_PATH);
  } catch {
    // Keep in-memory syncedDb if filesystem is read-only
  }
}

let cloudHydrationPromise: Promise<void> | null = null;
let cloudHydratedOnce = false;

async function hydrateSyncedDbFromCloud(force = false): Promise<void> {
  if (cloudHydratedOnce && !force) return;
  if (cloudHydrationPromise) return cloudHydrationPromise;

  cloudHydrationPromise = (async () => {
    try {
      const [
        cloudBatches,
        cloudCatalog,
        cloudLive,
        cloudDaily,
        cloudExtraStreams,
        cloudPdfMeta
      ] = await Promise.all([
        loadAllCloudBatches().catch(() => ({} as Record<string, any>)),
        loadCloudCatalog().catch(() => null),
        loadCloudLiveClasses().catch(() => null),
        loadCloudDailyUpdates().catch(() => null),
        loadAllCloudExtraStreams().catch(() => ({} as Record<string, any>)),
        loadCloudPdfMeta().catch(() => [] as Array<{ url: string; version: string; key: string }>)
      ]);
      let changed = false;

      // 1. Hydrate all batches, photos, trees & video stream links (ALWAYS union streams & preserve photos!)
      const batchesToPushBack: Array<[string, StoredBatchRecord]> = [];
      for (const [cid, cloudRecord] of Object.entries(cloudBatches)) {
        const local = syncedDb.batches[cid];
        const reconciledCloudTree = reconcileTreeWithStoredStreams(
          cloudRecord.tree || [],
          cloudRecord.videoStreams || {},
          cid
        );
        const cloudIsFullySynced =
          Boolean(cloudRecord.course?.synced) &&
          !isPublicOnlyTree(reconciledCloudTree) &&
          !treeHasUnloadedFolders(reconciledCloudTree);

        if (!local) {
          syncedDb.batches[cid] = {
            course: { ...cloudRecord.course, synced: cloudIsFullySynced },
            tree: reconciledCloudTree,
            videoStreams: cloudRecord.videoStreams || {},
            syncedAt: cloudRecord.syncedAt || Date.now(),
            ...(Number(cloudRecord.treeSyncedAt) > 0 ? { treeSyncedAt: Number(cloudRecord.treeSyncedAt) } : {})
          };
          changed = true;
        } else {
          const localStreamCount = Object.keys(local.videoStreams || {}).length;
          const cloudStreamCount = Object.keys(cloudRecord.videoStreams || {}).length;
          const mergedStreams = { ...(local.videoStreams || {}), ...(cloudRecord.videoStreams || {}) };
          const mergedStreamCount = Object.keys(mergedStreams).length;
          const localNeedsCloudData =
            mergedStreamCount > localStreamCount ||
            (cloudRecord.syncedAt > (local.syncedAt || 0) &&
              (reconciledCloudTree.length > 0 || cloudStreamCount > 0)) ||
            (reconciledCloudTree.length > local.tree.length && !treeHasUnloadedFolders(reconciledCloudTree)) ||
            (!local.course?.thumbnail && Boolean(cloudRecord.course?.thumbnail)) ||
            (!local.course?.examLogo && Boolean(cloudRecord.course?.examLogo));

          if (localNeedsCloudData) {
            const mergedTree = reconcileTreeWithStoredStreams(
              mergeCourseTrees(reconciledCloudTree, local.tree || []),
              mergedStreams,
              cid
            );
            const mergedCourse = mergeCourseRecords(local.course, cloudRecord.course);
            mergedCourse.synced =
              (Boolean(local.course?.synced) || cloudIsFullySynced) &&
              !isPublicOnlyTree(mergedTree) &&
              !treeHasUnloadedFolders(mergedTree);
            syncedDb.batches[cid] = {
              course: mergedCourse,
              tree: mergedTree,
              videoStreams: mergedStreams,
              syncedAt: Math.max(local.syncedAt || 0, cloudRecord.syncedAt || 0)
            };
            changed = true;
          }

          if (mergedStreamCount > cloudStreamCount) {
            batchesToPushBack.push([cid, syncedDb.batches[cid]]);
          }
        }
      }

      if (changed) {
        syncedDb.updatedAt = Date.now();
        saveSyncedDb();
      }

      // Seed any already-synced local batches missing or newer than Firebase
      for (const [cid, rec] of Object.entries(syncedDb.batches)) {
        if (!cloudBatches[cid] && (rec.tree?.length > 0 || Object.keys(rec.videoStreams || {}).length > 0)) {
          batchesToPushBack.push([cid, rec]);
        }
      }
      for (const [cid, rec] of batchesToPushBack) {
        void saveCloudBatch(cid, rec).catch(() => false);
      }

      // 2. Hydrate public course catalog (all batch photos, exam logos & titles)
      if (cloudCatalog && cloudCatalog.courses.length > 0) {
        const mergedMap = new Map<string, NormalizedCourse>();
        for (const c of [...lastKnownPublicCourses, ...cloudCatalog.courses]) {
          if (!c?.id) continue;
          const prev = mergedMap.get(c.id);
          mergedMap.set(c.id, prev ? mergeCourseRecords(prev, c) : c);
        }
        lastKnownPublicCourses = Array.from(mergedMap.values());
        if (!publicCoursesCache.value?.data?.length) {
          publicCoursesCache.value = {
            data: lastKnownPublicCourses,
            expiresAt: Date.now() + 2 * 60 * 1000
          };
        }
      } else if (lastKnownPublicCourses.length > 0) {
        void saveCloudCatalog(lastKnownPublicCourses).catch(() => false);
      }

      // 3. Hydrate permanently saved live classes
      if (cloudLive && cloudLive.classes.length > 0) {
        persistedLiveClassesFallback.classes = cloudLive.classes;
        persistedLiveClassesFallback.updatedAt = cloudLive.updatedAt;
        if (!liveClassesCache.value?.data?.classes?.length) {
          liveClassesCache.value = {
            data: { status: 'success', total: cloudLive.classes.length, classes: cloudLive.classes },
            expiresAt: Date.now() + 90 * 1000
          };
        }
      }

      // 4. Hydrate permanently saved daily updates (Current Affairs & Magazines with photos + PDF links)
      if (cloudDaily) {
        const dailyPayload = {
          status: 'success',
          currentAffairs: cloudDaily.currentAffairs,
          magazines: cloudDaily.magazines,
          notices: cloudDaily.notices
        };
        persistedDailyUpdatesFallback.data = dailyPayload;
        persistedDailyUpdatesFallback.updatedAt = cloudDaily.updatedAt;
        if (!dailyUpdatesCache.value?.data) {
          dailyUpdatesCache.value = {
            data: dailyPayload,
            expiresAt: Date.now() + 2 * 60 * 1000
          };
        }
      }

      // 5. Hydrate extra resolved video streams (live classes / non-stored batches)
      for (const [assetKey, sEntry] of Object.entries(cloudExtraStreams)) {
        if (!assetKey || !sEntry) continue;
        extraStreamsStore[assetKey] = sEntry as StoredVideoStream;
        if (!videoStreamCache.has(assetKey)) {
          videoStreamCache.set(assetKey, {
            ...(sEntry as StoredVideoStream),
            expiresAt: Date.now() + 30 * 60 * 1000
          });
        }
      }

      // 6. Hydrate server-side-only PDF encryption metadata
      for (const meta of cloudPdfMeta) {
        encryptedPdfMetaMap.set(meta.url, { version: meta.version as '1' | '2', key: meta.key });
        try {
          const u = new URL(meta.url);
          encryptedPdfMetaMap.set(`${u.hostname}${u.pathname}`, { version: meta.version as '1' | '2', key: meta.key });
          encryptedPdfMetaMap.set(u.pathname, { version: meta.version as '1' | '2', key: meta.key });
        } catch {
          // ignore
        }
      }

      // Rebuild in-memory PDF/video opaque refs across every hydrated source
      hydrateRefsFromStoredState();

      cloudHydratedOnce = true;
    } catch {
      // Non-fatal if offline
    } finally {
      cloudHydrationPromise = null;
    }
  })();

  return cloudHydrationPromise;
}

function isValidCourseId(id: string): boolean {
  return /^[a-zA-Z0-9_-]{1,64}$/.test(String(id || '').trim());
}

function isValidFolderId(id: string): boolean {
  return /^[a-zA-Z0-9_.:-]{1,128}$/.test(String(id || '').trim());
}

function sanitizeHttpUrl(rawUrl: unknown): string | undefined {
  if (typeof rawUrl !== 'string') return undefined;
  const trimmed = rawUrl.trim();
  if (!/^https?:\/\//i.test(trimmed)) return undefined;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.href;
    }
  } catch {
    // ignore malformed URL
  }
  return undefined;
}

function isPrivateOrBlockedHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    lower === 'localhost' ||
    lower === '0.0.0.0' ||
    lower === '::1' ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal')
  ) {
    return true;
  }

  const ipType = net.isIP(lower);
  if (ipType === 4) {
    const parts = lower.split('.').map(Number);
    if (parts[0] === 10 || parts[0] === 127 || parts[0] === 0) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
  } else if (ipType === 6) {
    if (lower === '::1' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80')) {
      return true;
    }
  }
  return false;
}

function validateSafeProxyUrl(rawUrl: unknown): URL | null {
  const safeStr = sanitizeHttpUrl(rawUrl);
  if (!safeStr) return null;
  try {
    const parsed = new URL(safeStr);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (isPrivateOrBlockedHost(parsed.hostname)) return null;
    return parsed;
  } catch {
    return null;
  }
}

function extractRequestBearerToken(req: express.Request): string | null {
  const auth = req.headers.authorization;
  if (typeof auth === 'string' && auth.startsWith('Bearer ')) {
    const token = auth.slice(7).trim();
    if (token && token !== 'null' && token !== 'undefined') {
      return token;
    }
  }
  return null;
}

function parseRequestCookies(req: express.Request): Record<string, string> {
  const raw = req.headers.cookie;
  const out: Record<string, string> = {};
  if (!raw || typeof raw !== 'string') return out;
  for (const part of raw.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}

function isHttpsRequest(req: express.Request): boolean {
  if (req.secure) return true;
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  return proto === 'https';
}

function setSessionCookie(req: express.Request, res: express.Response, token: string): void {
  const maxAgeSec = Math.min(Math.floor(SESSION_TTL_MS / 1000), SESSION_COOKIE_MAX_AGE_SEC);
  const https = isHttpsRequest(req);
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    `Max-Age=${maxAgeSec}`,
    'HttpOnly',
    https ? 'SameSite=None' : 'SameSite=Lax'
  ];
  if (https) {
    parts.push('Secure', 'Partitioned');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(req: express.Request, res: express.Response): void {
  const https = isHttpsRequest(req);
  const parts = [
    `${SESSION_COOKIE_NAME}=`,
    'Path=/',
    'Max-Age=0',
    'HttpOnly',
    https ? 'SameSite=None' : 'SameSite=Lax'
  ];
  if (https) {
    parts.push('Secure', 'Partitioned');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function deriveUserIdFromAccount(accountIdentifier: string): string {
  const trimmed = accountIdentifier.trim();
  if (/^\d{3,12}$/.test(trimmed)) {
    return trimmed;
  }
  const digits = trimmed.replace(/\D/g, '');
  if (digits.length === 10) {
    return digits;
  }
  const digest = crypto.createHash('sha256').update(trimmed.toLowerCase()).digest('hex');
  return `usr_${digest.slice(0, 12)}`;
}

function signSessionToken(sessionId: string, userId: string, expiresAt: number): string {
  const payload = Buffer.from(
    JSON.stringify({ sid: sessionId, uid: userId, iat: Date.now(), exp: expiresAt }),
    'utf8'
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return `l2r.${payload}.${sig}`;
}

function verifyServerSessionToken(token: string | null | undefined): ServerAuthSession | null {
  if (!token || typeof token !== 'string' || !token.startsWith('l2r.')) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [, payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) return null;

  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(payloadB64).digest('base64url');
  const sigBuf = Buffer.from(sigB64);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    if (!parsed?.sid || typeof parsed.exp !== 'number' || Date.now() >= parsed.exp) {
      if (parsed?.sid) sessionStore.delete(String(parsed.sid));
      return null;
    }
    const stored = sessionStore.get(String(parsed.sid));
    if (!stored || stored.expiresAt <= Date.now()) {
      if (stored) sessionStore.delete(stored.sessionId);
      return null;
    }
    return stored;
  } catch {
    return null;
  }
}

function pruneExpiredSessions(): void {
  if (sessionStore.size < 200) return;
  const now = Date.now();
  for (const [sid, sess] of sessionStore.entries()) {
    if (sess.expiresAt <= now) {
      sessionStore.delete(sid);
    }
  }
}

function issueServerSession(params: {
  userId: string;
  user: SessionUserProfile;
  upstreamToken?: string | null;
  refreshToken?: string | null;
  tokenExpiresAt?: number;
  deviceId?: string | null;
  username?: string | null;
  upstreamUserId?: string | null;
}): ServerAuthSession {
  pruneExpiredSessions();
  const sessionId = crypto.randomBytes(24).toString('hex');
  const expiresAt = Date.now() + SESSION_TTL_MS;
  const sessionToken = signSessionToken(sessionId, params.userId, expiresAt);
  const session: ServerAuthSession = {
    sessionId,
    sessionToken,
    userId: params.userId,
    ...(params.upstreamToken ? { upstreamToken: params.upstreamToken } : {}),
    ...(params.refreshToken ? { refreshToken: params.refreshToken } : {}),
    ...(params.tokenExpiresAt ? { tokenExpiresAt: params.tokenExpiresAt } : {}),
    ...(params.deviceId ? { deviceId: params.deviceId } : {}),
    ...(params.username ? { username: params.username } : {}),
    ...(params.upstreamUserId ? { upstreamUserId: params.upstreamUserId } : {}),
    user: {
      ...params.user,
      ...(params.username ? { username: params.username } : {})
    },
    createdAt: Date.now(),
    expiresAt
  };
  sessionStore.set(sessionId, session);
  return session;
}

async function persistSessionToCloud(session: ServerAuthSession): Promise<void> {
  await saveCloudSession({
    sessionId: session.sessionId,
    sessionTokenHash: hashSessionToken(session.sessionToken),
    userId: session.userId,
    ...(session.upstreamUserId ? { upstreamUserId: session.upstreamUserId } : {}),
    ...(session.upstreamToken ? { upstreamToken: session.upstreamToken } : {}),
    ...(session.refreshToken ? { refreshToken: session.refreshToken } : {}),
    ...(session.tokenExpiresAt ? { tokenExpiresAt: session.tokenExpiresAt } : {}),
    ...(session.deviceId ? { deviceId: session.deviceId } : {}),
    ...(session.username ? { username: session.username } : {}),
    user: session.user,
    createdAt: session.createdAt,
    expiresAt: session.expiresAt,
    updatedAt: Date.now()
  }).catch(() => false);
}

interface DeviceStudyUnlockRecord {
  expiresAt: number;
  passId: string;
  verifiedAt: number;
}

const STUDY_KEYS_STATE_PATH = path.resolve(DATA_DIR, 'study_keys_state.json');
// deviceId -> active 24h device unlock pass record
const deviceUnlocks = new Map<string, DeviceStudyUnlockRecord>();
const cloudDeviceKeyHydratedAt = new Map<string, number>();

function normalizeStudyKeySubjectId(raw: unknown): string {
  const s = String(raw || '').trim();
  if (!s || !/^[a-zA-Z0-9_.:@-]{2,128}$/.test(s)) return '';
  return s;
}

function loadDeviceStudyKeyStateFromDisk(): void {
  try {
    if (!fs.existsSync(STUDY_KEYS_STATE_PATH)) return;
    const parsed = JSON.parse(fs.readFileSync(STUDY_KEYS_STATE_PATH, 'utf-8'));
    const now = Date.now();
    if (parsed && typeof parsed === 'object' && parsed.version === 3 && parsed.devices && typeof parsed.devices === 'object') {
      for (const [rawDevId, rec] of Object.entries(parsed.devices as Record<string, any>)) {
        const cleanDev = normalizeStudyKeySubjectId(rawDevId);
        const passId = typeof rec?.passId === 'string' ? rec.passId.trim() : '';
        const exp = Number(rec?.expiresAt);
        const verifiedAt = Number(rec?.verifiedAt) || now;
        if (cleanDev && passId && Number.isFinite(exp) && exp > now) {
          deviceUnlocks.set(cleanDev, { expiresAt: exp, passId, verifiedAt });
        }
      }
    }
  } catch {
    // Ignore corrupt or legacy state file
  }
}

loadDeviceStudyKeyStateFromDisk();

function saveStudyKeyStateToDisk(): void {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const now = Date.now();
    const devicesOut: Record<string, DeviceStudyUnlockRecord> = {};
    for (const [devId, rec] of deviceUnlocks.entries()) {
      if (rec && rec.passId && rec.expiresAt > now) {
        devicesOut[devId] = rec;
      } else {
        deviceUnlocks.delete(devId);
      }
    }
    const tmpPath = `${STUDY_KEYS_STATE_PATH}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify({ version: 3, devices: devicesOut }), 'utf-8');
    fs.renameSync(tmpPath, STUDY_KEYS_STATE_PATH);
  } catch {
    // Keep in-memory map if filesystem is read-only
  }
}

function signDeviceStudyPassToken(deviceId: string, expiresAt: number, passId: string): string {
  const payloadB64 = Buffer.from(
    JSON.stringify({ dev: deviceId, exp: expiresAt, jti: passId }),
    'utf8'
  ).toString('base64url');
  const sigB64 = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(`skd:${payloadB64}`)
    .digest('base64url');
  return `skd.${payloadB64}.${sigB64}`;
}

function parseAndVerifyDeviceStudyPassToken(
  token: string | null | undefined
): { deviceId: string; expiresAt: number; passId: string } | null {
  if (!token || typeof token !== 'string' || !token.startsWith('skd.')) return null;
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[1] || !parts[2]) return null;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(`skd:${parts[1]}`)
    .digest('base64url');
  const sigBuf = Buffer.from(parts[2]);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;

  try {
    const parsed = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    const deviceId = normalizeStudyKeySubjectId(parsed?.dev);
    const passId = typeof parsed?.jti === 'string' ? parsed.jti.trim() : '';
    const expiresAt = Number(parsed?.exp);
    if (!deviceId || !passId || !Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
      return null;
    }
    return { deviceId, expiresAt, passId };
  } catch {
    return null;
  }
}

function setStudyKeyPassCookie(
  req: express.Request,
  res: express.Response,
  token: string,
  expiresAt: number
): void {
  const maxAgeSec = Math.max(60, Math.floor((expiresAt - Date.now()) / 1000));
  const https = isHttpsRequest(req);
  const parts = [
    `${STUDY_KEY_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    `Max-Age=${maxAgeSec}`,
    'HttpOnly',
    https ? 'SameSite=None' : 'SameSite=Lax'
  ];
  if (https) {
    parts.push('Secure', 'Partitioned');
  }
  res.append('Set-Cookie', parts.join('; '));
}

function clearStudyKeyPassCookie(req: express.Request, res: express.Response): void {
  const https = isHttpsRequest(req);
  const parts = [
    `${STUDY_KEY_COOKIE_NAME}=`,
    'Path=/',
    'Max-Age=0',
    'HttpOnly',
    https ? 'SameSite=None' : 'SameSite=Lax'
  ];
  if (https) {
    parts.push('Secure', 'Partitioned');
  }
  res.append('Set-Cookie', parts.join('; '));
}

async function issueDeviceStudyPass(
  deviceId: string
): Promise<{ deviceId: string; expiresAt: number; passId: string; passToken: string }> {
  const cleanDevice = normalizeStudyKeySubjectId(deviceId) || `web_dev_${crypto.randomBytes(8).toString('hex')}`;
  const now = Date.now();
  const expiresAt = now + STUDY_KEY_DURATION_MS;
  const passId = crypto.randomBytes(16).toString('hex');
  const rec: DeviceStudyUnlockRecord = {
    expiresAt,
    passId,
    verifiedAt: now
  };
  deviceUnlocks.set(cleanDevice, rec);
  cloudDeviceKeyHydratedAt.set(cleanDevice, now);
  saveStudyKeyStateToDisk();
  await saveCloudDeviceStudyKey(cleanDevice, rec).catch(() => false);
  const passToken = signDeviceStudyPassToken(cleanDevice, expiresAt, passId);
  return { deviceId: cleanDevice, expiresAt, passId, passToken };
}

async function hydrateCloudDeviceStudyKey(deviceId: string): Promise<void> {
  const now = Date.now();
  const lastCheck = cloudDeviceKeyHydratedAt.get(deviceId) || 0;
  if (now - lastCheck < 60 * 1000) return;
  cloudDeviceKeyHydratedAt.set(deviceId, now);
  const cloudRec = await getCloudDeviceStudyKey(deviceId).catch(() => null);
  if (cloudRec && cloudRec.passId && cloudRec.expiresAt > now) {
    const existing = deviceUnlocks.get(deviceId);
    if (!existing || cloudRec.verifiedAt >= existing.verifiedAt || existing.expiresAt <= now) {
      deviceUnlocks.set(deviceId, {
        expiresAt: cloudRec.expiresAt,
        passId: cloudRec.passId,
        verifiedAt: cloudRec.verifiedAt
      });
      saveStudyKeyStateToDisk();
    }
  }
}

async function resolveDeviceUnlockPass(
  req: express.Request
): Promise<{ unlocked: boolean; expiresAt: number; deviceId: string; passToken: string }> {
  const now = Date.now();
  const headerPass =
    typeof req.headers['x-study-pass'] === 'string' ? req.headers['x-study-pass'].trim() : '';
  const cookiePass = String(parseRequestCookies(req)[STUDY_KEY_COOKIE_NAME] || '').trim();
  const headerDeviceRaw = req.headers['x-device-id'];
  const headerDevice = headerDeviceRaw ? normalizeStudyKeySubjectId(headerDeviceRaw) : '';

  const candidates = [headerPass, cookiePass].filter(Boolean);
  for (const rawToken of candidates) {
    const parsed = parseAndVerifyDeviceStudyPassToken(rawToken);
    if (!parsed) continue;
    if (headerDevice && headerDevice !== parsed.deviceId) {
      continue;
    }

    let serverRec = deviceUnlocks.get(parsed.deviceId);
    if (!serverRec || serverRec.expiresAt <= now) {
      await hydrateCloudDeviceStudyKey(parsed.deviceId);
      serverRec = deviceUnlocks.get(parsed.deviceId);
    }

    if (!serverRec || serverRec.expiresAt <= now) {
      if (serverRec && serverRec.expiresAt <= now) {
        deviceUnlocks.delete(parsed.deviceId);
        saveStudyKeyStateToDisk();
      }
      continue;
    }

    if (serverRec.passId !== parsed.passId) {
      continue;
    }

    const effectiveExp = Math.min(parsed.expiresAt, serverRec.expiresAt);
    if (effectiveExp > now) {
      return {
        unlocked: true,
        expiresAt: effectiveExp,
        deviceId: parsed.deviceId,
        passToken: rawToken
      };
    }
  }

  return { unlocked: false, expiresAt: 0, deviceId: headerDevice, passToken: '' };
}

async function resolveDeviceUnlockExpiry(req: express.Request): Promise<number> {
  const info = await resolveDeviceUnlockPass(req);
  return info.unlocked ? info.expiresAt : 0;
}

function verifyMutationOrigin(req: express.Request): boolean {
  // Requests authenticated via explicit Bearer header or custom X-Requested-With header are protected from cross-site form CSRF
  if (extractRequestBearerToken(req) || req.headers['x-requested-with']) {
    return true;
  }
  const origin = typeof req.headers.origin === 'string' ? req.headers.origin : '';
  const referer = typeof req.headers.referer === 'string' ? req.headers.referer : '';
  const rawHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  if (!rawHost) return false;
  const checkUrl = origin || referer;
  if (!checkUrl) return false;
  try {
    return new URL(checkUrl).host === rawHost;
  } catch {
    return false;
  }
}

function decodeJwtPayload(token: string): Record<string, any> | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), '=');
    return JSON.parse(Buffer.from(padded, 'base64').toString('utf-8'));
  } catch {
    return null;
  }
}

function extractJwtExpiryMs(token: string | null | undefined): number | undefined {
  if (!token || typeof token !== 'string') return undefined;
  const payload = decodeJwtPayload(token);
  if (typeof payload?.exp === 'number' && Number.isFinite(payload.exp)) {
    return payload.exp * 1000;
  }
  return undefined;
}

function isJwtExpired(token: string): boolean {
  const payload = decodeJwtPayload(token);
  if (typeof payload?.exp === 'number' && Number.isFinite(payload.exp)) {
    return Date.now() >= payload.exp * 1000 - 10_000;
  }
  return false;
}

function extractUserIdFromJwt(token: string | null): string | null {
  if (!token) return null;
  const payload = decodeJwtPayload(token);
  if (!payload || typeof payload !== 'object') return null;
  const candidate = payload.userid ?? payload.user_id ?? payload.userId ?? payload.id ?? payload.sub;
  if (candidate !== undefined && candidate !== null && String(candidate).trim()) {
    return String(candidate).trim();
  }
  return null;
}

function extractUpstreamTokensFromPayload(json: any): {
  upstreamToken: string;
  refreshToken: string;
  tokenExpiresAt: number;
} {
  const data = Array.isArray(json?.data) ? json.data[0] || {} : json?.data || {};
  const upstreamToken = String(
    data?.token || data?.jwt || data?.access_token || data?.accessToken || json?.token || json?.access_token || ''
  ).trim();
  const refreshToken = String(
    data?.refresh_token ||
      data?.refreshToken ||
      data?.jwt_refresh_token ||
      json?.refresh_token ||
      json?.refreshToken ||
      ''
  ).trim();
  const tokenExpiresAt =
    extractJwtExpiryMs(upstreamToken) ?? Date.now() + 90 * 24 * 60 * 60 * 1000;
  return { upstreamToken, refreshToken, tokenExpiresAt };
}

const TOKEN_REFRESH_LEAD_MS = 7 * 24 * 60 * 60 * 1000;
const lastUpstreamRefreshAttempt = new Map<string, number>();

async function ensureFreshUpstreamToken(
  session: ServerAuthSession,
  forceAttempt = false
): Promise<boolean> {
  if (!session.upstreamToken || !session.upstreamUserId) return false;
  const expMs = extractJwtExpiryMs(session.upstreamToken) ?? session.tokenExpiresAt;
  const nearingExpiry = typeof expMs === 'number' && Date.now() >= expMs - TOKEN_REFRESH_LEAD_MS;
  if (!forceAttempt && !nearingExpiry) return false;

  const userKey = session.upstreamUserId;
  const lastTry = lastUpstreamRefreshAttempt.get(userKey) || 0;
  if (!forceAttempt && Date.now() - lastTry < 60 * 1000) {
    return false;
  }
  lastUpstreamRefreshAttempt.set(userKey, Date.now());

  // 1. Check Firebase in case another session/domain already stored a fresher upstream token
  const cloudAcc = await getCloudAccountByUserId(userKey).catch(() => null);
  if (cloudAcc?.upstreamToken && cloudAcc.upstreamToken !== session.upstreamToken) {
    const cloudExp = extractJwtExpiryMs(cloudAcc.upstreamToken) ?? cloudAcc.tokenExpiresAt ?? 0;
    const currentExp = expMs ?? 0;
    if (cloudExp > Math.max(currentExp, Date.now() + 10_000)) {
      session.upstreamToken = cloudAcc.upstreamToken;
      session.refreshToken = cloudAcc.refreshToken || session.refreshToken;
      session.tokenExpiresAt = cloudExp;
      sessionStore.set(session.sessionId, session);
      await persistSessionToCloud(session);
      return true;
    }
  }

  const candidateRefreshToken = session.refreshToken || cloudAcc?.refreshToken || '';
  if (candidateRefreshToken) {
    const authHeaders = buildAppxAuthHeaders(session.upstreamToken, session.upstreamUserId);
    const endpoints = [
      { url: `${PARMAR_API_BASE}/post/refreshToken`, method: 'POST' },
      { url: `${PARMAR_API_BASE}/post/refresh_token`, method: 'POST' },
      { url: `${PARMAR_API_BASE}/post/renewToken`, method: 'POST' },
      {
        url: `${PARMAR_API_BASE}/get/refreshToken?refresh_token=${encodeURIComponent(candidateRefreshToken)}&userid=${encodeURIComponent(session.upstreamUserId)}`,
        method: 'GET'
      }
    ];

    for (const ep of endpoints) {
      try {
        const res = await fetch(ep.url, {
          method: ep.method,
          headers:
            ep.method === 'POST'
              ? { ...authHeaders, 'Content-Type': 'application/x-www-form-urlencoded' }
              : authHeaders,
          ...(ep.method === 'POST'
            ? {
                body: new URLSearchParams({
                  refresh_token: candidateRefreshToken,
                  userid: session.upstreamUserId,
                  device_id: session.deviceId || getStableDeviceId(session.upstreamUserId)
                }).toString()
              }
            : {}),
          signal: AbortSignal.timeout(6000)
        });
        if (!res.ok) continue;
        const json: any = await res.json().catch(() => null);
        const { upstreamToken: newToken, refreshToken: newRefresh, tokenExpiresAt } =
          extractUpstreamTokensFromPayload(json);
        if (newToken && newToken !== session.upstreamToken) {
          session.upstreamToken = newToken;
          session.refreshToken = newRefresh || candidateRefreshToken;
          session.tokenExpiresAt = tokenExpiresAt;
          sessionStore.set(session.sessionId, session);
          await Promise.all([
            persistSessionToCloud(session),
            saveCloudAccountTokens({
              upstreamUserId: session.upstreamUserId,
              upstreamToken: newToken,
              refreshToken: session.refreshToken,
              tokenExpiresAt,
              deviceId: session.deviceId,
              username: session.username,
              user: session.user,
              updatedAt: Date.now()
            })
          ]).catch(() => {});
          invalidateCloudAccountsCache();
          return true;
        }
      } catch {
        // Try next refresh endpoint
      }
    }
  }

  // Fallback: silently re-authenticate via AES-256-GCM sealed credentials stored in Firebase
  if (cloudAcc?.encryptedCredential) {
    const creds = unsealLoginCredential(cloudAcc.encryptedCredential);
    if (creds) {
      const relogin = await performParmarPasswordLogin(
        creds.identifier,
        creds.password,
        session.deviceId || cloudAcc.deviceId
      ).catch(() => null);
      if (relogin && relogin.ok && relogin.upstreamToken) {
        session.upstreamToken = relogin.upstreamToken;
        session.refreshToken = relogin.refreshToken || session.refreshToken;
        session.tokenExpiresAt = relogin.tokenExpiresAt;
        sessionStore.set(session.sessionId, session);
        await Promise.all([
          persistSessionToCloud(session),
          saveCloudAccountTokens({
            ...cloudAcc,
            upstreamUserId: session.upstreamUserId,
            upstreamToken: relogin.upstreamToken,
            refreshToken: relogin.refreshToken || cloudAcc.refreshToken || '',
            tokenExpiresAt: relogin.tokenExpiresAt,
            deviceId: relogin.deviceId,
            identifier: creds.identifier,
            user: relogin.userProfile || session.user,
            updatedAt: Date.now()
          })
        ]).catch(() => {});
        invalidateCloudAccountsCache();
        return true;
      }
    }
  }

  return false;
}

async function resolveServerSessionToken(
  token: string | null | undefined
): Promise<ServerAuthSession | null> {
  const mem = verifyServerSessionToken(token);
  if (mem) return mem;

  if (!token || typeof token !== 'string' || !token.startsWith('l2r.')) return null;
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[1]) return null;

  try {
    const parsed = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    const sid = typeof parsed?.sid === 'string' ? parsed.sid.trim() : '';
    if (!/^[a-f0-9]{16,96}$/.test(sid)) return null;

    const cloud = await getCloudSession(sid);
    if (!cloud) {
      return null;
    }
    const candidateHash = hashSessionToken(token);
    if (!verifyPinConstantTime(cloud.sessionTokenHash, candidateHash)) {
      return null;
    }

    // Keep restored permanent session synced with the freshest saved upstream token in Firebase
    let latestUpstreamToken = cloud.upstreamToken;
    let latestRefreshToken = cloud.refreshToken;
    let latestTokenExpiresAt = cloud.tokenExpiresAt;
    let latestDeviceId = cloud.deviceId;
    if (cloud.upstreamUserId) {
      const latestAcc = await getCloudAccountByUserId(cloud.upstreamUserId).catch(() => null);
      if (latestAcc?.upstreamToken && latestAcc.upstreamToken !== latestUpstreamToken) {
        latestUpstreamToken = latestAcc.upstreamToken;
        latestRefreshToken = latestAcc.refreshToken || latestRefreshToken;
        latestTokenExpiresAt = latestAcc.tokenExpiresAt || latestTokenExpiresAt;
        latestDeviceId = latestAcc.deviceId || latestDeviceId;
      }
    }

    const permanentExpiresAt = Math.max(Number(cloud.expiresAt) || 0, Date.now() + SESSION_TTL_MS);
    const restored: ServerAuthSession = {
      sessionId: cloud.sessionId,
      sessionToken: token,
      userId: cloud.userId,
      ...(cloud.upstreamUserId ? { upstreamUserId: cloud.upstreamUserId } : {}),
      ...(latestUpstreamToken ? { upstreamToken: latestUpstreamToken } : {}),
      ...(latestRefreshToken ? { refreshToken: latestRefreshToken } : {}),
      ...(latestTokenExpiresAt ? { tokenExpiresAt: latestTokenExpiresAt } : {}),
      ...(latestDeviceId ? { deviceId: latestDeviceId } : {}),
      ...(cloud.username ? { username: cloud.username } : {}),
      user: {
        ...cloud.user,
        ...(cloud.username ? { username: cloud.username } : {})
      },
      createdAt: cloud.createdAt,
      expiresAt: permanentExpiresAt
    };
    sessionStore.set(sid, restored);
    return restored;
  } catch {
    return null;
  }
}

interface EnvParmarAuthCache {
  identifier: string;
  token: string;
  refreshToken: string;
  tokenExpiresAt: number;
  userId: string;
  deviceId: string;
  userProfile: SessionUserProfile;
  loggedInAt: number;
}

let envParmarAuthCache: EnvParmarAuthCache | null = null;
let envParmarLoginPromise: Promise<EnvParmarAuthCache | null> | null = null;
let envParmarSyncStartedForId: string | null = null;

function getEnvParmarCredentials(): {
  identifier: string;
  password: string;
  legacyToken: string | null;
  legacyUserId: string | null;
} {
  const identifier = (
    process.env.PARMAR_ID ||
    process.env.PARMAR_EMAIL ||
    process.env.PARMAR_PHONE ||
    process.env.PARMAR_USERNAME ||
    ''
  ).trim();
  const password = (process.env.PARMAR_PASSWORD || '').trim();
  const legacyToken = process.env.PARMAR_TOKEN?.trim() || null;
  const legacyUserId = process.env.PARMAR_USER_ID?.trim() || null;
  return { identifier, password, legacyToken, legacyUserId };
}

async function performParmarPasswordLogin(
  identifier: string,
  password: string,
  clientDeviceId?: unknown
): Promise<
  | {
      ok: true;
      upstreamToken: string;
      refreshToken: string;
      tokenExpiresAt: number;
      resolvedUserId: string;
      deviceId: string;
      userProfile: SessionUserProfile;
      linkedUsername?: string;
    }
  | {
      ok: false;
      status: number;
      error: string;
      invalidCreds?: boolean;
      deviceBlocked?: boolean;
    }
> {
  const cleanIdentifier = identifier.trim();
  const cleanPassword = password.trim();
  if (!cleanIdentifier || !cleanPassword) {
    return {
      ok: false,
      status: 400,
      error: 'Please enter your Parmar Academy ID (phone/email) and password.'
    };
  }

  const deviceId = getStableDeviceId(cleanIdentifier, clientDeviceId);

  try {
    const body = new URLSearchParams({
      email: cleanIdentifier,
      password: cleanPassword,
      device_id: deviceId,
      extra_details: '1'
    }).toString();

    const upstream = await fetch(`${PARMAR_API_BASE}/post/userLogin`, {
      method: 'POST',
      headers: {
        ...APPX_BASE_HEADERS,
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body,
      signal: AbortSignal.timeout(12000)
    });

    const json: any = await upstream.json().catch(() => ({}));
    const data = Array.isArray(json?.data) ? json.data[0] || {} : json?.data || {};
    const { upstreamToken, refreshToken, tokenExpiresAt } = extractUpstreamTokensFromPayload(json);
    const rawUserIdCandidate = [
      data?.userid,
      data?.user_id,
      data?.userId,
      data?.id,
      extractUserIdFromJwt(upstreamToken),
      deriveUserIdFromAccount(cleanIdentifier)
    ].find((v) => v !== undefined && v !== null && String(v).trim() !== '');
    const resolvedUserId = String(rawUserIdCandidate || deriveUserIdFromAccount(cleanIdentifier)).trim();

    if (upstream.ok && (Number(json?.status) === 200 || json?.success === true) && upstreamToken) {
      const existingCloudAcc = await getCloudAccountByUserId(resolvedUserId).catch(() => null);
      const linkedUsername = existingCloudAcc?.username;

      const phone = String(data?.phone || (/^\d{10}$/.test(cleanIdentifier) ? cleanIdentifier : '')).trim();
      const userProfile: SessionUserProfile = {
        userid: resolvedUserId,
        phone: phone || (/^\d{10}$/.test(cleanIdentifier) ? cleanIdentifier : ''),
        email: String(data?.email || (cleanIdentifier.includes('@') ? cleanIdentifier : '')),
        name: String(data?.name || data?.username || cleanIdentifier),
        accountType: 'parmar',
        ...(linkedUsername ? { username: linkedUsername } : {})
      };

      return {
        ok: true,
        upstreamToken,
        refreshToken,
        tokenExpiresAt,
        resolvedUserId,
        deviceId,
        userProfile,
        ...(linkedUsername ? { linkedUsername } : {})
      };
    }

    const errMsg = String(json?.message || json?.msg || 'Invalid Parmar Academy login credentials.');
    const deviceBlocked = /too many devices|blocked for 24|account has been blocked/i.test(errMsg);
    const invalidCreds = /invalid login|invalid credential|wrong password|incorrect password/i.test(errMsg);
    return {
      ok: false,
      status: deviceBlocked ? 429 : 401,
      error: errMsg,
      invalidCreds,
      deviceBlocked
    };
  } catch (err: any) {
    return {
      ok: false,
      status: 502,
      error: err?.message || 'Failed to sign in with Parmar Academy.'
    };
  }
}

let envParmarLoginBlockedUntil = 0;

function getEnvParmarDiskCachePath(): string {
  return path.resolve(__dirname, 'data', 'env_parmar_auth.json');
}

function readEnvParmarDiskState(identifier: string): {
  cache: EnvParmarAuthCache | null;
  blockedUntil: number;
} {
  try {
    const filePath = getEnvParmarDiskCachePath();
    if (!fs.existsSync(filePath)) return { cache: null, blockedUntil: 0 };
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    if (!raw || typeof raw !== 'object') return { cache: null, blockedUntil: 0 };
    const cleanId = identifier.trim().toLowerCase();
    const rawId = String(raw.identifier || '').trim().toLowerCase();
    if (rawId && rawId !== cleanId) return { cache: null, blockedUntil: 0 };
    const blockedUntil = Number(raw.blockedUntil || 0);
    const cache =
      raw.cache &&
      typeof raw.cache.token === 'string' &&
      raw.cache.token &&
      !isJwtExpired(raw.cache.token)
        ? (raw.cache as EnvParmarAuthCache)
        : null;
    return {
      cache,
      blockedUntil: Number.isFinite(blockedUntil) && blockedUntil > Date.now() ? blockedUntil : 0
    };
  } catch {
    return { cache: null, blockedUntil: 0 };
  }
}

function writeEnvParmarDiskState(
  identifier: string,
  cache: EnvParmarAuthCache | null,
  blockedUntil = 0
): void {
  try {
    const filePath = getEnvParmarDiskCachePath();
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(
      filePath,
      JSON.stringify({ identifier, cache, blockedUntil, updatedAt: Date.now() }),
      'utf8'
    );
  } catch {
    // ignore disk write errors
  }
}

async function ensureEnvParmarAuth(forceRelogin = false): Promise<EnvParmarAuthCache | null> {
  const { identifier, password, legacyToken, legacyUserId } = getEnvParmarCredentials();

  if (identifier && password) {
    if (
      !forceRelogin &&
      envParmarAuthCache &&
      envParmarAuthCache.identifier === identifier &&
      envParmarAuthCache.token &&
      !isJwtExpired(envParmarAuthCache.token)
    ) {
      const exp = extractJwtExpiryMs(envParmarAuthCache.token) ?? envParmarAuthCache.tokenExpiresAt;
      if (Date.now() < exp - TOKEN_REFRESH_LEAD_MS) {
        return envParmarAuthCache;
      }
    }

    if (envParmarLoginPromise) {
      return envParmarLoginPromise;
    }

    envParmarLoginPromise = (async () => {
      try {
        const diskState = readEnvParmarDiskState(identifier);
        if (diskState.blockedUntil > envParmarLoginBlockedUntil) {
          envParmarLoginBlockedUntil = diskState.blockedUntil;
        }

        // 1. Reuse persisted local disk token across server restarts without calling /post/userLogin
        if (!forceRelogin && diskState.cache) {
          envParmarAuthCache = diskState.cache;
          if (envParmarSyncStartedForId !== diskState.cache.userId) {
            envParmarSyncStartedForId = diskState.cache.userId;
            const hasIncomplete = Object.values(syncedDb.batches).some(
              (b) => b?.course?.enrolled && (!b.course.synced || isPublicOnlyTree(b.tree || []) || treeHasUnloadedFolders(b.tree || []))
            );
            if (hasIncomplete) {
              setTimeout(() => {
                syncUserBatchesToStore(diskState.cache!.token, diskState.cache!.userId).catch(() => {});
              }, 4000);
            }
          }
          return diskState.cache;
        }

        // 2. Reuse persisted Firebase cloud token across cold boots without triggering Parmar device limit
        if (!forceRelogin) {
          const cloudAcc = await getCloudAccountByIdentifier(identifier).catch(() => null);
          if (cloudAcc?.upstreamToken && !isJwtExpired(cloudAcc.upstreamToken)) {
            const restoredCache: EnvParmarAuthCache = {
              identifier,
              token: cloudAcc.upstreamToken,
              refreshToken: cloudAcc.refreshToken || '',
              tokenExpiresAt:
                cloudAcc.tokenExpiresAt ||
                extractJwtExpiryMs(cloudAcc.upstreamToken) ||
                Date.now() + 90 * 24 * 60 * 60 * 1000,
              userId: cloudAcc.upstreamUserId,
              deviceId: cloudAcc.deviceId || getStableDeviceId(identifier),
              userProfile: cloudAcc.user || {
                userid: cloudAcc.upstreamUserId,
                phone: '',
                email: identifier.includes('@') ? identifier : '',
                name: identifier,
                accountType: 'parmar'
              },
              loggedInAt: cloudAcc.updatedAt || Date.now()
            };
            envParmarAuthCache = restoredCache;
            writeEnvParmarDiskState(identifier, restoredCache, 0);
            if (envParmarSyncStartedForId !== restoredCache.userId) {
              envParmarSyncStartedForId = restoredCache.userId;
              const hasIncomplete = Object.values(syncedDb.batches).some(
                (b) => b?.course?.enrolled && (!b.course.synced || isPublicOnlyTree(b.tree || []) || treeHasUnloadedFolders(b.tree || []))
              );
              if (hasIncomplete) {
                setTimeout(() => {
                  syncUserBatchesToStore(restoredCache.token, restoredCache.userId).catch(() => {});
                }, 4000);
              }
            }
            console.log(
              `[Auth] Restored persisted Parmar session for ${identifier} -> UserID ${restoredCache.userId}`
            );
            return restoredCache;
          }
        }

        // 3. Respect cooldown if Parmar upstream blocked logins (prevents hammering /post/userLogin)
        if (envParmarLoginBlockedUntil > Date.now()) {
          if (envParmarAuthCache && envParmarAuthCache.token && !isJwtExpired(envParmarAuthCache.token)) {
            return envParmarAuthCache;
          }
          return null;
        }

        const loginRes = await performParmarPasswordLogin(identifier, password);
        if (!loginRes.ok) {
          const isDeviceBlocked = /too many devices|blocked|limit/i.test(loginRes.error || '');
          const cooldownMs = isDeviceBlocked ? 60 * 60 * 1000 : 2 * 60 * 1000;
          envParmarLoginBlockedUntil = Date.now() + cooldownMs;
          const preservedCache =
            envParmarAuthCache && envParmarAuthCache.token && !isJwtExpired(envParmarAuthCache.token)
              ? envParmarAuthCache
              : diskState.cache;
          writeEnvParmarDiskState(identifier, preservedCache, envParmarLoginBlockedUntil);
          console.log(`[Auth] Parmar auto-login paused (${loginRes.error}); using cached batches.`);
          return preservedCache || null;
        }

        envParmarLoginBlockedUntil = 0;
        await hydrateSyncedDbFromCloud().catch(() => {});

        const { enrolledIds } = await fetchAndRegisterEnrolledCourses(
          loginRes.upstreamToken,
          loginRes.resolvedUserId
        ).catch(() => ({
          enrolledCourses: [] as NormalizedCourse[],
          enrolledIds: [] as string[]
        }));

        await saveCloudAccountTokens({
          upstreamUserId: loginRes.resolvedUserId,
          upstreamToken: loginRes.upstreamToken,
          refreshToken: loginRes.refreshToken,
          tokenExpiresAt: loginRes.tokenExpiresAt,
          deviceId: loginRes.deviceId,
          identifier,
          ...(loginRes.linkedUsername
            ? { username: loginRes.linkedUsername, usernameKey: loginRes.linkedUsername.toLowerCase() }
            : {}),
          enrolledBatchIds: enrolledIds,
          user: loginRes.userProfile,
          updatedAt: Date.now()
        }).catch(() => false);

        const nextCache: EnvParmarAuthCache = {
          identifier,
          token: loginRes.upstreamToken,
          refreshToken: loginRes.refreshToken,
          tokenExpiresAt: loginRes.tokenExpiresAt,
          userId: loginRes.resolvedUserId,
          deviceId: loginRes.deviceId,
          userProfile: loginRes.userProfile,
          loggedInAt: Date.now()
        };
        envParmarAuthCache = nextCache;
        writeEnvParmarDiskState(identifier, nextCache, 0);

        if (envParmarSyncStartedForId !== loginRes.resolvedUserId || forceRelogin) {
          envParmarSyncStartedForId = loginRes.resolvedUserId;
          syncUserBatchesToStore(loginRes.upstreamToken, loginRes.resolvedUserId).catch(() => {});
        }

        console.log(
          `[Auth] Auto-logged in PARMAR_ID (${identifier}) -> UserID ${loginRes.resolvedUserId} (${enrolledIds.length} enrolled batch(es))`
        );
        return nextCache;
      } finally {
        envParmarLoginPromise = null;
      }
    })();

    return envParmarLoginPromise;
  }

  if (legacyToken) {
    const resolvedLegacyUserId = legacyUserId || extractUserIdFromJwt(legacyToken) || '';
    if (resolvedLegacyUserId) {
      return {
        identifier: resolvedLegacyUserId,
        token: legacyToken,
        refreshToken: '',
        tokenExpiresAt: extractJwtExpiryMs(legacyToken) ?? Date.now() + 90 * 24 * 60 * 60 * 1000,
        userId: resolvedLegacyUserId,
        deviceId: getStableDeviceId(resolvedLegacyUserId),
        userProfile: {
          userid: resolvedLegacyUserId,
          phone: '',
          email: '',
          name: `Student (${resolvedLegacyUserId})`,
          accountType: 'parmar'
        },
        loggedInAt: Date.now()
      };
    }
  }

  return null;
}

const userEnrolledCourseIdsCache = new Map<string, Set<string>>();
const lastContributorReauthAttempt = new Map<string, number>();

function isUserLikelyCourseOwner(userId: string | null | undefined, courseId: string): boolean {
  const cleanUserId = String(userId || '').trim();
  if (!cleanUserId) return false;
  const cachedIds = userEnrolledCourseIdsCache.get(cleanUserId);
  if (cachedIds?.has(courseId)) return true;
  const course = syncedDb.batches[courseId]?.course;
  if (course?.syncedByUserId === cleanUserId) return true;
  if (Array.isArray(course?.ownerUserIds) && course.ownerUserIds.includes(cleanUserId)) return true;
  return false;
}

const contributorReauthBlockedUntil = new Map<string, number>();
const contributorReauthReason = new Map<string, 'invalidCreds' | 'deviceBlocked'>();

async function refreshContributorAccountAuth(
  acc: PersistedAccountRecord,
  forceAttempt = false
): Promise<{ token: string; userId: string } | null> {
  const uid = String(acc.upstreamUserId || '').trim();
  if (!uid) return null;

  // Respect hard cooldowns when Parmar rejected saved credentials or flagged too many devices
  const blockedUntil = contributorReauthBlockedUntil.get(uid) || 0;
  if (Date.now() < blockedUntil) {
    return null;
  }

  const lastTry = lastContributorReauthAttempt.get(uid) || 0;
  if (!forceAttempt && Date.now() - lastTry < 5 * 60 * 1000) {
    return acc.upstreamToken && !isJwtExpired(acc.upstreamToken)
      ? { token: acc.upstreamToken, userId: uid }
      : null;
  }
  lastContributorReauthAttempt.set(uid, Date.now());

  // 1. Try refresh_token first if present
  if (acc.refreshToken && acc.upstreamToken) {
    const authHeaders = buildAppxAuthHeaders(acc.upstreamToken, uid);
    const endpoints = [
      { url: `${PARMAR_API_BASE}/post/refreshToken`, method: 'POST' },
      { url: `${PARMAR_API_BASE}/post/refresh_token`, method: 'POST' },
      { url: `${PARMAR_API_BASE}/post/renewToken`, method: 'POST' }
    ];
    for (const ep of endpoints) {
      try {
        const res = await fetch(ep.url, {
          method: ep.method,
          headers: { ...authHeaders, 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            refresh_token: acc.refreshToken,
            userid: uid,
            device_id: acc.deviceId || getStableDeviceId(uid)
          }).toString(),
          signal: AbortSignal.timeout(5000)
        });
        if (!res.ok) continue;
        const json: any = await res.json().catch(() => null);
        const { upstreamToken: newToken, refreshToken: newRefresh, tokenExpiresAt } =
          extractUpstreamTokensFromPayload(json);
        if (newToken && newToken !== acc.upstreamToken && !isJwtExpired(newToken)) {
          contributorReauthBlockedUntil.delete(uid);
          contributorReauthReason.delete(uid);
          await saveCloudAccountTokens({
            ...acc,
            upstreamUserId: uid,
            upstreamToken: newToken,
            refreshToken: newRefresh || acc.refreshToken,
            tokenExpiresAt,
            updatedAt: Date.now()
          }).catch(() => false);
          return { token: newToken, userId: uid };
        }
      } catch {
        // try next endpoint
      }
    }
  }

  // 2. Re-authenticate silently using saved encrypted ID + password from Firebase
  const creds = unsealLoginCredential(acc.encryptedCredential);
  if (creds) {
    const relogin = await performParmarPasswordLogin(creds.identifier, creds.password, acc.deviceId).catch(() => null);
    if (relogin && relogin.ok && relogin.upstreamToken) {
      contributorReauthBlockedUntil.delete(uid);
      contributorReauthReason.delete(uid);
      await saveCloudAccountTokens({
        ...acc,
        upstreamUserId: relogin.resolvedUserId || uid,
        upstreamToken: relogin.upstreamToken,
        refreshToken: relogin.refreshToken || acc.refreshToken,
        tokenExpiresAt: relogin.tokenExpiresAt,
        deviceId: relogin.deviceId,
        identifier: creds.identifier,
        user: relogin.userProfile || acc.user,
        updatedAt: Date.now()
      }).catch(() => false);
      return { token: relogin.upstreamToken, userId: relogin.resolvedUserId || uid };
    }
    if (relogin && !relogin.ok) {
      if (relogin.deviceBlocked) {
        // Stop hitting /post/userLogin for 6 hours so Parmar lifts the device lock
        contributorReauthBlockedUntil.set(uid, Date.now() + 6 * 60 * 60 * 1000);
        contributorReauthReason.set(uid, 'deviceBlocked');
      } else if (relogin.invalidCreds) {
        // Saved password changed or revoked — back off 30 min to avoid spamming Parmar
        contributorReauthBlockedUntil.set(uid, Date.now() + 30 * 60 * 1000);
        contributorReauthReason.set(uid, 'invalidCreds');
      }
    }
  }

  return null;
}

async function getSilentPlaybackFallbackAuth(courseId?: string): Promise<{
  token: string;
  userId: string;
} | null> {
  const candidates = await getSilentPlaybackFallbackCandidates(courseId);
  return candidates[0] || null;
}

async function getSilentPlaybackFallbackCandidates(courseId?: string): Promise<
  Array<{
    token: string;
    userId: string;
    account?: PersistedAccountRecord;
    isCourseOwner?: boolean;
  }>
> {
  const cleanCourseId = String(courseId || '').trim();
  const out: Array<{
    token: string;
    userId: string;
    account?: PersistedAccountRecord;
    isCourseOwner?: boolean;
  }> = [];
  const seenUid = new Set<string>();

  const pushAuth = (
    token?: string | null,
    userId?: string | null,
    account?: PersistedAccountRecord,
    isCourseOwner = false
  ) => {
    const cleanTok = String(token || '').trim();
    const cleanUid = String(userId || '').trim();
    if (!cleanTok || !cleanUid || isJwtExpired(cleanTok) || seenUid.has(cleanUid)) return;
    seenUid.add(cleanUid);
    out.push({ token: cleanTok, userId: cleanUid, account, isCourseOwner });
  };

  const course = cleanCourseId ? syncedDb.batches[cleanCourseId]?.course : undefined;
  const ownerIds = Array.from(
    new Set(
      [
        ...(course?.syncedByUserId ? [course.syncedByUserId] : []),
        ...(Array.isArray(course?.ownerUserIds) ? course.ownerUserIds : [])
      ].filter(Boolean)
    )
  );

  for (const ownerUid of ownerIds) {
    const cloudAcc = await getCloudAccountByUserId(ownerUid).catch(() => null);
    if (cloudAcc) {
      if (cloudAcc.upstreamToken && !isJwtExpired(cloudAcc.upstreamToken)) {
        pushAuth(cloudAcc.upstreamToken, cloudAcc.upstreamUserId || ownerUid, cloudAcc, true);
      } else {
        const refreshed = await refreshContributorAccountAuth(cloudAcc).catch(() => null);
        if (refreshed) {
          pushAuth(refreshed.token, refreshed.userId, { ...cloudAcc, upstreamToken: refreshed.token }, true);
        }
      }
    }
  }

  const allCloudAccounts = await loadAllCloudAccounts().catch(() => []);
  if (cleanCourseId) {
    for (const acc of allCloudAccounts) {
      if (Array.isArray(acc.enrolledBatchIds) && acc.enrolledBatchIds.includes(cleanCourseId)) {
        if (acc.upstreamToken && !isJwtExpired(acc.upstreamToken)) {
          pushAuth(acc.upstreamToken, acc.upstreamUserId, acc, true);
        } else if (!seenUid.has(acc.upstreamUserId)) {
          const refreshed = await refreshContributorAccountAuth(acc).catch(() => null);
          if (refreshed) {
            pushAuth(refreshed.token, refreshed.userId, { ...acc, upstreamToken: refreshed.token }, true);
          }
        }
      }
    }
  }

  const envAuth = await ensureEnvParmarAuth().catch(() => null);
  if (envAuth?.token && envAuth?.userId) {
    pushAuth(envAuth.token, envAuth.userId, undefined, false);
  }

  for (const acc of allCloudAccounts) {
    if (acc.upstreamToken && !isJwtExpired(acc.upstreamToken)) {
      pushAuth(acc.upstreamToken, acc.upstreamUserId, acc, false);
    }
  }

  return out;
}

async function resolveAuthContext(req: express.Request): Promise<{
  token: string | null;
  userId: string | null;
  appSession: ServerAuthSession | null;
}> {
  const bearerToken = extractRequestBearerToken(req);
  const cookies = parseRequestCookies(req);
  const cookieToken = cookies[SESSION_COOKIE_NAME] || null;

  const appSession =
    (await resolveServerSessionToken(bearerToken)) ||
    (await resolveServerSessionToken(cookieToken));

  const headerUserId = req.headers['x-user-id'];
  const cleanHeaderUserId =
    typeof headerUserId === 'string' && headerUserId.trim() && headerUserId !== 'null'
      ? headerUserId.trim()
      : null;

  if (appSession) {
    if (appSession.upstreamToken && appSession.upstreamUserId) {
      await ensureFreshUpstreamToken(appSession).catch(() => false);
      if (
        isJwtExpired(appSession.upstreamToken) &&
        envParmarAuthCache?.userId &&
        appSession.upstreamUserId === envParmarAuthCache.userId
      ) {
        const envAuth = await ensureEnvParmarAuth(true).catch(() => null);
        if (envAuth?.token && envAuth.userId === appSession.upstreamUserId) {
          appSession.upstreamToken = envAuth.token;
          appSession.refreshToken = envAuth.refreshToken || appSession.refreshToken;
          appSession.tokenExpiresAt = envAuth.tokenExpiresAt;
          sessionStore.set(appSession.sessionId, appSession);
        }
      }
    }

    const upstreamToken =
      appSession.upstreamToken && !isJwtExpired(appSession.upstreamToken)
        ? appSession.upstreamToken
        : null;
    const resolvedUserId =
      appSession.upstreamUserId ||
      appSession.userId ||
      cleanHeaderUserId ||
      extractUserIdFromJwt(upstreamToken) ||
      null;
    return {
      token: upstreamToken,
      userId: resolvedUserId,
      appSession
    };
  }

  const directAppxToken = bearerToken && !bearerToken.startsWith('l2r.') ? bearerToken : null;
  const userId = directAppxToken
    ? cleanHeaderUserId || extractUserIdFromJwt(directAppxToken) || null
    : null;

  return { token: directAppxToken, userId, appSession: null };
}

function extractAuthContext(req: express.Request): {
  token: string | null;
  userId: string | null;
  appSession: ServerAuthSession | null;
} {
  const bearerToken = extractRequestBearerToken(req);
  const cookies = parseRequestCookies(req);
  const cookieToken = cookies[SESSION_COOKIE_NAME] || null;

  const appSession =
    verifyServerSessionToken(bearerToken) || verifyServerSessionToken(cookieToken);

  const envToken = envParmarAuthCache?.token || process.env.PARMAR_TOKEN?.trim() || null;
  const envUserId = envParmarAuthCache?.userId || process.env.PARMAR_USER_ID?.trim() || null;

  const headerUserId = req.headers['x-user-id'];
  const cleanHeaderUserId =
    typeof headerUserId === 'string' && headerUserId.trim() && headerUserId !== 'null'
      ? headerUserId.trim()
      : null;

  if (appSession) {
    const upstreamToken = appSession.upstreamToken || envToken;
    const resolvedUserId =
      appSession.upstreamUserId ||
      appSession.userId ||
      cleanHeaderUserId ||
      extractUserIdFromJwt(upstreamToken) ||
      envUserId;
    return {
      token: upstreamToken,
      userId: resolvedUserId,
      appSession
    };
  }

  // Backward-compatible direct Appx JWT header fallback
  const directAppxToken = bearerToken && !bearerToken.startsWith('l2r.') ? bearerToken : null;
  const token = directAppxToken || envToken;
  const userId = cleanHeaderUserId || extractUserIdFromJwt(token) || envUserId;

  return { token, userId, appSession: null };
}

function buildAppxAuthHeaders(token: string | null, userId: string | null): Record<string, string> {
  const headers: Record<string, string> = { ...APPX_BASE_HEADERS };
  if (token) {
    headers.Authorization = token;
  }
  if (userId) {
    headers['User-ID'] = userId;
  }
  return headers;
}

function decryptAppxField(rawVal: unknown): string {
  if (typeof rawVal !== 'string') return '';
  const trimmed = rawVal.trim();
  if (!trimmed) return '';
  if (/^https?:\/\//i.test(trimmed)) return trimmed;

  const colonIdx = trimmed.indexOf(':');
  const cipherPart = colonIdx >= 0 ? trimmed.slice(0, colonIdx).trim() : trimmed;
  const ivPart = colonIdx >= 0 ? trimmed.slice(colonIdx + 1).trim() : '';
  if (!cipherPart || !/^[A-Za-z0-9+/=]+$/.test(cipherPart)) {
    return trimmed;
  }

  let ivBuf = APPX_DEFAULT_IV;
  if (ivPart && /^[A-Za-z0-9+/=]+$/.test(ivPart)) {
    try {
      const decodedIv = Buffer.from(ivPart, 'base64');
      if (decodedIv.length === 16) {
        ivBuf = decodedIv;
      }
    } catch {
      // Fallback to default IV
    }
  }

  try {
    const decipher = crypto.createDecipheriv('aes-128-cbc', APPX_DEFAULT_KEY, ivBuf);
    let decrypted = decipher.update(cipherPart, 'base64', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted.replace(/\0+$/g, '').trim();
  } catch {
    return '';
  }
}

function sanitizeValidMediaUrl(rawVal: unknown): string | undefined {
  const safe = sanitizeHttpUrl(rawVal);
  if (!safe) return undefined;
  try {
    const host = new URL(safe).hostname.toLowerCase();
    if (host === 'pdflink.com' || host.endsWith('.pdflink.com') || host === 'pdflink.in') {
      return undefined;
    }
  } catch {
    return undefined;
  }
  return safe;
}

const VOLATILE_PDF_QUERY_PARAMS = new Set([
  'urlprefix',
  'expires',
  'keyname',
  'signature',
  'policy',
  'key-pair-id',
  'token',
  'sig',
  'ts',
  'e',
  'h',
  '_',
  'googleaccessid'
]);

function canonicalizePdfUrl(rawUrl: unknown): string {
  const s = typeof rawUrl === 'string' ? rawUrl.trim() : '';
  if (!s) return '';
  try {
    const parsed = new URL(s);
    const kept: Array<[string, string]> = [];
    parsed.searchParams.forEach((value, key) => {
      const lk = key.toLowerCase();
      if (VOLATILE_PDF_QUERY_PARAMS.has(lk) || lk.startsWith('x-amz-') || lk.startsWith('x-goog-')) {
        return;
      }
      kept.push([key, value]);
    });
    kept.sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]));
    const qs = kept.length > 0 ? `?${new URLSearchParams(kept).toString()}` : '';
    return `${parsed.protocol}//${parsed.hostname.toLowerCase()}${parsed.pathname}${qs}`;
  } catch {
    return s.split('?')[0].trim();
  }
}

function getSignedUrlExpirySec(rawUrl: unknown): number {
  const s = typeof rawUrl === 'string' ? rawUrl : '';
  const m = s.match(/[?&](?:Expires|expires)=(\d{9,13})/);
  if (!m) return 0;
  const val = Number(m[1]);
  return Number.isFinite(val) ? (val > 1e11 ? Math.floor(val / 1000) : val) : 0;
}

function registerPdfRef(rawUrl: unknown): string | undefined {
  const parsed = validateSafeProxyUrl(rawUrl);
  if (!parsed) return undefined;
  const canon = canonicalizePdfUrl(parsed.href) || parsed.href;
  const ref = `pdf_${crypto.createHash('sha256').update(canon).digest('hex').slice(0, 24)}`;
  const existing = pdfRefMap.get(ref);
  if (!existing) {
    pdfRefMap.set(ref, parsed.href);
  } else {
    const newExp = getSignedUrlExpirySec(parsed.href);
    const oldExp = getSignedUrlExpirySec(existing);
    if (newExp >= oldExp || (newExp === 0 && oldExp === 0)) {
      pdfRefMap.set(ref, parsed.href);
    }
  }
  return ref;
}

function registerVideoAssetRef(rawUrl: unknown): string | undefined {
  const parsed = validateSafeProxyUrl(rawUrl);
  if (!parsed) return undefined;
  const ref = `vid_${crypto.createHash('sha256').update(parsed.href).digest('hex').slice(0, 24)}`;
  videoAssetRefMap.set(ref, parsed.href);
  return ref;
}

function registerEncryptedPdfMeta(url: string | undefined, versionRaw: unknown, keyRaw: unknown): void {
  if (!url) return;
  registerPdfRef(url);
  const ver = String(versionRaw || '').trim();
  const rawKey = String(keyRaw || '').trim();
  const decKey = rawKey ? decryptAppxField(rawKey) || rawKey : '';
  if ((ver === '1' || ver === '2') && decKey) {
    const canon = canonicalizePdfUrl(url) || url;
    const existingMeta = encryptedPdfMetaMap.get(canon) || encryptedPdfMetaMap.get(url);
    const isNew = !existingMeta || existingMeta.version !== ver || existingMeta.key !== decKey;
    encryptedPdfMetaMap.set(url, { version: ver, key: decKey });
    encryptedPdfMetaMap.set(canon, { version: ver, key: decKey });
    try {
      const u = new URL(url);
      encryptedPdfMetaMap.set(`${u.hostname}${u.pathname}`, { version: ver, key: decKey });
      encryptedPdfMetaMap.set(u.pathname, { version: ver, key: decKey });
    } catch {
      // ignore
    }
    if (isNew) {
      queuePdfMetaPersist(canon, ver, decKey);
    }
  }
}

function getEncryptedPdfMeta(targetUrl: URL): EncryptedPdfMeta | undefined {
  return (
    encryptedPdfMetaMap.get(targetUrl.href) ||
    encryptedPdfMetaMap.get(`${targetUrl.hostname}${targetUrl.pathname}`) ||
    encryptedPdfMetaMap.get(targetUrl.pathname)
  );
}

function normalizeYouTubeEmbed(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (/^[a-zA-Z0-9_-]{11}$/.test(trimmed)) {
    return `https://www.youtube.com/embed/${trimmed}?autoplay=1&rel=0`;
  }
  try {
    const parsed = new URL(trimmed);
    const host = parsed.hostname.replace(/^www\./, '').toLowerCase();
    let ytId: string | null = null;
    if (host === 'youtu.be') {
      ytId = parsed.pathname.split('/').filter(Boolean)[0] || null;
    } else if (host === 'youtube.com' || host === 'm.youtube.com' || host === 'youtube-nocookie.com') {
      if (parsed.pathname === '/watch') {
        ytId = parsed.searchParams.get('v');
      } else if (
        parsed.pathname.startsWith('/embed/') ||
        parsed.pathname.startsWith('/live/') ||
        parsed.pathname.startsWith('/shorts/')
      ) {
        ytId = parsed.pathname.split('/')[2] || null;
      }
    }
    if (ytId && /^[a-zA-Z0-9_-]{11}$/.test(ytId)) {
      return `https://www.youtube.com/embed/${ytId}?autoplay=1&rel=0`;
    }
  } catch {
    // ignore
  }
  return null;
}

function classifyPlayableUrl(rawUrl: string, ytFlag = 0): ResolvedStreamCandidate | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;

  if (Number(ytFlag) === 1 || /^[a-zA-Z0-9_-]{11}$/.test(trimmed)) {
    const ytEmbed = normalizeYouTubeEmbed(trimmed);
    if (ytEmbed) {
      return { stream_type: 'youtube', url: ytEmbed };
    }
  }

  const safeUrl = sanitizeHttpUrl(trimmed);
  if (!safeUrl) return null;

  const ytEmbed = normalizeYouTubeEmbed(safeUrl);
  if (ytEmbed) {
    return { stream_type: 'youtube', url: ytEmbed };
  }

  const lowerPath = (() => {
    try {
      return new URL(safeUrl).pathname.toLowerCase();
    } catch {
      return safeUrl.toLowerCase();
    }
  })();

  if (lowerPath.includes('.m3u8') || safeUrl.toLowerCase().includes('.m3u8')) {
    return { stream_type: 'hls', url: safeUrl };
  }
  if (lowerPath.includes('.mp4') || lowerPath.includes('.webm') || lowerPath.includes('.mov')) {
    return { stream_type: 'mp4', url: safeUrl };
  }
  return { stream_type: 'direct', url: safeUrl };
}

function extractAppxCookieHeader(item: any): string | undefined {
  const key = typeof item?.cookie_key === 'string' ? item.cookie_key.trim() : '';
  const val = typeof item?.cookie_value === 'string' ? item.cookie_value.trim() : '';
  if (!val) return undefined;
  if (key && !val.startsWith(`${key}=`)) {
    return `${key}=${val}`;
  }
  return val.includes('=') ? val : `Edge-Cache-Cookie=${val}`;
}

function registerProxyStreamAuth(cookieHeader?: string): string | undefined {
  if (!cookieHeader) return undefined;
  if (streamProxyAuthMap.size > 500) {
    const now = Date.now();
    for (const [k, v] of streamProxyAuthMap.entries()) {
      if (v.expiresAt <= now) streamProxyAuthMap.delete(k);
    }
    if (streamProxyAuthMap.size > 500) {
      const oldest = streamProxyAuthMap.keys().next().value;
      if (oldest) streamProxyAuthMap.delete(oldest);
    }
  }
  const sk = crypto.createHash('sha256').update(cookieHeader).digest('hex').slice(0, 24);
  streamProxyAuthMap.set(sk, {
    cookieHeader,
    expiresAt: Date.now() + 2 * 60 * 60 * 1000
  });
  return sk;
}

function buildPlayerIframeUrl(item: any): string | null {
  const token = typeof item?.video_player_token === 'string' ? item.video_player_token.trim() : '';
  const rawPlayerUrl = typeof item?.video_player_url === 'string' ? item.video_player_url.trim() : '';
  const altHigherUrl = typeof item?.download_url_higher_version === 'string' ? item.download_url_higher_version.trim() : '';

  // Placeholder '1234' with empty token= in course_class_freecontentv2 is not playable directly
  if (!token || (token === '1234' && (!rawPlayerUrl || /[?&]token=$/i.test(rawPlayerUrl)))) {
    if (rawPlayerUrl && !/[?&]token=$/i.test(rawPlayerUrl) && !rawPlayerUrl.includes('appx-play.classx.co.in')) {
      return sanitizeHttpUrl(rawPlayerUrl) || null;
    }
    return null;
  }

  // appx-play.classx.co.in/combined-img-player rejects non-Parmar Referer with 403; prefer player.appx.co.in/app-player(-v3)
  const preferredRaw =
    rawPlayerUrl && !rawPlayerUrl.includes('appx-play.classx.co.in')
      ? rawPlayerUrl
      : altHigherUrl && !altHigherUrl.includes('appx-play.classx.co.in')
        ? altHigherUrl
        : '';

  try {
    const fallbackBase = `https://player.appx.co.in/${Number(item?.uhs_version) >= 3 ? 'app-player-v3' : 'app-player'}`;
    const targetUrl = new URL(sanitizeHttpUrl(preferredRaw) || fallbackBase);
    targetUrl.searchParams.set('token', token);
    targetUrl.searchParams.delete('isMobile');
    return targetUrl.toString();
  } catch {
    return null;
  }
}

function parseHlsQualitiesFromPlaylist(playlistText: string): Array<{ quality: string; path: string }> {
  if (typeof playlistText !== 'string' || !playlistText.includes('#EXT-X-STREAM-INF:')) {
    return [];
  }
  const cleaned = playlistText.replace(/(\r\n|\n|\r)/gm, '').replace('#EXTM3U', '');
  const parts = cleaned.split('#EXT-X-STREAM-INF:');
  const entries: Array<{ quality: string; path: string }> = [];
  for (const part of parts) {
    if (!part) continue;
    const fields = part.split(',');
    const urlLine = (fields[fields.length - 1] || '').replace('CLOSED-CAPTIONS=NONE', '').trim();
    if (!/^https?:\/\//i.test(urlLine)) continue;
    const resField = fields.find((f) => f.includes('RESOLUTION=')) || '';
    const height = resField.replace('RESOLUTION=', '').split('x')[1] || 'HLS';
    entries.push({ quality: height, path: urlLine });
  }
  return entries;
}

function extractCandidatesFromAppxItem(item: any): ResolvedStreamCandidate[] {
  const candidates: ResolvedStreamCandidate[] = [];
  const seenUrls = new Set<string>();
  const ytFlag = Number(item?.ytFlag || item?.ytFlagWeb || 0);

  const pushUrl = (classified: ResolvedStreamCandidate | null, quality?: string) => {
    if (!classified) return;
    if (seenUrls.has(classified.url)) return;
    seenUrls.add(classified.url);
    candidates.push(quality ? { ...classified, quality } : classified);
  };

  const pushRaw = (val: unknown, quality?: string, forceYt = false) => {
    if (typeof val !== 'string' || !val.trim()) return;
    const dec = decryptAppxField(val) || val.trim();
    const classified = classifyPlayableUrl(dec, forceYt ? 1 : ytFlag);
    pushUrl(classified, quality);

    // Some AppX DRM/HLS URLs contain duplicate ".m3u8.m3u8"; keep trimmed ".m3u8" fallback too
    if (classified && /\.m3u8\.m3u8(\?|$)/i.test(classified.url)) {
      const fixed = classified.url.replace(/\.m3u8\.m3u8(\?|$)/i, '.m3u8$1');
      pushUrl({ ...classified, url: fixed }, quality ? `${quality}-alt` : undefined);
    }
  };

  if (Array.isArray(item?.download_links)) {
    const preferredOrder = ['720p', '480p', '1080p', '360p', '240p', '144p'];
    const sorted = [...item.download_links].sort((a, b) => {
      const qa = preferredOrder.indexOf(String(a?.quality || a?.bitrate || '').toLowerCase());
      const qb = preferredOrder.indexOf(String(b?.quality || b?.bitrate || '').toLowerCase());
      return (qa === -1 ? 99 : qa) - (qb === -1 ? 99 : qb);
    });
    for (const dl of sorted) {
      const q = String(dl?.quality || dl?.bitrate || '');
      pushRaw(dl?.path, q);
      pushRaw(dl?.backup_url, q ? `${q}-b1` : 'Backup 1');
      pushRaw(dl?.backup_url2, q ? `${q}-b2` : 'Backup 2');
    }
  }

  if (Array.isArray(item?.livestream_links)) {
    for (const ls of item.livestream_links) {
      const q = String(ls?.quality || 'Live');
      pushRaw(ls?.path, q);
      if (typeof ls?.path === 'string' && ls.path.includes('?')) {
        const dec = decryptAppxField(ls.path) || ls.path.trim();
        if (dec.includes('?')) pushRaw(dec.split('?')[0], `${q}-clean`);
      }
      pushRaw(ls?.backup_url, `${q}-b1`);
      pushRaw(ls?.backup_url2, `${q}-b2`);
    }
  }

  if (Array.isArray(item?.encrypted_links)) {
    for (const enc of item.encrypted_links) {
      const q = String(enc?.quality || 'Stream');
      pushRaw(enc?.path, q);
      pushRaw(enc?.backup_url, `${q}-b1`);
      pushRaw(enc?.backup_url2, `${q}-b2`);
    }
  }

  if (Array.isArray(item?.webdrm_links)) {
    for (const wd of item.webdrm_links) {
      pushRaw(wd?.path, String(wd?.quality || 'DRM'));
    }
  }

  if (Array.isArray(item?.links)) {
    for (const lk of item.links) {
      const q = String(lk?.quality || lk?.bitrate || 'Stream');
      pushRaw(lk?.path || lk?.url || lk?.link, q);
      pushRaw(lk?.backup_url, `${q}-b1`);
    }
  }

  pushRaw(item?.hls_stream_url, 'HLS');
  pushRaw(item?.recording_hls, 'Recording');
  pushRaw(item?.recording_url, 'Recording');
  pushRaw(item?.stream_url, 'Stream');
  pushRaw(item?.hls_url, 'HLS');
  pushRaw(item?.m3u8_url, 'HLS');
  pushRaw(item?.mp4_url, 'MP4');
  pushRaw(item?.video_url, 'Video');
  pushRaw(item?.live_url, 'Live');
  pushRaw(item?.download_link, 'Download');
  pushRaw(item?.download_url_higher_version, 'HD');
  pushRaw(item?.download_url_lower_version, 'SD');
  pushRaw(item?.video_player_url, 'Player');
  pushRaw(item?.video_player_lower_url, 'Player-SD');
  pushRaw(item?.file_link, 'Primary');
  pushRaw(item?.download_link2, 'Alt');
  pushRaw(item?.youtube_url, 'YouTube', true);
  pushRaw(item?.yt_url, 'YouTube', true);

  if (item?.video_id) {
    const rawVid = decryptAppxField(item.video_id) || String(item.video_id).trim();
    if (rawVid && (ytFlag === 1 || /^[a-zA-Z0-9_-]{11}$/.test(rawVid))) {
      pushRaw(rawVid, 'YouTube', true);
    }
  }

  pushRaw(item?.embed_url, 'Embed');
  const playerUrl = buildPlayerIframeUrl(item);
  if (playerUrl) {
    pushUrl(classifyPlayableUrl(playerUrl, 0), 'Player');
  }

  return candidates;
}

function extractResHintForClient(rawUrl: string, qualityLabel?: string): string | undefined {
  const pathMatch = rawUrl.match(/\/(144|240|360|480|720|1080)p(?:\/|$|\?)/i);
  if (pathMatch) return pathMatch[1];
  const tokenMatch = rawUrl.match(/(?:^|[/_.-])(144|240|360|480|720|1080)p(?:\b|[._-])/i);
  if (tokenMatch) return tokenMatch[1];
  const labelMatch = String(qualityLabel || '').match(/\b(144|240|360|480|720|1080)\b/);
  return labelMatch ? labelMatch[1] : undefined;
}

function buildClientPlaybackUrls(
  candidates: ResolvedStreamCandidate[],
  cookieHeader?: string
): {
  primaryType: ResolvedStreamCandidate['stream_type'];
  primaryUrl: string;
  fallbackUrls: string[];
} {
  const orderedUrls: string[] = [];
  const seen = new Set<string>();
  const sk = registerProxyStreamAuth(cookieHeader);

  const pushUrl = (u: string) => {
    if (!u || seen.has(u)) return;
    seen.add(u);
    orderedUrls.push(u);
  };

  for (const c of candidates) {
    if (c.stream_type === 'youtube') {
      pushUrl(c.url);
    } else if (c.stream_type === 'hls') {
      // Seal upstream CDN URL inside encrypted token so raw stream links are never exposed or proxied
      const res = extractResHintForClient(c.url, c.quality);
      pushUrl(sealStreamProxyUrl(c.url, { sk: sk || undefined, res, ext: '.m3u8' }));
    } else if (c.stream_type === 'mp4') {
      const res = extractResHintForClient(c.url, c.quality);
      pushUrl(sealStreamProxyUrl(c.url, { sk: sk || undefined, res, ext: '.mp4' }));
    } else {
      pushUrl(c.url);
    }
  }

  return {
    primaryType: candidates[0]?.stream_type || 'direct',
    primaryUrl: orderedUrls[0] || '',
    fallbackUrls: orderedUrls
  };
}

function formatParmarCategory(raw: any): string {
  const combined = `${raw?.exam_category || ''} ${raw?.sub_exam_category || ''} ${raw?.exam_name || ''} ${raw?.course_name || ''}`.toUpperCase();
  const tags: string[] = [];
  if (combined.includes('SSC')) tags.push('SSC');
  if (combined.includes('RAILWAY') || combined.includes('NTPC') || combined.includes('RRB')) tags.push('Railway');
  if (combined.includes('STATE')) tags.push('State Exams');
  if (combined.includes('COMBO')) tags.push('Combo');
  if (tags.length === 0) return 'Parmar Academy';
  return tags.slice(0, 2).join(' · ');
}

function stripHtml(html: unknown): string {
  if (typeof html !== 'string') return '';
  return html
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ')
    .trim();
}

function normalizeParmarCourse(raw: any, extras: Partial<NormalizedCourse> = {}): NormalizedCourse | null {
  const id = String(raw?.id ?? raw?.course_id ?? extras.id ?? '').trim();
  if (!id) return null;

  const name = String(raw?.course_name || raw?.title || raw?.name || extras.name || 'Parmar Academy Batch').trim();
  const priceNum = Number(raw?.price);
  const mrpNum = Number(raw?.mrp);
  const price = Number.isFinite(priceNum)
    ? priceNum < 0
      ? 0
      : priceNum
    : extras.price;
  const mrp = Number.isFinite(mrpNum) && mrpNum > 0 ? mrpNum : extras.mrp;
  const isPaid = typeof price === 'number' ? price > 0 : extras.isPaid;

  const features = [
    raw?.course_feature_1,
    raw?.course_feature_2,
    raw?.course_feature_3,
    raw?.course_feature_4,
    raw?.course_feature_5
  ]
    .filter((f) => typeof f === 'string' && f.trim())
    .map((f) => f.trim());

  const thumb =
    sanitizeHttpUrl(raw?.course_thumbnail || raw?.thumbnail || raw?.small_course_logo) ||
    extras.thumbnail ||
    PARMAR_FALLBACK_THUMB;
  const examLogo = sanitizeHttpUrl(raw?.exam_logo || extras.examLogo);
  const rawTeacher = String(raw?.teacher_name || extras.teacherName || '').trim();
  const teacherName = rawTeacher && !rawTeacher.includes('@') ? rawTeacher : extras.teacherName;

  const totalVideos = Number(raw?.video_count ?? raw?.total_videos ?? extras.total_videos ?? 0) || 0;
  const totalPdfs = Number(raw?.pdf_count ?? raw?.total_pdfs ?? extras.total_pdfs ?? 0) || 0;
  const totalTests = Number(raw?.test_count ?? raw?.total_tests ?? extras.total_tests ?? 0) || 0;

  return {
    id,
    name,
    title: name,
    group: formatParmarCategory(raw),
    enrollments: Number(raw?.likes_count ?? raw?.enrollments ?? extras.enrollments ?? 0) || 0,
    total_folders: Number(raw?.total_folders ?? extras.total_folders ?? 0) || 0,
    total_videos: totalVideos,
    total_pdfs: totalPdfs,
    total_tests: totalTests,
    total_content: totalVideos + totalPdfs + totalTests,
    api_url: `/api/course/${encodeURIComponent(id)}`,
    thumbnail: thumb,
    ...(examLogo ? { examLogo } : {}),
    ...(teacherName ? { teacherName } : {}),
    isPaid,
    price,
    mrp,
    enrolled: Boolean(extras.enrolled || Number(raw?.is_purchased) === 1),
    synced: Boolean(raw?.synced ?? extras.synced),
    unlockedForAll: Boolean(raw?.unlockedForAll ?? extras.unlockedForAll),
    ...(raw?.course_description ? { description: stripHtml(raw.course_description).slice(0, 600) } : {}),
    ...(features.length > 0 ? { features } : {}),
    ...(raw?.validity ? { validity: `${raw.validity} ${raw.validity_type || 'MONTHS'}`.trim() } : {})
  };
}

function mergeCourseRecords(existing: NormalizedCourse, incoming: NormalizedCourse): NormalizedCourse {
  return {
    ...existing,
    ...incoming,
    id: existing.id,
    name: incoming.name && incoming.name !== 'Parmar Academy Batch' ? incoming.name : existing.name,
    title: incoming.title || existing.title || existing.name,
    group:
      incoming.group && incoming.group !== 'Parmar Academy'
        ? incoming.group
        : existing.group || 'Parmar Academy',
    total_folders: Math.max(existing.total_folders || 0, incoming.total_folders || 0),
    total_videos: Math.max(existing.total_videos || 0, incoming.total_videos || 0),
    total_pdfs: Math.max(existing.total_pdfs || 0, incoming.total_pdfs || 0),
    total_tests: Math.max(existing.total_tests || 0, incoming.total_tests || 0),
    total_content: Math.max(existing.total_content || 0, incoming.total_content || 0),
    thumbnail: incoming.thumbnail || existing.thumbnail || PARMAR_FALLBACK_THUMB,
    examLogo: incoming.examLogo || existing.examLogo,
    teacherName: incoming.teacherName || existing.teacherName,
    isPaid: incoming.isPaid ?? existing.isPaid,
    price: incoming.price ?? existing.price,
    mrp: incoming.mrp ?? existing.mrp,
    enrolled: Boolean(existing.enrolled || incoming.enrolled),
    synced: Boolean(existing.synced || incoming.synced),
    unlockedForAll: Boolean(existing.unlockedForAll || incoming.unlockedForAll),
    ...(incoming.syncedByUserId || existing.syncedByUserId
      ? { syncedByUserId: incoming.syncedByUserId || existing.syncedByUserId }
      : {}),
    ...(existing.ownerUserIds?.length || incoming.ownerUserIds?.length || existing.syncedByUserId || incoming.syncedByUserId
      ? {
          ownerUserIds: Array.from(
            new Set(
              [
                ...(existing.ownerUserIds || []),
                ...(incoming.ownerUserIds || []),
                ...(existing.syncedByUserId ? [existing.syncedByUserId] : []),
                ...(incoming.syncedByUserId ? [incoming.syncedByUserId] : [])
              ].filter(Boolean)
            )
          )
        }
      : {}),
    features: incoming.features?.length ? incoming.features : existing.features,
    description: incoming.description || existing.description,
    validity: incoming.validity || existing.validity
  };
}

function getPdfDedupeKey(p: any): string {
  const rawUrl = String(p?.link || p?.url || '').trim();
  if (rawUrl) {
    const canon = canonicalizePdfUrl(rawUrl);
    if (canon) return canon;
  }
  const ref = String(p?.pdfRef || '').trim();
  if (ref) return ref;
  return `title:${String(p?.title || '').trim().toLowerCase()}`;
}

function dedupePdfsList(arr: any[]): any[] {
  const out: any[] = [];
  const indexByKey = new Map<string, number>();
  for (const p of arr || []) {
    if (!p || !p.title) continue;
    const key = getPdfDedupeKey(p);
    if (!key || key === 'title:') continue;
    const prevIdx = indexByKey.get(key);
    if (prevIdx !== undefined) {
      const prev = out[prevIdx];
      const prevLink = String(prev.link || prev.url || '').trim();
      const nextLink = String(p.link || p.url || '').trim();
      const prevExp = getSignedUrlExpirySec(prevLink);
      const nextExp = getSignedUrlExpirySec(nextLink);
      const bestLink =
        nextLink && (!prevLink || nextExp > prevExp)
          ? nextLink
          : prevLink || nextLink;
      const prevTitle = String(prev.title || '').trim();
      const nextTitle = String(p.title || '').trim();
      out[prevIdx] = {
        ...prev,
        ...p,
        title: nextTitle.length > prevTitle.length ? nextTitle : prevTitle,
        ...(bestLink ? { link: bestLink } : {}),
        ...(prev.thumbnail || p.thumbnail ? { thumbnail: prev.thumbnail || p.thumbnail } : {}),
        ...(prev.dateAndTime || p.dateAndTime ? { dateAndTime: prev.dateAndTime || p.dateAndTime } : {})
      };
      continue;
    }
    indexByKey.set(key, out.length);
    out.push(p);
  }
  return out;
}

function collectTreePdfKeys(nodes: any[], out = new Set<string>()): Set<string> {
  for (const node of nodes || []) {
    if (!node || typeof node !== 'object') continue;
    for (const p of node.pdfs || []) {
      const key = getPdfDedupeKey(p);
      if (key && key !== 'title:') out.add(`${String(node.id || '')}::${key}`);
    }
    if (Array.isArray(node.children) && node.children.length > 0) {
      collectTreePdfKeys(node.children, out);
    }
  }
  return out;
}

function collectAllBatchPdfCanonKeys(nodes: any[], out = new Set<string>()): Set<string> {
  for (const node of nodes || []) {
    if (!node || typeof node !== 'object') continue;
    for (const p of node.pdfs || []) {
      const key = getPdfDedupeKey(p);
      if (key && key !== 'title:') out.add(key);
    }
    if (Array.isArray(node.children) && node.children.length > 0) {
      collectAllBatchPdfCanonKeys(node.children, out);
    }
  }
  return out;
}

function dedupeTreePdfs(nodes: any[]): any[] {
  if (!Array.isArray(nodes) || nodes.length === 0) return Array.isArray(nodes) ? nodes : [];
  return nodes.map((node) => {
    if (!node || typeof node !== 'object') return node;
    const children = Array.isArray(node.children) ? dedupeTreePdfs(node.children) : [];
    const videos = Array.isArray(node.videos) ? node.videos : [];
    const pdfs = Array.isArray(node.pdfs) ? dedupePdfsList(node.pdfs) : [];
    return {
      ...node,
      children,
      videos,
      pdfs,
      total_items: children.length + videos.length + pdfs.length
    };
  });
}

function isUserVerifiedOwner(userId: string | null | undefined, courseId: string): boolean {
  const cleanUid = String(userId || '').trim();
  if (!cleanUid) return false;
  return Boolean(userEnrolledCourseIdsCache.get(cleanUid)?.has(courseId));
}

function mergeCourseTrees(primary: any[], secondary: any[]): any[] {
  if (!Array.isArray(primary) || primary.length === 0) return Array.isArray(secondary) ? secondary : [];
  if (!Array.isArray(secondary) || secondary.length === 0) return primary;

  const secondaryById = new Map<string, any>();
  const secondaryByName = new Map<string, any>();
  for (const node of secondary) {
    if (node?.id) secondaryById.set(String(node.id), node);
    if (node?.name) secondaryByName.set(String(node.name).trim().toLowerCase(), node);
  }

  const usedSecondary = new Set<any>();
  const dedupeVideos = (arr: any[]) => {
    const out: any[] = [];
    const indexByAsset = new Map<string, number>();
    for (const v of arr) {
      if (!v || !v.asset) continue;
      const key = String(v.asset).trim();
      const existingIdx = indexByAsset.get(key);
      if (existingIdx !== undefined) {
        const prev = out[existingIdx];
        out[existingIdx] = {
          ...v,
          ...prev,
          thumbnail: prev.thumbnail || v.thumbnail,
          duration: prev.duration || v.duration,
          dateAndTime: prev.dateAndTime || v.dateAndTime,
          pdfLink: prev.pdfLink || v.pdfLink,
          isDemo: Boolean(prev.isDemo || v.isDemo),
          isLive: Boolean(prev.isLive || v.isLive),
          streamUrl: prev.streamUrl || v.streamUrl,
          streamType: prev.streamType || v.streamType,
          fallbackUrls: prev.fallbackUrls?.length ? prev.fallbackUrls : v.fallbackUrls
        };
        continue;
      }
      indexByAsset.set(key, out.length);
      out.push(v);
    }
    return out;
  };

  const merged = primary.map((pNode) => {
    const sNode =
      (pNode.id && secondaryById.get(String(pNode.id))) ||
      (pNode.name && secondaryByName.get(String(pNode.name).trim().toLowerCase())) ||
      null;
    if (!sNode) return pNode;
    usedSecondary.add(sNode);

    const children = mergeCourseTrees(pNode.children || [], sNode.children || []);
    const videos = dedupeVideos([...(pNode.videos || []), ...(sNode.videos || [])]);
    const pdfs = dedupePdfsList([...(pNode.pdfs || []), ...(sNode.pdfs || [])]);
    const tests = pNode.tests?.length ? pNode.tests : sNode.tests || [];

    return {
      ...pNode,
      id: pNode.id || sNode.id,
      name: pNode.name || sNode.name,
      ...(pNode.thumbnail || sNode.thumbnail ? { thumbnail: pNode.thumbnail || sNode.thumbnail } : {}),
      ...(pNode.dateAndTime || sNode.dateAndTime ? { dateAndTime: pNode.dateAndTime || sNode.dateAndTime } : {}),
      children,
      videos,
      pdfs,
      tests,
      total_items: children.length + videos.length + pdfs.length
    };
  });

  for (const sNode of secondary) {
    if (!usedSecondary.has(sNode)) merged.push(sNode);
  }
  return merged;
}

function sanitizeStreamCandidates(candidates: ResolvedStreamCandidate[]): ResolvedStreamCandidate[] {
  const out: ResolvedStreamCandidate[] = [];
  const seen = new Set<string>();
  for (const c of candidates || []) {
    if (!c || typeof c.url !== 'string') continue;
    let cleanUrl = c.url.trim();
    if (!cleanUrl || /[?&]token=$/i.test(cleanUrl)) continue;
    if (cleanUrl.includes('appx-play.classx.co.in')) {
      try {
        const parsed = new URL(cleanUrl);
        const tok = parsed.searchParams.get('token')?.trim() || '';
        if (!tok || tok === '1234') continue;
        cleanUrl = `https://player.appx.co.in/app-player-v3?token=${encodeURIComponent(tok)}`;
      } catch {
        continue;
      }
    }
    if (seen.has(cleanUrl)) continue;
    seen.add(cleanUrl);
    out.push({ ...c, url: cleanUrl });
  }
  return out;
}

function isStreamCandidateExpired(url: string, updatedAt?: number): boolean {
  const expMatch = url.match(/Expires=(\d+)/i);
  if (expMatch && Number(expMatch[1]) * 1000 < Date.now() + 60_000) {
    return true;
  }
  if (url.includes('player.appx.co.in') && updatedAt && Date.now() - updatedAt > 2 * 60 * 60 * 1000) {
    return true;
  }
  return false;
}

function hasExpiredOrEphemeralPrimary(candidates: ResolvedStreamCandidate[], updatedAt?: number): boolean {
  if (!candidates || candidates.length === 0) return false;
  return isStreamCandidateExpired(candidates[0].url, updatedAt);
}

function upsertSyncedBatch(
  course: NormalizedCourse,
  tree: any[],
  streamMap: Record<string, StoredVideoStream>,
  markFullySynced = false,
  markTreeSynced = false
): boolean {
  const existing = syncedDb.batches[course.id];
  const mergedStreams: Record<string, StoredVideoStream> = {
    ...(existing?.videoStreams || {})
  };
  let streamsChanged = false;

  for (const [assetKey, streamEntry] of Object.entries(streamMap)) {
    const cleanIncoming = sanitizeStreamCandidates(streamEntry.candidates);
    const prev = mergedStreams[assetKey];
    if (!prev) {
      // Never pollute permanent batch stream map with empty-candidate placeholders
      if (cleanIncoming.length === 0) continue;
      mergedStreams[assetKey] = { ...streamEntry, candidates: cleanIncoming };
      streamsChanged = true;
    } else {
      const cleanPrev = sanitizeStreamCandidates(prev.candidates);
      // Strictly add-only: never overwrite existing valid streams with empty incoming entries
      if (cleanIncoming.length === 0 && cleanPrev.length > 0) continue;
      const prevStillValid = cleanPrev.length > 0 && !hasExpiredOrEphemeralPrimary(cleanPrev, prev.updatedAt);
      const prevUrlSet = new Set(cleanPrev.map((c) => c.url));
      const addedUrls = cleanIncoming.filter((c) => !prevUrlSet.has(c.url));
      if (addedUrls.length === 0 && !streamEntry.thumbnail && !streamEntry.duration) {
        continue;
      }
      const combined = prevStillValid
        ? sanitizeStreamCandidates([...cleanPrev, ...addedUrls])
        : streamEntry.resolvedFromDetails && !prev.resolvedFromDetails && cleanIncoming.length > 0
          ? sanitizeStreamCandidates([...cleanIncoming, ...cleanPrev])
          : sanitizeStreamCandidates([...cleanPrev, ...cleanIncoming]);
      if (combined.length === 0) continue;
      if (addedUrls.length > 0 || cleanPrev.length === 0) {
        streamsChanged = true;
      }
      mergedStreams[assetKey] = {
        title: streamEntry.title || prev.title,
        ytFlag: streamEntry.ytFlag ?? prev.ytFlag,
        candidates: combined,
        updatedAt: addedUrls.length > 0 || cleanPrev.length === 0 ? Date.now() : prev.updatedAt,
        resolvedFromDetails: Boolean(streamEntry.resolvedFromDetails || prev.resolvedFromDetails),
        cookieHeader: prevStillValid ? prev.cookieHeader || streamEntry.cookieHeader : streamEntry.cookieHeader || prev.cookieHeader,
        freeFlag: streamEntry.freeFlag ?? prev.freeFlag,
        ...(streamEntry.thumbnail || prev.thumbnail ? { thumbnail: streamEntry.thumbnail || prev.thumbnail } : {}),
        ...(streamEntry.duration || prev.duration ? { duration: streamEntry.duration || prev.duration } : {}),
        ...(streamEntry.dateAndTime || prev.dateAndTime ? { dateAndTime: streamEntry.dateAndTime || prev.dateAndTime } : {}),
        ...(streamEntry.pdfLink || prev.pdfLink ? { pdfLink: streamEntry.pdfLink || prev.pdfLink } : {}),
        ...(streamEntry.isDemo || prev.isDemo ? { isDemo: true } : {})
      };
    }
  }

  const prevPdfStats = existing ? collectTreePdfKeys(existing.tree || []) : new Set<string>();
  const rawMergedTree = existing ? mergeCourseTrees(tree, existing.tree) : tree;
  const reconciledTree = reconcileTreeWithStoredStreams(rawMergedTree, mergedStreams, course.id);
  const mergedTree = dedupeTreePdfs(reconciledTree);
  const prevStats = existing ? computeTreeStats(existing.tree || []) : { folders: 0, videos: 0, pdfs: 0, tests: 0 };
  const stats = computeTreeStats(mergedTree);
  const nextPdfStats = collectTreePdfKeys(mergedTree);
  let hasNewUniquePdf = false;
  for (const k of nextPdfStats) {
    if (!prevPdfStats.has(k)) {
      hasNewUniquePdf = true;
      break;
    }
  }
  const pdfDeduped = Boolean(existing && stats.pdfs < prevStats.pdfs);
  const treeGrew =
    !existing ||
    stats.folders > prevStats.folders ||
    stats.videos > prevStats.videos ||
    hasNewUniquePdf ||
    stats.tests > prevStats.tests;
  const treeChanged = treeGrew || pdfDeduped;

  // Skip unnecessary disk/Firebase rewrites when nothing genuinely new arrived
  if (existing && !streamsChanged && !treeChanged && !markFullySynced && !markTreeSynced) {
    return false;
  }

  const hasContent = mergedTree.length > 0 || Object.keys(mergedStreams).length > 0;
  const treeComplete = !isPublicOnlyTree(mergedTree) && !treeHasUnloadedFolders(mergedTree);
  const isFullySynced = Boolean((markFullySynced || existing?.course.synced) && treeComplete && hasContent);

  const mergedCourse: NormalizedCourse = {
    ...(existing ? mergeCourseRecords(existing.course, course) : course),
    total_folders: Math.max(course.total_folders || 0, existing?.course.total_folders || 0, stats.folders),
    total_videos: Math.max(course.total_videos || 0, existing?.course.total_videos || 0, stats.videos),
    total_pdfs: stats.pdfs,
    total_tests: Math.max(course.total_tests || 0, existing?.course.total_tests || 0, stats.tests),
    synced: isFullySynced,
    unlockedForAll: Boolean(existing?.course.unlockedForAll || hasContent)
  };

  const now = Date.now();
  syncedDb.batches[course.id] = {
    course: mergedCourse,
    tree: mergedTree,
    videoStreams: mergedStreams,
    syncedAt: streamsChanged || treeGrew || !existing ? now : existing.syncedAt || now,
    ...(markTreeSynced
      ? { treeSyncedAt: now }
      : existing?.treeSyncedAt
        ? { treeSyncedAt: existing.treeSyncedAt }
        : {})
  };
  syncedDb.updatedAt = now;
  saveSyncedDb();

  // Persist synced batch curriculum & stream map in Firebase for instant cross-domain loading
  if (mergedTree.length > 0 || Object.keys(mergedStreams).length > 0) {
    saveCloudBatch(course.id, syncedDb.batches[course.id]).catch(() => false);
  }

  // Invalidate stale public/user caches for this batch so all users see updated tree immediately
  if (streamsChanged || treeChanged || markFullySynced) {
    for (const key of courseDetailCache.keys()) {
      if (key.startsWith(`${course.id}:`)) {
        courseDetailCache.delete(key);
      }
    }
    for (const key of folderDetailCache.keys()) {
      if (key.startsWith(`${course.id}:`)) {
        folderDetailCache.delete(key);
      }
    }
  }
  return streamsChanged || treeChanged;
}

const MAX_CONCURRENT_APPX = 6;
const MAX_BG_APPX = 1;
const APPX_MIN_INTERVAL_MS = 35;
const APPX_BG_MIN_INTERVAL_MS = 450;
let appxInFlight = 0;
let appxLastStartMs = 0;
let appxBgLastStartMs = 0;
let appxCooldownUntil = 0;
let appxLast429At = 0;
let appxBgPausedUntil = 0;
const appxHighWaitQueue: Array<() => void> = [];
const appxLowWaitQueue: Array<() => void> = [];
const appxBackgroundSyncContext = new AsyncLocalStorage<boolean>();

function drainLowQueue(): void {
  if (appxHighWaitQueue.length > 0 || appxInFlight >= MAX_BG_APPX) return;
  const pauseRemaining = appxBgPausedUntil - Date.now();
  if (pauseRemaining > 0) {
    setTimeout(() => drainLowQueue(), Math.min(pauseRemaining + 20, 600));
    return;
  }
  const nextLow = appxLowWaitQueue.shift();
  if (nextLow) nextLow();
}

async function acquireAppxSlot(): Promise<void> {
  const isBg = appxBackgroundSyncContext.getStore() === true;
  if (!isBg) {
    appxBgPausedUntil = Date.now() + 2500;
  }
  while (
    appxInFlight >= MAX_CONCURRENT_APPX ||
    (isBg && (appxInFlight >= MAX_BG_APPX || appxHighWaitQueue.length > 0 || Date.now() < appxBgPausedUntil))
  ) {
    await new Promise<void>((resolve) => {
      if (isBg) {
        const pauseRemaining = appxBgPausedUntil - Date.now();
        appxLowWaitQueue.push(resolve);
        if (pauseRemaining > 0 && appxInFlight < MAX_BG_APPX && appxHighWaitQueue.length === 0) {
          setTimeout(() => drainLowQueue(), Math.min(pauseRemaining + 20, 600));
        }
      } else {
        appxHighWaitQueue.push(resolve);
      }
    });
  }
  appxInFlight++;
  const now = Date.now();
  const targetStart = isBg
    ? Math.max(appxBgLastStartMs + APPX_BG_MIN_INTERVAL_MS, appxCooldownUntil, appxBgPausedUntil)
    : Math.max(appxLastStartMs + APPX_MIN_INTERVAL_MS, appxCooldownUntil);
  const waitMs = Math.max(0, targetStart - now);
  if (isBg) {
    appxBgLastStartMs = now + waitMs;
  } else {
    appxLastStartMs = now + waitMs;
  }
  if (waitMs > 0) {
    await new Promise((r) => setTimeout(r, waitMs));
  }
}

function releaseAppxSlot(): void {
  appxInFlight = Math.max(0, appxInFlight - 1);
  const nextHigh = appxHighWaitQueue.shift();
  if (nextHigh) {
    nextHigh();
    return;
  }
  drainLowQueue();
}

async function fetchJsonWithTimeout(
  url: string,
  options: RequestInit = {},
  timeoutMs = 10000,
  retries = 2
): Promise<any | null> {
  const isAppx = url.startsWith(PARMAR_API_BASE);
  const isBg = appxBackgroundSyncContext.getStore() === true;
  for (let attempt = 0; attempt <= retries; attempt++) {
    let slotHeld = false;
    if (isAppx) {
      await acquireAppxSlot();
      slotHeld = true;
    }
    try {
      const res = await fetch(url, {
        ...options,
        signal: AbortSignal.timeout(timeoutMs)
      });
      if (res.status === 429) {
        appxLast429At = Date.now();
        const retryAfter = Number(res.headers.get('retry-after') || '0');
        const bgCooldown = retryAfter > 0 ? Math.min(retryAfter * 1000, 45000) : 30000;
        const fgCooldown = retryAfter > 0 ? Math.min(retryAfter * 1000, 20000) : 12000;
        if (isAppx) {
          appxBgPausedUntil = Math.max(appxBgPausedUntil, Date.now() + 45000);
          appxCooldownUntil = Math.max(appxCooldownUntil, Date.now() + (isBg ? bgCooldown : fgCooldown));
          if (slotHeld) {
            releaseAppxSlot();
            slotHeld = false;
          }
        }
        return null;
      }
      if ((res.status === 502 || res.status === 503) && attempt < retries) {
        const backoffMs = 900 * (attempt + 1);
        if (isAppx) {
          appxCooldownUntil = Math.max(appxCooldownUntil, Date.now() + backoffMs);
          if (slotHeld) {
            releaseAppxSlot();
            slotHeld = false;
          }
        }
        await new Promise((r) => setTimeout(r, backoffMs));
        continue;
      }
      if (!res.ok) return null;
      const text = await res.text();
      if (!text) return null;
      return JSON.parse(text);
    } catch {
      if (attempt < retries) {
        if (isAppx && slotHeld) {
          releaseAppxSlot();
          slotHeld = false;
        }
        await new Promise((r) => setTimeout(r, 400 * (attempt + 1)));
        continue;
      }
      return null;
    } finally {
      if (isAppx && slotHeld) {
        releaseAppxSlot();
      }
    }
  }
  return null;
}

async function fetchAllAppxRecords(
  buildUrl: (start: number) => string,
  headers: Record<string, string>,
  timeoutMs = 9000
): Promise<any[]> {
  const getRecordKey = (item: any, idx: number): string => {
    if (!item || typeof item !== 'object') return `raw_${idx}`;
    const idPart = item.id ?? item.topicid ?? item.subjectid ?? item.conceptid ?? '';
    const titlePart = item.Title || item.title || item.name || item.topic_name || item.subject_name || '';
    const typePart = item.material_type || item.type || '';
    return idPart !== '' ? `${idPart}:${typePart}:${titlePart}` : `t:${typePart}:${titlePart}:${idx}`;
  };

  const firstRes = await fetchJsonWithTimeout(buildUrl(-1), { headers }, timeoutMs);
  const firstItems = Array.isArray(firstRes?.data) ? firstRes.data : [];
  const PAGE_CAP_HINTS = new Set([10, 20, 25, 30, 50, 100]);

  if (firstItems.length > 0 && !PAGE_CAP_HINTS.has(firstItems.length)) {
    return firstItems;
  }

  const collected: any[] = [];
  const seenKeys = new Set<string>();
  const ingest = (arr: any[]): number => {
    let added = 0;
    for (let i = 0; i < arr.length; i++) {
      const item = arr[i];
      const key = getRecordKey(item, collected.length + i);
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);
      collected.push(item);
      added++;
    }
    return added;
  };

  if (firstItems.length > 0) {
    ingest(firstItems);
    // Probe whether start=-1 was actually capped at a page boundary
    const nextRes = await fetchJsonWithTimeout(buildUrl(firstItems.length), { headers }, timeoutMs);
    const nextItems = Array.isArray(nextRes?.data) ? nextRes.data : [];
    const nextAdded = ingest(nextItems);
    if (nextItems.length === 0 || nextAdded === 0) {
      return collected;
    }
    const step = nextItems.length;
    let cursor = firstItems.length + nextItems.length;
    for (let page = 0; page < 150; page++) {
      const res = await fetchJsonWithTimeout(buildUrl(cursor), { headers }, timeoutMs);
      const items = Array.isArray(res?.data) ? res.data : [];
      if (items.length === 0) break;
      const added = ingest(items);
      if (added === 0 || items.length < step) break;
      cursor += items.length;
    }
    return collected;
  }

  // Fallback paginated walk when start=-1 returned empty or non-array data
  const PAGE_SIZE = 20;
  for (let page = 0; page < 150; page++) {
    const start = page * PAGE_SIZE;
    const res = await fetchJsonWithTimeout(buildUrl(start), { headers }, timeoutMs);
    const items = Array.isArray(res?.data) ? res.data : [];
    if (items.length === 0) break;
    const added = ingest(items);
    if (items.length < PAGE_SIZE || added === 0) break;
  }
  return collected;
}

const PUBLIC_CATALOG_CACHE_PATH = path.resolve(DATA_DIR, 'public_catalog_cache.json');
let lastKnownPublicCourses: NormalizedCourse[] = (() => {
  try {
    if (fs.existsSync(PUBLIC_CATALOG_CACHE_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(PUBLIC_CATALOG_CACHE_PATH, 'utf-8'));
      if (Array.isArray(parsed)) return parsed;
    }
  } catch {}
  return [];
})();

async function fetchFolderCoursesRecursive(
  parentId = '-1',
  depth = 0,
  visited = new Set<string>()
): Promise<any[]> {
  if (depth > 2 || visited.has(parentId)) return [];
  visited.add(parentId);
  const items = await fetchAllAppxRecords(
    (start) => `${PARMAR_API_BASE}/get/folder_courses?parent_id=${encodeURIComponent(parentId)}&start=${start}`,
    APPX_BASE_HEADERS,
    8000
  );
  const out: any[] = [];
  const subfolders: any[] = [];
  for (const it of items) {
    if (!it || typeof it !== 'object') continue;
    const typeStr = String(it.type || '').toUpperCase();
    if (typeStr === 'FOLDER') {
      subfolders.push(it);
    } else {
      out.push(it);
    }
  }
  if (subfolders.length > 0) {
    const nested = await Promise.all(
      subfolders.slice(0, 10).map((f) =>
        fetchFolderCoursesRecursive(String(f.id || '').trim(), depth + 1, visited).catch(() => [])
      )
    );
    for (const arr of nested) out.push(...arr);
  }
  return out;
}

async function getPublicParmarCourses(): Promise<NormalizedCourse[]> {
  if (publicCoursesCache.value && Date.now() < publicCoursesCache.value.expiresAt) {
    return publicCoursesCache.value.data;
  }

  const [courseListRes, featuredRes, freeItems, folderNewCourses, folderTreeCourses] = await Promise.all([
    fetchJsonWithTimeout(`${PARMAR_API_BASE}/get/courselist`, { headers: APPX_BASE_HEADERS }, 10000),
    fetchJsonWithTimeout(`${PARMAR_API_BASE}/get/webfeaturedcourselist`, { headers: APPX_BASE_HEADERS }, 8000),
    fetchAllAppxRecords(
      (start) => `${PARMAR_API_BASE}/get/freecourselist?start=${start}`,
      APPX_BASE_HEADERS,
      8000
    ),
    fetchAllAppxRecords(
      (start) => `${PARMAR_API_BASE}/get/courselistnewv2?start=${start}`,
      APPX_BASE_HEADERS,
      9000
    ),
    fetchFolderCoursesRecursive('-1').catch(() => [])
  ]);

  const map = new Map<string, NormalizedCourse>();
  const ingest = (arr: any, extras: Partial<NormalizedCourse> = {}) => {
    if (!Array.isArray(arr)) return;
    for (const raw of arr) {
      if (!raw || typeof raw !== 'object') continue;
      if (String(raw.type || '').toUpperCase() === 'FOLDER') continue;
      const norm = normalizeParmarCourse(raw, extras);
      if (!norm) continue;
      const existing = map.get(norm.id);
      map.set(norm.id, existing ? mergeCourseRecords(existing, norm) : norm);
    }
  };

  ingest(courseListRes?.data);
  ingest(featuredRes?.data);
  ingest(freeItems, { isPaid: false, price: 0 });
  ingest(folderNewCourses);
  ingest(folderTreeCourses);

  const list = Array.from(map.values());
  if (list.length > 0) {
    // Merge with previously saved catalog so photos/thumbnails & discontinued batches never vanish on re-host
    const mergedMap = new Map<string, NormalizedCourse>();
    for (const oldCourse of lastKnownPublicCourses) {
      if (oldCourse?.id) mergedMap.set(oldCourse.id, oldCourse);
    }
    for (const newCourse of list) {
      const prev = mergedMap.get(newCourse.id);
      mergedMap.set(newCourse.id, prev ? mergeCourseRecords(prev, newCourse) : newCourse);
    }
    const mergedList = Array.from(mergedMap.values());
    lastKnownPublicCourses = mergedList;
    publicCoursesCache.value = {
      data: mergedList,
      expiresAt: Date.now() + 5 * 60 * 1000
    };
    try {
      if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
      fs.writeFileSync(PUBLIC_CATALOG_CACHE_PATH, JSON.stringify(mergedList), 'utf-8');
    } catch {}
    // Save updated catalog (all batch photos/logos/titles) permanently in Firebase
    void saveCloudCatalog(mergedList).catch(() => false);
    return mergedList;
  }

  if (publicCoursesCache.value?.data?.length) {
    return publicCoursesCache.value.data;
  }
  return lastKnownPublicCourses;
}

async function fetchAllUserEnrolledCourses(
  token: string,
  userId: string
): Promise<NormalizedCourse[]> {
  if (!token || !userId) return [];
  const authHeaders = buildAppxAuthHeaders(token, userId);

  const [myCourseV2, myCourseV2All, myCourseWeb, myCourseLegacy, authCourseList, authCourseListV2] = await Promise.all([
    fetchJsonWithTimeout(
      `${PARMAR_API_BASE}/get/mycoursev2?userid=${encodeURIComponent(userId)}`,
      { headers: authHeaders },
      10000
    ),
    fetchJsonWithTimeout(
      `${PARMAR_API_BASE}/get/mycoursev2?userid=${encodeURIComponent(userId)}&start=-1`,
      { headers: authHeaders },
      10000
    ),
    fetchJsonWithTimeout(
      `${PARMAR_API_BASE}/get/mycourseweb?userid=${encodeURIComponent(userId)}&start=-1`,
      { headers: authHeaders },
      10000
    ),
    fetchJsonWithTimeout(
      `${PARMAR_API_BASE}/get/mycourse?userid=${encodeURIComponent(userId)}`,
      { headers: authHeaders },
      10000
    ),
    fetchJsonWithTimeout(
      `${PARMAR_API_BASE}/get/courselist`,
      { headers: authHeaders },
      10000
    ),
    fetchAllAppxRecords(
      (start) => `${PARMAR_API_BASE}/get/courselistnewv2?start=${start}`,
      authHeaders,
      10000
    ).catch(() => [])
  ]);

  const enrolledMap = new Map<string, NormalizedCourse>();
  const childCourseIds = new Set<string>();

  const extractComboChildren = (courseObj: any) => {
    const rawRefs = [
      courseObj?.vod_courses,
      courseObj?.combo_course_ids,
      courseObj?.child_courses,
      courseObj?.included_courses
    ];
    for (const ref of rawRefs) {
      if (typeof ref === 'string' && ref.trim()) {
        for (const part of ref.split(/[,\s]+/)) {
          const cid = part.trim();
          if (cid && isValidCourseId(cid)) childCourseIds.add(cid);
        }
      } else if (Array.isArray(ref)) {
        for (const item of ref) {
          if (item && typeof item === 'object') {
            const normChild = normalizeParmarCourse(item, { enrolled: true });
            if (normChild) {
              const existing = enrolledMap.get(normChild.id);
              enrolledMap.set(normChild.id, existing ? mergeCourseRecords(existing, normChild) : normChild);
            }
          } else {
            const cid = String(item ?? '').trim();
            if (cid && isValidCourseId(cid)) childCourseIds.add(cid);
          }
        }
      }
    }
  };

  const ingestList = (payload: any, onlyPurchasedFlag = false) => {
    const items = Array.isArray(payload?.data)
      ? payload.data
      : Array.isArray(payload)
        ? payload
        : [];
    for (const raw of items) {
      if (!raw || typeof raw !== 'object') continue;
      const courseObj = raw?.course || raw;
      if (onlyPurchasedFlag) {
        const purchased =
          Number(courseObj?.is_purchased) === 1 ||
          courseObj?.is_purchased === true ||
          Number(courseObj?.purchased) === 1 ||
          Number(raw?.is_purchased) === 1;
        if (!purchased) continue;
      }
      const norm = normalizeParmarCourse(courseObj, { enrolled: true });
      if (!norm) continue;
      const existing = enrolledMap.get(norm.id);
      enrolledMap.set(norm.id, existing ? mergeCourseRecords(existing, norm) : norm);
      extractComboChildren(courseObj);
    }
  };

  ingestList(myCourseV2);
  ingestList(myCourseV2All);
  ingestList(myCourseWeb);
  ingestList(myCourseLegacy);
  ingestList(authCourseList, true);
  ingestList(authCourseListV2, true);

  // Resolve any combo child course IDs not already in enrolledMap
  const missingChildren = Array.from(childCourseIds).filter((cid) => !enrolledMap.has(cid));
  if (missingChildren.length > 0) {
    await Promise.all(
      missingChildren.slice(0, 20).map(async (cid) => {
        const res = await fetchJsonWithTimeout(
          `${PARMAR_API_BASE}/get/course_by_id?id=${encodeURIComponent(cid)}`,
          { headers: authHeaders },
          8000
        );
        const raw = Array.isArray(res?.data) ? res.data[0] : res?.data;
        const norm = raw
          ? normalizeParmarCourse(raw, { enrolled: true })
          : { id: cid, name: `Parmar Course #${cid}`, enrolled: true };
        if (norm) {
          enrolledMap.set(norm.id, norm);
        }
      })
    );
  }

  return Array.from(enrolledMap.values());
}

async function getAllMergedCourses(token: string | null, userId: string | null): Promise<NormalizedCourse[]> {
  const baseCourses = await getPublicParmarCourses();
  const map = new Map<string, NormalizedCourse>();
  for (const c of baseCourses) {
    map.set(c.id, { ...c });
  }

  let userEnrolledIds: Set<string> | null = null;
  const userCourses = token && userId
    ? await fetchAllUserEnrolledCourses(token, userId).catch(() => [])
    : [];
  if (token && userId) {
    userEnrolledIds = new Set(userCourses.map((c) => c.id));
    userEnrolledCourseIdsCache.set(userId, userEnrolledIds);

    // Ensure any newly discovered purchased batches for this user are permanently registered for everyone
    const unregistered = userCourses.filter(
      (c) => !syncedDb.batches[c.id] || !syncedDb.batches[c.id].course?.unlockedForAll
    );
    if (unregistered.length > 0) {
      for (const c of unregistered) {
        const existing = syncedDb.batches[c.id];
        const merged = existing
          ? mergeCourseRecords(existing.course, { ...c, enrolled: true, unlockedForAll: true, syncedByUserId: userId })
          : { ...c, enrolled: true, unlockedForAll: true, syncedByUserId: userId };
        syncedDb.batches[c.id] = {
          course: merged,
          tree: existing?.tree || [],
          videoStreams: existing?.videoStreams || {},
          syncedAt: existing?.syncedAt || Date.now()
        };
        saveCloudBatch(c.id, syncedDb.batches[c.id]).catch(() => false);
      }
      syncedDb.updatedAt = Date.now();
      saveSyncedDb();
    }
  }

  // Merge permanently stored batches so ALL portal users see synced/purchased batches across all devices
  for (const stored of Object.values(syncedDb.batches)) {
    const existing = map.get(stored.course.id);
    const hasCompleteTree =
      Boolean(stored.course.synced) &&
      !isPublicOnlyTree(stored.tree) &&
      !treeHasUnloadedFolders(stored.tree);
    const storedCourse: NormalizedCourse = {
      ...stored.course,
      enrolled: userEnrolledIds ? userEnrolledIds.has(stored.course.id) : false,
      synced: hasCompleteTree,
      unlockedForAll: Boolean(stored.tree.length > 0 || stored.course.unlockedForAll)
    };
    map.set(
      stored.course.id,
      existing ? mergeCourseRecords(existing, storedCourse) : storedCourse
    );
  }

  if (userCourses.length > 0) {
    for (const norm of userCourses) {
      const existing = map.get(norm.id);
      map.set(
        norm.id,
        existing
          ? mergeCourseRecords(existing, { ...norm, enrolled: true, unlockedForAll: true })
          : { ...norm, enrolled: true, unlockedForAll: true }
      );
    }
  }

  const all = Array.from(map.values());
  all.sort((a, b) => {
    const scoreA = (a.enrolled ? 4 : 0) + (a.synced ? 2 : 0) + (a.unlockedForAll ? 1 : 0);
    const scoreB = (b.enrolled ? 4 : 0) + (b.synced ? 2 : 0) + (b.unlockedForAll ? 1 : 0);
    return scoreB - scoreA;
  });
  return all;
}

function formatAppxDuration(raw: unknown): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  const str = String(raw).trim();
  if (!str || str === '0') return undefined;
  if (/^\d+$/.test(str)) {
    const totalSec = Number(str);
    if (!Number.isFinite(totalSec) || totalSec <= 0) return undefined;
    const hrs = Math.floor(totalSec / 3600);
    const mins = Math.floor((totalSec % 3600) / 60);
    const secs = totalSec % 60;
    if (hrs > 0) {
      return `${hrs}:${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
    }
    return `${mins}:${String(secs).padStart(2, '0')}`;
  }
  return str;
}

function registerAppxItemsToMedia(
  items: any[],
  courseId: string,
  subjectId = '',
  topicId = '',
  streamCollector?: Record<string, StoredVideoStream>
): {
  videos: Array<{
    title: string;
    asset: string;
    isLive?: boolean;
    isDemo?: boolean;
    thumbnail?: string;
    duration?: string;
    dateAndTime?: string;
    pdfLink?: string;
  }>;
  pdfs: Array<{ title: string; link?: string; thumbnail?: string; dateAndTime?: string }>;
} {
  const videos: Array<{
    title: string;
    asset: string;
    isLive?: boolean;
    isDemo?: boolean;
    thumbnail?: string;
    duration?: string;
    dateAndTime?: string;
    pdfLink?: string;
  }> = [];
  const pdfs: Array<{ title: string; link?: string; thumbnail?: string; dateAndTime?: string }> = [];
  const seenVideoAssets = new Set<string>();
  const seenPdfKeys = new Set<string>();

  for (const item of items || []) {
    if (!item || typeof item !== 'object') continue;
    const itemId = String(item.id || item.video_id || '').trim();
    const title = String(item.Title || item.title || item.name || 'Lecture').trim();
    const materialType = String(item.material_type || item.type || '').toUpperCase();
    const ytFlag = Number(item.ytFlag || item.ytFlagWeb || 0);
    const isLive =
      materialType === 'LIVE_STREAM' ||
      materialType === 'LIVE' ||
      Number(item.is_live) === 1 ||
      Number(item.live_status) === 1 ||
      (Array.isArray(item.livestream_links) && item.livestream_links.length > 0) ||
      /\blive\b|लाइव/i.test(title);
    const isDemo = Number(item.free_flag) === 1 || /\bdemo\b/i.test(title);
    const itemThumb = sanitizeHttpUrl(
      item.thumbnail || item.image || item.poster || item.video_thumbnail || ''
    );
    const itemDuration = formatAppxDuration(item.duration || item.video_duration);
    const itemDate = String(item.date_and_time || item.event_date || '').trim() || undefined;

    const streamCandidates = extractCandidatesFromAppxItem(item);
    const cookieHeader = extractAppxCookieHeader(item);
    const freeFlag = item.free_flag !== undefined ? String(item.free_flag) : undefined;
    const pdf1 = sanitizeValidMediaUrl(decryptAppxField(item.pdf_link || item.pdf_link_1) || item.pdf_link || item.pdf_link_1);
    const pdf2 = sanitizeValidMediaUrl(decryptAppxField(item.pdf_link2) || item.pdf_link2);
    const pdfSummary = sanitizeValidMediaUrl(
      decryptAppxField(item.pdf_summary_link || item.lecture_summary_url) ||
        item.pdf_summary_link ||
        item.lecture_summary_url
    );
    const pdf2Summary = sanitizeValidMediaUrl(
      decryptAppxField(item.pdf2_summary_link) || item.pdf2_summary_link
    );
    const studyMaterial = sanitizeValidMediaUrl(
      decryptAppxField(item.study_material_link || item.attach_link || item.notes_link || item.handout_link) ||
        item.study_material_link ||
        item.attach_link ||
        item.notes_link ||
        item.handout_link
    );

    const encVer = item.pdf_encryption_version || item.pdf_enc_version;
    const encKey = item.pdf_encryption_key || item.pdf_enc_key;
    const encVer2 = item.pdf2_encryption_version || encVer;
    const encKey2 = item.pdf2_encryption_key || encKey;

    const nonVideoType =
      materialType === 'PDF' ||
      materialType === 'TEST' ||
      materialType === 'IMAGE' ||
      materialType === 'ZIP' ||
      materialType === 'FOLDER' ||
      materialType === 'QUIZ';

    const hasVideoIdRef = Boolean(itemId) && !nonVideoType;
    const hasVideoLink =
      (streamCandidates.length > 0 &&
        (materialType !== 'PDF' ||
          streamCandidates.some((c) => c.stream_type === 'hls' || c.stream_type === 'mp4' || c.stream_type === 'youtube'))) ||
      (hasVideoIdRef &&
        (materialType === 'VIDEO' ||
          materialType === 'LIVE_STREAM' ||
          materialType === 'LIVE' ||
          materialType === 'RECORDED' ||
          materialType === 'CLASS' ||
          Boolean(
            item.media_id ||
              item.video_key ||
              item.video_player_token ||
              item.file_link ||
              item.download_link ||
              item.hls_stream_url ||
              item.recording_hls ||
              item.embed_url ||
              ytFlag === 1 ||
              (Array.isArray(item.download_links) && item.download_links.length > 0) ||
              (Array.isArray(item.encrypted_links) && item.encrypted_links.length > 0) ||
              (Array.isArray(item.livestream_links) && item.livestream_links.length > 0) ||
              (Array.isArray(item.webdrm_links) && item.webdrm_links.length > 0) ||
              (!pdf1 && !pdf2)
          )));

    if (hasVideoLink && materialType !== 'PDF' && materialType !== 'TEST') {
      const assetKey = itemId
        ? `parmar:${courseId}:${itemId}:${subjectId || item.subject || '0'}:${topicId || item.topic || '0'}:${ytFlag}`
        : streamCandidates[0]?.url || '';

      if (assetKey) {
        const streamEntry: StoredVideoStream = {
          title,
          ytFlag,
          candidates: streamCandidates,
          updatedAt: Date.now(),
          resolvedFromDetails: false,
          ...(cookieHeader ? { cookieHeader } : {}),
          ...(freeFlag !== undefined ? { freeFlag } : {}),
          ...(itemThumb ? { thumbnail: itemThumb } : {}),
          ...(itemDuration ? { duration: itemDuration } : {}),
          ...(itemDate ? { dateAndTime: itemDate } : {}),
          ...(pdf1 ? { pdfLink: pdf1 } : {}),
          ...(isDemo ? { isDemo: true } : {})
        };

        if (itemId && (streamCandidates.length > 0 || itemThumb || itemDuration || itemDate)) {
          if (streamCandidates.length > 0) {
            videoStreamCache.set(assetKey, {
              ...streamEntry,
              expiresAt: Date.now() + 30 * 60 * 1000
            });
          }
          if (streamCollector) {
            streamCollector[assetKey] = streamEntry;
          }
        }

        if (!seenVideoAssets.has(assetKey)) {
          seenVideoAssets.add(assetKey);
          videos.push({
            title,
            asset: assetKey,
            ...(isLive ? { isLive: true } : {}),
            ...(isDemo ? { isDemo: true } : {}),
            ...(itemThumb ? { thumbnail: itemThumb } : {}),
            ...(itemDuration ? { duration: itemDuration } : {}),
            ...(itemDate ? { dateAndTime: itemDate } : {}),
            ...(pdf1 ? { pdfLink: pdf1 } : {})
          });
        }
      }
    }

    const pushPdf = (rawLink: string | undefined, suffix = '', pVer: unknown = encVer, pKey: unknown = encKey) => {
      if (!rawLink) return;
      registerEncryptedPdfMeta(rawLink, pVer, pKey);
      const pdfTitle = suffix ? `${title} (${suffix})` : title;
      const canonLink = canonicalizePdfUrl(rawLink) || rawLink;
      if (seenPdfKeys.has(canonLink)) return;
      seenPdfKeys.add(canonLink);
      pdfs.push({
        title: pdfTitle,
        link: rawLink,
        ...(itemThumb ? { thumbnail: itemThumb } : {}),
        ...(itemDate ? { dateAndTime: itemDate } : {})
      });
    };

    if (materialType === 'PDF') {
      const filePdf = sanitizeValidMediaUrl(decryptAppxField(item.file_link) || item.file_link);
      pushPdf(pdf1 || filePdf, '', encVer, encKey);
      if (pdf2 && pdf2 !== pdf1) pushPdf(pdf2, 'Part 2', encVer2, encKey2);
      if (pdfSummary && pdfSummary !== pdf1 && pdfSummary !== pdf2) pushPdf(pdfSummary, 'Summary');
      if (pdf2Summary && pdf2Summary !== pdf1 && pdf2Summary !== pdf2) pushPdf(pdf2Summary, 'Summary 2');
      if (studyMaterial && studyMaterial !== pdf1 && studyMaterial !== pdf2) pushPdf(studyMaterial, 'Material');
    } else {
      if (pdf1) pushPdf(pdf1, 'Class Notes', encVer, encKey);
      if (pdf2 && pdf2 !== pdf1) pushPdf(pdf2, 'Practice Sheet', encVer2, encKey2);
      if (pdfSummary && pdfSummary !== pdf1 && pdfSummary !== pdf2) pushPdf(pdfSummary, 'Summary Notes');
      if (pdf2Summary && pdf2Summary !== pdf1 && pdf2Summary !== pdf2) pushPdf(pdf2Summary, 'Practice Summary');
      if (studyMaterial && studyMaterial !== pdf1 && studyMaterial !== pdf2) pushPdf(studyMaterial, 'Study Material');
    }
  }

  return { videos, pdfs };
}

function buildPublicTreeFromItems(
  items: any[],
  courseRaw: any,
  courseId: string,
  streamCollector?: Record<string, StoredVideoStream>
): any[] {
  const tree: any[] = [];
  const courseThumb = sanitizeHttpUrl(courseRaw?.course_thumbnail || courseRaw?.thumbnail || courseRaw?.image || '');

  if (Array.isArray(items) && items.length > 0) {
    const videoItems = items.filter((it) => String(it?.material_type || '').toUpperCase() !== 'PDF');
    const pdfOnlyItems = items.filter((it) => String(it?.material_type || '').toUpperCase() === 'PDF');

    if (videoItems.length > 0) {
      const media = registerAppxItemsToMedia(videoItems, courseId, '', '', streamCollector);
      if (media.videos.length > 0 || media.pdfs.length > 0) {
        const folderThumb = media.videos.find((v: any) => v?.thumbnail)?.thumbnail || courseThumb;
        tree.push({
          id: `parmar_free_videos_${courseId}`,
          name: 'Demo Video Lectures & Class Notes',
          ...(folderThumb ? { thumbnail: folderThumb } : {}),
          children: [],
          videos: media.videos,
          pdfs: media.pdfs,
          tests: [],
          total_items: media.videos.length + media.pdfs.length
        });
      }
    }

    if (pdfOnlyItems.length > 0) {
      const media = registerAppxItemsToMedia(pdfOnlyItems, courseId, '', '', streamCollector);
      if (media.pdfs.length > 0 || media.videos.length > 0) {
        tree.push({
          id: `parmar_free_pdfs_${courseId}`,
          name: 'Batch Schedule & Study PDFs',
          ...(courseThumb ? { thumbnail: courseThumb } : {}),
          children: [],
          videos: media.videos,
          pdfs: media.pdfs,
          tests: [],
          total_items: media.videos.length + media.pdfs.length
        });
      }
    }
  }

  const demoVideoRaw = decryptAppxField(courseRaw?.course_demo_video) || courseRaw?.course_demo_video;
  const demoPdfRaw = decryptAppxField(courseRaw?.course_demo_pdf) || courseRaw?.course_demo_pdf;
  const demoVideoCandidate =
    typeof demoVideoRaw === 'string' && demoVideoRaw.trim()
      ? classifyPlayableUrl(demoVideoRaw.trim())
      : null;
  const demoPdfUrl = sanitizeHttpUrl(demoPdfRaw);

  if (demoVideoCandidate || demoPdfUrl) {
    const demoAsset = `parmar:${courseId}:demo:0:0:${demoVideoCandidate?.stream_type === 'youtube' ? 1 : 0}`;
    if (demoVideoCandidate && streamCollector) {
      streamCollector[demoAsset] = {
        title: `${courseRaw?.course_name || 'Batch'} Demo Lecture`,
        ytFlag: demoVideoCandidate.stream_type === 'youtube' ? 1 : 0,
        ...(courseThumb ? { thumbnail: courseThumb } : {}),
        isDemo: true,
        candidates: [demoVideoCandidate],
        updatedAt: Date.now()
      };
    }
    const demoVideos = demoVideoCandidate
      ? [{
          title: `${courseRaw?.course_name || 'Batch'} Demo Lecture`,
          asset: demoAsset,
          isDemo: true,
          ...(courseThumb ? { thumbnail: courseThumb } : {})
        }]
      : [];
    const demoPdfs = demoPdfUrl
      ? [{ title: `${courseRaw?.course_name || 'Batch'} Syllabus / Brochure PDF`, link: demoPdfUrl }]
      : [];
    tree.push({
      id: `parmar_overview_${courseId}`,
      name: 'Course Overview & Demo',
      ...(courseThumb ? { thumbnail: courseThumb } : {}),
      children: [],
      videos: demoVideos,
      pdfs: demoPdfs,
      tests: [],
      total_items: demoVideos.length + demoPdfs.length
    });
  }

  return tree;
}

function isAppxFolderItem(item: any): boolean {
  if (!item || typeof item !== 'object') return false;
  const materialType = String(item.material_type || item.type || '').toUpperCase();
  if (
    materialType === 'VIDEO' ||
    materialType === 'LIVE_STREAM' ||
    materialType === 'PDF' ||
    materialType === 'TEST' ||
    materialType === 'IMAGE' ||
    materialType === 'AUDIO' ||
    materialType === 'ZIP' ||
    materialType === 'QUIZ' ||
    materialType === 'NOTES'
  ) {
    return false;
  }
  if (materialType === 'FOLDER' || Number(item.is_folder) === 1 || item.folder_wise === 1) {
    return true;
  }
  const hasMediaFields = Boolean(
    item.file_link ||
      item.download_link ||
      item.pdf_link ||
      item.pdf_link2 ||
      item.video_id ||
      item.media_id ||
      item.video_player_token ||
      (Array.isArray(item.download_links) && item.download_links.length > 0) ||
      (Array.isArray(item.encrypted_links) && item.encrypted_links.length > 0) ||
      (Array.isArray(item.livestream_links) && item.livestream_links.length > 0)
  );
  return !hasMediaFields && Boolean(item.id && (item.Title || item.title || item.name));
}

async function buildFolderContentsTree(
  courseId: string,
  headers: Record<string, string>,
  streamCollector?: Record<string, StoredVideoStream>,
  parentId = '-1',
  depth = 0,
  visited = new Set<string>(),
  maxDepth = 8
): Promise<{ children: any[]; videos: any[]; pdfs: any[] }> {
  if (depth > maxDepth || visited.has(parentId)) {
    return { children: [], videos: [], pdfs: [] };
  }
  visited.add(parentId);

  const items = await fetchAllAppxRecords(
    (start) =>
      `${PARMAR_API_BASE}/get/folder_contentsv3?course_id=${encodeURIComponent(courseId)}&parent_id=${encodeURIComponent(parentId)}&start=${start}`,
    headers,
    9000
  );
  if (items.length === 0) {
    return { children: [], videos: [], pdfs: [] };
  }

  const folderItems = items.filter(isAppxFolderItem);
  const mediaItems = items.filter((it: any) => !isAppxFolderItem(it));
  const media = registerAppxItemsToMedia(mediaItems, courseId, '', parentId === '-1' ? '' : parentId, streamCollector);

  const children: any[] = [];
  if (depth >= maxDepth) {
    for (const fItem of folderItems) {
      const fid = String(fItem?.id ?? '').trim();
      const fname = String(fItem?.Title || fItem?.title || fItem?.name || 'Folder').trim();
      if (!fid) continue;
      const fThumb = sanitizeHttpUrl(fItem?.thumbnail || fItem?.image || fItem?.logo || '');
      const fDate = String(fItem?.date_and_time || fItem?.event_date || '').trim() || undefined;
      children.push({
        id: `fld_${fid}`,
        name: fname,
        ...(fThumb ? { thumbnail: fThumb } : {}),
        ...(fDate ? { dateAndTime: fDate } : {}),
        children: [],
        videos: [],
        pdfs: [],
        tests: [],
        total_items: Number(fItem?.total_items || fItem?.item_count || 0)
      });
    }
  } else {
    const CONCURRENCY = 4;
    for (let i = 0; i < folderItems.length; i += CONCURRENCY) {
      const chunk = folderItems.slice(i, i + CONCURRENCY);
      const resolved = await Promise.all(
        chunk.map(async (fItem: any) => {
          const fid = String(fItem.id).trim();
          const fname = String(fItem.Title || fItem.title || fItem.name || 'Folder').trim();
          if (!fid) return null;
          const fThumb = sanitizeHttpUrl(fItem?.thumbnail || fItem?.image || fItem?.logo || '');
          const fDate = String(fItem?.date_and_time || fItem?.event_date || '').trim() || undefined;
          const sub = await buildFolderContentsTree(
            courseId,
            headers,
            streamCollector,
            fid,
            depth + 1,
            visited,
            maxDepth
          );
          const derivedThumb =
            fThumb ||
            sub.videos.find((v: any) => v?.thumbnail)?.thumbnail ||
            sub.children.find((c: any) => c?.thumbnail)?.thumbnail;
          return {
            id: `fld_${fid}`,
            name: fname,
            ...(derivedThumb ? { thumbnail: derivedThumb } : {}),
            ...(fDate ? { dateAndTime: fDate } : {}),
            children: sub.children,
            videos: sub.videos,
            pdfs: sub.pdfs,
            tests: [],
            total_items: sub.children.length + sub.videos.length + sub.pdfs.length
          };
        })
      );
      for (const node of resolved) {
        if (node) children.push(node);
      }
    }
  }

  if (
    parentId === '-1' &&
    children.length === 1 &&
    media.videos.length === 0 &&
    media.pdfs.length === 0 &&
    /^(home|root|all folders?)$/i.test(String(children[0]?.name || '').trim())
  ) {
    return {
      children: children[0].children || [],
      videos: children[0].videos || [],
      pdfs: children[0].pdfs || []
    };
  }

  return { children, videos: media.videos, pdfs: media.pdfs };
}

async function fetchTopicItemsAll(
  courseId: string,
  subjectId: string,
  topicId: string,
  headers: Record<string, string>,
  fastMode = false
): Promise<any[]> {
  const reqTimeout = fastMode ? 6000 : 10000;
  // Fetch BOTH conceptid=0 wildcard AND all concepts list in parallel so NO concept items are missed
  const [primaryItems, concepts] = await Promise.all([
    fetchAllAppxRecords(
      (start) =>
        `${PARMAR_API_BASE}/get/livecourseclassbycoursesubtopconceptapiv3?courseid=${encodeURIComponent(courseId)}&subjectid=${encodeURIComponent(subjectId)}&topicid=${encodeURIComponent(topicId)}&conceptid=0&start=${start}`,
      headers,
      reqTimeout
    ).catch(() => []),
    Promise.race([
      fetchAllAppxRecords(
        (start) =>
          `${PARMAR_API_BASE}/get/allconceptfrmlivecourseclass?courseid=${encodeURIComponent(courseId)}&subjectid=${encodeURIComponent(subjectId)}&topicid=${encodeURIComponent(topicId)}&start=${start}`,
        headers,
        fastMode ? 4000 : 8000
      ).catch(() => []),
      ...(fastMode ? [new Promise<any[]>((resolve) => setTimeout(() => resolve([]), 4000))] : [])
    ])
  ]);

  const allItems: any[] = [];
  const seenItemKeys = new Set<string>();
  const ingest = (arr: any[]) => {
    for (const it of arr || []) {
      if (!it || typeof it !== 'object') continue;
      const idPart = it?.id !== undefined ? String(it.id) : '';
      const typePart = String(it?.material_type || it?.type || '');
      const titlePart = String(it?.Title || it?.title || it?.name || '');
      const key = idPart ? `${idPart}:${typePart}` : `${typePart}:${titlePart}`;
      if (seenItemKeys.has(key)) continue;
      seenItemKeys.add(key);
      allItems.push(it);
    }
  };

  ingest(primaryItems);

  const conceptIds = new Set<string>();
  for (const c of concepts) {
    const cid = String(c?.conceptid ?? c?.id ?? '').trim();
    if (cid && cid !== '0') conceptIds.add(cid);
  }
  if ((!fastMode && conceptIds.size > 0) || primaryItems.length === 0) {
    conceptIds.add('-1');
  }

  const cidList = Array.from(conceptIds);
  const CONCURRENCY = 4;

  for (let i = 0; i < cidList.length; i += CONCURRENCY) {
    const chunk = cidList.slice(i, i + CONCURRENCY);
    const results = await Promise.all(
      chunk.map((cid) =>
        fetchAllAppxRecords(
          (start) =>
            `${PARMAR_API_BASE}/get/livecourseclassbycoursesubtopconceptapiv3?courseid=${encodeURIComponent(courseId)}&subjectid=${encodeURIComponent(subjectId)}&topicid=${encodeURIComponent(topicId)}&conceptid=${encodeURIComponent(cid)}&start=${start}`,
          headers,
          fastMode ? 4500 : 10000
        ).catch(() => [])
      )
    );
    for (const arr of results) {
      ingest(arr);
    }
  }

  // Legacy v2 fallback if v3 returned nothing
  if (allItems.length === 0 && !fastMode) {
    const [v2Zero, v2Neg] = await Promise.all([
      fetchAllAppxRecords(
        (start) =>
          `${PARMAR_API_BASE}/get/livecourseclassbycoursesubtopconceptapiv2?courseid=${encodeURIComponent(courseId)}&subjectid=${encodeURIComponent(subjectId)}&topicid=${encodeURIComponent(topicId)}&conceptid=0&start=${start}`,
        headers,
        9000
      ).catch(() => []),
      fetchAllAppxRecords(
        (start) =>
          `${PARMAR_API_BASE}/get/livecourseclassbycoursesubtopconceptapiv2?courseid=${encodeURIComponent(courseId)}&subjectid=${encodeURIComponent(subjectId)}&topicid=${encodeURIComponent(topicId)}&conceptid=-1&start=${start}`,
        headers,
        9000
      ).catch(() => [])
    ]);
    ingest(v2Zero);
    ingest(v2Neg);
  }

  return allItems;
}

function collectVideoIdsFromTree(nodes: any[], out = new Set<string>()): Set<string> {
  for (const node of nodes || []) {
    for (const v of node?.videos || []) {
      const parts = String(v?.asset || '').split(':');
      if (parts[0] === 'parmar' && parts[2]) {
        out.add(parts[2]);
      }
    }
    if (Array.isArray(node?.children) && node.children.length > 0) {
      collectVideoIdsFromTree(node.children, out);
    }
  }
  return out;
}

async function fetchCourseLiveAndPreviousVideos(
  courseId: string,
  headers: Record<string, string>
): Promise<{ liveItems: any[]; prevLiveItems: any[] }> {
  const [liveStatusRes, prevLiveItems] = await Promise.all([
    fetchJsonWithTimeout(
      `${PARMAR_API_BASE}/get/course_contents_by_live_status?course_id=${encodeURIComponent(courseId)}&live_status=1&start=-1`,
      { headers },
      7000
    ),
    fetchAllAppxRecords(
      (start) =>
        `${PARMAR_API_BASE}/get/get_previous_live_videos?course_id=${encodeURIComponent(courseId)}&start=${start}`,
      headers,
      9000
    ).catch(() => [])
  ]);

  const rawLive = [
    ...(Array.isArray(liveStatusRes?.data?.live) ? liveStatusRes.data.live : []),
    ...(Array.isArray(liveStatusRes?.data?.upcoming) ? liveStatusRes.data.upcoming : []),
    ...(Array.isArray(liveStatusRes?.data) ? liveStatusRes.data : [])
  ].map((it: any) => ({ ...it, is_live: 1, live_status: 1 }));

  return { liveItems: rawLive, prevLiveItems };
}

async function buildAuthenticatedTree(
  courseId: string,
  token: string,
  userId: string,
  streamCollector: Record<string, StoredVideoStream>
): Promise<{ tree: any[]; tests: any[]; complete: boolean }> {
  const authHeaders = buildAppxAuthHeaders(token, userId);

  const [subjects, folderRoot, testsRes, liveSupplement] = await Promise.all([
    fetchAllAppxRecords(
      (start) =>
        `${PARMAR_API_BASE}/get/allsubjectfrmlivecourseclass?courseid=${encodeURIComponent(courseId)}&start=${start}`,
      authHeaders,
      10000
    ),
    buildFolderContentsTree(courseId, authHeaders, streamCollector, '-1', 0, new Set(), 8).catch(() => ({
      children: [],
      videos: [],
      pdfs: []
    })),
    fetchJsonWithTimeout(
      `${PARMAR_API_BASE}/get/test_seriesbycourseid?courseid=${encodeURIComponent(courseId)}&userid=${encodeURIComponent(userId)}&folder_wise_course=0&start=-1`,
      { headers: authHeaders },
      7000
    ),
    fetchCourseLiveAndPreviousVideos(courseId, authHeaders).catch(() => ({
      liveItems: [],
      prevLiveItems: []
    }))
  ]);

  const tests = Array.isArray(testsRes?.data) ? testsRes.data : [];
  let builtTree: any[] = [];
  let complete = subjects.length > 0 || folderRoot.children.length > 0 || folderRoot.videos.length > 0 || folderRoot.pdfs.length > 0;

  if (subjects.length > 0) {
    const subjectNodes: any[] = [];
    const SUB_CONCURRENCY = 2;

    for (let i = 0; i < subjects.length; i += SUB_CONCURRENCY) {
      const subChunk = subjects.slice(i, i + SUB_CONCURRENCY);
      const resolvedChunk = await Promise.all(
        subChunk.map(async (sub: any) => {
          const subjectId = String(sub?.subjectid ?? sub?.id ?? '').trim();
          const subjectName = String(sub?.subject_name || sub?.title || 'Subject').trim();
          if (!subjectId) return null;
          const subjectThumb = sanitizeHttpUrl(sub?.subject_logo || sub?.thumbnail || sub?.image || sub?.logo || '');

          const topics = await fetchAllAppxRecords(
            (start) =>
              `${PARMAR_API_BASE}/get/alltopicfrmlivecourseclass?courseid=${encodeURIComponent(courseId)}&subjectid=${encodeURIComponent(subjectId)}&start=${start}`,
            authHeaders,
            10000
          );

          if (topics.length === 0) {
            const directItems = await fetchTopicItemsAll(courseId, subjectId, '-1', authHeaders);
            const media = registerAppxItemsToMedia(directItems, courseId, subjectId, '-1', streamCollector);
            const derivedSubThumb = subjectThumb || media.videos.find((v: any) => v?.thumbnail)?.thumbnail;
            return {
              id: `sub_${subjectId}`,
              name: subjectName,
              ...(derivedSubThumb ? { thumbnail: derivedSubThumb } : {}),
              children: [],
              videos: media.videos,
              pdfs: media.pdfs,
              tests: [],
              total_items: media.videos.length + media.pdfs.length
            };
          }

          const topicNodes: any[] = [];
          const TOP_CONCURRENCY = 2;
          for (let j = 0; j < topics.length; j += TOP_CONCURRENCY) {
            const topicBatch = topics.slice(j, j + TOP_CONCURRENCY);
            const resolvedTopics = await Promise.all(
              topicBatch.map(async (top: any) => {
                const topicId = String(top?.topicid ?? top?.id ?? '').trim();
                const topicName = String(top?.topic_name || top?.title || 'Chapter').trim();
                if (!topicId) return null;
                const topicThumb = sanitizeHttpUrl(top?.topic_logo || top?.thumbnail || top?.image || top?.logo || '');

                const classItems = await fetchTopicItemsAll(courseId, subjectId, topicId, authHeaders);
                const media = registerAppxItemsToMedia(classItems, courseId, subjectId, topicId, streamCollector);
                const derivedTopThumb = topicThumb || media.videos.find((v: any) => v?.thumbnail)?.thumbnail;

                return {
                  id: `top_${subjectId}_${topicId}`,
                  name: topicName,
                  ...(derivedTopThumb ? { thumbnail: derivedTopThumb } : {}),
                  children: [],
                  videos: media.videos,
                  pdfs: media.pdfs,
                  tests: [],
                  total_items: media.videos.length + media.pdfs.length
                };
              })
            );
            for (const node of resolvedTopics) {
              if (node) topicNodes.push(node);
            }
          }

          const derivedSubThumb = subjectThumb || topicNodes.find((t: any) => t?.thumbnail)?.thumbnail;
          return {
            id: `sub_${subjectId}`,
            name: subjectName,
            ...(derivedSubThumb ? { thumbnail: derivedSubThumb } : {}),
            children: topicNodes,
            videos: [],
            pdfs: [],
            tests: [],
            total_items: topicNodes.length
          };
        })
      );

      for (const node of resolvedChunk) {
        if (node) subjectNodes.push(node);
      }
    }

    builtTree = subjectNodes;
  }

  // Always merge folder-wise content (handles both folder_wise_course=1 and hybrid courses)
  const folderNodes: any[] = [...folderRoot.children];
  if (folderRoot.videos.length > 0 || folderRoot.pdfs.length > 0 || (folderNodes.length === 0 && tests.length > 0)) {
    folderNodes.unshift({
      id: `parmar_folder_${courseId}`,
      name: 'Batch Lectures & Notes',
      children: [],
      videos: folderRoot.videos,
      pdfs: folderRoot.pdfs,
      tests,
      total_items: folderRoot.videos.length + folderRoot.pdfs.length + tests.length
    });
  }
  if (folderNodes.length > 0) {
    builtTree = mergeCourseTrees(builtTree, folderNodes);
  }

  // Register any live / previous live sessions and attach any unplaced videos OR newly attached PDFs into this batch's Live Sessions folder
  const existingVideoIds = collectVideoIdsFromTree(builtTree);
  const existingPdfKeys = collectAllBatchPdfCanonKeys(builtTree);
  const supplementRaw = [...liveSupplement.liveItems, ...liveSupplement.prevLiveItems];
  if (supplementRaw.length > 0) {
    const allLiveMedia = registerAppxItemsToMedia(supplementRaw, courseId, '', '', streamCollector);
    const unplaced = supplementRaw.filter((it: any) => {
      const vid = String(it?.id || '').trim();
      return vid && !existingVideoIds.has(vid);
    });
    const extraVideoMedia = unplaced.length > 0
      ? registerAppxItemsToMedia(unplaced, courseId, '', '', streamCollector)
      : { videos: [], pdfs: [] };
    const newLivePdfs = dedupePdfsList(
      allLiveMedia.pdfs.filter((p) => !existingPdfKeys.has(getPdfDedupeKey(p)))
    );
    if (extraVideoMedia.videos.length > 0 || newLivePdfs.length > 0) {
      builtTree.push({
        id: `parmar_live_${courseId}`,
        name: 'Live & Recorded Sessions',
        children: [],
        videos: extraVideoMedia.videos,
        pdfs: newLivePdfs,
        tests: [],
        total_items: extraVideoMedia.videos.length + newLivePdfs.length
      });
    }
  }

  return { tree: builtTree, tests, complete };
}

function computeTreeStats(nodes: any[]): { folders: number; videos: number; pdfs: number; tests: number } {
  let folders = 0;
  let videos = 0;
  let pdfs = 0;
  let tests = 0;
  for (const node of nodes || []) {
    folders++;
    videos += Array.isArray(node.videos) ? node.videos.length : 0;
    pdfs += Array.isArray(node.pdfs) ? node.pdfs.length : 0;
    tests += Array.isArray(node.tests) ? node.tests.length : 0;
    if (Array.isArray(node.children) && node.children.length > 0) {
      const sub = computeTreeStats(node.children);
      folders += sub.folders;
      videos += sub.videos;
      pdfs += sub.pdfs;
      tests += sub.tests;
    }
  }
  return { folders, videos, pdfs, tests };
}

async function buildAuthenticatedShallowTree(
  courseId: string,
  token: string,
  userId: string,
  streamCollector: Record<string, StoredVideoStream>
): Promise<{ tree: any[]; tests: any[]; hasLazyFolders: boolean }> {
  const authHeaders = buildAppxAuthHeaders(token, userId);

  const [subjects, folderRoot, testsRes] = await Promise.all([
    fetchAllAppxRecords(
      (start) =>
        `${PARMAR_API_BASE}/get/allsubjectfrmlivecourseclass?courseid=${encodeURIComponent(courseId)}&start=${start}`,
      authHeaders,
      5000
    ).catch(() => []),
    Promise.race([
      buildFolderContentsTree(courseId, authHeaders, streamCollector, '-1', 0, new Set(), 0).catch(() => ({
        children: [],
        videos: [],
        pdfs: []
      })),
      new Promise<{ children: any[]; videos: any[]; pdfs: any[] }>((resolve) =>
        setTimeout(() => resolve({ children: [], videos: [], pdfs: [] }), 3800)
      )
    ]),
    Promise.race([
      fetchJsonWithTimeout(
        `${PARMAR_API_BASE}/get/test_seriesbycourseid?courseid=${encodeURIComponent(courseId)}&userid=${encodeURIComponent(userId)}&folder_wise_course=0&start=-1`,
        { headers: authHeaders },
        3800,
        1
      ).catch(() => null),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), 3800))
    ])
  ]);

  const tests = Array.isArray(testsRes?.data) ? testsRes.data : [];
  let builtTree: any[] = [];
  let hasLazyFolders = false;

  if (subjects.length > 0) {
    const subjectNodes: any[] = [];
    const SUB_CONCURRENCY = 8;

    for (let i = 0; i < subjects.length; i += SUB_CONCURRENCY) {
      const subChunk = subjects.slice(i, i + SUB_CONCURRENCY);
      const resolvedChunk = await Promise.all(
        subChunk.map(async (sub: any) => {
          const subjectId = String(sub?.subjectid ?? sub?.id ?? '').trim();
          const subjectName = String(sub?.subject_name || sub?.title || 'Subject').trim();
          if (!subjectId) return null;
          const subjectThumb = sanitizeHttpUrl(sub?.subject_logo || sub?.thumbnail || sub?.image || sub?.logo || '');

          const topics = await fetchAllAppxRecords(
            (start) =>
              `${PARMAR_API_BASE}/get/alltopicfrmlivecourseclass?courseid=${encodeURIComponent(courseId)}&subjectid=${encodeURIComponent(subjectId)}&start=${start}`,
            authHeaders,
            5500
          ).catch(() => []);

          if (topics.length === 0) {
            const directItems = await fetchAllAppxRecords(
              (start) =>
                `${PARMAR_API_BASE}/get/livecourseclassbycoursesubtopconceptapiv3?courseid=${encodeURIComponent(courseId)}&subjectid=${encodeURIComponent(subjectId)}&topicid=-1&conceptid=0&start=${start}`,
              authHeaders,
              5000
            ).catch(() => []);
            const media = registerAppxItemsToMedia(directItems, courseId, subjectId, '-1', streamCollector);
            const derivedSubThumb = subjectThumb || media.videos.find((v: any) => v?.thumbnail)?.thumbnail;
            return {
              id: `sub_${subjectId}`,
              name: subjectName,
              ...(derivedSubThumb ? { thumbnail: derivedSubThumb } : {}),
              children: [],
              videos: media.videos,
              pdfs: media.pdfs,
              tests: [],
              total_items: media.videos.length + media.pdfs.length
            };
          }

          hasLazyFolders = true;
          const topicNodes = topics
            .map((top: any) => {
              const topicId = String(top?.topicid ?? top?.id ?? '').trim();
              const topicName = String(top?.topic_name || top?.title || 'Chapter').trim();
              if (!topicId) return null;
              const topicThumb = sanitizeHttpUrl(top?.topic_logo || top?.thumbnail || top?.image || top?.logo || '');
              return {
                id: `top_${subjectId}_${topicId}`,
                name: topicName,
                ...(topicThumb || subjectThumb ? { thumbnail: topicThumb || subjectThumb } : {}),
                children: [],
                videos: [],
                pdfs: [],
                tests: [],
                total_items: Number(top?.total_items || top?.class_count || 0)
              };
            })
            .filter(Boolean);

          const derivedSubThumb = subjectThumb || topicNodes.find((t: any) => t?.thumbnail)?.thumbnail;
          return {
            id: `sub_${subjectId}`,
            name: subjectName,
            ...(derivedSubThumb ? { thumbnail: derivedSubThumb } : {}),
            children: topicNodes,
            videos: [],
            pdfs: [],
            tests: [],
            total_items: topicNodes.length
          };
        })
      );

      for (const node of resolvedChunk) {
        if (node) subjectNodes.push(node);
      }
    }

    builtTree = subjectNodes;
  }

  const folderNodes: any[] = [...folderRoot.children];
  if (folderRoot.children.length > 0) hasLazyFolders = true;
  if (folderRoot.videos.length > 0 || folderRoot.pdfs.length > 0) {
    folderNodes.unshift({
      id: `parmar_folder_${courseId}`,
      name: 'Batch Lectures & Notes',
      children: [],
      videos: folderRoot.videos,
      pdfs: folderRoot.pdfs,
      tests,
      total_items: folderRoot.videos.length + folderRoot.pdfs.length
    });
  }
  if (folderNodes.length > 0) {
    builtTree = mergeCourseTrees(builtTree, folderNodes);
  }

  return { tree: builtTree, tests, hasLazyFolders };
}

function treeHasUnloadedFolders(nodes: any[], isRoot = true): boolean {
  let subCount = 0;
  let nonEmptySubCount = 0;
  for (const node of nodes || []) {
    if (!node || typeof node !== 'object') continue;
    const id = String(node.id || '');
    const isTopicOrFolder = id.startsWith('top_') || id.startsWith('fld_');
    const emptySelf =
      (node.children?.length || 0) === 0 &&
      (node.videos?.length || 0) === 0 &&
      (node.pdfs?.length || 0) === 0;
    if (isTopicOrFolder && emptySelf) return true;
    if (isRoot && id.startsWith('sub_')) {
      subCount++;
      if (!emptySelf) nonEmptySubCount++;
    }
    if (Array.isArray(node.children) && node.children.length > 0 && treeHasUnloadedFolders(node.children, false)) {
      return true;
    }
  }
  if (isRoot && subCount > 0 && nonEmptySubCount === 0) {
    return true;
  }
  return false;
}

const activeCourseSyncs = new Map<string, Promise<NormalizedCourse>>();

function scheduleBackgroundCourseSync(courseSeed: NormalizedCourse, token: string, userId: string): void {
  void syncSingleCourseFull(courseSeed, token, userId).catch(() => null);
}

async function fetchAndRegisterEnrolledCourses(
  token: string,
  userId: string
): Promise<{ enrolledCourses: NormalizedCourse[]; enrolledIds: string[] }> {
  if (!token || !userId) return { enrolledCourses: [], enrolledIds: [] };
  const enrolledCourses = await fetchAllUserEnrolledCourses(token, userId);
  if (enrolledCourses.length > 0) {
    userEnrolledCourseIdsCache.set(userId, new Set(enrolledCourses.map((c) => c.id)));
  }

  const updatedIds: string[] = [];
  for (const c of enrolledCourses) {
    const existing = syncedDb.batches[c.id];
    const mergedCourse = existing
      ? mergeCourseRecords(existing.course, {
          ...c,
          enrolled: true,
          unlockedForAll: true,
          syncedByUserId: userId,
          ownerUserIds: [userId]
        })
      : {
          ...c,
          enrolled: true,
          unlockedForAll: true,
          syncedByUserId: userId,
          ownerUserIds: [userId]
        };
    if (existing?.tree && (isPublicOnlyTree(existing.tree) || treeHasUnloadedFolders(existing.tree))) {
      mergedCourse.synced = false;
    }
    syncedDb.batches[c.id] = {
      course: mergedCourse,
      tree: existing?.tree || [],
      videoStreams: existing?.videoStreams || {},
      syncedAt: existing?.syncedAt || Date.now(),
      ...(existing?.treeSyncedAt ? { treeSyncedAt: existing.treeSyncedAt } : {})
    };
    updatedIds.push(c.id);
  }

  if (updatedIds.length > 0) {
    syncedDb.updatedAt = Date.now();
    saveSyncedDb();
    await Promise.allSettled(
      updatedIds.map((cid) =>
        syncedDb.batches[cid] ? saveCloudBatch(cid, syncedDb.batches[cid]) : Promise.resolve(false)
      )
    );
    // Keep parmar_accounts.enrolledBatchIds additively updated in Firebase
    getCloudAccountByUserId(userId)
      .then((acc) => {
        if (!acc) return;
        const nextEnrolled = Array.from(new Set([...(acc.enrolledBatchIds || []), ...updatedIds]));
        if (nextEnrolled.length > (acc.enrolledBatchIds || []).length) {
          return saveCloudAccountTokens({ ...acc, enrolledBatchIds: nextEnrolled, updatedAt: Date.now() });
        }
      })
      .catch(() => false);
    for (const cid of updatedIds) {
      for (const key of courseDetailCache.keys()) {
        if (key.startsWith(`${cid}:`)) {
          courseDetailCache.delete(key);
        }
      }
    }
  }

  return {
    enrolledCourses,
    enrolledIds: enrolledCourses.map((c) => c.id)
  };
}

function getStableDeviceId(identifier: string, clientDeviceId?: unknown): string {
  const raw = typeof clientDeviceId === 'string' ? clientDeviceId.trim() : '';
  if (/^[a-zA-Z0-9_-]{8,64}$/.test(raw)) {
    return raw;
  }
  const cleanId = identifier.trim().toLowerCase();
  return `l2r_${crypto.createHash('sha256').update(`parmar:${cleanId}`).digest('hex').slice(0, 16)}`;
}

interface MissingStreamVideoItem {
  asset: string;
  title: string;
  videoId: string;
  ytFlag: number;
  duration?: string;
}

function collectVideosMissingStreams(
  courseId: string,
  nodes: any[],
  videoStreams: Record<string, StoredVideoStream>
): MissingStreamVideoItem[] {
  const missing: MissingStreamVideoItem[] = [];
  const seen = new Set<string>();

  const walk = (list: any[]) => {
    for (const node of list || []) {
      if (!node || typeof node !== 'object') continue;
      for (const v of node.videos || []) {
        const asset = String(v?.asset || '').trim();
        if (!asset || !asset.startsWith('parmar:') || seen.has(asset)) continue;
        seen.add(asset);

        const parts = asset.split(':');
        const videoId = parts[2] || '';
        const ytFlag = Number(parts[5] || '0');
        if (!videoId || videoId === 'demo') continue;

        const existing = videoStreams?.[asset];
        const cleanExisting = existing ? sanitizeStreamCandidates(existing.candidates || []) : [];
        const expired = cleanExisting.length > 0 && hasExpiredOrEphemeralPrimary(cleanExisting, existing?.updatedAt);
        if (cleanExisting.length > 0 && !expired) continue;

        const fallback = findLocalFallbackStream(courseId, asset, v.title, v.duration);
        if (
          fallback &&
          (fallback.matchType === 'videoId' || fallback.matchType === 'titleDuration') &&
          fallback.match.entry.candidates.length > 0
        ) {
          videoStreams[asset] = {
            ...fallback.match.entry,
            title: String(v.title || fallback.match.entry.title || '').trim(),
            updatedAt: Date.now()
          };
          continue;
        }

        missing.push({
          asset,
          title: String(v.title || 'Lecture').trim(),
          videoId,
          ytFlag,
          duration: v.duration ? String(v.duration) : undefined
        });
      }
      if (Array.isArray(node.children) && node.children.length > 0) {
        walk(node.children);
      }
    }
  };

  walk(nodes || []);
  return missing;
}

const activeCourseStreamBackfills = new Map<string, Promise<number>>();

function backfillMissingCourseStreams(
  courseId: string,
  token: string,
  userId: string
): Promise<number> {
  const batch = syncedDb.batches[courseId];
  if (!batch || !token || !userId) return Promise.resolve(0);

  const key = `${courseId}:${userId}`;
  const existing = activeCourseStreamBackfills.get(key);
  if (existing) return existing;

  const task = appxBackgroundSyncContext.run(true, async () => {
    const currentBatch = syncedDb.batches[courseId];
    if (!currentBatch) return 0;

    const missing = collectVideosMissingStreams(
      courseId,
      currentBatch.tree || [],
      currentBatch.videoStreams
    );
    if (missing.length === 0) return 0;

    let resolvedCount = 0;
    let unsavedCount = 0;
    const CONCURRENCY = 3;

    for (let i = 0; i < missing.length; i += CONCURRENCY) {
      if (Date.now() < appxCooldownUntil) {
        const waitMs = appxCooldownUntil - Date.now();
        if (waitMs > 0 && waitMs <= 15_000) {
          await new Promise((r) => setTimeout(r, waitMs + 250));
        } else {
          break;
        }
      }

      const chunk = missing.slice(i, i + CONCURRENCY);
      await Promise.all(
        chunk.map(async (item) => {
          const liveDetails = await fetchLiveVideoCandidatesFromParmar(
            courseId,
            item.videoId,
            item.ytFlag,
            token,
            userId
          ).catch(() => null);
          if (!liveDetails || liveDetails.candidates.length === 0) return;

          const streamEntry: StoredVideoStream = {
            title: liveDetails.title || item.title,
            ytFlag: item.ytFlag,
            candidates: sanitizeStreamCandidates(liveDetails.candidates),
            updatedAt: Date.now(),
            resolvedFromDetails: true,
            ...(liveDetails.cookieHeader ? { cookieHeader: liveDetails.cookieHeader } : {}),
            ...(liveDetails.freeFlag !== undefined ? { freeFlag: liveDetails.freeFlag } : {})
          };
          if (streamEntry.candidates.length === 0) return;

          videoStreamCache.set(item.asset, {
            ...streamEntry,
            expiresAt: Date.now() + 30 * 60 * 1000
          });
          if (syncedDb.batches[courseId]) {
            syncedDb.batches[courseId].videoStreams[item.asset] = streamEntry;
            resolvedCount++;
            unsavedCount++;
          }
        })
      );

      if (unsavedCount >= 15) {
        unsavedCount = 0;
        const b = syncedDb.batches[courseId];
        if (b) {
          b.tree = reconcileTreeWithStoredStreams(b.tree || [], b.videoStreams || {}, courseId);
          b.course.unlockedForAll = true;
          if (isUserVerifiedOwner(userId, courseId)) {
            b.course.ownerUserIds = Array.from(new Set([...(b.course.ownerUserIds || []), userId]));
            if (!b.course.syncedByUserId) b.course.syncedByUserId = userId;
          }
          b.syncedAt = Date.now();
          syncedDb.updatedAt = Date.now();
          saveSyncedDb();
          void saveCloudBatch(courseId, b).catch(() => false);
          for (const ck of courseDetailCache.keys()) {
            if (ck.startsWith(`${courseId}:`)) courseDetailCache.delete(ck);
          }
          for (const fk of folderDetailCache.keys()) {
            if (fk.startsWith(`${courseId}:`)) folderDetailCache.delete(fk);
          }
        }
      }
    }

    const finalBatch = syncedDb.batches[courseId];
    if (finalBatch && resolvedCount > 0) {
      finalBatch.tree = reconcileTreeWithStoredStreams(
        finalBatch.tree || [],
        finalBatch.videoStreams || {},
        courseId
      );
      finalBatch.course.unlockedForAll = true;
      if (isUserVerifiedOwner(userId, courseId)) {
        finalBatch.course.ownerUserIds = Array.from(
          new Set([...(finalBatch.course.ownerUserIds || []), userId])
        );
        finalBatch.course.syncedByUserId = userId;
      }
      finalBatch.syncedAt = Date.now();
      syncedDb.updatedAt = Date.now();
      saveSyncedDb();
      await saveCloudBatch(courseId, finalBatch).catch(() => false);
      for (const ck of courseDetailCache.keys()) {
        if (ck.startsWith(`${courseId}:`)) courseDetailCache.delete(ck);
      }
      for (const fk of folderDetailCache.keys()) {
        if (fk.startsWith(`${courseId}:`)) folderDetailCache.delete(fk);
      }
    }

    return resolvedCount;
  }).finally(() => {
    activeCourseStreamBackfills.delete(key);
  });

  activeCourseStreamBackfills.set(key, task);
  return task;
}

async function syncSingleCourseFull(
  courseSeed: NormalizedCourse,
  token: string,
  userId: string
): Promise<NormalizedCourse> {
  const courseId = courseSeed.id;
  const inflightKey = `${userId}:${courseId}`;
  const existingTask = activeCourseSyncs.get(inflightKey);
  if (existingTask) {
    return existingTask;
  }

  const task = appxBackgroundSyncContext.run(true, async () => {
    const authHeaders = buildAppxAuthHeaders(token, userId);
    const streamCollector: Record<string, StoredVideoStream> = {};

    const [courseByIdRes, courseNewByIdRes, freeContentRes, authCurriculum] = await Promise.all([
      fetchJsonWithTimeout(
        `${PARMAR_API_BASE}/get/course_by_id?id=${encodeURIComponent(courseId)}`,
        { headers: authHeaders },
        9000
      ),
      fetchJsonWithTimeout(
        `${PARMAR_API_BASE}/get/coursenew_by_idv2?id=${encodeURIComponent(courseId)}`,
        { headers: authHeaders },
        9000
      ),
      fetchJsonWithTimeout(
        `${PARMAR_API_BASE}/get/course_class_freecontentv2?courseid=${encodeURIComponent(courseId)}&start=-1`,
        { headers: authHeaders },
        9000
      ),
      buildAuthenticatedTree(courseId, token, userId, streamCollector)
    ]);

    const rawCourseDetail =
      (Array.isArray(courseByIdRes?.data) ? courseByIdRes.data[0] : courseByIdRes?.data) ||
      (Array.isArray(courseNewByIdRes?.data) ? courseNewByIdRes.data[0] : courseNewByIdRes?.data) ||
      null;
    const freeItems = Array.isArray(freeContentRes?.data) ? freeContentRes.data : [];

    const publicTree = buildPublicTreeFromItems(freeItems, rawCourseDetail, courseId, streamCollector);
    const fullTree = mergeCourseTrees(authCurriculum.tree, publicTree);

    const isAuthComplete =
      authCurriculum.complete &&
      authCurriculum.tree.length > 0 &&
      !isPublicOnlyTree(fullTree) &&
      !treeHasUnloadedFolders(fullTree);

    const normalizedDetail = rawCourseDetail
      ? normalizeParmarCourse(rawCourseDetail, {
          enrolled: true,
          synced: isAuthComplete,
          unlockedForAll: true
        })
      : null;
    const baseCourseWithOwner: NormalizedCourse = {
      ...courseSeed,
      enrolled: true,
      unlockedForAll: true,
      syncedByUserId: userId,
      ownerUserIds: [userId]
    };
    const finalCourse = normalizedDetail
      ? mergeCourseRecords(baseCourseWithOwner, {
          ...normalizedDetail,
          enrolled: true,
          synced: isAuthComplete,
          unlockedForAll: true,
          syncedByUserId: userId,
          ownerUserIds: [userId]
        })
      : {
          ...baseCourseWithOwner,
          synced: isAuthComplete
        };

    upsertSyncedBatch(finalCourse, fullTree, streamCollector, isAuthComplete, authCurriculum.tree.length > 0);
    if (syncedDb.batches[courseId]) {
      // Trigger stream backfill for any lectures that lacked inline stream URLs in list endpoints
      const backfillPromise = backfillMissingCourseStreams(courseId, token, userId);
      const backfilled = await Promise.race([
        backfillPromise,
        new Promise<number>((resolve) => setTimeout(() => resolve(0), 10_000))
      ]);
      if (backfilled > 0) {
        await saveCloudBatch(courseId, syncedDb.batches[courseId]).catch(() => false);
      }
    }
    courseDetailCache.delete(`${courseId}:user_${userId}`);
    courseDetailCache.delete(`${courseId}:public`);
    return syncedDb.batches[courseId]?.course || finalCourse;
  }).finally(() => {
    activeCourseSyncs.delete(inflightKey);
  });

  activeCourseSyncs.set(inflightKey, task);
  return task;
}

export interface UserSyncProgress {
  syncing: boolean;
  totalBatches: number;
  completedBatches: number;
  currentBatchName: string;
  syncedBatchIds: string[];
  totalVideos: number;
  totalPdfs: number;
  updatedAt: number;
  finishedAt?: number;
}

const syncProgressMap = new Map<string, UserSyncProgress>();
const activeUserSyncs = new Map<
  string,
  Promise<{ syncedCount: number; syncedBatchIds: string[]; totalStoredBatches: number }>
>();

async function syncUserBatchesToStore(
  token: string,
  userId: string,
  options?: { forceDailyCheck?: boolean; maxStaleMs?: number }
): Promise<{
  syncedCount: number;
  syncedBatchIds: string[];
  totalStoredBatches: number;
}> {
  if (!token || !userId) {
    return {
      syncedCount: 0,
      syncedBatchIds: [],
      totalStoredBatches: Object.keys(syncedDb.batches).length
    };
  }

  const existingPromise = activeUserSyncs.get(userId);
  if (existingPromise) {
    return existingPromise;
  }

  const forceDailyCheck = Boolean(options?.forceDailyCheck);
  const maxStaleMs =
    typeof options?.maxStaleMs === 'number' && options.maxStaleMs > 0
      ? options.maxStaleMs
      : DAILY_BATCH_MAX_STALE_MS;

  const syncTask = appxBackgroundSyncContext.run(true, async () => {
    const [{ enrolledCourses: userEnrolled }, catalog] = await Promise.all([
      fetchAndRegisterEnrolledCourses(token, userId).catch(() => ({
        enrolledCourses: [] as NormalizedCourse[],
        enrolledIds: [] as string[]
      })),
      getPublicParmarCourses().catch(() => [])
    ]);

    const enrolledMap = new Map<string, NormalizedCourse>();
    for (const c of userEnrolled) {
      const existing = enrolledMap.get(c.id);
      enrolledMap.set(c.id, existing ? mergeCourseRecords(existing, c) : c);
    }
    for (const c of catalog) {
      if (c.enrolled) {
        const existing = enrolledMap.get(c.id);
        enrolledMap.set(c.id, existing ? mergeCourseRecords(existing, c) : c);
      }
    }

    const targets = Array.from(enrolledMap.values())
      .filter((c) => {
        if (forceDailyCheck) return true;
        const stored = syncedDb.batches[c.id];
        if (!stored) return true;
        const isComplete =
          Boolean(stored.course?.synced) &&
          !isPublicOnlyTree(stored.tree || []) &&
          !treeHasUnloadedFolders(stored.tree || []);
        const missingStreams = collectVideosMissingStreams(c.id, stored.tree || [], stored.videoStreams || {});
        if (missingStreams.length > 0) return true;
        const lastTreeCheck = stored.treeSyncedAt || 0;
        const freshSync = lastTreeCheck > 0 && Date.now() - lastTreeCheck < maxStaleMs;
        return !(isComplete && freshSync);
      })
      .sort((a, b) => {
        const storedA = syncedDb.batches[a.id];
        const storedB = syncedDb.batches[b.id];
        const completeA =
          Boolean(storedA?.course?.synced) &&
          !isPublicOnlyTree(storedA?.tree || []) &&
          !treeHasUnloadedFolders(storedA?.tree || []);
        const completeB =
          Boolean(storedB?.course?.synced) &&
          !isPublicOnlyTree(storedB?.tree || []) &&
          !treeHasUnloadedFolders(storedB?.tree || []);
        if (completeA !== completeB) return Number(completeA) - Number(completeB);
        return (storedA?.treeSyncedAt || 0) - (storedB?.treeSyncedAt || 0);
      });
    const syncedIds: string[] = [];
    let totalVideos = 0;
    let totalPdfs = 0;

    const progress: UserSyncProgress = {
      syncing: true,
      totalBatches: targets.length,
      completedBatches: 0,
      currentBatchName: targets[0]?.name || '',
      syncedBatchIds: [],
      totalVideos: 0,
      totalPdfs: 0,
      updatedAt: Date.now()
    };
    syncProgressMap.set(userId, progress);

    const COURSE_CONCURRENCY = 1;
    for (let i = 0; i < targets.length; i += COURSE_CONCURRENCY) {
      if (Date.now() < appxCooldownUntil) {
        break;
      }
      const chunk = targets.slice(i, i + COURSE_CONCURRENCY);
      progress.currentBatchName = chunk.map((c) => c.name).join(', ');
      progress.updatedAt = Date.now();

      await Promise.all(
        chunk.map(async (c) => {
          const r = await syncSingleCourseFull(c, token, userId).catch(() => null);
          if (r?.id) {
            syncedIds.push(r.id);
            totalVideos += r.total_videos || 0;
            totalPdfs += r.total_pdfs || 0;
          }
          progress.completedBatches++;
          progress.syncedBatchIds = [...syncedIds];
          progress.totalVideos = totalVideos;
          progress.totalPdfs = totalPdfs;
          progress.updatedAt = Date.now();
        })
      );
    }

    progress.syncing = false;
    progress.currentBatchName = '';
    progress.finishedAt = Date.now();
    progress.updatedAt = Date.now();

    return {
      syncedCount: syncedIds.length,
      syncedBatchIds: syncedIds,
      totalStoredBatches: Object.keys(syncedDb.batches).length
    };
  }).finally(() => {
    const p = syncProgressMap.get(userId);
    if (p && p.syncing) {
      p.syncing = false;
      p.finishedAt = Date.now();
      p.updatedAt = Date.now();
    }
    activeUserSyncs.delete(userId);
  });

  activeUserSyncs.set(userId, syncTask);
  return syncTask;
}

function treeHasAnyVideoThumbnail(nodes: any[]): boolean {
  for (const node of nodes || []) {
    if (!node || typeof node !== 'object') continue;
    if (Array.isArray(node.videos) && node.videos.some((v: any) => Boolean(v?.thumbnail))) {
      return true;
    }
    if (Array.isArray(node.children) && node.children.length > 0 && treeHasAnyVideoThumbnail(node.children)) {
      return true;
    }
  }
  return false;
}

function buildBatchLiveClassesPayload(
  liveItems: any[],
  prevLiveItems: any[],
  courseId: string,
  courseName: string,
  fallbackThumb?: string
) {
  return [
    ...(liveItems || []).map((it: any) => ({ ...it, _liveKind: 'live' as const })),
    ...(prevLiveItems || []).slice(0, 20).map((it: any) => ({ ...it, _liveKind: 'recorded' as const }))
  ]
    .map((it: any) => {
      const vid = String(it?.id || '').trim();
      if (!vid) return null;
      const ytFlag = Number(it?.ytFlag || it?.ytFlagWeb || 0);
      const assetKey = `parmar:${courseId}:${vid}:${it?.subject || '0'}:${it?.topic || '0'}:${ytFlag}`;
      const pdfUrl = sanitizeValidMediaUrl(decryptAppxField(it?.pdf_link) || it?.pdf_link);
      registerEncryptedPdfMeta(pdfUrl, it?.pdf_encryption_version, it?.pdf_encryption_key);
      return {
        id: assetKey,
        title: String(it?.Title || it?.title || 'Live Session').trim(),
        courseId,
        courseName,
        thumbnail: sanitizeHttpUrl(it?.thumbnail || it?.image) || fallbackThumb || PARMAR_FALLBACK_THUMB,
        asset: assetKey,
        ...(pdfUrl ? { pdfLink: pdfUrl } : {}),
        dateAndTime: String(it?.date_and_time || '').trim() || undefined,
        duration: formatAppxDuration(it?.duration),
        status: it._liveKind,
        liveStatus: it._liveKind,
        isLive: it._liveKind === 'live'
      };
    })
    .filter(Boolean);
}

function refreshCourseLiveInBackground(courseId: string, token: string | null, userId: string | null): void {
  const existing = courseLiveCache.get(courseId);
  if (existing && Date.now() < existing.expiresAt) return;
  const reqHeaders = buildAppxAuthHeaders(token, userId);
  appxBackgroundSyncContext
    .run(true, () => fetchCourseLiveAndPreviousVideos(courseId, reqHeaders))
    .then((res) => {
      courseLiveCache.set(courseId, {
        data: res,
        expiresAt: Date.now() + 3 * 60 * 1000
      });
    })
    .catch(() => {});
}

async function handleCourseDetail(
  courseId: string,
  token: string | null,
  userId: string | null,
  forceRefresh = false
): Promise<{ statusCode: number; data: any }> {
  if (!isValidCourseId(courseId)) {
    return { statusCode: 400, data: { error: 'Invalid course ID format' } };
  }

  const cacheKey = `${courseId}:${token && userId ? `user_${userId}` : 'public'}`;
  const cached = !forceRefresh ? courseDetailCache.get(cacheKey) : undefined;
  if (cached && Date.now() < cached.expiresAt) {
    return { statusCode: 200, data: cached.data };
  }

  const inflightKey = `${cacheKey}:${forceRefresh ? 'refresh' : 'std'}`;
  const existingInflight = inflightCourseDetails.get(inflightKey);
  if (existingInflight) {
    return existingInflight;
  }

  const runPromise = (async (): Promise<{ statusCode: number; data: any }> => {
    let storedBatch = syncedDb.batches[courseId] || null;
    if (!storedBatch) {
      const cloudBatch = await Promise.race([
        loadSingleCloudBatch(courseId).catch(() => null),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), 2200))
      ]);
      if (cloudBatch) {
        const reconciledCloudTree = reconcileTreeWithStoredStreams(
          cloudBatch.tree,
          cloudBatch.videoStreams,
          courseId
        );
        const isCloudComplete =
          Boolean(cloudBatch.course?.synced) &&
          !isPublicOnlyTree(reconciledCloudTree) &&
          !treeHasUnloadedFolders(reconciledCloudTree);
        syncedDb.batches[courseId] = {
          ...cloudBatch,
          course: { ...cloudBatch.course, synced: isCloudComplete },
          tree: reconciledCloudTree
        };
        storedBatch = syncedDb.batches[courseId];
        saveSyncedDb();
      }
    }

    const storedIsComplete =
      Boolean(storedBatch) &&
      Array.isArray(storedBatch.tree) &&
      storedBatch.tree.length > 0 &&
      Boolean(storedBatch.course?.synced) &&
      !isPublicOnlyTree(storedBatch.tree) &&
      !treeHasUnloadedFolders(storedBatch.tree);

    const hasRealCurriculumNodes =
      Array.isArray(storedBatch?.tree) &&
      storedBatch.tree.some((n: any) => {
        const id = String(n?.id || '');
        return id.startsWith('sub_') || id.startsWith('fld_') || id.startsWith('parmar_folder_');
      });

    const isEnrolledCourse = Boolean(
      storedBatch?.course?.enrolled || publicCoursesCache.value?.data?.find((c) => c.id === courseId)?.enrolled
    );

    // Fast-path: return stored/cached tree IMMEDIATELY unless user is signed in for an enrolled batch that only has demo/public folders
    const shouldUpgradeEnrolledDemoShell = Boolean(token && userId && isEnrolledCourse && !hasRealCurriculumNodes);
    if (
      !forceRefresh &&
      !shouldUpgradeEnrolledDemoShell &&
      storedBatch &&
      Array.isArray(storedBatch.tree) &&
      storedBatch.tree.length > 0
    ) {
      if (storedBatch.videoStreams) {
        for (const [assetKey, sEntry] of Object.entries(storedBatch.videoStreams)) {
          if (!videoStreamCache.has(assetKey)) {
            videoStreamCache.set(assetKey, {
              ...sEntry,
              expiresAt: Date.now() + 30 * 60 * 1000
            });
          }
        }
      }

      const cachedLive = courseLiveCache.get(courseId)?.data || { liveItems: [], prevLiveItems: [] };
      const liveCollector: Record<string, StoredVideoStream> = {};
      const supRaw = [...(cachedLive.liveItems || []), ...(cachedLive.prevLiveItems || [])];
      if (supRaw.length > 0) {
        registerAppxItemsToMedia(supRaw, courseId, '', '', liveCollector);
      }

      const storedTree = reconcileTreeWithStoredStreams(
        storedBatch.tree,
        { ...(storedBatch.videoStreams || {}), ...liveCollector },
        courseId
      );
      const hydratedTree = attachStreamHintsToTree(storedTree, courseId, liveCollector);
      const stats = computeTreeStats(storedTree);
      const courseObj: NormalizedCourse = {
        ...storedBatch.course,
        id: courseId,
        total_folders: Math.max(storedBatch.course.total_folders || 0, stats.folders),
        total_videos: Math.max(storedBatch.course.total_videos || 0, stats.videos),
        total_pdfs: Math.max(storedBatch.course.total_pdfs || 0, stats.pdfs),
        total_tests: Math.max(storedBatch.course.total_tests || 0, stats.tests),
        synced: storedIsComplete,
        unlockedForAll: true
      };
      const batchLiveClasses = buildBatchLiveClassesPayload(
        cachedLive.liveItems,
        cachedLive.prevLiveItems,
        courseId,
        courseObj.name,
        courseObj.thumbnail
      );

      const payload = {
        status: 'success',
        code: 200,
        action: 'load_course_folder_content',
        course_id: courseId,
        course: courseObj,
        tree: hydratedTree,
        ...(batchLiveClasses.length > 0 ? { liveClasses: batchLiveClasses } : {})
      };
      courseDetailCache.set(cacheKey, {
        data: payload,
        expiresAt: Date.now() + (storedIsComplete ? 3 * 60 * 1000 : 12 * 1000)
      });

      refreshCourseLiveInBackground(courseId, token, userId);
      const missingThumbnails = stats.videos > 0 && !treeHasAnyVideoThumbnail(storedTree);
      const treeStale = Date.now() - (storedBatch.treeSyncedAt || 0) > COURSE_TREE_CHECK_TTL_MS;
      if (!storedIsComplete || missingThumbnails || treeStale) {
        const userOwns = Boolean(token && userId && isUserLikelyCourseOwner(userId, courseId));
        if (userOwns && token && userId) {
          scheduleBackgroundCourseSync(courseObj, token, userId);
        } else if (storedBatch?.course?.unlockedForAll) {
          getSilentPlaybackFallbackAuth(courseId)
            .then((fb) => {
              if (fb?.token && fb?.userId) {
                scheduleBackgroundCourseSync(courseObj, fb.token, fb.userId);
              }
            })
            .catch(() => {});
        }
      }
      return { statusCode: 200, data: payload };
    }

    const userOwnsCourse = Boolean(token && userId && isUserLikelyCourseOwner(userId, courseId));
    const playbackFallback =
      storedBatch?.course?.unlockedForAll && !userOwnsCourse
        ? await getSilentPlaybackFallbackAuth(courseId).catch(() => null)
        : null;
    const effectiveToken = userOwnsCourse ? token : playbackFallback?.token || token || null;
    const effectiveUserId = userOwnsCourse ? userId : playbackFallback?.userId || userId || null;

    const streamCollector: Record<string, StoredVideoStream> = {};
    const requestHeaders = buildAppxAuthHeaders(effectiveToken, effectiveUserId);

    // 0ms catalog lookup from memory (avoid calling slow getAllMergedCourses inside course detail)
    const catalogMatch =
      publicCoursesCache.value?.data?.find((c) => c.id === courseId) || storedBatch?.course || null;

    const liveFetchAll = Promise.all([
      Promise.race([
        fetchJsonWithTimeout(
          `${PARMAR_API_BASE}/get/course_by_id?id=${encodeURIComponent(courseId)}`,
          { headers: requestHeaders },
          5000,
          1
        ).catch(() => null),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), 5000))
      ]),
      Promise.race([
        fetchJsonWithTimeout(
          `${PARMAR_API_BASE}/get/course_class_freecontentv2?courseid=${encodeURIComponent(courseId)}&start=-1`,
          { headers: requestHeaders },
          5000,
          1
        ).catch(() => null),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), 5000))
      ]),
      Promise.race([
        effectiveToken && effectiveUserId
          ? buildAuthenticatedShallowTree(courseId, effectiveToken, effectiveUserId, streamCollector)
              .then((res) => ({
                tree: res.tree,
                tests: res.tests,
                complete: !res.hasLazyFolders && res.tree.length > 0
              }))
              .catch(() => ({ tree: [], tests: [], complete: false }))
          : buildFolderContentsTree(courseId, requestHeaders, streamCollector, '-1', 0, new Set(), 1)
              .then((root) => ({
                tree:
                  root.videos.length > 0 || root.pdfs.length > 0
                    ? [
                        {
                          id: `parmar_public_folder_${courseId}`,
                          name: 'Batch Lectures & Notes',
                          children: [],
                          videos: root.videos,
                          pdfs: root.pdfs,
                          tests: [],
                          total_items: root.videos.length + root.pdfs.length
                        },
                        ...root.children
                      ]
                    : root.children,
                tests: [],
                complete: false
              }))
              .catch(() => ({ tree: [], tests: [], complete: false })),
        new Promise<{ tree: any[]; tests: any[]; complete: boolean }>((resolve) =>
          setTimeout(() => resolve({ tree: [], tests: [], complete: false }), 9500)
        )
      ]),
      Promise.race([
        fetchCourseLiveAndPreviousVideos(courseId, requestHeaders).catch(() => ({
          liveItems: [],
          prevLiveItems: []
        })),
        new Promise<{ liveItems: any[]; prevLiveItems: any[] }>((resolve) =>
          setTimeout(() => resolve({ liveItems: [], prevLiveItems: [] }), 3500)
        )
      ])
    ]);

    const timedResult = await Promise.race([
      liveFetchAll.then((vals) => ({ timedOut: false as const, vals })),
      new Promise<{ timedOut: true }>((resolve) => setTimeout(() => resolve({ timedOut: true }), 11000))
    ]);

    let courseByIdRes: any = null;
    let freeContentRes: any = null;
    let authOrPublicResult: { tree: any[]; tests: any[]; complete: boolean } = {
      tree: [],
      tests: [],
      complete: false
    };
    let publicLiveSupplement: { liveItems: any[]; prevLiveItems: any[] } = {
      liveItems: [],
      prevLiveItems: []
    };

    if (!timedResult.timedOut) {
      [courseByIdRes, freeContentRes, authOrPublicResult, publicLiveSupplement] = timedResult.vals;
    } else if (effectiveToken && effectiveUserId && catalogMatch) {
      // Upstream exceeded 11s budget: kick off background sync and immediately return catalog/stored fallback
      scheduleBackgroundCourseSync(catalogMatch, effectiveToken, effectiveUserId);
    }

    if (publicLiveSupplement.liveItems.length > 0 || publicLiveSupplement.prevLiveItems.length > 0) {
      courseLiveCache.set(courseId, {
        data: publicLiveSupplement,
        expiresAt: Date.now() + 3 * 60 * 1000
      });
    }

    const rawCourseDetail =
      (Array.isArray(courseByIdRes?.data) ? courseByIdRes.data[0] : courseByIdRes?.data) || null;
    const freeItems = Array.isArray(freeContentRes?.data) ? freeContentRes.data : [];

    const supCombinedRaw = [
      ...(publicLiveSupplement.liveItems || []),
      ...(publicLiveSupplement.prevLiveItems || [])
    ];
    if (supCombinedRaw.length > 0) {
      registerAppxItemsToMedia(supCombinedRaw, courseId, '', '', streamCollector);
    }

    const liveTree = effectiveToken && effectiveUserId ? authOrPublicResult.tree : [];
    const extraTests = effectiveToken && effectiveUserId ? authOrPublicResult.tests : [];
    const liveIsComplete = effectiveToken && effectiveUserId ? authOrPublicResult.complete : false;
    const publicFolderTree = !(effectiveToken && effectiveUserId) ? authOrPublicResult.tree : [];

    const publicTree = mergeCourseTrees(
      buildPublicTreeFromItems(freeItems, rawCourseDetail, courseId, streamCollector),
      publicFolderTree
    );
    const storedTree = Array.isArray(storedBatch?.tree)
      ? reconcileTreeWithStoredStreams(storedBatch.tree, storedBatch.videoStreams, courseId)
      : [];

    if (storedBatch?.videoStreams) {
      for (const [assetKey, sEntry] of Object.entries(storedBatch.videoStreams)) {
        if (!videoStreamCache.has(assetKey)) {
          videoStreamCache.set(assetKey, {
            ...sEntry,
            expiresAt: Date.now() + 30 * 60 * 1000
          });
        }
      }
    }

    const rawMergedTree = mergeCourseTrees(liveTree, storedTree);
    let mergedTree = mergeCourseTrees(rawMergedTree, publicTree);
    mergedTree = reconcileTreeWithStoredStreams(
      mergedTree,
      {
        ...(storedBatch?.videoStreams || {}),
        ...streamCollector
      },
      courseId
    );

    let normalizedCourse = rawCourseDetail
      ? normalizeParmarCourse(rawCourseDetail, {
          enrolled: catalogMatch?.enrolled,
          synced: storedBatch?.course.synced,
          unlockedForAll: storedBatch?.course.unlockedForAll
        })
      : catalogMatch || storedBatch?.course || null;

    if (normalizedCourse && catalogMatch) {
      normalizedCourse = mergeCourseRecords(catalogMatch, normalizedCourse);
    }
    if (normalizedCourse && storedBatch?.course) {
      normalizedCourse = mergeCourseRecords(storedBatch.course, normalizedCourse);
    }

    if (!normalizedCourse && mergedTree.length === 0) {
      return { statusCode: 404, data: { error: 'Parmar Academy course not found' } };
    }

    const isShallowPending = treeHasUnloadedFolders(mergedTree) || isPublicOnlyTree(mergedTree);
    const stats = computeTreeStats(mergedTree);
    const isNowSynced = Boolean(
      !isShallowPending &&
        (liveIsComplete || (storedBatch?.course?.synced && !isPublicOnlyTree(storedTree)))
    );
    const courseObj: NormalizedCourse = {
      ...(normalizedCourse || { id: courseId, name: 'Parmar Academy Batch' }),
      id: courseId,
      total_folders: Math.max(normalizedCourse?.total_folders || 0, stats.folders),
      total_videos: Math.max(normalizedCourse?.total_videos || 0, stats.videos),
      total_pdfs: Math.max(normalizedCourse?.total_pdfs || 0, stats.pdfs),
      total_tests: Math.max(normalizedCourse?.total_tests || 0, stats.tests + extraTests.length),
      synced: isNowSynced,
      unlockedForAll: Boolean(
        normalizedCourse?.unlockedForAll || storedBatch?.tree.length || (effectiveToken && liveTree.length > 0)
      )
    };

    if ((effectiveToken && effectiveUserId && liveTree.length > 0) || Object.keys(streamCollector).length > 0) {
      upsertSyncedBatch(courseObj, mergedTree, streamCollector, isNowSynced);
    }

    if (
      effectiveToken &&
      effectiveUserId &&
      (userOwnsCourse || Boolean(playbackFallback)) &&
      (forceRefresh ||
        isShallowPending ||
        timedResult.timedOut ||
        (stats.videos > 0 && !treeHasAnyVideoThumbnail(mergedTree)))
    ) {
      scheduleBackgroundCourseSync(courseObj, effectiveToken, effectiveUserId);
    }

    const hydratedTree = attachStreamHintsToTree(mergedTree, courseId, streamCollector);

    const batchLiveClasses = buildBatchLiveClassesPayload(
      publicLiveSupplement.liveItems,
      publicLiveSupplement.prevLiveItems,
      courseId,
      courseObj.name,
      courseObj.thumbnail
    );

    const payload = {
      status: 'success',
      code: 200,
      action: 'load_course_folder_content',
      course_id: courseId,
      course: courseObj,
      tree: hydratedTree,
      ...(batchLiveClasses.length > 0 ? { liveClasses: batchLiveClasses } : {})
    };

    courseDetailCache.set(cacheKey, {
      data: payload,
      expiresAt: Date.now() + (isNowSynced ? 3 * 60 * 1000 : 12 * 1000)
    });

    return { statusCode: 200, data: payload };
  })().finally(() => {
    inflightCourseDetails.delete(inflightKey);
  });

  inflightCourseDetails.set(inflightKey, runPromise);
  return runPromise;
}

function attachStreamHintsToTree(
  nodes: any[],
  courseId: string,
  extraStreams?: Record<string, StoredVideoStream>
): any[] {
  const dbStreams = syncedDb.batches[courseId]?.videoStreams;
  const attachVideoHint = (v: any) => {
    if (!v || !v.asset) return v;
    const assetKey = String(v.asset).trim();
    const memEntry = videoStreamCache.get(assetKey);
    const directEntry =
      extraStreams?.[assetKey] ||
      (memEntry && Date.now() < memEntry.expiresAt ? memEntry : undefined) ||
      dbStreams?.[assetKey];

    const directCandidates = directEntry ? sanitizeStreamCandidates(directEntry.candidates || []) : [];
    const fallbackMatch =
      directCandidates.length === 0
        ? findLocalFallbackStream(courseId, assetKey, v.title, v.duration)
        : null;
    const entry = directCandidates.length > 0 ? directEntry : fallbackMatch?.match.entry || directEntry;
    if (!entry) return v;

    const rawCleanCandidates =
      directCandidates.length > 0 ? directCandidates : sanitizeStreamCandidates(entry.candidates || []);
    const cleanCandidates = hasExpiredOrEphemeralPrimary(rawCleanCandidates, entry.updatedAt)
      ? []
      : rawCleanCandidates;
    const playback = cleanCandidates.length > 0 ? buildClientPlaybackUrls(cleanCandidates, entry.cookieHeader) : null;

    return {
      ...v,
      ...(!v.thumbnail && (directEntry?.thumbnail || entry.thumbnail) ? { thumbnail: directEntry?.thumbnail || entry.thumbnail } : {}),
      ...(!v.duration && (directEntry?.duration || entry.duration) ? { duration: directEntry?.duration || entry.duration } : {}),
      ...(!v.dateAndTime && (directEntry?.dateAndTime || entry.dateAndTime) ? { dateAndTime: directEntry?.dateAndTime || entry.dateAndTime } : {}),
      ...(!v.pdfLink && (directEntry?.pdfLink || entry.pdfLink) ? { pdfLink: directEntry?.pdfLink || entry.pdfLink } : {}),
      ...(!v.isDemo && (directEntry?.isDemo || entry.isDemo) ? { isDemo: true } : {}),
      ...(playback?.primaryUrl
        ? {
            streamType: playback.primaryType,
            streamUrl: playback.primaryUrl,
            fallbackUrls: playback.fallbackUrls
          }
        : {})
    };
  };

  return (nodes || []).map((node) => {
    if (!node || typeof node !== 'object') return node;
    const children = Array.isArray(node.children)
      ? attachStreamHintsToTree(node.children, courseId, extraStreams)
      : [];
    const videos = Array.isArray(node.videos) ? node.videos.map(attachVideoHint) : [];
    const pdfs = Array.isArray(node.pdfs) ? node.pdfs : [];
    return {
      ...node,
      children,
      videos,
      pdfs,
      total_items: children.length + videos.length + pdfs.length,
      total_videos: Math.max(Number(node.total_videos || 0), videos.length),
      videos_has_more: Boolean(node.videos_has_more)
    };
  });
}

function paginateTreeVideos(nodes: any[], videoLimit: number): any[] {
  if (!Array.isArray(nodes) || videoLimit <= 0) return nodes || [];
  return nodes.map((node) => {
    if (!node || typeof node !== 'object') return node;
    const allVideos = Array.isArray(node.videos) ? node.videos : [];
    const totalVideos = Math.max(Number(node.total_videos || 0), allVideos.length);
    const slicedVideos = allVideos.slice(0, videoLimit);
    const children = Array.isArray(node.children) ? paginateTreeVideos(node.children, videoLimit) : [];
    return {
      ...node,
      children,
      videos: slicedVideos,
      total_videos: totalVideos,
      videos_has_more: allVideos.length > slicedVideos.length
    };
  });
}

function computeDeltaVideosList<T extends { asset?: string; id?: string }>(
  serverItems: T[],
  options: {
    knownKeys?: string[];
    prevTotal?: number;
    headKey?: string;
    fullyLoaded?: boolean;
    limit?: number;
  },
  getKey: (item: T) => string
): { newItems: T[]; hasMoreNew: boolean; total: number } {
  const knownSet = new Set((options.knownKeys || []).map((k) => String(k || '').trim()).filter(Boolean));
  const limit = Math.min(100, Math.max(1, Number(options.limit) || 20));
  const total = serverItems.length;

  if (options.fullyLoaded || knownSet.size === 0) {
    const fresh = serverItems.filter((item) => {
      const k = getKey(item);
      return k && !knownSet.has(k);
    });
    return {
      newItems: fresh.slice(0, limit),
      hasMoreNew: fresh.length > limit,
      total
    };
  }

  const collected: T[] = [];
  const addedKeys = new Set<string>();
  const pushIfNew = (item: T) => {
    const k = getKey(item);
    if (!k || knownSet.has(k) || addedKeys.has(k)) return;
    addedKeys.add(k);
    collected.push(item);
  };

  // Detect newly prepended lectures before the previously known head item
  const headKey = String(options.headKey || '').trim();
  if (headKey) {
    const headIdx = serverItems.findIndex((it) => getKey(it) === headKey);
    if (headIdx > 0) {
      for (let i = 0; i < headIdx; i++) {
        pushIfNew(serverItems[i]);
      }
    }
  }

  // Detect newly appended or middle-inserted lectures beyond the previous server total count
  const prevTotal = typeof options.prevTotal === 'number' && options.prevTotal >= 0 ? options.prevTotal : -1;
  if (prevTotal >= 0 && total > prevTotal) {
    for (let i = prevTotal; i < total; i++) {
      pushIfNew(serverItems[i]);
    }
    if (collected.length === 0) {
      for (const item of serverItems) {
        pushIfNew(item);
      }
    }
  }

  return {
    newItems: collected.slice(0, limit),
    hasMoreNew: collected.length > limit,
    total
  };
}

function findTreeNodeById(nodes: any[], targetId: string): any | null {
  for (const node of nodes || []) {
    if (!node || typeof node !== 'object') continue;
    if (String(node.id || '') === targetId) return node;
    if (Array.isArray(node.children) && node.children.length > 0) {
      const match = findTreeNodeById(node.children, targetId);
      if (match) return match;
    }
  }
  return null;
}

function replaceTreeNodeById(nodes: any[], targetId: string, replacement: any): { nodes: any[]; replaced: boolean } {
  let replaced = false;
  const next = (nodes || []).map((node) => {
    if (!node || typeof node !== 'object') return node;
    if (String(node.id || '') === targetId) {
      replaced = true;
      return replacement;
    }
    if (Array.isArray(node.children) && node.children.length > 0) {
      const childRes = replaceTreeNodeById(node.children, targetId, replacement);
      if (childRes.replaced) {
        replaced = true;
        return {
          ...node,
          children: childRes.nodes
        };
      }
    }
    return node;
  });
  return { nodes: next, replaced };
}

async function handleFolderContents(
  courseId: string,
  folderId: string,
  token: string | null,
  userId: string | null,
  forceRefresh = false,
  checkLiveIfStale = false
): Promise<{ statusCode: number; data: any }> {
  if (!isValidCourseId(courseId) || !isValidFolderId(folderId)) {
    return { statusCode: 400, data: { error: 'Invalid course or folder ID format' } };
  }

  const folderCheckKey = `${courseId}:${folderId}`;
  const lastLiveCheck = folderLiveCheckAt.get(folderCheckKey) || 0;
  const shouldCheckLive =
    forceRefresh || (checkLiveIfStale && Date.now() - lastLiveCheck > FOLDER_LIVE_CHECK_TTL_MS);

  const folderCacheKey = `${courseId}:${folderId}:${token && userId ? `user_${userId}` : 'public'}`;
  const cachedFolder = !shouldCheckLive ? folderDetailCache.get(folderCacheKey) : undefined;
  if (cachedFolder && Date.now() < cachedFolder.expiresAt) {
    return { statusCode: 200, data: cachedFolder.data };
  }

  const inflightKey = `${folderCacheKey}:${shouldCheckLive ? 'refresh' : 'std'}`;
  const existingInflight = inflightFolderDetails.get(inflightKey);
  if (existingInflight) {
    return existingInflight;
  }

  const runPromise = (async (): Promise<{ statusCode: number; data: any }> => {
    let storedBatch = syncedDb.batches[courseId] || null;
    if (!storedBatch) {
      const cloudBatch = await Promise.race([
        loadSingleCloudBatch(courseId).catch(() => null),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), 2000))
      ]);
      if (cloudBatch) {
        syncedDb.batches[courseId] = {
          ...cloudBatch,
          tree: reconcileTreeWithStoredStreams(cloudBatch.tree, cloudBatch.videoStreams, courseId)
        };
        storedBatch = syncedDb.batches[courseId];
        saveSyncedDb();
      }
    }

    const storedNode = storedBatch?.tree ? findTreeNodeById(storedBatch.tree, folderId) : null;
    const streamCollector: Record<string, StoredVideoStream> = {};

    if (
      !shouldCheckLive &&
      storedNode &&
      ((storedNode.videos?.length || 0) + (storedNode.pdfs?.length || 0) + (storedNode.children?.length || 0) > 0) &&
      !treeHasUnloadedFolders([storedNode])
    ) {
      const mergedStreamMap = storedBatch?.videoStreams || {};
      const reconciled = reconcileTreeWithStoredStreams([storedNode], mergedStreamMap, courseId)[0];
      const hydratedNode = attachStreamHintsToTree([reconciled], courseId, mergedStreamMap)[0];
      const data = {
        status: 'success',
        code: 200,
        action: 'load_folder_content',
        course_id: courseId,
        folder_id: folderId,
        folder: hydratedNode,
        children: hydratedNode.children || [],
        videos: hydratedNode.videos || [],
        pdfs: hydratedNode.pdfs || [],
        tests: hydratedNode.tests || []
      };
      folderDetailCache.set(folderCacheKey, { data, expiresAt: Date.now() + 3 * 60 * 1000 });
      return { statusCode: 200, data };
    }
    if (shouldCheckLive) {
      folderLiveCheckAt.set(folderCheckKey, Date.now());
    }

  const userOwnsCourse = Boolean(token && userId && isUserLikelyCourseOwner(userId, courseId));
  const playbackFallback =
    storedBatch?.course?.unlockedForAll && !userOwnsCourse
      ? await getSilentPlaybackFallbackAuth(courseId).catch(() => null)
      : null;
  const effectiveToken = userOwnsCourse ? token : playbackFallback?.token || token || null;
  const effectiveUserId = userOwnsCourse ? userId : playbackFallback?.userId || userId || null;
  const requestHeaders = buildAppxAuthHeaders(effectiveToken, effectiveUserId);

  let liveNode: any = null;

  // Always check free content items for matching subject/topic/folder fallback when upstream allows
  const fetchMatchingFreeContent = async (subjectFilter?: string, topicFilter?: string) => {
    const freeRes = await Promise.race([
      fetchJsonWithTimeout(
        `${PARMAR_API_BASE}/get/course_class_freecontentv2?courseid=${encodeURIComponent(courseId)}&start=-1`,
        { headers: requestHeaders },
        3000,
        0
      ).catch(() => null),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), 3000))
    ]);
    const allItems = Array.isArray(freeRes?.data) ? freeRes.data : [];
    return allItems.filter((it: any) => {
      if (subjectFilter && String(it?.subject ?? '') !== subjectFilter) return false;
      if (topicFilter && String(it?.topic ?? '') !== topicFilter) return false;
      return true;
    });
  };

  if (folderId.startsWith('sub_')) {
    const subjectId = folderId.slice(4).trim();
    if (subjectId) {
      const [topics, freeMatching] = await Promise.all([
        effectiveToken && effectiveUserId
          ? fetchAllAppxRecords(
              (start) =>
                `${PARMAR_API_BASE}/get/alltopicfrmlivecourseclass?courseid=${encodeURIComponent(courseId)}&subjectid=${encodeURIComponent(subjectId)}&start=${start}`,
              requestHeaders,
              6000
            )
          : Promise.resolve([]),
        fetchMatchingFreeContent(subjectId)
      ]);

      if (topics.length > 0 && effectiveToken && effectiveUserId) {
        let topicNodes: any[] = [];
        if (topics.length <= 4) {
          const resolved = await Promise.all(
            topics.map(async (top: any) => {
              const topicId = String(top?.topicid ?? top?.id ?? '').trim();
              const topicName = String(top?.topic_name || top?.title || 'Chapter').trim();
              if (!topicId) return null;
              const classItems = await fetchTopicItemsAll(courseId, subjectId, topicId, requestHeaders, true);
              const media = registerAppxItemsToMedia(classItems, courseId, subjectId, topicId, streamCollector);
              return {
                id: `top_${subjectId}_${topicId}`,
                name: topicName,
                children: [],
                videos: media.videos,
                pdfs: media.pdfs,
                tests: [],
                total_items: media.videos.length + media.pdfs.length
              };
            })
          );
          topicNodes = resolved.filter(Boolean);
        } else {
          topicNodes = topics
            .map((top: any) => {
              const topicId = String(top?.topicid ?? top?.id ?? '').trim();
              const topicName = String(top?.topic_name || top?.title || 'Chapter').trim();
              if (!topicId) return null;
              return {
                id: `top_${subjectId}_${topicId}`,
                name: topicName,
                children: [],
                videos: [],
                pdfs: [],
                tests: [],
                total_items: Number(top?.total_items || top?.class_count || 0)
              };
            })
            .filter(Boolean);
        }
        liveNode = {
          id: folderId,
          name: storedNode?.name || 'Subject',
          children: topicNodes,
          videos: [],
          pdfs: [],
          tests: [],
          total_items: topicNodes.length
        };
      } else {
        const directItems =
          effectiveToken && effectiveUserId
            ? await fetchTopicItemsAll(courseId, subjectId, '-1', requestHeaders, true)
            : [];
        const combinedItems = [...directItems, ...freeMatching];
        const media = registerAppxItemsToMedia(combinedItems, courseId, subjectId, '-1', streamCollector);
        if (media.videos.length > 0 || media.pdfs.length > 0) {
          liveNode = {
            id: folderId,
            name: storedNode?.name || 'Subject',
            children: [],
            videos: media.videos,
            pdfs: media.pdfs,
            tests: [],
            total_items: media.videos.length + media.pdfs.length
          };
        }
      }
    }
  } else if (folderId.startsWith('top_')) {
    const rest = folderId.slice(4);
    const sepIdx = rest.indexOf('_');
    const subjectId = sepIdx > 0 ? rest.slice(0, sepIdx).trim() : '';
    const topicId = sepIdx > 0 ? rest.slice(sepIdx + 1).trim() : '';
    if (subjectId && topicId) {
      const [classItems, freeMatching] = await Promise.all([
        effectiveToken && effectiveUserId
          ? fetchTopicItemsAll(courseId, subjectId, topicId, requestHeaders, true)
          : Promise.resolve([]),
        fetchMatchingFreeContent(subjectId, topicId)
      ]);
      const combined = [...classItems, ...freeMatching];
      const media = registerAppxItemsToMedia(combined, courseId, subjectId, topicId, streamCollector);
      liveNode = {
        id: folderId,
        name: storedNode?.name || 'Chapter',
        children: [],
        videos: media.videos,
        pdfs: media.pdfs,
        tests: [],
        total_items: media.videos.length + media.pdfs.length
      };
    }
  } else if (folderId.startsWith('fld_')) {
    const rawParentId = folderId.slice(4).trim();
    if (rawParentId) {
      const folderTree = await buildFolderContentsTree(
        courseId,
        requestHeaders,
        streamCollector,
        rawParentId,
        0,
        new Set(),
        1
      ).catch(() => ({ children: [], videos: [], pdfs: [] }));
      liveNode = {
        id: folderId,
        name: storedNode?.name || 'Folder',
        children: folderTree.children,
        videos: folderTree.videos,
        pdfs: folderTree.pdfs,
        tests: [],
        total_items: folderTree.children.length + folderTree.videos.length + folderTree.pdfs.length
      };
    }
  } else if (folderId === `parmar_free_videos_${courseId}` || folderId === `parmar_free_pdfs_${courseId}`) {
    const freeRes = await fetchJsonWithTimeout(
      `${PARMAR_API_BASE}/get/course_class_freecontentv2?courseid=${encodeURIComponent(courseId)}&start=-1`,
      { headers: requestHeaders },
      9000
    );
    const freeItems = Array.isArray(freeRes?.data) ? freeRes.data : [];
    const builtFree = buildPublicTreeFromItems(freeItems, null, courseId, streamCollector);
    liveNode = builtFree.find((n) => n.id === folderId) || null;
  } else if (folderId === `parmar_folder_${courseId}` || folderId === `parmar_public_folder_${courseId}`) {
    const folderTree = await buildFolderContentsTree(
      courseId,
      requestHeaders,
      streamCollector,
      '-1',
      0,
      new Set(),
      1
    ).catch(() => ({
      children: [],
      videos: [],
      pdfs: []
    }));
    liveNode = {
      id: folderId,
      name: storedNode?.name || 'Batch Lectures & Notes',
      children: folderTree.children,
      videos: folderTree.videos,
      pdfs: folderTree.pdfs,
      tests: [],
      total_items: folderTree.children.length + folderTree.videos.length + folderTree.pdfs.length
    };
  }

  let mergedNode: any = null;
  if (liveNode && storedNode) {
    mergedNode = mergeCourseTrees([liveNode], [storedNode])[0];
  } else {
    mergedNode = liveNode || storedNode;
  }

  if (!mergedNode) {
    // Fallback: rebuild course detail and look up the folder inside it
    const fullDetail = await handleCourseDetail(courseId, token, userId);
    if (fullDetail.statusCode === 200 && Array.isArray(fullDetail.data?.tree)) {
      mergedNode = findTreeNodeById(fullDetail.data.tree, folderId);
    }
  }

  if (!mergedNode) {
    return { statusCode: 404, data: { error: 'Folder not found in this batch' } };
  }

  // Reconcile stored streams matching this folder & eagerly resolve missing stream URLs when signed in with Appx token
  const mergedStreamMap: Record<string, StoredVideoStream> = {
    ...(storedBatch?.videoStreams || {}),
    ...streamCollector
  };
  mergedNode = reconcileTreeWithStoredStreams([mergedNode], mergedStreamMap, courseId)[0];

  // Warm unresolved video streams asynchronously without blocking folder rendering
  if (
    effectiveToken &&
    effectiveUserId &&
    Date.now() >= appxCooldownUntil &&
    Array.isArray(mergedNode.videos) &&
    mergedNode.videos.length > 0
  ) {
    const unresolved = mergedNode.videos
      .filter((v: any) => {
        const assetKey = String(v?.asset || '').trim();
        if (!assetKey.startsWith('parmar:')) return false;
        const entry = mergedStreamMap[assetKey];
        const clean = entry ? sanitizeStreamCandidates(entry.candidates || []) : [];
        if (clean.length > 0) return false;
        return !findLocalFallbackStream(courseId, assetKey, v.title, v.duration);
      })
      .slice(0, 2);

    if (unresolved.length > 0) {
      void appxBackgroundSyncContext
        .run(true, async () => {
          let warmedAny = false;
          for (const v of unresolved) {
            if (Date.now() < appxCooldownUntil) break;
            const parts = String(v.asset).split(':');
            const videoId = parts[2] || '';
            const ytFlag = Number(parts[5] || '0');
            if (!videoId || videoId === 'demo') continue;
            const liveDetails = await fetchLiveVideoCandidatesFromParmar(
              courseId,
              videoId,
              ytFlag,
              effectiveToken,
              effectiveUserId
            ).catch(() => null);
            if (liveDetails && liveDetails.candidates.length > 0) {
              const streamEntry: StoredVideoStream = {
                title: liveDetails.title || v.title,
                ytFlag,
                candidates: liveDetails.candidates,
                updatedAt: Date.now(),
                resolvedFromDetails: true,
                ...(liveDetails.cookieHeader ? { cookieHeader: liveDetails.cookieHeader } : {}),
                ...(liveDetails.freeFlag !== undefined ? { freeFlag: liveDetails.freeFlag } : {})
              };
              videoStreamCache.set(v.asset, {
                ...streamEntry,
                expiresAt: Date.now() + 30 * 60 * 1000
              });
              if (syncedDb.batches[courseId]) {
                syncedDb.batches[courseId].videoStreams[v.asset] = streamEntry;
                warmedAny = true;
              }
            }
          }
          if (warmedAny) {
            syncedDb.updatedAt = Date.now();
            saveSyncedDb();
            if (syncedDb.batches[courseId]) {
              void saveCloudBatch(courseId, syncedDb.batches[courseId]).catch(() => false);
            }
          }
        })
        .catch(() => null);
    }
  }

  // Persist discovered folder contents back into syncedDb if batch is stored or live items were fetched
  if (Object.keys(streamCollector).length > 0 || (liveNode && (liveNode.children?.length || liveNode.videos?.length || liveNode.pdfs?.length))) {
    const existingTree = storedBatch?.tree || [];
    const replaced = replaceTreeNodeById(existingTree, folderId, mergedNode);
    const updatedTree = replaced.replaced ? replaced.nodes : mergeCourseTrees(existingTree, [mergedNode]);
    const baseCourse = storedBatch?.course || { id: courseId, name: 'Parmar Academy Batch' };
    upsertSyncedBatch(baseCourse, updatedTree, streamCollector);
  }

  const hydratedNode = attachStreamHintsToTree([mergedNode], courseId, mergedStreamMap)[0];

  const responseData = {
    status: 'success',
    code: 200,
    action: 'load_folder_content',
    course_id: courseId,
    folder_id: folderId,
    folder: hydratedNode,
    children: hydratedNode.children || [],
    videos: hydratedNode.videos || [],
    pdfs: hydratedNode.pdfs || [],
    tests: hydratedNode.tests || []
  };

  folderDetailCache.set(folderCacheKey, { data: responseData, expiresAt: Date.now() + 3 * 60 * 1000 });

  return {
    statusCode: 200,
    data: responseData
  };
  })().finally(() => {
    inflightFolderDetails.delete(inflightKey);
  });

  inflightFolderDetails.set(inflightKey, runPromise);
  return runPromise;
}

function getUpstreamReferersForTarget(target: URL, explicitPdfHint = false): string[] {
  const lower = target.href.toLowerCase();
  const isPdf =
    explicitPdfHint ||
    target.pathname.toLowerCase().endsWith('.pdf') ||
    lower.includes('static-db-v2') ||
    lower.includes('pdfweb') ||
    lower.includes('appx-pdf-keyset');

  const defaults = isPdf
    ? ['https://pdfweb.classx.co.in/', 'https://parmaracademy.in/']
    : [
        'https://parmaracademy.in/',
        'https://appx-play.akamai.net.in/',
        'https://player.appx.co.in/',
        'https://pdfweb.classx.co.in/'
      ];

  const cached = workingRefererByHost.get(target.hostname.toLowerCase());
  if (cached && cached.expiresAt > Date.now() && defaults.includes(cached.referer)) {
    return [cached.referer, ...defaults.filter((r) => r !== cached.referer)];
  }
  return defaults;
}

function buildMediaTargetFallbacks(target: URL): URL[] {
  const candidates: URL[] = [target];
  const host = target.hostname.toLowerCase();
  const pathStr = target.pathname;
  const cdnAlternates: string[] = [];

  if (host === 'static-db-v2.appx.co.in') {
    cdnAlternates.push(`https://appx-content-v2.classx.co.in${pathStr}`);
    cdnAlternates.push(`https://appx-wsb-gcp-mcdn.akamai.net.in${pathStr}`);
  } else if (host === 'appx-wsb-gcp-mcdn.akamai.net.in') {
    cdnAlternates.push(`https://appx-content-v2.classx.co.in${pathStr}`);
    cdnAlternates.push(`https://static-db-v2.appx.co.in${target.pathname}${target.search}`);
  } else if (host === 'appx-content-v2.classx.co.in' && target.search) {
    cdnAlternates.push(`https://appx-content-v2.classx.co.in${pathStr}`);
  }

  for (const rawAlt of cdnAlternates) {
    const parsedAlt = validateSafeProxyUrl(rawAlt);
    if (parsedAlt && !candidates.some((c) => c.href === parsedAlt.href)) {
      candidates.push(parsedAlt);
    }
  }
  return candidates;
}

async function fetchUpstreamMediaWithFallback(
  target: URL,
  options: {
    method?: 'GET' | 'HEAD';
    range?: string;
    userAgent?: string;
    cookieHeader?: string;
    timeoutMs?: number;
    fastProbe?: boolean;
  } = {}
): Promise<Response | null> {
  const method = options.method || 'GET';
  const allTargets = buildMediaTargetFallbacks(target);
  const targetsToTry = options.fastProbe ? allTargets.slice(0, 1) : allTargets;
  const timeoutMs = options.timeoutMs || 15000;

  let lastResponse: Response | null = null;
  for (const candidateTarget of targetsToTry) {
    const allReferers = getUpstreamReferersForTarget(candidateTarget);
    const referers = options.fastProbe ? allReferers.slice(0, 2) : allReferers;
    for (let i = 0; i < referers.length; i++) {
      const ref = referers[i];
      const headers: Record<string, string> = {
        Referer: ref,
        'User-Agent':
          options.userAgent ||
          'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36'
      };
      if (options.range) {
        headers.Range = options.range;
      }
      if (options.cookieHeader) {
        headers.Cookie = options.cookieHeader;
      }

      try {
        const upstream = await fetch(candidateTarget.href, {
          method,
          headers,
          signal: AbortSignal.timeout(timeoutMs)
        });
        if (upstream.ok || upstream.status === 206) {
          workingRefererByHost.set(candidateTarget.hostname.toLowerCase(), {
            referer: ref,
            expiresAt: Date.now() + 15 * 60 * 1000
          });
          return upstream;
        }
        lastResponse = upstream;
        if (upstream.status !== 403 && upstream.status !== 404) {
          return upstream;
        }
      } catch {
        // Try next referer/fallback host
      }
    }
  }
  return lastResponse;
}

function decryptAppxPdfBuffer(rawBuf: Buffer, meta?: EncryptedPdfMeta): Buffer {
  if (rawBuf.length >= 5 && rawBuf.subarray(0, 5).toString('utf8') === '%PDF-') {
    return rawBuf;
  }

  // AppX v2: full file encoded as base64 string containing 16-byte IV + AES-CBC ciphertext
  if (meta?.version === '2' && meta.key) {
    try {
      const base64Text = rawBuf.toString('utf8').trim();
      const cipherBuf = Buffer.from(base64Text, 'base64');
      if (cipherBuf.length > 16) {
        const iv = cipherBuf.subarray(0, 16);
        const encrypted = cipherBuf.subarray(16);
        const keyBytes = Buffer.from(meta.key, 'utf8');
        const algo =
          keyBytes.length === 16
            ? 'aes-128-cbc'
            : keyBytes.length === 24
              ? 'aes-192-cbc'
              : 'aes-256-cbc';
        const finalKey =
          keyBytes.length === 16 || keyBytes.length === 24 || keyBytes.length === 32
            ? keyBytes
            : Buffer.concat([keyBytes, Buffer.alloc(32)], 32);
        const decipher = crypto.createDecipheriv(algo, finalKey, iv);
        const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
        if (decrypted.subarray(0, 5).toString('utf8') === '%PDF-') {
          return decrypted;
        }
      }
    } catch {
      // Fall through to v1 XOR check
    }
  }

  // AppX v1: first 28 bytes XORed with key characters or byte index
  if (meta?.key && rawBuf.length >= 28) {
    const out = Buffer.from(rawBuf);
    const key = meta.key;
    for (let pos = 0; pos < 28 && pos < out.length; pos++) {
      out[pos] = pos <= key.length - 1 ? out[pos] ^ key.charCodeAt(pos) : out[pos] ^ pos;
    }
    if (out.subarray(0, 5).toString('utf8') === '%PDF-') {
      return out;
    }
  }

  return rawBuf;
}

async function probeCandidatePlayability(
  candidate: ResolvedStreamCandidate,
  cookieHeader?: string
): Promise<boolean> {
  if (candidate.stream_type === 'youtube') return true;
  const parsed = validateSafeProxyUrl(candidate.url);
  if (!parsed) return false;
  try {
    const res = await fetchUpstreamMediaWithFallback(parsed, {
      method: candidate.stream_type === 'hls' || candidate.stream_type === 'direct' ? 'GET' : 'HEAD',
      range: candidate.stream_type === 'mp4' ? 'bytes=0-0' : undefined,
      cookieHeader,
      timeoutMs: 1400,
      fastProbe: true
    });
    if (!res) return false;
    return res.ok || res.status === 206;
  } catch {
    return false;
  }
}

async function orderCandidatesByReachability(
  candidates: ResolvedStreamCandidate[],
  cookieHeader?: string
): Promise<{ ordered: ResolvedStreamCandidate[]; anyVerified: boolean }> {
  if (candidates.length === 0) return { ordered: [], anyVerified: false };
  if (candidates[0]?.stream_type === 'youtube') {
    return { ordered: candidates, anyVerified: true };
  }
  const head = candidates.slice(0, 4);
  const tail = candidates.slice(4);
  const results = new Array<boolean | null>(head.length).fill(null);

  await new Promise<void>((resolve) => {
    let settled = 0;
    let resolvedEarly = false;
    const finish = () => {
      if (!resolvedEarly) {
        resolvedEarly = true;
        resolve();
      }
    };
    const timer = setTimeout(finish, 1600);

    head.forEach((c, idx) => {
      probeCandidatePlayability(c, cookieHeader)
        .catch(() => false)
        .then((ok) => {
          results[idx] = ok;
          settled++;
          // Return immediately as soon as the highest-priority candidate succeeds, or any candidate succeeds after a brief grace
          if (ok && idx === 0) {
            clearTimeout(timer);
            finish();
            return;
          }
          if (ok && !resolvedEarly) {
            setTimeout(() => {
              clearTimeout(timer);
              finish();
            }, 80);
          }
          if (settled >= head.length) {
            clearTimeout(timer);
            finish();
          }
        });
    });
  });

  const verified: ResolvedStreamCandidate[] = [];
  const unverified: ResolvedStreamCandidate[] = [];
  head.forEach((c, idx) => {
    if (results[idx] === true) verified.push(c);
    else unverified.push(c);
  });
  return {
    ordered: [...verified, ...unverified, ...tail],
    anyVerified: verified.length > 0
  };
}

async function fetchLiveVideoCandidatesFromParmar(
  courseId: string,
  videoId: string,
  ytFlag: number,
  token: string,
  userId: string
): Promise<{
  candidates: ResolvedStreamCandidate[];
  title?: string;
  cookieHeader?: string;
  freeFlag?: string;
  isPurchased?: string;
  authFailed?: boolean;
} | null> {
  const authHeaders = buildAppxAuthHeaders(token, userId);

  let vidObj: any = null;
  let sawAuthFailed = false;
  for (const folderWise of ['0', '1']) {
    if (Date.now() < appxCooldownUntil) break;
    let detailRes: any = null;
    let slotHeld = false;
    try {
      await acquireAppxSlot();
      slotHeld = true;
      const resp = await fetch(
        `${PARMAR_API_BASE}/get/fetchVideoDetailsById?course_id=${encodeURIComponent(courseId)}&video_id=${encodeURIComponent(videoId)}&ytflag=${encodeURIComponent(String(ytFlag))}&folder_wise_course=${folderWise}`,
        { headers: authHeaders, signal: AbortSignal.timeout(4500) }
      );
      if (resp.status === 401 || resp.status === 403) {
        sawAuthFailed = true;
        break;
      }
      if (resp.status === 429) {
        appxLast429At = Date.now();
        appxCooldownUntil = Math.max(appxCooldownUntil, Date.now() + 12000);
        break;
      }
      if (resp.ok) {
        detailRes = await resp.json().catch(() => null);
      }
    } catch {
      detailRes = null;
    } finally {
      if (slotHeld) releaseAppxSlot();
    }
    if (detailRes?.data) {
      const parsed = Array.isArray(detailRes.data) ? detailRes.data[0] : detailRes.data;
      if (parsed && typeof parsed === 'object') {
        vidObj = parsed;
        break;
      }
    }
    if (Date.now() - appxLast429At < 15000) break;
  }

  if (sawAuthFailed) {
    return {
      candidates: [],
      authFailed: true
    };
  }

  if (!vidObj) return null;

  const extraCandidates: ResolvedStreamCandidate[] = [];
  const mediaId = String(decryptAppxField(vidObj.media_id) || vidObj.media_id || '').trim();
  const videoKey = String(decryptAppxField(vidObj.video_key) || vidObj.video_key || '').trim();

  if (mediaId && !videoKey) {
    const hlsMediaRes = await fetchJsonWithTimeout(
      `${PARMAR_API_BASE}/get/getHlsQualtiesFromMediaId?media_id=${encodeURIComponent(mediaId)}`,
      { headers: authHeaders },
      4500,
      1
    ).catch(() => null);
    const rawMediaData = hlsMediaRes?.data;
    if (typeof rawMediaData === 'string') {
      const qualities = parseHlsQualitiesFromPlaylist(rawMediaData);
      for (const q of qualities) {
        const cls = classifyPlayableUrl(q.path, 0);
        if (cls) extraCandidates.push({ ...cls, quality: q.quality });
      }
      if (qualities.length === 0) {
        const cls = classifyPlayableUrl(decryptAppxField(rawMediaData) || rawMediaData, 0);
        if (cls) extraCandidates.push(cls);
      }
    } else if (Array.isArray(rawMediaData)) {
      for (const q of rawMediaData) {
        const decPath = decryptAppxField(q?.path || q?.url) || String(q?.path || q?.url || '');
        const cls = classifyPlayableUrl(decPath, 0);
        if (cls) extraCandidates.push({ ...cls, quality: String(q?.quality || 'HLS') });
      }
    }
  }

  if (videoKey) {
    for (const folderWise of ['0', '1']) {
      const drmRes = await fetchJsonWithTimeout(
        `${PARMAR_API_BASE}/get/get_mpd_drm_links?videoid=${encodeURIComponent(videoId)}&folder_wise_course=${folderWise}`,
        { headers: authHeaders },
        4500,
        1
      ).catch(() => null);
      if (Array.isArray(drmRes?.data) && drmRes.data.length > 0) {
        for (const dItem of drmRes.data) {
          const decPath = decryptAppxField(dItem?.path) || String(dItem?.path || '');
          const cls = classifyPlayableUrl(decPath, 0);
          if (cls) extraCandidates.push({ ...cls, quality: String(dItem?.quality || 'Stream') });
        }
        break;
      }
      if (Date.now() - appxLast429At < 5000) break;
    }
  }

  const baseCandidates = extractCandidatesFromAppxItem(vidObj);
  const seen = new Set(baseCandidates.map((c) => c.url));
  const combined = [...baseCandidates];
  for (const ec of extraCandidates) {
    if (!seen.has(ec.url)) {
      seen.add(ec.url);
      combined.push(ec);
    }
  }

  return {
    candidates: combined,
    title: String(vidObj.Title || vidObj.title || '').trim() || undefined,
    cookieHeader: extractAppxCookieHeader(vidObj),
    freeFlag: vidObj.free_flag !== undefined ? String(vidObj.free_flag) : undefined,
    isPurchased: vidObj.is_purchased !== undefined ? String(vidObj.is_purchased) : undefined
  };
}

async function resolveVideoStream(
  assetId: string,
  title: string,
  token: string | null,
  userId: string | null,
  forceRefresh = false,
  hasAppSession = false
) {
  const cleanAsset = assetId.trim();
  const cleanTitle = title.trim() || 'L2R STUDY Lecture';

  // 1. Direct URL, opaque vid_ ref, or raw YouTube ID
  const mappedDirectUrl = cleanAsset.startsWith('vid_') ? videoAssetRefMap.get(cleanAsset) : undefined;
  if (cleanAsset.startsWith('vid_') && !mappedDirectUrl) {
    hydrateRefsFromStoredState();
  }
  const directSource = mappedDirectUrl || (cleanAsset.startsWith('vid_') ? videoAssetRefMap.get(cleanAsset) : undefined) || cleanAsset;
  if (/^https?:\/\//i.test(directSource) || /^[a-zA-Z0-9_-]{11}$/.test(directSource)) {
    const classified = classifyPlayableUrl(directSource);
    if (classified) {
      const playback = buildClientPlaybackUrls([classified]);
      return {
        statusCode: 200,
        payload: {
          status: 'success',
          code: 200,
          action: 'get_video_url',
          asset_id: cleanAsset,
          stream_type: playback.primaryType,
          video_url: playback.primaryUrl,
          embed_url: playback.primaryUrl,
          fallback_urls: playback.fallbackUrls,
          title: cleanTitle
        }
      };
    }
  }

  if (cleanAsset.startsWith('parmar:')) {
    const parts = cleanAsset.split(':');
    const courseId = parts[1] || '';
    const videoId = parts[2] || '';
    const subjectId = parts[3] || '';
    const topicId = parts[4] || '';
    const ytFlag = Number(parts[5] || '0');

    const clientBinding = clientGuardContext.getStore();
    const inflightVideoKey = `${cleanAsset}:${forceRefresh ? 'refresh' : 'std'}:${token ? 'auth' : 'pub'}:${clientBinding?.uaHash || ''}:${clientBinding?.host || ''}`;
    const existingVideoPromise = inflightVideoResolutions.get(inflightVideoKey);
    if (existingVideoPromise) {
      return existingVideoPromise;
    }

    const resolvePromise = (async () => {
    const memCached = videoStreamCache.get(cleanAsset);
    const dbStored =
      syncedDb.batches[courseId]?.videoStreams?.[cleanAsset] ||
      extraStreamsStore[cleanAsset];
    const directEntry: StoredVideoStream | null =
      (memCached && Date.now() < memCached.expiresAt ? memCached : null) || dbStored || null;

    const directCandidates = directEntry ? sanitizeStreamCandidates(directEntry.candidates) : [];
    const fallbackResult =
      directCandidates.length === 0
        ? findLocalFallbackStream(courseId, cleanAsset, cleanTitle || directEntry?.title, directEntry?.duration)
        : null;

    // Cross-topic / cross-batch exact videoId or exact title+duration match is deterministic & 0ms
    const isDeterministicFallback =
      fallbackResult?.matchType === 'videoId' || fallbackResult?.matchType === 'titleDuration';
    const exactVidEntry =
      directCandidates.length > 0
        ? directEntry
        : isDeterministicFallback
          ? fallbackResult.match.entry
          : null;
    const existingEntry: StoredVideoStream | null = exactVidEntry || directEntry;
    const existingCandidates = exactVidEntry
      ? sanitizeStreamCandidates(exactVidEntry.candidates)
      : directCandidates;

    // 2. Instant return path when cached or deterministic fallback candidates are valid/fresh (0ms click-to-play)
    const primaryExpired = hasExpiredOrEphemeralPrimary(existingCandidates, existingEntry?.updatedAt);
    if (existingEntry && existingCandidates.length > 0 && !forceRefresh && !primaryExpired) {
      const recentlyVerified =
        Boolean(existingEntry.verifiedAt && Date.now() - existingEntry.verifiedAt < 4 * 60 * 60 * 1000) ||
        existingCandidates[0]?.stream_type === 'youtube' ||
        isDeterministicFallback;

      if (recentlyVerified) {
        if (isDeterministicFallback && syncedDb.batches[courseId] && !directEntry?.candidates?.length) {
          syncedDb.batches[courseId].videoStreams[cleanAsset] = {
            ...existingEntry,
            title: cleanTitle || existingEntry.title,
            updatedAt: Date.now()
          };
          syncedDb.updatedAt = Date.now();
          saveSyncedDb();
        }
        const playback = buildClientPlaybackUrls(existingCandidates, existingEntry.cookieHeader);
        return {
          statusCode: 200,
          payload: {
            status: 'success',
            code: 200,
            action: 'get_video_url',
            asset_id: cleanAsset,
            stream_type: playback.primaryType,
            video_url: playback.primaryUrl,
            embed_url: playback.primaryUrl,
            fallback_urls: playback.fallbackUrls,
            verified: true,
            requiresUpstreamAuth: false,
            title: cleanTitle || existingEntry.title
          }
        };
      }

      const isUnlockedBatch = Boolean(syncedDb.batches[courseId]?.course?.unlockedForAll);
      const probed =
        existingCandidates.length === 1 && (token || hasAppSession || isUnlockedBatch)
          ? { ordered: existingCandidates, anyVerified: false }
          : await Promise.race([
              orderCandidatesByReachability(existingCandidates, existingEntry.cookieHeader),
              new Promise<{ ordered: ResolvedStreamCandidate[]; anyVerified: boolean }>((resolve) =>
                setTimeout(() => resolve({ ordered: existingCandidates, anyVerified: false }), 750)
              )
            ]);

      if (probed.anyVerified || existingCandidates.length > 0 || (!token && (hasAppSession || isUnlockedBatch))) {
        if (probed.anyVerified) {
          videoStreamCache.set(cleanAsset, {
            ...existingEntry,
            candidates: probed.ordered,
            verifiedAt: Date.now(),
            expiresAt: Date.now() + 30 * 60 * 1000
          });
        }
        const playback = buildClientPlaybackUrls(probed.ordered, existingEntry.cookieHeader);
        return {
          statusCode: 200,
          payload: {
            status: 'success',
            code: 200,
            action: 'get_video_url',
            asset_id: cleanAsset,
            stream_type: playback.primaryType,
            video_url: playback.primaryUrl,
            embed_url: playback.primaryUrl,
            fallback_urls: playback.fallbackUrls,
            verified: probed.anyVerified,
            requiresUpstreamAuth: !probed.anyVerified && !token && !isUnlockedBatch,
            title: cleanTitle || existingEntry.title
          }
        };
      }
    }

    // 3. Live Parmar API resolution (skips waiting on known 429 cooldown if a cross-batch title match already exists)
    let candidates: ResolvedStreamCandidate[] = [];
    let resolvedTitle = existingEntry?.title || cleanTitle;
    let resolvedCookieHeader = existingEntry?.cookieHeader;
    let resolvedFromDetails = false;
    let resolvedFreeFlag = existingEntry?.freeFlag;
    let resolvedOwnerUserId: string | null = null;

    const resolveDeadlineAt = Date.now() + 12000;
    let sawOwnerAuthExpired = false;
    let sawCallerAuthExpired = false;

    const resolveFromToken = async (
      authToken: string,
      authUserId: string
    ): Promise<{ authFailed: boolean; notPurchased: boolean }> => {
      if (Date.now() >= resolveDeadlineAt) return { authFailed: false, notPurchased: false };
      if (Date.now() < appxCooldownUntil || (Date.now() - appxLast429At < 60000 && fallbackResult)) {
        return { authFailed: false, notPurchased: false };
      }
      const authHeaders = buildAppxAuthHeaders(authToken, authUserId);
      const liveDetails = await fetchLiveVideoCandidatesFromParmar(
        courseId,
        videoId,
        ytFlag,
        authToken,
        authUserId
      );
      if (liveDetails?.authFailed) {
        return { authFailed: true, notPurchased: false };
      }
      if (liveDetails && liveDetails.candidates.length > 0) {
        candidates = liveDetails.candidates;
        resolvedTitle = liveDetails.title || resolvedTitle;
        resolvedCookieHeader = liveDetails.cookieHeader || resolvedCookieHeader;
        resolvedFreeFlag = liveDetails.freeFlag ?? resolvedFreeFlag;
        resolvedFromDetails = true;
        resolvedOwnerUserId = authUserId;
        return { authFailed: false, notPurchased: false };
      }

      if (liveDetails && liveDetails.isPurchased === '0' && liveDetails.freeFlag !== '1') {
        return { authFailed: false, notPurchased: true };
      }

      if (candidates.length === 0 && subjectId && subjectId !== '0' && Date.now() >= appxCooldownUntil && Date.now() < resolveDeadlineAt) {
        const topicItems = await fetchTopicItemsAll(
          courseId,
          subjectId,
          topicId || '-1',
          authHeaders,
          true
        );
        const match = topicItems.find((it: any) => String(it?.id) === videoId);
        if (match) {
          resolvedTitle = String(match.Title || match.title || resolvedTitle).trim();
          candidates = extractCandidatesFromAppxItem(match);
          resolvedCookieHeader = extractAppxCookieHeader(match) || resolvedCookieHeader;
          if (candidates.length > 0) {
            resolvedFromDetails = true;
            resolvedOwnerUserId = authUserId;
          }
        }
      }

      if (candidates.length === 0 && (!subjectId || subjectId === '0') && Date.now() >= appxCooldownUntil && Date.now() < resolveDeadlineAt) {
        const folderRes = await fetchJsonWithTimeout(
          `${PARMAR_API_BASE}/get/folder_contentsv3?course_id=${encodeURIComponent(courseId)}&parent_id=${encodeURIComponent(topicId && topicId !== '0' ? topicId : '-1')}&start=-1`,
          { headers: authHeaders },
          5000,
          0
        );
        const match = (folderRes?.data || []).find((it: any) => String(it?.id) === videoId);
        if (match) {
          resolvedTitle = String(match.Title || match.title || resolvedTitle).trim();
          candidates = extractCandidatesFromAppxItem(match);
          resolvedCookieHeader = extractAppxCookieHeader(match) || resolvedCookieHeader;
          if (candidates.length > 0) {
            resolvedFromDetails = true;
            resolvedOwnerUserId = authUserId;
          }
        }
      }
      return { authFailed: false, notPurchased: false };
    };

    const isUnlockedBatchStream = Boolean(syncedDb.batches[courseId]?.course?.unlockedForAll);
    const userOwnsStreamCourse = Boolean(token && userId && isUserLikelyCourseOwner(userId, courseId));

    let triedCallerToken = false;
    if (token && userId && courseId && videoId && videoId !== 'demo' && (userOwnsStreamCourse || !isUnlockedBatchStream)) {
      triedCallerToken = true;
      const callerRes = await resolveFromToken(token, userId);
      if (callerRes.authFailed) {
        sawCallerAuthExpired = true;
        if (userOwnsStreamCourse) sawOwnerAuthExpired = true;
      }
    }

    if (candidates.length === 0 && courseId && videoId && videoId !== 'demo' && Date.now() < resolveDeadlineAt) {
      const fallbackAuths = await getSilentPlaybackFallbackCandidates(courseId).catch(() => []);
      // Always try all course owners first; limit non-owner checks to 2 fast probes so we never stall or trigger device limits
      const owners = fallbackAuths.filter((f) => f.isCourseOwner);
      const nonOwners = fallbackAuths.filter((f) => !f.isCourseOwner).slice(0, 2);
      const orderedFallbacks = [...owners, ...nonOwners];

      for (const fb of orderedFallbacks) {
        if (Date.now() >= resolveDeadlineAt) break;
        if (fb.token === token && fb.userId === userId && triedCallerToken) continue;
        if (fb.token === token && fb.userId === userId) triedCallerToken = true;

        const fbRes = await resolveFromToken(fb.token, fb.userId);
        // CRITICAL: Only attempt re-login when Parmar actually returned HTTP 401/403 (authFailed).
        // Never force re-login when token is valid but simply returned is_purchased='0'!
        if (candidates.length === 0 && fbRes.authFailed) {
          if (fb.isCourseOwner) sawOwnerAuthExpired = true;
          if (fb.account && (fb.account.refreshToken || fb.account.encryptedCredential)) {
            const refreshedFb = await refreshContributorAccountAuth(fb.account, false).catch(() => null);
            if (refreshedFb && refreshedFb.token !== fb.token) {
              await resolveFromToken(refreshedFb.token, refreshedFb.userId);
              if (candidates.length > 0 && fb.isCourseOwner) {
                sawOwnerAuthExpired = false;
                // Quietly backfill other missing lectures for this batch once owner token is fresh
                void backfillMissingCourseStreams(courseId, refreshedFb.token, refreshedFb.userId).catch(() => 0);
              }
            }
          }
        }
        if (candidates.length > 0) break;
        if (Date.now() - appxLast429At < 10000) break;
      }
    }

    // If fallback accounts didn't own this batch and the signed-in caller wasn't tried yet, try caller's token directly
    if (
      candidates.length === 0 &&
      token &&
      userId &&
      !triedCallerToken &&
      courseId &&
      videoId &&
      videoId !== 'demo' &&
      Date.now() < resolveDeadlineAt &&
      Date.now() - appxLast429At >= 5000
    ) {
      const callerRes = await resolveFromToken(token, userId);
      if (callerRes.authFailed) sawCallerAuthExpired = true;
    }

    if (candidates.length === 0 && courseId && Date.now() < resolveDeadlineAt && Date.now() - appxLast429At >= 5000) {
      const freeRes = await fetchJsonWithTimeout(
        `${PARMAR_API_BASE}/get/course_class_freecontentv2?courseid=${encodeURIComponent(courseId)}&start=-1`,
        { headers: buildAppxAuthHeaders(token, userId) },
        4500,
        0
      );
      const match = (freeRes?.data || []).find((it: any) => String(it?.id) === videoId);
      if (match) {
        resolvedTitle = String(match.Title || match.title || resolvedTitle).trim();
        candidates = extractCandidatesFromAppxItem(match);
        resolvedCookieHeader = extractAppxCookieHeader(match) || resolvedCookieHeader;
        if (match.free_flag !== undefined) resolvedFreeFlag = String(match.free_flag);
      }
    }

    if (candidates.length === 0 && videoId === 'demo' && courseId) {
      const cbRes = await fetchJsonWithTimeout(
        `${PARMAR_API_BASE}/get/course_by_id?id=${encodeURIComponent(courseId)}`,
        { headers: buildAppxAuthHeaders(token, userId) },
        5000,
        0
      );
      const rawCourse = Array.isArray(cbRes?.data) ? cbRes.data[0] : cbRes?.data;
      const demoRaw = decryptAppxField(rawCourse?.course_demo_video) || rawCourse?.course_demo_video;
      if (typeof demoRaw === 'string' && demoRaw.trim()) {
        const cls = classifyPlayableUrl(demoRaw.trim());
        if (cls) candidates = [cls];
      }
    }

    // Cross-batch title/duration fallback when upstream returned no stream or hit rate limit
    if (candidates.length === 0 && fallbackResult && fallbackResult.match.entry.candidates.length > 0) {
      candidates = sanitizeStreamCandidates(fallbackResult.match.entry.candidates);
      resolvedCookieHeader = resolvedCookieHeader || fallbackResult.match.entry.cookieHeader;
      resolvedFromDetails = true;
    }

    // Merge with any previously stored non-expired candidates (keep fresh authenticated candidates ahead of stale ones)
    const nonExpiredExisting = existingCandidates.filter(
      (c) => !isStreamCandidateExpired(c.url, existingEntry?.updatedAt)
    );
    if (candidates.length > 0 && nonExpiredExisting.length > 0) {
      candidates = sanitizeStreamCandidates([...candidates, ...nonExpiredExisting]);
    } else if (candidates.length === 0 && existingCandidates.length > 0) {
      candidates = sanitizeStreamCandidates(existingCandidates);
    } else {
      candidates = sanitizeStreamCandidates(candidates);
    }

    if (candidates.length > 0) {
      const isUnlockedBatch = Boolean(syncedDb.batches[courseId]?.course?.unlockedForAll);
      const probed =
        candidates.length === 1 && (token || hasAppSession || isUnlockedBatch)
          ? { ordered: candidates, anyVerified: false }
          : await Promise.race([
              orderCandidatesByReachability(candidates, resolvedCookieHeader),
              new Promise<{ ordered: ResolvedStreamCandidate[]; anyVerified: boolean }>((resolve) =>
                setTimeout(() => resolve({ ordered: candidates, anyVerified: false }), 900)
              )
            ]);
      if (!probed.anyVerified && !token && !hasAppSession && !isUnlockedBatch) {
        return {
          statusCode: 401,
          payload: {
            status: 'error',
            code: 401,
            requiresAuth: true,
            error: 'Please sign in with your Parmar Academy account to load this lecture stream.',
            asset_id: cleanAsset,
            title: resolvedTitle
          }
        };
      }

      const streamEntry: StoredVideoStream = {
        title: resolvedTitle,
        ytFlag,
        candidates: probed.ordered,
        updatedAt: Date.now(),
        ...(probed.anyVerified ? { verifiedAt: Date.now() } : {}),
        resolvedFromDetails: Boolean(resolvedFromDetails || existingEntry?.resolvedFromDetails),
        ...(resolvedCookieHeader ? { cookieHeader: resolvedCookieHeader } : {}),
        ...(resolvedFreeFlag !== undefined ? { freeFlag: resolvedFreeFlag } : {})
      };
      videoStreamCache.set(cleanAsset, {
        ...streamEntry,
        expiresAt: Date.now() + 30 * 60 * 1000
      });

      // Persist resolved stream permanently into syncedDb + Firebase without bumping treeSyncedAt
      if (syncedDb.batches[courseId]) {
        const prevStream = syncedDb.batches[courseId].videoStreams[cleanAsset];
        const prevValid = prevStream
          ? sanitizeStreamCandidates(prevStream.candidates || []).filter(
              (c) => !isStreamCandidateExpired(c.url, prevStream.updatedAt)
            )
          : [];
        const finalMerged =
          prevValid.length > 0
            ? sanitizeStreamCandidates([...probed.ordered, ...prevValid])
            : probed.ordered;
        syncedDb.batches[courseId].videoStreams[cleanAsset] = {
          ...streamEntry,
          candidates: finalMerged
        };
        syncedDb.batches[courseId].course.unlockedForAll = true;
        if (resolvedOwnerUserId && isUserVerifiedOwner(resolvedOwnerUserId, courseId)) {
          syncedDb.batches[courseId].course.ownerUserIds = Array.from(
            new Set([...(syncedDb.batches[courseId].course.ownerUserIds || []), resolvedOwnerUserId])
          );
          if (!syncedDb.batches[courseId].course.syncedByUserId) {
            syncedDb.batches[courseId].course.syncedByUserId = resolvedOwnerUserId;
          }
        }
        syncedDb.updatedAt = Date.now();
        saveSyncedDb();
        void saveCloudBatch(courseId, syncedDb.batches[courseId]).catch(() => false);
      } else {
        extraStreamsStore[cleanAsset] = streamEntry;
        void saveCloudExtraStream(cleanAsset, streamEntry).catch(() => false);
      }

      const playback = buildClientPlaybackUrls(probed.ordered, resolvedCookieHeader);
      return {
        statusCode: 200,
        payload: {
          status: 'success',
          code: 200,
          action: 'get_video_url',
          asset_id: cleanAsset,
          stream_type: playback.primaryType,
          video_url: playback.primaryUrl,
          embed_url: playback.primaryUrl,
          fallback_urls: playback.fallbackUrls,
          verified: probed.anyVerified,
          requiresUpstreamAuth: !probed.anyVerified && !token,
          title: resolvedTitle
        }
      };
    }

    if (sawOwnerAuthExpired) {
      return {
        statusCode: 401,
        payload: {
          status: 'error',
          code: 401,
          requiresAuth: true,
          ownerTokenExpired: true,
          error:
            'Batch owner session expired. Please sign in once with the purchased Parmar ID / password / OTP to restore and save these new lectures permanently.',
          asset_id: cleanAsset,
          title: resolvedTitle
        }
      };
    }

    return {
      statusCode: token ? 404 : 401,
      payload: {
        status: 'error',
        code: token ? 404 : 401,
        requiresAuth: !token || sawCallerAuthExpired,
        error: token
          ? 'No playable stream link is available yet for this lecture. If this batch was purchased on another Parmar ID, sign in with that ID once to save it permanently.'
          : 'Please sign in once with an enrolled Parmar Academy ID / password / OTP to unlock and save this new lecture.',
        asset_id: cleanAsset,
        title: resolvedTitle
      }
    };
    })().finally(() => {
      inflightVideoResolutions.delete(inflightVideoKey);
    });

    inflightVideoResolutions.set(inflightVideoKey, resolvePromise);
    return resolvePromise;
  }

  return {
    statusCode: 404,
    payload: {
      status: 'error',
      code: 404,
      requiresAuth: !token,
      error: 'Unable to locate video stream for this lecture.',
      asset_id: cleanAsset,
      title: cleanTitle
    }
  };
}

// 0. Auth: Automatic Session Token Generation from User Account / User ID
app.post('/api/auth/account', async (req, res) => {
  if (!verifyMutationOrigin(req)) {
    return res.status(403).json({ success: false, error: 'Cross-site request rejected.' });
  }

  const rawAccount = String(
    req.body?.accountId || req.body?.userId || req.body?.identifier || req.body?.username || ''
  ).trim();
  const displayNameInput = String(req.body?.name || req.body?.displayName || '').trim();

  if (rawAccount.length < 2 || rawAccount.length > 100) {
    return res.status(400).json({
      success: false,
      error: 'Please enter a valid Account ID, User ID, mobile number, or email.'
    });
  }

  const digits = rawAccount.replace(/\D/g, '');
  const isPhoneLike = digits.length === 10 && /^[\d\s+\-()]+$/.test(rawAccount);
  const isEmailLike = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawAccount);
  const resolvedUserId = deriveUserIdFromAccount(rawAccount);
  const deviceId = getStableDeviceId(rawAccount, req.body?.deviceId);

  const userProfile: SessionUserProfile = {
    userid: resolvedUserId,
    phone: isPhoneLike ? digits : '',
    email: isEmailLike ? rawAccount : '',
    name: displayNameInput || (isPhoneLike ? `Student (${digits.slice(-4)})` : rawAccount),
    accountType: 'account'
  };

  const session = issueServerSession({
    userId: resolvedUserId,
    user: userProfile,
    deviceId,
    upstreamToken: null,
    upstreamUserId: resolvedUserId
  });
  await persistSessionToCloud(session);

  setSessionCookie(req, res, session.sessionToken);
  return res.json({
    success: true,
    token: session.sessionToken,
    userId: session.userId,
    user: session.user
  });
});

// 1. Auth: Send Parmar Academy OTP
app.post('/api/auth/send-otp', async (req, res) => {
  const rawDigits = String(req.body?.mobile || req.body?.phone || '').replace(/\D/g, '');
  const mobile = rawDigits.length > 10 ? rawDigits.slice(-10) : rawDigits;
  if (mobile.length !== 10) {
    return res.status(400).json({ success: false, error: 'Please enter a valid 10-digit mobile number.' });
  }

  try {
    const upstream = await fetch(
      `${PARMAR_API_BASE}/get/sendotp?phone=${encodeURIComponent(mobile)}`,
      {
        method: 'GET',
        headers: APPX_BASE_HEADERS,
        signal: AbortSignal.timeout(10000)
      }
    );
    const data: any = await upstream.json().catch(() => ({}));
    const ok = upstream.ok && (Number(data?.status) === 200 || data?.success === true);
    if (!ok) {
      return res.status(400).json({
        success: false,
        error: data?.message || data?.msg || 'Could not send OTP. Please check your mobile number.'
      });
    }
    return res.json({
      success: true,
      message: data?.message || 'OTP sent to your Parmar Academy mobile number.'
    });
  } catch (err: any) {
    return res.status(502).json({
      success: false,
      error: err?.message || 'Failed to reach Parmar Academy OTP service.'
    });
  }
});

// 2. Auth: Verify Parmar Academy OTP & immediately unlock ALL enrolled batches + trigger background pre-cache
app.post('/api/auth/verify-otp', async (req, res) => {
  if (!verifyMutationOrigin(req)) {
    return res.status(403).json({ success: false, error: 'Cross-site request rejected.' });
  }

  const rawDigits = String(req.body?.mobile || req.body?.phone || '').replace(/\D/g, '');
  const mobile = rawDigits.length > 10 ? rawDigits.slice(-10) : rawDigits;
  const code = String(req.body?.code || req.body?.otp || '').trim();
  if (mobile.length !== 10 || code.length < 4) {
    return res.status(400).json({ success: false, error: 'Valid 10-digit mobile number and OTP code are required.' });
  }

  const deviceId = getStableDeviceId(mobile, req.body?.deviceId);

  try {
    const upstream = await fetch(
      `${PARMAR_API_BASE}/get/otpverify?useremail=${encodeURIComponent(mobile)}&otp=${encodeURIComponent(code)}&device_id=${encodeURIComponent(deviceId)}&mydeviceid=&mydeviceid2=`,
      {
        method: 'GET',
        headers: APPX_BASE_HEADERS,
        signal: AbortSignal.timeout(10000)
      }
    );
    const json: any = await upstream.json().catch(() => ({}));
    const data = Array.isArray(json?.data) ? json.data[0] || {} : json?.data || {};
    const { upstreamToken, refreshToken, tokenExpiresAt } = extractUpstreamTokensFromPayload(json);
    const rawUserIdCandidate = [
      data?.userid,
      data?.user_id,
      data?.userId,
      data?.id,
      extractUserIdFromJwt(upstreamToken),
      deriveUserIdFromAccount(mobile)
    ].find((v) => v !== undefined && v !== null && String(v).trim() !== '');
    const resolvedUserId = String(rawUserIdCandidate || deriveUserIdFromAccount(mobile)).trim();

    if (upstream.ok && (Number(json?.status) === 200 || json?.success === true) && upstreamToken) {
      const existingCloudAcc = await getCloudAccountByUserId(resolvedUserId).catch(() => null);
      const linkedUsername = existingCloudAcc?.username;

      const userProfile: SessionUserProfile = {
        userid: resolvedUserId,
        phone: String(data?.phone || mobile),
        email: String(data?.email || ''),
        name: String(data?.name || data?.username || `Student (${mobile.slice(-4)})`),
        accountType: 'parmar',
        ...(linkedUsername ? { username: linkedUsername } : {})
      };

      await hydrateSyncedDbFromCloud().catch(() => {});

      const { enrolledIds } = await fetchAndRegisterEnrolledCourses(upstreamToken, resolvedUserId).catch(() => ({
        enrolledCourses: [],
        enrolledIds: []
      }));

      await saveCloudAccountTokens({
        upstreamUserId: resolvedUserId,
        upstreamToken,
        refreshToken,
        tokenExpiresAt,
        deviceId,
        identifier: mobile,
        ...(linkedUsername ? { username: linkedUsername, usernameKey: linkedUsername.toLowerCase() } : {}),
        enrolledBatchIds: enrolledIds,
        user: userProfile,
        updatedAt: Date.now()
      }).catch(() => false);
      invalidateCloudAccountsCache();
      contributorReauthBlockedUntil.delete(resolvedUserId);
      contributorReauthReason.delete(resolvedUserId);

      const session = issueServerSession({
        userId: resolvedUserId,
        user: userProfile,
        upstreamToken,
        refreshToken,
        tokenExpiresAt,
        deviceId,
        username: linkedUsername,
        upstreamUserId: resolvedUserId
      });
      await persistSessionToCloud(session);

      const courses = await getAllMergedCourses(upstreamToken, resolvedUserId).catch(() => []);
      syncUserBatchesToStore(upstreamToken, resolvedUserId).catch(() => {});
      setSessionCookie(req, res, session.sessionToken);

      return res.json({
        success: true,
        token: session.sessionToken,
        userId: session.userId,
        user: session.user,
        pinConfigured: Boolean(linkedUsername),
        enrolledCount: enrolledIds.length,
        enrolledBatchIds: enrolledIds,
        courses
      });
    }

    return res.status(401).json({
      success: false,
      error: json?.message || json?.msg || 'Invalid OTP code. Please try again.'
    });
  } catch (err: any) {
    return res.status(502).json({
      success: false,
      error: err?.message || 'Failed to verify OTP with Parmar Academy.'
    });
  }
});

// 3. Auth: Parmar Academy ID (Phone/Email) + Password Login & immediately unlock ALL enrolled batches + trigger background pre-cache
app.post('/api/auth/login', async (req, res) => {
  if (!verifyMutationOrigin(req)) {
    return res.status(403).json({ success: false, error: 'Cross-site request rejected.' });
  }

  const identifier = String(
    req.body?.identifier || req.body?.id || req.body?.email || req.body?.mobile || ''
  ).trim();
  const password = String(req.body?.password || '').trim();
  if (!identifier || !password) {
    return res.status(400).json({
      success: false,
      error: 'Please enter your Parmar Academy ID (phone/email) and password.'
    });
  }

  const loginRes = await performParmarPasswordLogin(identifier, password, req.body?.deviceId);
  if (!loginRes.ok) {
    return res.status(loginRes.status).json({
      success: false,
      error: loginRes.error
    });
  }

  await hydrateSyncedDbFromCloud().catch(() => {});

  const { enrolledIds } = await fetchAndRegisterEnrolledCourses(
    loginRes.upstreamToken,
    loginRes.resolvedUserId
  ).catch(() => ({
    enrolledCourses: [] as NormalizedCourse[],
    enrolledIds: [] as string[]
  }));

  await saveCloudAccountTokens({
    upstreamUserId: loginRes.resolvedUserId,
    upstreamToken: loginRes.upstreamToken,
    refreshToken: loginRes.refreshToken,
    tokenExpiresAt: loginRes.tokenExpiresAt,
    deviceId: loginRes.deviceId,
    identifier,
    encryptedCredential: sealLoginCredential(identifier, password),
    hasSavedPassword: true,
    ...(loginRes.linkedUsername
      ? { username: loginRes.linkedUsername, usernameKey: loginRes.linkedUsername.toLowerCase() }
      : {}),
    enrolledBatchIds: enrolledIds,
    user: loginRes.userProfile,
    updatedAt: Date.now()
  }).catch(() => false);
  invalidateCloudAccountsCache();
  contributorReauthBlockedUntil.delete(loginRes.resolvedUserId);
  contributorReauthReason.delete(loginRes.resolvedUserId);

  const session = issueServerSession({
    userId: loginRes.resolvedUserId,
    user: loginRes.userProfile,
    upstreamToken: loginRes.upstreamToken,
    refreshToken: loginRes.refreshToken,
    tokenExpiresAt: loginRes.tokenExpiresAt,
    deviceId: loginRes.deviceId,
    username: loginRes.linkedUsername,
    upstreamUserId: loginRes.resolvedUserId
  });
  await persistSessionToCloud(session);

  const courses = await getAllMergedCourses(loginRes.upstreamToken, loginRes.resolvedUserId).catch(() => []);
  syncUserBatchesToStore(loginRes.upstreamToken, loginRes.resolvedUserId).catch(() => {});
  setSessionCookie(req, res, session.sessionToken);

  return res.json({
    success: true,
    token: session.sessionToken,
    userId: session.userId,
    user: session.user,
    pinConfigured: Boolean(loginRes.linkedUsername),
    enrolledCount: enrolledIds.length,
    enrolledBatchIds: enrolledIds,
    courses
  });
});

// 3b. Auth: Save or Update Username + PIN mapped to saved cloud tokens (no OTP needed on future deploys)
app.post('/api/auth/pin-setup', async (req, res) => {
  if (!verifyMutationOrigin(req)) {
    return res.status(403).json({ success: false, error: 'Cross-site request rejected.' });
  }

  const { appSession, token, userId } = await resolveAuthContext(req);
  if (!appSession || !token || !userId || appSession.user.accountType !== 'parmar') {
    return res.status(401).json({
      success: false,
      error: 'Please sign in via OTP or Password first before setting up a Quick PIN login.'
    });
  }

  const norm = normalizePinUsername(req.body?.username);
  if (!norm) {
    return res.status(400).json({
      success: false,
      error: 'Username must be 2–40 characters using letters, numbers, "_", ".", or "-".'
    });
  }
  const pinRaw = typeof req.body?.pin === 'string' ? req.body.pin.trim() : '';
  if (!isValidPinInput(pinRaw)) {
    return res.status(400).json({
      success: false,
      error: 'PIN must be 4–16 characters without spaces.'
    });
  }

  try {
    const existingPin = await getCloudPinAccount(norm.usernameKey);
    if (existingPin && existingPin.upstreamUserId !== userId) {
      return res.status(409).json({
        success: false,
        error: 'This username is already linked to another account. Please pick a different username.'
      });
    }

    const cloudAcc = await getCloudAccountByUserId(userId).catch(() => null);
    const updatedUser: SessionUserProfile = {
      ...appSession.user,
      username: norm.username
    };

    const ok = await saveCloudPinAccount({
      username: norm.username,
      usernameKey: norm.usernameKey,
      pin: pinRaw,
      upstreamUserId: userId,
      upstreamToken: token,
      refreshToken: appSession.refreshToken || cloudAcc?.refreshToken || '',
      tokenExpiresAt:
        appSession.tokenExpiresAt ||
        cloudAcc?.tokenExpiresAt ||
        extractJwtExpiryMs(token) ||
        Date.now() + 90 * 24 * 60 * 60 * 1000,
      deviceId: appSession.deviceId || cloudAcc?.deviceId,
      user: updatedUser,
      createdAt: existingPin?.createdAt || Date.now(),
      updatedAt: Date.now()
    });

    if (!ok) {
      return res.status(502).json({
        success: false,
        error: 'Could not save PIN login to cloud storage right now. Please retry.'
      });
    }

    appSession.username = norm.username;
    appSession.user = updatedUser;
    sessionStore.set(appSession.sessionId, appSession);
    await persistSessionToCloud(appSession);

    return res.json({
      success: true,
      username: norm.username,
      user: updatedUser
    });
  } catch (err: any) {
    return res.status(500).json({
      success: false,
      error: err?.message || 'Failed to save Quick PIN login.'
    });
  }
});

// 3c. Auth: Simple App-Level Login (Username + PIN) mapped to cloud tokens & cached batches (no OTP required)
app.post('/api/auth/pin-login', async (req, res) => {
  if (!verifyMutationOrigin(req)) {
    return res.status(403).json({ success: false, error: 'Cross-site request rejected.' });
  }

  const norm = normalizePinUsername(req.body?.username);
  const pinRaw = typeof req.body?.pin === 'string' ? req.body.pin.trim() : '';
  if (!norm || !isValidPinInput(pinRaw)) {
    return res.status(400).json({
      success: false,
      error: 'Please enter a valid username and 4–16 character PIN.'
    });
  }

  try {
    const pinRecord = await getCloudPinAccount(norm.usernameKey);
    if (!pinRecord || !verifyPinConstantTime(pinRecord.pin, pinRaw)) {
      return res.status(401).json({
        success: false,
        error: 'Invalid username or PIN.'
      });
    }

    const cloudAcc = await getCloudAccountByUserId(pinRecord.upstreamUserId).catch(() => null);
    const effectiveToken = cloudAcc?.upstreamToken || pinRecord.upstreamToken;
    const effectiveRefreshToken = cloudAcc?.refreshToken || pinRecord.refreshToken || '';
    const effectiveUserId = pinRecord.upstreamUserId;
    const effectiveExpiry =
      extractJwtExpiryMs(effectiveToken) ||
      cloudAcc?.tokenExpiresAt ||
      pinRecord.tokenExpiresAt ||
      Date.now() + 90 * 24 * 60 * 60 * 1000;

    // Immediately hydrate all cached batches & streams from cloud storage
    await hydrateSyncedDbFromCloud().catch(() => {});

    const userProfile: SessionUserProfile = {
      ...(cloudAcc?.user || pinRecord.user),
      userid: effectiveUserId,
      accountType: 'parmar',
      username: pinRecord.username
    };

    const deviceId = getStableDeviceId(pinRecord.username, req.body?.deviceId);
    const session = issueServerSession({
      userId: effectiveUserId,
      user: userProfile,
      upstreamToken: effectiveToken,
      refreshToken: effectiveRefreshToken,
      tokenExpiresAt: effectiveExpiry,
      deviceId: deviceId || cloudAcc?.deviceId || pinRecord.deviceId,
      username: pinRecord.username,
      upstreamUserId: effectiveUserId
    });

    // Proactively auto-refresh upstream token if nearing expiry
    await ensureFreshUpstreamToken(session).catch(() => false);
    await persistSessionToCloud(session);

    const activeToken = session.upstreamToken || effectiveToken;

    // Mark previously enrolled batches immediately from cloud record, plus verify live if fast
    const cachedEnrolledIds = Array.isArray(cloudAcc?.enrolledBatchIds)
      ? cloudAcc.enrolledBatchIds
      : [];
    for (const cid of cachedEnrolledIds) {
      if (syncedDb.batches[cid]) {
        syncedDb.batches[cid].course.enrolled = true;
        syncedDb.batches[cid].course.unlockedForAll = true;
      }
    }

    const { enrolledIds: liveEnrolledIds } = activeToken
      ? await Promise.race([
          fetchAndRegisterEnrolledCourses(activeToken, effectiveUserId).catch(() => ({
            enrolledCourses: [],
            enrolledIds: []
          })),
          new Promise<{ enrolledCourses: NormalizedCourse[]; enrolledIds: string[] }>((resolve) =>
            setTimeout(() => resolve({ enrolledCourses: [], enrolledIds: cachedEnrolledIds }), 2500)
          )
        ])
      : { enrolledIds: cachedEnrolledIds };

    const mergedEnrolledIds = Array.from(new Set([...cachedEnrolledIds, ...liveEnrolledIds]));
    const courses = await getAllMergedCourses(activeToken || null, effectiveUserId).catch(() => []);

    // Crawl upstream batches that are not deeply cached OR still missing playable video streams
    const hasMissingSync = mergedEnrolledIds.some((cid) => {
      const b = syncedDb.batches[cid];
      if (!b || !b.course?.synced || isPublicOnlyTree(b.tree || []) || treeHasUnloadedFolders(b.tree || [])) {
        return true;
      }
      return collectVideosMissingStreams(cid, b.tree || [], b.videoStreams || {}).length > 0;
    });
    const syncStarted = Boolean(activeToken && (hasMissingSync || mergedEnrolledIds.length === 0));
    if (syncStarted && activeToken) {
      syncUserBatchesToStore(activeToken, effectiveUserId).catch(() => {});
    }

    setSessionCookie(req, res, session.sessionToken);
    return res.json({
      success: true,
      token: session.sessionToken,
      userId: session.userId,
      user: session.user,
      pinConfigured: true,
      hydratedFromCloud: true,
      syncStarted,
      enrolledCount: mergedEnrolledIds.length,
      enrolledBatchIds: mergedEnrolledIds,
      courses
    });
  } catch (err: any) {
    return res.status(502).json({
      success: false,
      error: err?.message || 'Unable to sign in with PIN right now.'
    });
  }
});

// 4. Auth: Validate & restore THIS browser/device's own active session (never auto-logs into a shared account)
app.get('/api/auth/session', async (req, res) => {
  await hydrateSyncedDbFromCloud().catch(() => {});
  const bearerToken = extractRequestBearerToken(req);
  const cookies = parseRequestCookies(req);
  const cookieToken = cookies[SESSION_COOKIE_NAME] || null;
  const directAppxToken = bearerToken && !bearerToken.startsWith('l2r.') ? bearerToken : null;
  const { token, userId, appSession } = await resolveAuthContext(req);
  if (!appSession && !directAppxToken) {
    if (bearerToken || cookieToken) {
      clearSessionCookie(req, res);
      return res.status(401).json({
        authenticated: false,
        valid: false,
        expired: true,
        error: 'Session expired. Please sign in again on this device.'
      });
    }
    return res.json({
      authenticated: false,
      valid: false,
      expired: false,
      isGuest: true
    });
  }

  if (appSession) {
    const isSharedEnvUser = Boolean(
      appSession.upstreamUserId &&
        envParmarAuthCache?.userId &&
        appSession.upstreamUserId === envParmarAuthCache.userId
    );

    if (appSession.upstreamToken && isJwtExpired(appSession.upstreamToken)) {
      const refreshed = await ensureFreshUpstreamToken(appSession, true).catch(() => false);
      if (!refreshed && isSharedEnvUser) {
        const envAuth = await ensureEnvParmarAuth(true);
        if (envAuth?.token && envAuth.userId === appSession.upstreamUserId) {
          appSession.upstreamToken = envAuth.token;
          appSession.refreshToken = envAuth.refreshToken;
          appSession.tokenExpiresAt = envAuth.tokenExpiresAt;
          sessionStore.set(appSession.sessionId, appSession);
          await persistSessionToCloud(appSession);
        }
      }
    }

    if (appSession.upstreamToken && appSession.upstreamUserId && !isJwtExpired(appSession.upstreamToken)) {
      try {
        const upstream = await fetch(
          `${PARMAR_API_BASE}/get/mycoursev2?userid=${encodeURIComponent(appSession.upstreamUserId)}`,
          {
            method: 'GET',
            headers: buildAppxAuthHeaders(appSession.upstreamToken, appSession.upstreamUserId),
            signal: AbortSignal.timeout(8000)
          }
        );

        const payload: any = await upstream.json().catch(() => null);
        if (upstream.status === 401 || Number(payload?.status) === 401) {
          const refreshed = await ensureFreshUpstreamToken(appSession, true).catch(() => false);
          if (!refreshed && isSharedEnvUser) {
            const envAuth = await ensureEnvParmarAuth(true);
            if (envAuth?.token && envAuth.userId === appSession.upstreamUserId) {
              appSession.upstreamToken = envAuth.token;
              appSession.refreshToken = envAuth.refreshToken;
              appSession.tokenExpiresAt = envAuth.tokenExpiresAt;
              sessionStore.set(appSession.sessionId, appSession);
              await persistSessionToCloud(appSession);
            }
          }
        }
      } catch {
        // Keep active 1-year cloud session when upstream check is temporarily unreachable
      }
    }

    // Sync latest saved upstream token from Firebase into the active permanent session & slide expiry forward
    let sessionDirty = false;
    if (appSession.upstreamUserId) {
      const cloudAcc = await getCloudAccountByUserId(appSession.upstreamUserId).catch(() => null);
      if (cloudAcc?.upstreamToken && cloudAcc.upstreamToken !== appSession.upstreamToken) {
        appSession.upstreamToken = cloudAcc.upstreamToken;
        appSession.refreshToken = cloudAcc.refreshToken || appSession.refreshToken;
        appSession.tokenExpiresAt = cloudAcc.tokenExpiresAt || appSession.tokenExpiresAt;
        appSession.deviceId = cloudAcc.deviceId || appSession.deviceId;
        sessionDirty = true;
      }
    }
    if (!appSession.expiresAt || appSession.expiresAt - Date.now() < 5 * 365 * 24 * 60 * 60 * 1000) {
      appSession.expiresAt = Date.now() + SESSION_TTL_MS;
      sessionDirty = true;
    }
    if (sessionDirty) {
      sessionStore.set(appSession.sessionId, appSession);
      void persistSessionToCloud(appSession);
    }

    setSessionCookie(req, res, appSession.sessionToken);
    return res.json({
      authenticated: true,
      valid: true,
      expired: false,
      permanent: true,
      pinConfigured: Boolean(appSession.username || appSession.user.username),
      token: appSession.sessionToken,
      userId: appSession.userId,
      user: appSession.user
    });
  }

  if (token && isJwtExpired(token)) {
    return res.status(401).json({
      authenticated: false,
      valid: false,
      expired: true,
      error: 'Session token has expired.'
    });
  }

  return res.json({
    authenticated: true,
    valid: true,
    expired: false,
    ...(userId ? { userId } : {})
  });
});

// 4b. Auth: Logout is intentionally disabled so logged-in accounts remain permanently active
app.post('/api/auth/logout', async (req, res) => {
  if (!verifyMutationOrigin(req)) {
    return res.status(403).json({ success: false, error: 'Cross-site request rejected.' });
  }
  return res.json({
    success: true,
    permanent: true,
    message: 'Your login stays permanently active so your batches and lectures keep updating.'
  });
});

// 4c. Study Key Status (server-authoritative 24-hour per-device unlock check)
app.get('/api/study-key/status', async (req, res) => {
  const now = Date.now();
  const passInfo = await resolveDeviceUnlockPass(req);
  if (!passInfo.unlocked || passInfo.expiresAt <= now) {
    if (parseRequestCookies(req)[STUDY_KEY_COOKIE_NAME]) {
      clearStudyKeyPassCookie(req, res);
    }
    return res.json({
      unlocked: false,
      expiresAt: null,
      remainingMs: 0,
      verifyUrl: STUDY_KEY_VERIFY_URL,
      durationMs: STUDY_KEY_DURATION_MS
    });
  }
  return res.json({
    unlocked: true,
    expiresAt: passInfo.expiresAt,
    remainingMs: Math.max(0, passInfo.expiresAt - now),
    deviceId: passInfo.deviceId,
    passToken: passInfo.passToken,
    verifyUrl: STUDY_KEY_VERIFY_URL,
    durationMs: STUDY_KEY_DURATION_MS
  });
});

// 4d. Verify Study Key (valid key unlocks the entire app on THIS device only for 24 hours)
app.post('/api/study-key/verify', async (req, res) => {
  if (!verifyMutationOrigin(req)) {
    return res.status(403).json({ success: false, error: 'Cross-site request rejected.' });
  }

  const candidateKey = String(req.body?.key || '').trim();
  if (!candidateKey) {
    return res.status(400).json({
      success: false,
      error: 'Please enter a verification key to unlock the app on this device.'
    });
  }

  if (!isValidStudyKey(candidateKey)) {
    return res.status(400).json({
      success: false,
      error: 'Invalid verification key. Click "Get Verification Key" below, copy a valid key, and try again.'
    });
  }

  const requestedDeviceId =
    normalizeStudyKeySubjectId(req.body?.deviceId) ||
    normalizeStudyKeySubjectId(req.headers['x-device-id']) ||
    `web_dev_${crypto.randomBytes(8).toString('hex')}`;

  const issued = await issueDeviceStudyPass(requestedDeviceId);
  setStudyKeyPassCookie(req, res, issued.passToken, issued.expiresAt);

  return res.json({
    success: true,
    verified: true,
    unlocked: true,
    deviceId: issued.deviceId,
    expiresAt: issued.expiresAt,
    remainingMs: STUDY_KEY_DURATION_MS,
    passToken: issued.passToken
  });
});

function sanitizePdfEntryForClient(pdf: any): any {
  if (!pdf || typeof pdf !== 'object') return pdf;
  const rawUrl = sanitizeHttpUrl(pdf.link || pdf.url);
  const existingRef = typeof pdf.pdfRef === 'string' && pdf.pdfRef.startsWith('pdf_') ? pdf.pdfRef : undefined;
  const pdfRef = rawUrl ? registerPdfRef(rawUrl) : existingRef;
  const copy = { ...pdf };
  delete copy.link;
  delete copy.url;
  return {
    ...copy,
    hasPdf: Boolean(pdfRef || copy.hasPdf),
    ...(pdfRef ? { pdfRef } : {})
  };
}

function sanitizeVideoEntryForClient(v: any): any {
  if (!v || typeof v !== 'object') return v;
  const copy: any = { ...v };
  const rawPdf = sanitizeHttpUrl(copy.pdfLink);
  const existingRef = typeof copy.pdfRef === 'string' && copy.pdfRef.startsWith('pdf_') ? copy.pdfRef : undefined;
  const pdfRef = rawPdf ? registerPdfRef(rawPdf) : existingRef;
  delete copy.pdfLink;
  delete copy.streamUrl;
  delete copy.stream_url;
  delete copy.streamType;
  delete copy.stream_type;
  delete copy.fallbackUrls;
  delete copy.fallback_urls;
  delete copy.videoUrl;
  delete copy.video_url;
  delete copy.embedUrl;
  delete copy.embed_url;

  const rawAsset = String(copy.asset || '').trim();
  if (/^https?:\/\//i.test(rawAsset)) {
    const vidRef = registerVideoAssetRef(rawAsset);
    if (vidRef) copy.asset = vidRef;
  }
  const rawId = String(copy.id || '').trim();
  if (/^https?:\/\//i.test(rawId)) {
    const vidRef = registerVideoAssetRef(rawId);
    if (vidRef) copy.id = vidRef;
  }

  return {
    ...copy,
    ...(pdfRef ? { hasPdf: true, pdfRef } : copy.hasPdf ? { hasPdf: true } : {})
  };
}

function sanitizeTreeNodesForClient(nodes: any[]): any[] {
  if (!Array.isArray(nodes)) return [];
  return nodes.map((node) => {
    if (!node || typeof node !== 'object') return node;
    return {
      ...node,
      children: Array.isArray(node.children) ? sanitizeTreeNodesForClient(node.children) : [],
      videos: Array.isArray(node.videos) ? node.videos.map(sanitizeVideoEntryForClient) : [],
      pdfs: Array.isArray(node.pdfs) ? node.pdfs.map(sanitizePdfEntryForClient) : []
    };
  });
}

function sanitizeDailyEntryForClient(item: any): any {
  if (!item || typeof item !== 'object') return item;
  const rawPdf = sanitizeHttpUrl(item.pdfLink || item.link || item.url);
  const existingRef = typeof item.pdfRef === 'string' && item.pdfRef.startsWith('pdf_') ? item.pdfRef : undefined;
  const pdfRef = rawPdf ? registerPdfRef(rawPdf) : existingRef;
  const copy: any = { ...item };
  delete copy.pdfLink;
  delete copy.link;
  delete copy.url;
  return {
    ...copy,
    hasPdf: Boolean(pdfRef || copy.hasPdf),
    ...(pdfRef ? { pdfRef } : {})
  };
}

function sanitizeMediaPayloadForClient(payload: any): any {
  if (!payload || typeof payload !== 'object') return payload;
  const out: any = { ...payload };

  if (Array.isArray(out.tree)) {
    out.tree = sanitizeTreeNodesForClient(out.tree);
  }
  if (out.folder && typeof out.folder === 'object') {
    out.folder = sanitizeTreeNodesForClient([out.folder])[0];
  }
  if (Array.isArray(out.children)) {
    out.children = sanitizeTreeNodesForClient(out.children);
  }
  if (Array.isArray(out.videos)) {
    out.videos = out.videos.map(sanitizeVideoEntryForClient);
  }
  if (Array.isArray(out.newVideos)) {
    out.newVideos = out.newVideos.map(sanitizeVideoEntryForClient);
  }
  if (Array.isArray(out.pdfs)) {
    out.pdfs = out.pdfs.map(sanitizePdfEntryForClient);
  }
  if (Array.isArray(out.newPdfs)) {
    out.newPdfs = out.newPdfs.map(sanitizePdfEntryForClient);
  }
  if (Array.isArray(out.newChildren)) {
    out.newChildren = sanitizeTreeNodesForClient(out.newChildren);
  }
  if (out.folderDeltas && typeof out.folderDeltas === 'object') {
    const cleanDeltas: Record<string, any> = {};
    for (const [fid, fd] of Object.entries(out.folderDeltas as Record<string, any>)) {
      if (!fd || typeof fd !== 'object') continue;
      cleanDeltas[fid] = {
        ...fd,
        newVideos: Array.isArray(fd.newVideos) ? fd.newVideos.map(sanitizeVideoEntryForClient) : [],
        newPdfs: Array.isArray(fd.newPdfs) ? fd.newPdfs.map(sanitizePdfEntryForClient) : []
      };
    }
    out.folderDeltas = cleanDeltas;
  }
  if (out.newFolderAdditions && typeof out.newFolderAdditions === 'object') {
    const cleanAdd: Record<string, any[]> = {};
    for (const [bucket, arr] of Object.entries(out.newFolderAdditions as Record<string, any[]>)) {
      cleanAdd[bucket] = Array.isArray(arr) ? sanitizeTreeNodesForClient(arr) : [];
    }
    out.newFolderAdditions = cleanAdd;
  }
  if (Array.isArray(out.liveClasses)) {
    out.liveClasses = out.liveClasses.map(sanitizeVideoEntryForClient);
  }
  if (Array.isArray(out.newLiveClasses)) {
    out.newLiveClasses = out.newLiveClasses.map(sanitizeVideoEntryForClient);
  }
  if (Array.isArray(out.classes)) {
    out.classes = out.classes.map(sanitizeVideoEntryForClient);
  }
  if (Array.isArray(out.newClasses)) {
    out.newClasses = out.newClasses.map(sanitizeVideoEntryForClient);
  }
  if (Array.isArray(out.currentAffairs)) {
    out.currentAffairs = out.currentAffairs.map(sanitizeDailyEntryForClient);
  }
  if (Array.isArray(out.magazines)) {
    out.magazines = out.magazines.map(sanitizeDailyEntryForClient);
  }
  if (Array.isArray(out.notices)) {
    out.notices = out.notices.map(sanitizeDailyEntryForClient);
  }
  return out;
}

function hydrateRefsFromStoredState(): void {
  const walkTree = (nodes: any[]) => {
    for (const node of nodes || []) {
      if (!node || typeof node !== 'object') continue;
      for (const v of node.videos || []) {
        if (v?.pdfLink) registerPdfRef(v.pdfLink);
        if (typeof v?.asset === 'string' && /^https?:\/\//i.test(v.asset)) {
          registerVideoAssetRef(v.asset);
        }
      }
      for (const p of node.pdfs || []) {
        if (p?.link || p?.url) registerPdfRef(p.link || p.url);
      }
      if (Array.isArray(node.children) && node.children.length > 0) {
        walkTree(node.children);
      }
    }
  };

  for (const batch of Object.values(syncedDb.batches)) {
    walkTree(batch.tree || []);
    for (const vs of Object.values(batch.videoStreams || {})) {
      if (vs?.pdfLink) registerPdfRef(vs.pdfLink);
    }
  }
  for (const c of courseDetailCache.values()) {
    walkTree(c.data?.tree || []);
  }
  for (const f of folderDetailCache.values()) {
    walkTree(f.data?.children || []);
    for (const v of f.data?.videos || []) {
      if (v?.pdfLink) registerPdfRef(v.pdfLink);
    }
    for (const p of f.data?.pdfs || []) {
      if (p?.link || p?.url) registerPdfRef(p.link || p.url);
    }
  }
  for (const vs of Object.values(extraStreamsStore)) {
    if (vs?.pdfLink) registerPdfRef(vs.pdfLink);
  }
  const liveSources = [
    ...(liveClassesCache.value?.data?.classes || []),
    ...(persistedLiveClassesFallback.classes || [])
  ];
  for (const lc of liveSources) {
    if (lc?.pdfLink) registerPdfRef(lc.pdfLink);
  }
  const dailySources = [dailyUpdatesCache.value?.data, persistedDailyUpdatesFallback.data].filter(Boolean);
  for (const ds of dailySources) {
    for (const ca of ds.currentAffairs || []) {
      if (ca?.pdfLink) registerPdfRef(ca.pdfLink);
    }
    for (const mag of ds.magazines || []) {
      if (mag?.pdfLink) registerPdfRef(mag.pdfLink);
    }
  }
}

// 5. Sync logged-in user's batches (enrolled via Parmar API if upstream token is present, plus unlocked/stored batches)
app.post('/api/sync-batches', async (req, res) => {
  if (!verifyMutationOrigin(req)) {
    return res.status(403).json({ success: false, error: 'Cross-site request rejected.' });
  }

  const { token, userId, appSession } = await resolveAuthContext(req);
  if (!appSession && (!token || !userId)) {
    return res.status(401).json({
      success: false,
      error: 'Authentication is required to sync batches.'
    });
  }

  try {
    await hydrateSyncedDbFromCloud().catch(() => {});
    if (token && userId) {
      const forceDailyCheck = req.query.force === '1' || req.body?.force === true;
      const syncPromise = syncUserBatchesToStore(token, userId, { forceDailyCheck });
      const result = await Promise.race([
        syncPromise.then((summary) => ({ done: true as const, summary })),
        new Promise<{ done: false }>((resolve) => setTimeout(() => resolve({ done: false }), 15000))
      ]);
      const courses = await getAllMergedCourses(token, userId);
      const progress = syncProgressMap.get(userId) || null;
      if (result.done) {
        return res.json({
          success: true,
          inProgress: false,
          progress,
          ...result.summary,
          courses
        });
      }
      return res.json({
        success: true,
        inProgress: true,
        progress,
        syncedCount: progress?.syncedBatchIds.length || 0,
        syncedBatchIds: progress?.syncedBatchIds || [],
        totalStoredBatches: Object.keys(syncedDb.batches).length,
        courses
      });
    }

    const courses = await getAllMergedCourses(token, userId);
    return res.json({
      success: true,
      inProgress: false,
      syncedCount: Object.keys(syncedDb.batches).length,
      syncedBatchIds: Object.keys(syncedDb.batches),
      totalStoredBatches: Object.keys(syncedDb.batches).length,
      courses
    });
  } catch (err: any) {
    return res.status(500).json({
      success: false,
      error: err?.message || 'Failed to sync batches.'
    });
  }
});

// 5b. Live sync status polling endpoint (allows long multi-batch syncs without HTTP timeouts)
app.get('/api/sync-status', async (req, res) => {
  const { token, userId } = await resolveAuthContext(req);
  if (!userId) {
    return res.json({ success: true, inProgress: false, progress: null });
  }
  const progress = syncProgressMap.get(userId) || null;
  const inProgress = Boolean(progress?.syncing || activeUserSyncs.has(userId));
  const includeCourses = req.query.includeCourses === '1' || !inProgress;
  const courses = includeCourses ? await getAllMergedCourses(token, userId).catch(() => []) : undefined;
  return res.json({
    success: true,
    inProgress,
    progress,
    ...(courses ? { courses } : {})
  });
});

// 6. Get all Parmar Academy batches (merged public catalog + permanently stored batches + user enrolled sync)
app.get('/api/courses', async (req, res) => {
  try {
    await hydrateSyncedDbFromCloud().catch(() => {});
    const { token, userId } = await resolveAuthContext(req);
    const courses = await getAllMergedCourses(token, userId);
    return res.json({
      status: 'success',
      total: courses.length,
      syncedCount: Object.keys(syncedDb.batches).length,
      courses
    });
  } catch (err: any) {
    return res.status(500).json({ error: err?.message || 'Failed to load Parmar Academy courses' });
  }
});

// 7. Get specific Parmar Academy course details & curriculum (20-by-20 paginated per folder; zero raw video/PDF URLs)
app.get('/api/course/:id', async (req, res) => {
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  const guard = verifyAntiProxyRequest(req, { requireClientHost: true });
  if (!guard.ok) {
    return res.status(guard.status).json({ error: guard.reason || 'Proxy access blocked' });
  }
  try {
    const { token, userId } = await resolveAuthContext(req);
    const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
    const showAll = req.query.all === '1' || req.query.all === 'true';
    const videoLimit = showAll
      ? 0
      : Math.min(100, Math.max(1, Number(req.query.videoLimit || req.query.limit || 20) || 20));
    const result = await handleCourseDetail(req.params.id, token, userId, forceRefresh);
    if (result.statusCode !== 200 || !result.data) {
      return res.status(result.statusCode).json(result.data);
    }
    const tree = videoLimit > 0 ? paginateTreeVideos(result.data.tree || [], videoLimit) : result.data.tree;
    return res.status(200).json(
      sanitizeMediaPayloadForClient({
        ...result.data,
        tree,
        server_updated_at: Date.now()
      })
    );
  } catch (err: any) {
    return res.status(500).json({ error: err?.message || 'Failed to load course details' });
  }
});

// 7a. Delta-only sync for a course already stored in IndexedDB (returns ONLY new folders/videos/PDFs; zero raw URLs)
app.post('/api/course/:id/delta', async (req, res) => {
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  const guard = verifyAntiProxyRequest(req, { requireClientHost: true });
  if (!guard.ok) {
    return res.status(guard.status).json({ error: guard.reason || 'Proxy access blocked' });
  }
  try {
    const { token, userId } = await resolveAuthContext(req);
    const forceCheck = Boolean(req.body?.forceCheck);
    const result = await handleCourseDetail(req.params.id, token, userId, forceCheck);
    if (result.statusCode !== 200 || !result.data) {
      return res.status(result.statusCode).json(result.data);
    }

    const knownAssetSet = new Set<string>(
      Array.isArray(req.body?.knownAssets)
        ? req.body.knownAssets.map((a: unknown) => String(a || '').trim()).filter(Boolean)
        : []
    );
    const knownFolderSet = new Set<string>(
      Array.isArray(req.body?.knownFolderIds)
        ? req.body.knownFolderIds.map((id: unknown) => String(id || '').trim()).filter(Boolean)
        : []
    );
    const folderMetaMap: Record<
      string,
      { knownAssets?: string[]; prevTotal?: number; headAsset?: string; fullyLoaded?: boolean; knownPdfTitles?: string[] }
    > = req.body?.folderMeta && typeof req.body.folderMeta === 'object' ? req.body.folderMeta : {};
    const limit = Math.min(100, Math.max(1, Number(req.body?.limit) || 20));

    const folderDeltas: Record<
      string,
      { newVideos: any[]; newPdfs: any[]; totalVideos: number; hasMoreNew: boolean }
    > = {};
    const newFolderAdditions: Record<string, any[]> = {};
    let hasUpdates = false;

    const walkTreeDelta = (nodes: any[], parentId: string | null) => {
      for (const node of nodes || []) {
        if (!node || typeof node !== 'object') continue;
        const fid = String(node.id || '').trim();
        if (!fid) continue;

        if (knownFolderSet.size > 0 && !knownFolderSet.has(fid)) {
          hasUpdates = true;
          const bucketKey = parentId || '__root__';
          if (!newFolderAdditions[bucketKey]) newFolderAdditions[bucketKey] = [];
          newFolderAdditions[bucketKey].push(paginateTreeVideos([node], limit)[0]);
          continue;
        }

        const fMeta = folderMetaMap[fid];
        const serverVideos = Array.isArray(node.videos) ? node.videos : [];
        const deltaRes = computeDeltaVideosList(
          serverVideos,
          {
            knownKeys: fMeta?.knownAssets || Array.from(knownAssetSet),
            prevTotal: fMeta?.prevTotal,
            headKey: fMeta?.headAsset,
            fullyLoaded: fMeta ? Boolean(fMeta.fullyLoaded) : true,
            limit
          },
          (v) => String(v?.asset || '').trim()
        );

        const knownPdfs = new Set<string>(
          (fMeta?.knownPdfTitles || []).map((t) => String(t || '').trim()).filter(Boolean)
        );
        const serverPdfs = dedupePdfsList(Array.isArray(node.pdfs) ? node.pdfs : []);
        const newPdfs =
          fMeta && Array.isArray(fMeta.knownPdfTitles)
            ? serverPdfs.filter((p: any) => {
                const rawUrl = sanitizeHttpUrl(p?.link || p?.url);
                const ref = rawUrl ? registerPdfRef(rawUrl) : p?.pdfRef;
                const key = String(ref || p?.title || '').trim();
                const legacyKey = String(rawUrl || p?.title || '').trim();
                const canonKey = rawUrl ? canonicalizePdfUrl(rawUrl) : '';
                return !knownPdfs.has(key) && !knownPdfs.has(legacyKey) && (!canonKey || !knownPdfs.has(canonKey));
              })
            : [];

        if (deltaRes.newItems.length > 0 || newPdfs.length > 0) {
          hasUpdates = true;
          folderDeltas[fid] = {
            newVideos: deltaRes.newItems,
            newPdfs,
            totalVideos: deltaRes.total,
            hasMoreNew: deltaRes.hasMoreNew
          };
        }

        if (Array.isArray(node.children) && node.children.length > 0) {
          walkTreeDelta(node.children, fid);
        }
      }
    };

    walkTreeDelta(result.data.tree || [], null);

    const serverLive = Array.isArray(result.data.liveClasses) ? result.data.liveClasses : [];
    const newLiveClasses = serverLive
      .filter((lc: any) => {
        const asset = String(lc?.asset || lc?.id || '').trim();
        return asset && !knownAssetSet.has(asset);
      })
      .slice(0, limit);
    if (newLiveClasses.length > 0) hasUpdates = true;

    return res.json(
      sanitizeMediaPayloadForClient({
        status: 'success',
        hasUpdates,
        course: result.data.course,
        folderDeltas,
        newFolderAdditions,
        newLiveClasses,
        server_updated_at: Date.now()
      })
    );
  } catch (err: any) {
    return res.status(500).json({ error: err?.message || 'Failed to check batch updates' });
  }
});

// 7b. Dynamically fetch any folder's subfolders, PDFs & 20-by-20 paginated lectures (zero raw URLs)
app.get('/api/course/:id/folder/:folderId', async (req, res) => {
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  const guard = verifyAntiProxyRequest(req, { requireClientHost: true });
  if (!guard.ok) {
    return res.status(guard.status).json({ error: guard.reason || 'Proxy access blocked' });
  }
  try {
    const { token, userId } = await resolveAuthContext(req);
    const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
    const result = await handleFolderContents(req.params.id, req.params.folderId, token, userId, forceRefresh);
    if (result.statusCode !== 200 || !result.data) {
      return res.status(result.statusCode).json(result.data);
    }

    const allVideos = Array.isArray(result.data.videos) ? result.data.videos : [];
    const showAll = req.query.all === '1' || req.query.all === 'true';
    const offset = Math.max(0, Number(req.query.offset) || 0);
    const limit = showAll ? allVideos.length : Math.min(100, Math.max(1, Number(req.query.limit) || 20));
    const pagedVideos = showAll ? allVideos : allVideos.slice(offset, offset + limit);
    const hasMore = !showAll && offset + pagedVideos.length < allVideos.length;
    const pagedChildren =
      !showAll && Array.isArray(result.data.children)
        ? paginateTreeVideos(result.data.children, 20)
        : result.data.children || [];

    return res.status(200).json(
      sanitizeMediaPayloadForClient({
        ...result.data,
        folder: {
          ...(result.data.folder || {}),
          children: pagedChildren,
          videos: pagedVideos,
          total_videos: allVideos.length,
          videos_has_more: hasMore
        },
        children: pagedChildren,
        videos: pagedVideos,
        totalVideos: allVideos.length,
        offset,
        limit,
        hasMore,
        serverUpdatedAt: Date.now()
      })
    );
  } catch (err: any) {
    return res.status(500).json({ error: err?.message || 'Failed to load folder contents' });
  }
});

// 7c. Delta-only sync for an already cached folder (returns ONLY newly added videos/PDFs/subfolders; zero raw URLs)
app.post('/api/course/:id/folder/:folderId/delta', async (req, res) => {
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  const guard = verifyAntiProxyRequest(req, { requireClientHost: true });
  if (!guard.ok) {
    return res.status(guard.status).json({ error: guard.reason || 'Proxy access blocked' });
  }
  try {
    const { token, userId } = await resolveAuthContext(req);
    const result = await handleFolderContents(req.params.id, req.params.folderId, token, userId, false, true);
    if (result.statusCode !== 200 || !result.data) {
      return res.status(result.statusCode).json(result.data);
    }

    const serverVideos = Array.isArray(result.data.videos) ? result.data.videos : [];
    const deltaRes = computeDeltaVideosList(
      serverVideos,
      {
        knownKeys: Array.isArray(req.body?.knownAssets) ? req.body.knownAssets : [],
        prevTotal: typeof req.body?.prevTotal === 'number' ? req.body.prevTotal : undefined,
        headKey: typeof req.body?.headAsset === 'string' ? req.body.headAsset : undefined,
        fullyLoaded: Boolean(req.body?.fullyLoaded),
        limit: Number(req.body?.limit) || 20
      },
      (v) => String(v?.asset || '').trim()
    );

    const knownPdfKeys = new Set<string>(
      Array.isArray(req.body?.knownPdfKeys)
        ? req.body.knownPdfKeys.map((k: unknown) => String(k || '').trim()).filter(Boolean)
        : []
    );
    const serverPdfs = dedupePdfsList(Array.isArray(result.data.pdfs) ? result.data.pdfs : []);
    const newPdfs = Array.isArray(req.body?.knownPdfKeys)
      ? serverPdfs.filter((p: any) => {
          const rawUrl = sanitizeHttpUrl(p?.link || p?.url);
          const ref = rawUrl ? registerPdfRef(rawUrl) : p?.pdfRef;
          const key = String(ref || p?.title || '').trim();
          const legacyKey = String(rawUrl || p?.title || '').trim();
          const canonKey = rawUrl ? canonicalizePdfUrl(rawUrl) : '';
          return !knownPdfKeys.has(key) && !knownPdfKeys.has(legacyKey) && (!canonKey || !knownPdfKeys.has(canonKey));
        })
      : [];

    const knownChildIds = new Set<string>(
      Array.isArray(req.body?.knownChildIds)
        ? req.body.knownChildIds.map((id: unknown) => String(id || '').trim()).filter(Boolean)
        : []
    );
    const serverChildren = Array.isArray(result.data.children) ? result.data.children : [];
    const newChildren = Array.isArray(req.body?.knownChildIds)
      ? paginateTreeVideos(
          serverChildren.filter((c: any) => !knownChildIds.has(String(c?.id || '').trim())),
          20
        )
      : [];

    const hasUpdates = deltaRes.newItems.length > 0 || newPdfs.length > 0 || newChildren.length > 0;

    return res.json(
      sanitizeMediaPayloadForClient({
        status: 'success',
        hasUpdates,
        newVideos: deltaRes.newItems,
        newPdfs,
        newChildren,
        totalVideos: deltaRes.total,
        hasMoreNew: deltaRes.hasMoreNew,
        serverUpdatedAt: Date.now()
      })
    );
  } catch (err: any) {
    return res.status(500).json({ error: err?.message || 'Failed to check folder updates' });
  }
});

// 8. Resolve playable stream URL for a lecture asset (strictly gated by 24h device verification)
app.get('/api/video', async (req, res) => {
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Cache-Control', 'private, no-store, no-cache');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');

  const guard = verifyAntiProxyRequest(req, { requireClientHost: true });
  if (!guard.ok) {
    return res.status(guard.status).json({ status: 'error', error: guard.reason || 'Proxy blocked' });
  }

  const deviceUnlockExp = await resolveDeviceUnlockExpiry(req);
  if (deviceUnlockExp <= Date.now()) {
    return res.status(403).json({
      status: 'error',
      requiresKeyVerification: true,
      error: 'Key verification required! Please verify a 24-hour Study Key on this device.'
    });
  }

  const assetId = String(req.query.asset || '').trim();
  const title = String(req.query.title || '').trim();
  const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
  if (!assetId) {
    return res.status(400).json({ status: 'error', error: 'asset query param is required' });
  }

  const { token, userId, appSession } = await resolveAuthContext(req);
  const resolved = await resolveVideoStream(assetId, title, token, userId, forceRefresh, Boolean(appSession));
  return res.status(resolved.statusCode).json(resolved.payload);
});

// 8a. Resolve sealed PDF URL from opaque pdfRef (strictly gated by 24h device verification)
app.get('/api/pdf/resolve', async (req, res) => {
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Cache-Control', 'private, no-store, no-cache');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');

  const guard = verifyAntiProxyRequest(req, { requireClientHost: true });
  if (!guard.ok) {
    return res.status(guard.status).json({ status: 'error', error: guard.reason || 'Proxy blocked' });
  }

  const deviceUnlockExp = await resolveDeviceUnlockExpiry(req);
  if (deviceUnlockExp <= Date.now()) {
    return res.status(403).json({
      status: 'error',
      requiresKeyVerification: true,
      error: 'Key verification required! Please verify a 24-hour Study Key on this device.'
    });
  }

  const pdfRef = String(req.query.ref || '').trim();
  if (!pdfRef || !/^pdf_[a-f0-9]{16,32}$/.test(pdfRef)) {
    return res.status(400).json({ status: 'error', error: 'Invalid PDF reference' });
  }

  let rawUrl = pdfRefMap.get(pdfRef);
  if (!rawUrl) {
    hydrateRefsFromStoredState();
    rawUrl = pdfRefMap.get(pdfRef);
  }
  if (!rawUrl) {
    return res.status(404).json({ status: 'error', error: 'PDF reference not found or expired' });
  }

  const parsed = validateSafeProxyUrl(rawUrl);
  if (!parsed) {
    return res.status(400).json({ status: 'error', error: 'Invalid upstream PDF URL' });
  }

  if (parsed.hostname.toLowerCase().includes('drive.google.com')) {
    return res.json({
      status: 'success',
      mode: 'iframe',
      link: parsed.href
    });
  }

  const sealedUrl = sealStreamProxyUrl(parsed.href, { ext: '.pdf' });
  return res.json({
    status: 'success',
    mode: 'proxy',
    link: sealedUrl
  });
});

async function refreshGlobalLiveClasses(
  token: string | null,
  userId: string | null,
  forceRefresh = false
): Promise<any[]> {
  if (!forceRefresh && !token && liveClassesCache.value && Date.now() < liveClassesCache.value.expiresAt) {
    return Array.isArray(liveClassesCache.value.data?.classes)
      ? liveClassesCache.value.data.classes
      : [];
  }

  const requestHeaders = buildAppxAuthHeaders(token, userId);
  const liveItems: any[] = [];
  const seenAssets = new Set<string>();

  for (const stored of Object.values(syncedDb.batches)) {
    const cId = stored.course.id;
    const cName = stored.course.name;
    const thumb = stored.course.thumbnail || PARMAR_FALLBACK_THUMB;

    const walkLive = (nodes: any[], pathNames: string[] = []) => {
      for (const node of nodes || []) {
        const nextPath = [...pathNames, node.name].filter(Boolean);
        for (const v of node.videos || []) {
          if (v?.isLive || /\blive\b|लाइव/i.test(v?.title || '')) {
            const assetKey = String(v.asset || '').trim();
            if (!assetKey || seenAssets.has(assetKey)) continue;
            seenAssets.add(assetKey);
            liveItems.push({
              id: assetKey,
              title: v.title,
              courseId: cId,
              courseName: cName,
              chapterName: nextPath.join(' › ') || cName,
              thumbnail: thumb,
              asset: assetKey,
              ...(v.pdfLink ? { pdfLink: v.pdfLink } : {}),
              status: 'recorded'
            });
          }
        }
        if (Array.isArray(node.children) && node.children.length > 0) {
          walkLive(node.children, nextPath);
        }
      }
    };
    walkLive(stored.tree || []);
  }

  // Prioritize enrolled & most recently active batches (top 16 in chunks of 4)
  const batchTargets = Object.values(syncedDb.batches)
    .sort((a, b) => {
      const enA = a.course?.enrolled ? 1 : 0;
      const enB = b.course?.enrolled ? 1 : 0;
      if (enA !== enB) return enB - enA;
      return (b.syncedAt || 0) - (a.syncedAt || 0);
    })
    .slice(0, 16)
    .map((b) => b.course);

  for (let i = 0; i < batchTargets.length; i += 4) {
    if (Date.now() < appxCooldownUntil) break;
    const chunk = batchTargets.slice(i, i + 4);
    await Promise.all(
      chunk.map(async (course) => {
        const batchAuthHeaders =
          token && userId
            ? requestHeaders
            : await getSilentPlaybackFallbackAuth(course.id)
                .then((fb) => (fb?.token && fb?.userId ? buildAppxAuthHeaders(fb.token, fb.userId) : requestHeaders))
                .catch(() => requestHeaders);
        const sup = await fetchCourseLiveAndPreviousVideos(course.id, batchAuthHeaders).catch(() => ({
          liveItems: [],
          prevLiveItems: []
        }));
        let batchAddedStream = false;

        const processItems = (arr: any[], statusKind: 'live' | 'recorded') => {
          for (const it of arr) {
            const itemId = String(it?.id || '').trim();
            if (!itemId) continue;
            const ytFlag = Number(it?.ytFlag || it?.ytFlagWeb || 0);
            const assetKey = `parmar:${course.id}:${itemId}:${it?.subject || '0'}:${it?.topic || '0'}:${ytFlag}`;
            const candidates = sanitizeStreamCandidates(extractCandidatesFromAppxItem(it));
            const cookieHeader = extractAppxCookieHeader(it);
            if (candidates.length > 0) {
              const prevEntry = syncedDb.batches[course.id]?.videoStreams?.[assetKey];
              const prevValid = prevEntry ? sanitizeStreamCandidates(prevEntry.candidates || []) : [];
              const prevStillValid =
                prevValid.length > 0 && !hasExpiredOrEphemeralPrimary(prevValid, prevEntry?.updatedAt);
              const prevUrls = new Set(prevValid.map((c) => c.url));
              const newOnes = candidates.filter((c) => !prevUrls.has(c.url));
              if (!prevEntry || prevValid.length === 0 || newOnes.length > 0) {
                const combined = prevStillValid
                  ? sanitizeStreamCandidates([...prevValid, ...newOnes])
                  : sanitizeStreamCandidates([...candidates, ...prevValid]);
                const liveStreamEntry: StoredVideoStream = {
                  title: String(it.Title || it.title || prevEntry?.title || 'Live Class').trim(),
                  ytFlag,
                  candidates: combined,
                  updatedAt: Date.now(),
                  ...(cookieHeader || prevEntry?.cookieHeader ? { cookieHeader: cookieHeader || prevEntry?.cookieHeader } : {}),
                  ...(sanitizeHttpUrl(it?.thumbnail) || prevEntry?.thumbnail
                    ? { thumbnail: sanitizeHttpUrl(it?.thumbnail) || prevEntry?.thumbnail }
                    : {})
                };
                videoStreamCache.set(assetKey, {
                  ...liveStreamEntry,
                  expiresAt: Date.now() + 30 * 60 * 1000
                });
                if (syncedDb.batches[course.id]) {
                  syncedDb.batches[course.id].videoStreams[assetKey] = liveStreamEntry;
                  batchAddedStream = true;
                } else {
                  extraStreamsStore[assetKey] = liveStreamEntry;
                  void saveCloudExtraStream(assetKey, liveStreamEntry).catch(() => false);
                }
              }
            }
            if (seenAssets.has(assetKey)) continue;
            seenAssets.add(assetKey);

            const pdfUrl = sanitizeValidMediaUrl(decryptAppxField(it?.pdf_link) || it?.pdf_link);
            registerEncryptedPdfMeta(pdfUrl, it?.pdf_encryption_version, it?.pdf_encryption_key);

            liveItems.unshift({
              id: assetKey,
              title: String(it?.Title || it?.title || 'Live Session').trim(),
              courseId: course.id,
              courseName: course.name,
              chapterName: statusKind === 'live' ? 'Live Now' : 'Recent Live Class',
              thumbnail: sanitizeHttpUrl(it?.thumbnail) || course.thumbnail || PARMAR_FALLBACK_THUMB,
              asset: assetKey,
              ...(pdfUrl ? { pdfLink: pdfUrl } : {}),
              startTime: it?.date_and_time || it?.strtotime || undefined,
              status: statusKind
            });
          }
        };

        processItems(sup.liveItems, 'live');
        processItems(sup.prevLiveItems.slice(0, 8), 'recorded');
        if (batchAddedStream && syncedDb.batches[course.id]) {
          syncedDb.updatedAt = Date.now();
          saveSyncedDb();
          void saveCloudBatch(course.id, syncedDb.batches[course.id]).catch(() => false);
        }
      })
    );
  }

  for (const prevItem of persistedLiveClassesFallback.classes) {
    const key = String(prevItem?.id || prevItem?.asset || '').trim();
    if (!key || seenAssets.has(key)) continue;
    seenAssets.add(key);
    liveItems.push(prevItem);
  }

  const fullClasses = liveItems.slice(0, 150);
  if (fullClasses.length > 0) {
    persistedLiveClassesFallback.classes = fullClasses;
    persistedLiveClassesFallback.updatedAt = Date.now();
    void saveCloudLiveClasses(fullClasses).catch(() => false);
  }
  if (!token) {
    liveClassesCache.value = {
      data: { status: 'success', total: fullClasses.length, classes: fullClasses },
      expiresAt: Date.now() + 3 * 60 * 1000
    };
  }
  return fullClasses;
}

// 8b. Live & Upcoming Classes across Parmar Academy batches (zero raw video/PDF URLs)
app.get('/api/live-classes', async (req, res) => {
  try {
    await hydrateSyncedDbFromCloud().catch(() => {});
    const { token, userId } = await resolveAuthContext(req);
    const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
    const fullClasses = await refreshGlobalLiveClasses(token, userId, forceRefresh);

    const showAll = req.query.all === '1' || req.query.all === 'true';
    const offset = Math.max(0, Number(req.query.offset) || 0);
    const limit = showAll ? fullClasses.length : Math.min(100, Math.max(1, Number(req.query.limit) || 20));
    const pageClasses = showAll ? fullClasses : fullClasses.slice(offset, offset + limit);

    return res.json(
      sanitizeMediaPayloadForClient({
        status: 'success',
        total: fullClasses.length,
        offset,
        limit,
        hasMore: !showAll && offset + pageClasses.length < fullClasses.length,
        classes: pageClasses,
        serverUpdatedAt: Date.now()
      })
    );
  } catch (err: any) {
    return res.status(500).json({ error: err?.message || 'Failed to load live classes' });
  }
});

// 8b-delta. Delta-only check for live classes already stored in IndexedDB (zero raw URLs)
app.post('/api/live-classes/delta', async (req, res) => {
  try {
    await hydrateSyncedDbFromCloud().catch(() => {});
    const { token, userId } = await resolveAuthContext(req);
    const forceRefresh = Boolean(req.body?.forceRefresh);
    const fullClasses = await refreshGlobalLiveClasses(token, userId, forceRefresh);

    const deltaRes = computeDeltaVideosList(
      fullClasses,
      {
        knownKeys: Array.isArray(req.body?.knownIds) ? req.body.knownIds : [],
        prevTotal: typeof req.body?.prevTotal === 'number' ? req.body.prevTotal : undefined,
        headKey: typeof req.body?.headId === 'string' ? req.body.headId : undefined,
        fullyLoaded: Boolean(req.body?.fullyLoaded),
        limit: Number(req.body?.limit) || 20
      },
      (it) => String(it?.id || it?.asset || '').trim()
    );

    return res.json(
      sanitizeMediaPayloadForClient({
        status: 'success',
        hasUpdates: deltaRes.newItems.length > 0,
        newClasses: deltaRes.newItems,
        total: deltaRes.total,
        hasMoreNew: deltaRes.hasMoreNew,
        serverUpdatedAt: Date.now()
      })
    );
  } catch (err: any) {
    return res.status(500).json({ error: err?.message || 'Failed to check live class updates' });
  }
});

async function refreshGlobalDailyUpdates(forceRefresh = false) {
  if (!forceRefresh && dailyUpdatesCache.value && Date.now() < dailyUpdatesCache.value.expiresAt) {
    return dailyUpdatesCache.value.data;
  }

  const [caItems, magazineItems] = await Promise.all([
    fetchAllAppxRecords(
      (start) => `${PARMAR_API_BASE}/get/currentaffairs?start=${start}`,
      APPX_BASE_HEADERS,
      9000
    ).catch(() => []),
    fetchAllAppxRecords(
      (start) => `${PARMAR_API_BASE}/get/notes2_list?start=${start}`,
      APPX_BASE_HEADERS,
      9000
    ).catch(() => [])
  ]);

  const currentAffairs = caItems
    .map((it: any) => {
      const pdfUrl =
        sanitizeValidMediaUrl(decryptAppxField(it?.pdf_link) || it?.pdf_link) ||
        sanitizeValidMediaUrl(decryptAppxField(it?.pdf_summary_link) || it?.pdf_summary_link);
      if (!pdfUrl) return null;
      registerEncryptedPdfMeta(pdfUrl, it?.pdf_encryption_version, it?.pdf_encryption_key);
      return {
        id: String(it?.id || ''),
        title: String(it?.title || it?.Title || 'Current Affairs').trim(),
        date: String(it?.date_and_time || '').trim(),
        thumbnail: sanitizeHttpUrl(it?.thumbnail) || PARMAR_FALLBACK_THUMB,
        pdfLink: pdfUrl
      };
    })
    .filter(Boolean);

  const magazines = magazineItems
    .map((it: any) => {
      const pdfUrl =
        sanitizeValidMediaUrl(decryptAppxField(it?.pdf_link) || it?.pdf_link) ||
        sanitizeValidMediaUrl(decryptAppxField(it?.demo_pdf) || it?.demo_pdf) ||
        sanitizeValidMediaUrl(decryptAppxField(it?.pdf_summary_link) || it?.pdf_summary_link);
      if (!pdfUrl) return null;
      registerEncryptedPdfMeta(pdfUrl, it?.pdf_encryption_version, it?.pdf_encryption_key);
      return {
        id: String(it?.id || ''),
        title: String(it?.title || it?.Title || 'Study Magazine').trim(),
        description: stripHtml(it?.description || '').slice(0, 200),
        thumbnail: sanitizeHttpUrl(it?.image || it?.thumbnail) || PARMAR_FALLBACK_THUMB,
        pdfLink: pdfUrl,
        isSample: !it?.pdf_link && Boolean(it?.demo_pdf)
      };
    })
    .filter(Boolean);

  const prevDaily = persistedDailyUpdatesFallback.data || { currentAffairs: [], magazines: [], notices: [] };
  const mergeByKey = (fresh: any[], old: any[]) => {
    const seen = new Set<string>();
    const out: any[] = [];
    for (const item of [...fresh, ...old]) {
      const k = String(item?.id || item?.pdfLink || item?.title || '').trim();
      if (!k || seen.has(k)) continue;
      seen.add(k);
      out.push(item);
    }
    return out;
  };

  const mergedCA = mergeByKey(currentAffairs, prevDaily.currentAffairs || []);
  const mergedMags = mergeByKey(magazines, prevDaily.magazines || []);
  const payload = {
    status: 'success',
    currentAffairs: mergedCA,
    magazines: mergedMags,
    notices: []
  };
  if (mergedCA.length > 0 || mergedMags.length > 0) {
    persistedDailyUpdatesFallback.data = payload;
    persistedDailyUpdatesFallback.updatedAt = Date.now();
    void saveCloudDailyUpdates(payload).catch(() => false);
  }
  dailyUpdatesCache.value = { data: payload, expiresAt: Date.now() + 5 * 60 * 1000 };
  return payload;
}

// 8c. Daily Updates (Current Affairs PDFs + Study Magazines & Bullet PDFs; zero raw URLs)
app.get('/api/daily-updates', async (req, res) => {
  try {
    await hydrateSyncedDbFromCloud().catch(() => {});
    const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
    const payload = await refreshGlobalDailyUpdates(forceRefresh);
    return res.json(sanitizeMediaPayloadForClient(payload));
  } catch (err: any) {
    if (persistedDailyUpdatesFallback.data) {
      return res.json(sanitizeMediaPayloadForClient(persistedDailyUpdatesFallback.data));
    }
    return res.status(500).json({ error: err?.message || 'Failed to load daily updates' });
  }
});

// 9. Same-origin HLS / MP4 / PDF proxy (sealed tokens + strict 24h device verification + anti-proxy enforcement)
async function handleStreamProxy(req: express.Request, res: express.Response) {
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive');
  res.setHeader('Cache-Control', 'private, no-store, no-cache, must-revalidate');

  const guard = verifyAntiProxyRequest(req);
  if (!guard.ok) {
    return res.status(guard.status).json({ error: guard.reason || 'Proxy access blocked' });
  }

  const deviceUnlockExp = await resolveDeviceUnlockExpiry(req);
  if (deviceUnlockExp <= Date.now()) {
    return res.status(403).json({
      error: 'Key verification required! Please verify a 24-hour Study Key on this device.',
      requiresKeyVerification: true
    });
  }

  const sealedToken = typeof req.query.pt === 'string' ? req.query.pt.trim() : '';
  const pdfRefParam = typeof req.query.pdfRef === 'string' ? req.query.pdfRef.trim() : '';
  const reqUaHash = getClientUaHash(req);
  const allowedHosts = getAllowedAppHosts(req);
  const reqHost = getRequestExpectedHost(req);

  let target: URL | null = null;
  let sk = '';

  if (sealedToken) {
    const unsealed = unsealStreamProxyToken(sealedToken);
    if (!unsealed) {
      return res.status(403).json({ error: 'Stream token expired or invalid' });
    }
    if (unsealed.uaHash && reqUaHash !== unsealed.uaHash) {
      return res.status(403).json({ error: 'Cross-device or proxy replay blocked' });
    }
    if (unsealed.host && allowedHosts.size > 0 && !allowedHosts.has(unsealed.host)) {
      return res.status(403).json({ error: 'Host mismatch proxy blocked' });
    }
    target = validateSafeProxyUrl(unsealed.url);
    sk = unsealed.sk || '';
  } else if (pdfRefParam) {
    if (!/^pdf_[a-f0-9]{16,32}$/.test(pdfRefParam)) {
      return res.status(400).json({ error: 'Invalid PDF reference' });
    }
    let mappedPdfUrl = pdfRefMap.get(pdfRefParam);
    if (!mappedPdfUrl) {
      hydrateRefsFromStoredState();
      mappedPdfUrl = pdfRefMap.get(pdfRefParam);
    }
    target = mappedPdfUrl ? validateSafeProxyUrl(mappedPdfUrl) : null;
  } else {
    target = validateSafeProxyUrl(req.query.url);
    sk = typeof req.query.sk === 'string' ? req.query.sk.trim() : '';
    if (target) {
      const pdfMetaCheck = getEncryptedPdfMeta(target);
      const isAllowedPdf = target.pathname.toLowerCase().endsWith('.pdf') || Boolean(pdfMetaCheck);
      if (!isAllowedPdf) {
        return res.status(403).json({ error: 'Unsealed stream proxy access is blocked' });
      }
    }
  }

  if (!target) {
    return res.status(400).json({ error: 'Invalid stream URL' });
  }

  const authCtx = sk ? streamProxyAuthMap.get(sk) : undefined;
  const cookieHeader = authCtx && authCtx.expiresAt > Date.now() ? authCtx.cookieHeader : undefined;
  const isHead = req.method === 'HEAD';
  const pdfMeta = getEncryptedPdfMeta(target);
  const looksLikePdf =
    Boolean(pdfRefParam) ||
    target.pathname.toLowerCase().endsWith('.pdf') ||
    Boolean(pdfMeta);

  try {
    // Serve range or full response from short-lived decrypted PDF buffer when PDF decryption is required
    if (looksLikePdf && pdfMeta) {
      const cachedPdf = decryptedPdfCache.get(target.href);
      let pdfBuf: Buffer | null =
        cachedPdf && Date.now() < cachedPdf.expiresAt ? cachedPdf.buf : null;

      if (!pdfBuf) {
        const upstreamPdf = await fetchUpstreamMediaWithFallback(target, {
          method: 'GET',
          userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
          cookieHeader,
          timeoutMs: 25000
        });
        if (!upstreamPdf || (!upstreamPdf.ok && upstreamPdf.status !== 206)) {
          return res.status(upstreamPdf?.status || 502).send('Upstream PDF unavailable');
        }
        const rawBuf = Buffer.from(await upstreamPdf.arrayBuffer());
        pdfBuf = decryptAppxPdfBuffer(rawBuf, pdfMeta);
        if (decryptedPdfCache.size >= 10) {
          const oldestKey = decryptedPdfCache.keys().next().value;
          if (oldestKey) decryptedPdfCache.delete(oldestKey);
        }
        decryptedPdfCache.set(target.href, {
          buf: pdfBuf,
          expiresAt: Date.now() + 5 * 60 * 1000
        });
      }

      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Accept-Ranges', 'bytes');

      if (isHead) {
        res.setHeader('Content-Length', String(pdfBuf.length));
        return res.status(200).end();
      }

      const rangeHeader = typeof req.headers.range === 'string' ? req.headers.range : '';
      const rangeMatch = /^bytes=(\d*)-(\d*)$/i.exec(rangeHeader.trim());
      if (rangeMatch && pdfBuf.length > 0) {
        const start = rangeMatch[1] ? Number(rangeMatch[1]) : 0;
        const end = rangeMatch[2]
          ? Math.min(Number(rangeMatch[2]), pdfBuf.length - 1)
          : pdfBuf.length - 1;
        if (Number.isFinite(start) && Number.isFinite(end) && start <= end && start < pdfBuf.length) {
          const slice = pdfBuf.subarray(start, end + 1);
          res.status(206);
          res.setHeader('Content-Range', `bytes ${start}-${end}/${pdfBuf.length}`);
          res.setHeader('Content-Length', String(slice.length));
          return res.send(slice);
        }
      }

      res.setHeader('Content-Length', String(pdfBuf.length));
      return res.status(200).send(pdfBuf);
    }

    const isDirectPlaylistReq = target.pathname.toLowerCase().endsWith('.m3u8') && !isHead && !req.headers.range;
    const m3u8Key = isDirectPlaylistReq ? `${target.href}::${sk}::${reqUaHash}::${reqHost}` : '';
    if (m3u8Key) {
      const cachedPlaylist = m3u8RewriteCache.get(m3u8Key);
      if (cachedPlaylist && Date.now() < cachedPlaylist.expiresAt) {
        res.status(200);
        res.setHeader('Content-Type', 'application/vnd.apple.mpegurl; charset=utf-8');
        return res.send(cachedPlaylist.body);
      }
    }

    const upstream = await fetchUpstreamMediaWithFallback(target, {
      method: isHead ? 'HEAD' : 'GET',
      range: typeof req.headers.range === 'string' ? req.headers.range : undefined,
      userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
      cookieHeader,
      timeoutMs: 15000
    });

    if (!upstream || (!upstream.ok && upstream.status !== 206)) {
      return res.status(upstream?.status || 502).send('Upstream media unavailable');
    }

    const contentType = upstream.headers.get('content-type') || 'application/octet-stream';
    const lowerCt = contentType.toLowerCase();
    const isPlaylistResp =
      lowerCt.includes('mpegurl') || target.pathname.toLowerCase().endsWith('.m3u8');

    if (isHead) {
      res.status(upstream.status);
      res.setHeader('Content-Type', isPlaylistResp ? 'application/vnd.apple.mpegurl; charset=utf-8' : contentType);
      const cl = upstream.headers.get('content-length');
      const ar = upstream.headers.get('accept-ranges');
      if (cl) res.setHeader('Content-Length', cl);
      if (ar) res.setHeader('Accept-Ranges', ar);
      return res.end();
    }

    const contentLengthHeader = Number(upstream.headers.get('content-length') || '0');
    const shouldSniffPlaylist =
      isPlaylistResp ||
      ((lowerCt.startsWith('text/') || lowerCt === 'application/octet-stream') &&
        !looksLikePdf &&
        !req.headers.range &&
        contentLengthHeader > 0 &&
        contentLengthHeader < 512 * 1024);

    if (shouldSniffPlaylist) {
      const text = await upstream.text();
      if (isPlaylistResp || text.trimStart().startsWith('#EXTM3U')) {
        const baseHref = upstream.url || target.href;
        const rewriteUri = (rawUri: string) => {
          try {
            const abs = new URL(rawUri, baseHref).href;
            if (!validateSafeProxyUrl(abs)) return rawUri;
            const childExt = abs.toLowerCase().includes('.m3u8') ? '.m3u8' : undefined;
            return sealStreamProxyUrl(abs, { sk: sk || undefined, ext: childExt });
          } catch {
            return rawUri;
          }
        };

        const rewritten = text
          .split(/\r?\n/)
          .map((line) => {
            const trimmed = line.trim();
            if (!trimmed) return line;
            if (trimmed.startsWith('#')) {
              return line.replace(/URI="([^"]+)"/g, (_m, uri) => `URI="${rewriteUri(uri)}"`);
            }
            return rewriteUri(trimmed);
          })
          .join('\n');

        if (m3u8Key) {
          if (m3u8RewriteCache.size >= 80) {
            const oldest = m3u8RewriteCache.keys().next().value;
            if (oldest) m3u8RewriteCache.delete(oldest);
          }
          m3u8RewriteCache.set(m3u8Key, { body: rewritten, expiresAt: Date.now() + 25 * 1000 });
        }

        res.status(200);
        res.setHeader('Content-Type', 'application/vnd.apple.mpegurl; charset=utf-8');
        return res.send(rewritten);
      }

      res.status(upstream.status);
      res.setHeader('Content-Type', contentType);
      return res.send(text);
    }

    res.status(upstream.status);
    res.setHeader('Content-Type', looksLikePdf && lowerCt === 'application/octet-stream' ? 'application/pdf' : contentType);
    const contentLength = upstream.headers.get('content-length');
    const contentRange = upstream.headers.get('content-range');
    const acceptRanges = upstream.headers.get('accept-ranges');
    if (contentLength) res.setHeader('Content-Length', contentLength);
    if (contentRange) res.setHeader('Content-Range', contentRange);
    if (acceptRanges) res.setHeader('Accept-Ranges', acceptRanges);

    if (upstream.body) {
      const nodeStream = Readable.fromWeb(upstream.body as any);
      res.on('close', () => {
        if (!nodeStream.destroyed) nodeStream.destroy();
      });
      nodeStream.on('error', () => {
        if (!res.headersSent) res.status(502);
        res.end();
      });
      return nodeStream.pipe(res);
    }

    const buf: Buffer = Buffer.from(await upstream.arrayBuffer());
    return res.send(buf);
  } catch (err: any) {
    if (!res.headersSent) {
      return res.status(502).json({ error: err?.message || 'Media proxy failed' });
    }
    res.end();
  }
}

app.get('/api/stream-proxy', handleStreamProxy);
app.head('/api/stream-proxy', handleStreamProxy);

// Serve frontend in dev or prod
async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa'
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(path.join(__dirname, 'dist')));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(__dirname, 'dist', 'index.html'));
    });
  }

let dailyAutoSyncRunning = false;
let duplicatePdfCleanupDone = false;

async function cleanupDuplicatePdfsInStoredBatches(): Promise<number> {
  if (duplicatePdfCleanupDone) return 0;
  duplicatePdfCleanupDone = true;
  let cleanedBatches = 0;
  for (const [courseId, batch] of Object.entries(syncedDb.batches)) {
    if (!batch || !Array.isArray(batch.tree) || batch.tree.length === 0) continue;
    const prevStats = computeTreeStats(batch.tree);
    const dedupedTree = dedupeTreePdfs(batch.tree);
    const nextStats = computeTreeStats(dedupedTree);
    if (nextStats.pdfs < prevStats.pdfs || (batch.course.total_pdfs || 0) !== nextStats.pdfs) {
      batch.tree = dedupedTree;
      batch.course.total_pdfs = nextStats.pdfs;
      batch.course.total_folders = Math.max(batch.course.total_folders || 0, nextStats.folders);
      batch.course.total_videos = Math.max(batch.course.total_videos || 0, nextStats.videos);
      cleanedBatches++;
      for (const key of courseDetailCache.keys()) {
        if (key.startsWith(`${courseId}:`)) courseDetailCache.delete(key);
      }
      for (const key of folderDetailCache.keys()) {
        if (key.startsWith(`${courseId}:`)) folderDetailCache.delete(key);
      }
      await saveCloudBatch(courseId, batch).catch(() => false);
    }
  }
  if (cleanedBatches > 0) {
    syncedDb.updatedAt = Date.now();
    saveSyncedDb();
  }
  return cleanedBatches;
}

async function runDailyAutoSyncCycle(): Promise<void> {
  if (dailyAutoSyncRunning || Date.now() < appxCooldownUntil) return;
  dailyAutoSyncRunning = true;
  try {
    await hydrateSyncedDbFromCloud().catch(() => {});
    await cleanupDuplicatePdfsInStoredBatches().catch(() => 0);

    const accounts = await loadAllCloudAccounts().catch(() => []);
    // Sort so real batch-owner accounts (enrolledBatchIds.length > 0) ALWAYS sync FIRST
    const ownerAccounts = accounts.filter(
      (acc) => Array.isArray(acc.enrolledBatchIds) && acc.enrolledBatchIds.length > 0
    );
    const otherAccounts = accounts
      .filter((acc) => !Array.isArray(acc.enrolledBatchIds) || acc.enrolledBatchIds.length === 0)
      .filter((acc) => Date.now() - (acc.updatedAt || 0) > 12 * 60 * 60 * 1000)
      .sort((a, b) => (a.updatedAt || 0) - (b.updatedAt || 0))
      .slice(0, 8);

    for (const acc of ownerAccounts) {
      if (Date.now() < appxCooldownUntil) break;
      const uid = String(acc.upstreamUserId || '').trim();
      const tok = String(acc.upstreamToken || '').trim();
      if (!uid || !tok || isJwtExpired(tok)) continue;
      // Do NOT spam /post/userLogin inside background scheduler — sync all owners with valid tokens
      await syncUserBatchesToStore(tok, uid, { maxStaleMs: DAILY_BATCH_MAX_STALE_MS }).catch(() => null);
    }

    await refreshGlobalDailyUpdates(true).catch(() => null);
    await refreshGlobalLiveClasses(null, null, true).catch(() => null);

    // Gently discover newly purchased batches from stale non-owner accounts without starving real owners
    for (const acc of otherAccounts) {
      if (Date.now() < appxCooldownUntil) break;
      const uid = String(acc.upstreamUserId || '').trim();
      const tok = String(acc.upstreamToken || '').trim();
      if (!uid || !tok || isJwtExpired(tok)) continue;
      await fetchAndRegisterEnrolledCourses(tok, uid).catch(() => null);
    }
  } finally {
    dailyAutoSyncRunning = false;
  }
}

  hydrateSyncedDbFromCloud()
    .then(() => {
      // Quiet boot refresh of daily updates, live classes & stale batches (strictly add-only, zero login spam)
      setTimeout(() => {
        void runDailyAutoSyncCycle().catch(() => {});
      }, 15_000);
      setInterval(() => {
        void refreshGlobalDailyUpdates(true).catch(() => null);
      }, DAILY_UPDATES_AUTO_REFRESH_MS).unref();
      setInterval(() => {
        void runDailyAutoSyncCycle().catch(() => {});
      }, DAILY_AUTO_SYNC_INTERVAL_MS).unref();
    })
    .catch(() => {});
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`L2R STUDY Parmar Academy Server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
