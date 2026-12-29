import {
  CourseDetailResponse,
  LecturePdf,
  LectureVideo,
  LiveClassItem,
  TreeNode
} from '../types';

const DB_NAME = 'l2r_video_list_db';
const DB_VERSION = 2;
const STORE_COURSE_TREES = 'course_trees';
const STORE_FOLDER_VIDEOS = 'folder_videos';
const STORE_LIVE_CLASSES = 'live_classes';

export interface IndexedCourseTreeRecord {
  courseId: string;
  detail: CourseDetailResponse;
  lastSyncAt: number;
  knownAssets: string[];
}

export interface IndexedFolderVideosRecord {
  key: string;
  courseId: string;
  folderId: string;
  videos: LectureVideo[];
  pdfs: LecturePdf[];
  children: TreeNode[];
  tests: any[];
  totalVideos: number;
  hasMore: boolean;
  lastSyncAt: number;
}

export interface IndexedLiveClassesRecord {
  key: 'global';
  classes: LiveClassItem[];
  total: number;
  hasMore: boolean;
  lastSyncAt: number;
}

// Strip all playable stream URLs, proxy tokens, study keys, and binary/file data.
// Only pure video list metadata is ever written to IndexedDB.
export function sanitizeVideoMetadata(video: LectureVideo): LectureVideo {
  const clean: LectureVideo = {
    title: String(video?.title || '').trim(),
    asset: String(video?.asset || '').trim()
  };
  if (video?.isLive) clean.isLive = true;
  if (video?.isDemo) clean.isDemo = true;
  if (video?.thumbnail) clean.thumbnail = String(video.thumbnail);
  if (video?.duration) clean.duration = String(video.duration);
  if (video?.dateAndTime) clean.dateAndTime = String(video.dateAndTime);
  if (video?.pdfRef) clean.pdfRef = String(video.pdfRef);
  if (video?.hasPdf || video?.pdfRef) clean.hasPdf = true;
  return clean;
}

export function sanitizeLiveClassMetadata(item: LiveClassItem): LiveClassItem {
  const clean: LiveClassItem = {
    id: String(item?.id || '').trim(),
    title: String(item?.title || '').trim(),
    courseId: String(item?.courseId || '').trim(),
    courseName: String(item?.courseName || '').trim(),
    asset: String(item?.asset || '').trim(),
    status: item?.status === 'live' || item?.status === 'upcoming' ? item.status : 'recorded'
  };
  if (item?.chapterName) clean.chapterName = String(item.chapterName);
  if (item?.thumbnail) clean.thumbnail = String(item.thumbnail);
  if (item?.pdfRef) clean.pdfRef = String(item.pdfRef);
  if (item?.hasPdf || item?.pdfRef) clean.hasPdf = true;
  if (item?.startTime) clean.startTime = String(item.startTime);
  if (item?.isLive) clean.isLive = true;
  if (item?.liveStatus) clean.liveStatus = item.liveStatus;
  if (item?.dateAndTime) clean.dateAndTime = String(item.dateAndTime);
  if (item?.duration) clean.duration = String(item.duration);
  return clean;
}

export function sanitizeTreeNodeMetadata(node: TreeNode): TreeNode {
  const videos = Array.isArray(node?.videos)
    ? node.videos.filter((v) => v && (v.asset || v.title)).map(sanitizeVideoMetadata)
    : [];
  const children = Array.isArray(node?.children)
    ? node.children.map(sanitizeTreeNodeMetadata)
    : [];
  const pdfs = Array.isArray(node?.pdfs)
    ? node.pdfs.map((p) => ({
        title: String(p?.title || '').trim(),
        ...(p?.pdfRef ? { pdfRef: String(p.pdfRef), hasPdf: true } : p?.hasPdf ? { hasPdf: true } : {}),
        ...(p?.thumbnail ? { thumbnail: String(p.thumbnail) } : {}),
        ...(p?.dateAndTime ? { dateAndTime: String(p.dateAndTime) } : {})
      }))
    : [];

  return {
    id: String(node?.id || ''),
    name: String(node?.name || ''),
    ...(node?.thumbnail ? { thumbnail: String(node.thumbnail) } : {}),
    ...(node?.dateAndTime ? { dateAndTime: String(node.dateAndTime) } : {}),
    children,
    videos,
    pdfs,
    tests: Array.isArray(node?.tests) ? node.tests : [],
    ...(typeof node?.total_items === 'number' ? { total_items: node.total_items } : {}),
    total_videos: Math.max(Number(node?.total_videos || 0), videos.length),
    videos_has_more: Boolean(
      node?.videos_has_more ||
        (typeof node?.total_videos === 'number' && node.total_videos > videos.length)
    )
  };
}

export function sanitizeCourseDetailMetadata(detail: CourseDetailResponse): CourseDetailResponse {
  return {
    status: detail.status || 'success',
    code: detail.code || 200,
    action: detail.action || 'load_course_folder_content',
    course_id: detail.course_id,
    course: detail.course,
    tree: Array.isArray(detail.tree) ? detail.tree.map(sanitizeTreeNodeMetadata) : [],
    ...(Array.isArray(detail.liveClasses)
      ? { liveClasses: detail.liveClasses.map(sanitizeLiveClassMetadata) }
      : {}),
    ...(Array.isArray(detail.dailyUpdates) ? { dailyUpdates: detail.dailyUpdates } : {}),
    ...(typeof detail.server_updated_at === 'number'
      ? { server_updated_at: detail.server_updated_at }
      : {})
  };
}

export function collectAssetsFromTree(nodes: TreeNode[]): string[] {
  const seen = new Set<string>();
  const walk = (list: TreeNode[]) => {
    for (const node of list || []) {
      for (const v of node?.videos || []) {
        const asset = String(v?.asset || '').trim();
        if (asset) seen.add(asset);
      }
      if (Array.isArray(node?.children) && node.children.length > 0) {
        walk(node.children);
      }
    }
  };
  walk(nodes || []);
  return Array.from(seen);
}

export function mergeVideoListsUnique(
  existing: LectureVideo[],
  incoming: LectureVideo[],
  mode: 'append' | 'prepend' = 'append'
): LectureVideo[] {
  const ordered = mode === 'prepend' ? [...incoming, ...existing] : [...existing, ...incoming];
  const seen = new Set<string>();
  const result: LectureVideo[] = [];
  for (const raw of ordered) {
    if (!raw) continue;
    const item = sanitizeVideoMetadata(raw);
    const key = item.asset || item.title;
    if (!key || seen.has(key)) continue;
    seen.add(key);
    result.push(item);
  }
  return result;
}

export function mergeLiveClassesUnique(
  existing: LiveClassItem[],
  incoming: LiveClassItem[],
  mode: 'append' | 'prepend' = 'append'
): LiveClassItem[] {
  const ordered = mode === 'prepend' ? [...incoming, ...existing] : [...existing, ...incoming];
  const seen = new Set<string>();
  const result: LiveClassItem[] = [];
  for (const raw of ordered) {
    if (!raw) continue;
    const item = sanitizeLiveClassMetadata(raw);
    const key = item.id || item.asset || item.title;
    if (!key || seen.has(key)) continue;
    seen.add(key);
    result.push(item);
  }
  return result;
}

let dbOpenPromise: Promise<IDBDatabase | null> | null = null;

function openVideoListDb(): Promise<IDBDatabase | null> {
  if (typeof window === 'undefined' || !('indexedDB' in window)) {
    return Promise.resolve(null);
  }
  if (dbOpenPromise) return dbOpenPromise;

  dbOpenPromise = new Promise<IDBDatabase | null>((resolve) => {
    try {
      const req = window.indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = (event) => {
        const db = req.result;
        if (event.oldVersion > 0 && event.oldVersion < 2) {
          for (const storeName of [STORE_COURSE_TREES, STORE_FOLDER_VIDEOS, STORE_LIVE_CLASSES]) {
            if (db.objectStoreNames.contains(storeName)) {
              db.deleteObjectStore(storeName);
            }
          }
        }
        if (!db.objectStoreNames.contains(STORE_COURSE_TREES)) {
          db.createObjectStore(STORE_COURSE_TREES, { keyPath: 'courseId' });
        }
        if (!db.objectStoreNames.contains(STORE_FOLDER_VIDEOS)) {
          db.createObjectStore(STORE_FOLDER_VIDEOS, { keyPath: 'key' });
        }
        if (!db.objectStoreNames.contains(STORE_LIVE_CLASSES)) {
          db.createObjectStore(STORE_LIVE_CLASSES, { keyPath: 'key' });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => {
        dbOpenPromise = null;
        resolve(null);
      };
      req.onblocked = () => resolve(null);
    } catch {
      dbOpenPromise = null;
      resolve(null);
    }
  });

  return dbOpenPromise;
}

function idbGet<T>(storeName: string, key: string): Promise<T | null> {
  return openVideoListDb().then(
    (db) =>
      new Promise<T | null>((resolve) => {
        if (!db) {
          resolve(null);
          return;
        }
        try {
          const tx = db.transaction(storeName, 'readonly');
          const req = tx.objectStore(storeName).get(key);
          req.onsuccess = () => resolve((req.result as T) ?? null);
          req.onerror = () => resolve(null);
        } catch {
          resolve(null);
        }
      })
  );
}

function idbPut<T>(storeName: string, value: T): Promise<void> {
  return openVideoListDb().then(
    (db) =>
      new Promise<void>((resolve) => {
        if (!db) {
          resolve();
          return;
        }
        try {
          const tx = db.transaction(storeName, 'readwrite');
          tx.objectStore(storeName).put(value);
          tx.oncomplete = () => resolve();
          tx.onerror = () => resolve();
          tx.onabort = () => resolve();
        } catch {
          resolve();
        }
      })
  );
}

export function clearLegacyLocalStorageVideoCaches(): void {
  try {
    if (typeof window === 'undefined' || !window.localStorage) return;
    window.localStorage.removeItem('l2r_course_detail_cache_v2');
    window.localStorage.removeItem('l2r_course_detail_cache_v3');
  } catch {
    // ignore storage errors
  }
}

export async function getIndexedCourseDetail(
  courseId: string
): Promise<IndexedCourseTreeRecord | null> {
  if (!courseId) return null;
  const rec = await idbGet<IndexedCourseTreeRecord>(STORE_COURSE_TREES, courseId);
  if (!rec || !rec.detail || !Array.isArray(rec.detail.tree)) return null;
  return rec;
}

export async function saveIndexedCourseDetail(
  courseId: string,
  detail: CourseDetailResponse,
  lastSyncAt = Date.now()
): Promise<void> {
  if (!courseId || !detail || !Array.isArray(detail.tree)) return;
  const sanitized = sanitizeCourseDetailMetadata(detail);
  const record: IndexedCourseTreeRecord = {
    courseId,
    detail: sanitized,
    lastSyncAt,
    knownAssets: collectAssetsFromTree(sanitized.tree)
  };
  await idbPut(STORE_COURSE_TREES, record);

  // Also index individual folder video/PDF lists that came pre-populated with this tree
  const indexFolderNodes = async (nodes: TreeNode[]) => {
    for (const node of nodes) {
      const hasVideos = Array.isArray(node.videos) && node.videos.length > 0;
      const hasPdfs = Array.isArray(node.pdfs) && node.pdfs.length > 0;
      if (node.id && (hasVideos || hasPdfs)) {
        const totalVideos = Math.max(Number(node.total_videos || 0), node.videos?.length || 0);
        const hasMore = Boolean(node.videos_has_more || totalVideos > (node.videos?.length || 0));
        const existingFolder = await getIndexedFolderVideos(courseId, node.id);
        const mergedVideos = existingFolder
          ? mergeVideoListsUnique(node.videos || [], existingFolder.videos, 'append')
          : node.videos || [];
        const mergedTotal = Math.max(totalVideos, existingFolder?.totalVideos || 0, mergedVideos.length);
        await saveIndexedFolderVideos(courseId, node.id, {
          videos: mergedVideos,
          pdfs: hasPdfs ? node.pdfs! : existingFolder?.pdfs || [],
          children: node.children && node.children.length > 0 ? node.children : existingFolder?.children || [],
          tests: node.tests && node.tests.length > 0 ? node.tests : existingFolder?.tests || [],
          totalVideos: mergedTotal,
          hasMore: existingFolder ? mergedVideos.length < mergedTotal : hasMore,
          lastSyncAt
        });
      }
      if (Array.isArray(node.children) && node.children.length > 0) {
        await indexFolderNodes(node.children);
      }
    }
  };
  await indexFolderNodes(sanitized.tree);
}

export function makeFolderDbKey(courseId: string, folderId: string): string {
  return `${courseId}::${folderId}`;
}

export async function getIndexedFolderVideos(
  courseId: string,
  folderId: string
): Promise<IndexedFolderVideosRecord | null> {
  if (!courseId || !folderId) return null;
  const rec = await idbGet<IndexedFolderVideosRecord>(
    STORE_FOLDER_VIDEOS,
    makeFolderDbKey(courseId, folderId)
  );
  if (!rec || !Array.isArray(rec.videos)) return null;
  return rec;
}

export async function saveIndexedFolderVideos(
  courseId: string,
  folderId: string,
  data: {
    videos: LectureVideo[];
    pdfs?: LecturePdf[];
    children?: TreeNode[];
    tests?: any[];
    totalVideos?: number;
    hasMore?: boolean;
    lastSyncAt?: number;
  }
): Promise<void> {
  if (!courseId || !folderId) return;
  const cleanVideos = (data.videos || []).map(sanitizeVideoMetadata);
  const cleanChildren = (data.children || []).map(sanitizeTreeNodeMetadata);
  const totalVideos = Math.max(Number(data.totalVideos || 0), cleanVideos.length);
  const record: IndexedFolderVideosRecord = {
    key: makeFolderDbKey(courseId, folderId),
    courseId,
    folderId,
    videos: cleanVideos,
    pdfs: Array.isArray(data.pdfs)
      ? data.pdfs.map((p) => ({
          title: String(p?.title || '').trim(),
          ...(p?.pdfRef ? { pdfRef: String(p.pdfRef), hasPdf: true } : p?.hasPdf ? { hasPdf: true } : {}),
          ...(p?.thumbnail ? { thumbnail: String(p.thumbnail) } : {}),
          ...(p?.dateAndTime ? { dateAndTime: String(p.dateAndTime) } : {})
        }))
      : [],
    children: cleanChildren,
    tests: Array.isArray(data.tests) ? data.tests : [],
    totalVideos,
    hasMore: typeof data.hasMore === 'boolean' ? data.hasMore : cleanVideos.length < totalVideos,
    lastSyncAt: data.lastSyncAt || Date.now()
  };
  await idbPut(STORE_FOLDER_VIDEOS, record);
}

export async function getIndexedLiveClasses(): Promise<IndexedLiveClassesRecord | null> {
  const rec = await idbGet<IndexedLiveClassesRecord>(STORE_LIVE_CLASSES, 'global');
  if (!rec || !Array.isArray(rec.classes)) return null;
  return rec;
}

export async function saveIndexedLiveClasses(data: {
  classes: LiveClassItem[];
  total: number;
  hasMore: boolean;
  lastSyncAt?: number;
}): Promise<void> {
  const cleanClasses = (data.classes || []).map(sanitizeLiveClassMetadata);
  const record: IndexedLiveClassesRecord = {
    key: 'global',
    classes: cleanClasses,
    total: Math.max(Number(data.total || 0), cleanClasses.length),
    hasMore: Boolean(data.hasMore),
    lastSyncAt: data.lastSyncAt || Date.now()
  };
  await idbPut(STORE_LIVE_CLASSES, record);
}
