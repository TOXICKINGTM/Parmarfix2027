import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Hls from 'hls.js';
import {
  Play,
  Pause,
  Volume2,
  Volume1,
  VolumeX,
  RotateCcw,
  RotateCw,
  SlidersHorizontal,
  Check,
  Wifi,
  Maximize,
  Minimize,
  PictureInPicture2,
  Gauge
} from 'lucide-react';

interface StreamPlayerProps {
  primarySrc: string;
  fallbackUrls?: string[];
  streamType?: 'hls' | 'mp4' | 'youtube' | 'direct' | 'tpstreams';
  title: string;
  deviceId?: string;
  studyKeyPass?: string | null;
  onRequiresKeyVerification?: () => void;
  onPlaybackError: (reason?: string) => void;
}

type RenderKind = 'hls' | 'mp4' | 'iframe';

interface QualityOption {
  height: number;
  label: string;
  candidateIndex: number;
}

interface HlsLevelOption {
  levelIndex: number;
  height: number;
  label: string;
}

const QUALITY_PREF_KEY = 'l2r_video_quality_pref';
const SPEED_OPTIONS = [0.75, 1, 1.25, 1.5, 1.75, 2] as const;

function readPreferredQuality(): string {
  try {
    const val = localStorage.getItem(QUALITY_PREF_KEY);
    if (val === 'auto' || /^(144|240|360|480|720|1080)$/.test(val || '')) {
      return val as string;
    }
  } catch {
    // ignore storage errors
  }
  return 'auto';
}

function savePreferredQuality(pref: string): void {
  try {
    localStorage.setItem(QUALITY_PREF_KEY, pref);
  } catch {
    // ignore storage errors
  }
}

function isSlowNetworkConnection(): boolean {
  try {
    const nav = navigator as any;
    const conn = nav?.connection || nav?.mozConnection || nav?.webkitConnection;
    if (!conn) return false;
    if (conn.saveData) return true;
    const eff = String(conn.effectiveType || '').toLowerCase();
    if (eff === 'slow-2g' || eff === '2g' || eff === '3g') return true;
    if (typeof conn.downlink === 'number' && conn.downlink > 0 && conn.downlink < 1.2) return true;
  } catch {
    // ignore
  }
  return false;
}

function unwrapStreamUrl(url: string): string {
  if (url.startsWith('/api/stream-proxy')) {
    try {
      const parsed = new URL(url, 'https://localhost');
      const target = parsed.searchParams.get('url');
      if (target) return target;
    } catch {
      // ignore
    }
  }
  return url;
}

function extractQualityHeight(url: string): number | null {
  const unwrapped = unwrapStreamUrl(url);
  // Check explicit resolution path/folder segment first (e.g. /480p/master.m3u8) so &bitrate=720 doesn't mislabel 480p
  const pathMatch = unwrapped.match(/\/(144|240|360|480|720|1080)p(?:\/|$|\?)/i);
  if (pathMatch) return Number(pathMatch[1]);

  const tokenMatch = unwrapped.match(/(?:^|[/_.-])(144|240|360|480|720|1080)p(?:\b|[._-])/i);
  if (tokenMatch) return Number(tokenMatch[1]);

  const bitrateMatch = unwrapped.match(/[?&](?:bitrate|quality|res)=(144|240|360|480|720|1080)\b/i);
  if (bitrateMatch) return Number(bitrateMatch[1]);

  return null;
}

function detectStreamKind(url: string, hint?: StreamPlayerProps['streamType']): RenderKind {
  let inspected = url.toLowerCase();
  if (inspected.startsWith('/api/stream-proxy')) {
    inspected = `${inspected} ${unwrapStreamUrl(url).toLowerCase()}`;
  }
  if (inspected.includes('.m3u8')) return 'hls';
  if (
    inspected.includes('.mp4') ||
    inspected.includes('.webm') ||
    inspected.includes('.mov') ||
    inspected.includes('.m4v') ||
    inspected.includes('.mkv')
  ) {
    return 'mp4';
  }
  if (hint === 'hls') return 'hls';
  if (hint === 'mp4') return 'mp4';
  return 'iframe';
}

function formatClockTime(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return '0:00';
  const total = Math.floor(seconds);
  const hrs = Math.floor(total / 3600);
  const mins = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  if (hrs > 0) {
    return `${hrs}:${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
  }
  return `${mins}:${String(secs).padStart(2, '0')}`;
}

export const StreamPlayer: React.FC<StreamPlayerProps> = ({
  primarySrc,
  fallbackUrls,
  streamType,
  title,
  deviceId,
  studyKeyPass,
  onRequiresKeyVerification,
  onPlaybackError
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const scrubberRef = useRef<HTMLDivElement | null>(null);
  const hlsRef = useRef<Hls | null>(null);
  const failedIndicesRef = useRef<Set<number>>(new Set());
  const resumeTimeRef = useRef<number | null>(null);
  const qualityMenuRef = useRef<HTMLDivElement | null>(null);
  const speedMenuRef = useRef<HTMLDivElement | null>(null);
  const hideControlsTimerRef = useRef<number | null>(null);
  const tapTimerRef = useRef<number | null>(null);
  const lastTapRef = useRef<{ time: number; zone: 'left' | 'right' | 'center' }>({
    time: 0,
    zone: 'center'
  });
  const seekBurstTimerRef = useRef<number | null>(null);
  const isScrubbingRef = useRef<boolean>(false);

  const onPlaybackErrorRef = useRef(onPlaybackError);
  onPlaybackErrorRef.current = onPlaybackError;
  const onRequiresKeyVerificationRef = useRef(onRequiresKeyVerification);
  onRequiresKeyVerificationRef.current = onRequiresKeyVerification;

  const fallbackUrlsKey = (fallbackUrls || []).join('\n');

  const candidates = useMemo(() => {
    const list: string[] = [];
    const seen = new Set<string>();
    const rawFallbacks = fallbackUrlsKey ? fallbackUrlsKey.split('\n') : [];
    for (const u of [primarySrc, ...rawFallbacks]) {
      const clean = String(u || '').trim();
      if (!clean || seen.has(clean)) continue;
      if (/^https?:\/\//i.test(clean) || (clean.startsWith('/api/') && !clean.startsWith('//'))) {
        seen.add(clean);
        list.push(clean);
      }
    }
    return list;
  }, [primarySrc, fallbackUrlsKey]);

  // Distinct resolution options extracted from candidates (preferring same-origin /api/stream-proxy URLs)
  const candidateQualities = useMemo<QualityOption[]>(() => {
    const byHeight = new Map<number, QualityOption>();
    candidates.forEach((url, idx) => {
      const height = extractQualityHeight(url);
      if (!height) return;
      const isProxy = url.startsWith('/api/stream-proxy');
      const existing = byHeight.get(height);
      if (!existing) {
        byHeight.set(height, { height, label: `${height}p`, candidateIndex: idx });
      } else if (isProxy && !candidates[existing.candidateIndex]?.startsWith('/api/stream-proxy')) {
        byHeight.set(height, { height, label: `${height}p`, candidateIndex: idx });
      }
    });
    return Array.from(byHeight.values()).sort((a, b) => a.height - b.height);
  }, [candidates]);

  const [qualityPref, setQualityPref] = useState<string>(() => readPreferredQuality());
  const qualityPrefRef = useRef<string>(qualityPref);
  qualityPrefRef.current = qualityPref;
  const [candidateIndex, setCandidateIndex] = useState<number>(0);
  const [kindOverrides, setKindOverrides] = useState<Record<number, RenderKind>>({});
  const [hlsLevels, setHlsLevels] = useState<HlsLevelOption[]>([]);
  const [activeHlsLevel, setActiveHlsLevel] = useState<number>(-1);
  const [autoHlsHeight, setAutoHlsHeight] = useState<number | null>(null);
  const [buffering, setBuffering] = useState(true);
  const [mutedAutoplay, setMutedAutoplay] = useState(false);
  const [qualityMenuOpen, setQualityMenuOpen] = useState(false);
  const [speedMenuOpen, setSpeedMenuOpen] = useState(false);
  const [autoSwitchNotice, setAutoSwitchNotice] = useState<string>('');

  // Custom L2R Cinema Player controls state
  const [isPlaying, setIsPlaying] = useState(false);
  const [currentTime, setCurrentTime] = useState(0);
  const [duration, setDuration] = useState(0);
  const [bufferedEnd, setBufferedEnd] = useState(0);
  const [volume, setVolume] = useState(1);
  const [isMuted, setIsMuted] = useState(false);
  const [playbackRate, setPlaybackRate] = useState(1);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [controlsVisible, setControlsVisible] = useState(true);
  const [hoverPercent, setHoverPercent] = useState<number | null>(null);
  const [seekBurst, setSeekBurst] = useState<{ dir: 'back' | 'forward'; sec: number } | null>(null);

  const pipSupported =
    typeof document !== 'undefined' && Boolean((document as any).pictureInPictureEnabled);

  const noticeTimerRef = useRef<number | null>(null);
  const showNotice = useCallback((msg: string) => {
    setAutoSwitchNotice(msg);
    if (noticeTimerRef.current) window.clearTimeout(noticeTimerRef.current);
    noticeTimerRef.current = window.setTimeout(() => {
      setAutoSwitchNotice('');
    }, 2800);
  }, []);

  const scheduleControlsHide = useCallback(() => {
    if (hideControlsTimerRef.current) {
      window.clearTimeout(hideControlsTimerRef.current);
      hideControlsTimerRef.current = null;
    }
    const videoEl = videoRef.current;
    if (videoEl && !videoEl.paused && !qualityMenuOpen && !speedMenuOpen && !isScrubbingRef.current) {
      hideControlsTimerRef.current = window.setTimeout(() => {
        setControlsVisible(false);
      }, 2600);
    }
  }, [qualityMenuOpen, speedMenuOpen]);

  const revealControls = useCallback(() => {
    setControlsVisible(true);
    scheduleControlsHide();
  }, [scheduleControlsHide]);

  useEffect(() => {
    if (!isPlaying || qualityMenuOpen || speedMenuOpen) {
      setControlsVisible(true);
      if (hideControlsTimerRef.current) {
        window.clearTimeout(hideControlsTimerRef.current);
        hideControlsTimerRef.current = null;
      }
    } else {
      scheduleControlsHide();
    }
  }, [isPlaying, qualityMenuOpen, speedMenuOpen, scheduleControlsHide]);

  // Pick optimal initial candidate when a new video loads
  useEffect(() => {
    failedIndicesRef.current = new Set();
    resumeTimeRef.current = null;
    setKindOverrides({});
    setHlsLevels([]);
    setActiveHlsLevel(-1);
    setAutoHlsHeight(null);
    setBuffering(true);
    setMutedAutoplay(false);
    setQualityMenuOpen(false);
    setSpeedMenuOpen(false);
    setAutoSwitchNotice('');
    setCurrentTime(0);
    setDuration(0);
    setBufferedEnd(0);
    setIsPlaying(false);
    setPlaybackRate(1);

    const pref = readPreferredQuality();
    setQualityPref(pref);

    if (candidateQualities.length > 0) {
      if (pref !== 'auto') {
        const targetH = Number(pref);
        const exact = candidateQualities.find((q) => q.height === targetH);
        const closestLower = [...candidateQualities].reverse().find((q) => q.height <= targetH);
        const chosen = exact || closestLower || candidateQualities[0];
        setCandidateIndex(chosen.candidateIndex);
        return;
      }

      if (isSlowNetworkConnection()) {
        // Start straight on lowest data-saver quality on 2G/3G/Save-Data so playback begins instantly with zero lag
        setCandidateIndex(candidateQualities[0].candidateIndex);
        return;
      }

      // On standard connections in Auto mode, prefer 480p or 360p for fast startup
      const balanced =
        candidateQualities.find((q) => q.height === 480) ||
        candidateQualities.find((q) => q.height === 360) ||
        candidateQualities[0];
      setCandidateIndex(balanced ? balanced.candidateIndex : 0);
      return;
    }

    setCandidateIndex(0);
  }, [candidates, candidateQualities]);

  // Close quality/speed menus when clicking outside or pressing Escape
  useEffect(() => {
    if (!qualityMenuOpen && !speedMenuOpen) return;
    const onDown = (e: MouseEvent | TouchEvent) => {
      const target = e.target as Node;
      if (qualityMenuOpen && qualityMenuRef.current && !qualityMenuRef.current.contains(target)) {
        setQualityMenuOpen(false);
      }
      if (speedMenuOpen && speedMenuRef.current && !speedMenuRef.current.contains(target)) {
        setSpeedMenuOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setQualityMenuOpen(false);
        setSpeedMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('touchstart', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('touchstart', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [qualityMenuOpen, speedMenuOpen]);

  // Sync fullscreen state across Escape/browser exit
  useEffect(() => {
    const onFsChange = () => {
      const fsEl = document.fullscreenElement || (document as any).webkitFullscreenElement;
      setIsFullscreen(Boolean(fsEl));
    };
    document.addEventListener('fullscreenchange', onFsChange);
    document.addEventListener('webkitfullscreenchange', onFsChange);
    return () => {
      document.removeEventListener('fullscreenchange', onFsChange);
      document.removeEventListener('webkitfullscreenchange', onFsChange);
    };
  }, []);

  const currentUrl = candidates[candidateIndex] || '';
  const detectedKind = detectStreamKind(currentUrl, streamType);
  const kind: RenderKind = kindOverrides[candidateIndex] || detectedKind;
  const currentCandidateHeight = extractQualityHeight(currentUrl);

  const captureCurrentTime = useCallback(() => {
    const videoEl = videoRef.current;
    if (videoEl && Number.isFinite(videoEl.currentTime) && videoEl.currentTime > 0.5) {
      resumeTimeRef.current = videoEl.currentTime;
    }
  }, []);

  const switchToCandidatePreserveTime = useCallback(
    (nextIdx: number) => {
      if (nextIdx === candidateIndex || nextIdx < 0 || nextIdx >= candidates.length) return;
      captureCurrentTime();
      setBuffering(true);
      setCandidateIndex(nextIdx);
    },
    [candidateIndex, candidates.length, captureCurrentTime]
  );

  const advanceOrFail = useCallback(
    (indexToAdvance: number, reason?: string) => {
      if (failedIndicesRef.current.has(indexToAdvance)) return;
      failedIndicesRef.current.add(indexToAdvance);

      // Prefer a working lower quality or next non-failed candidate
      const lowerWorking = [...candidateQualities]
        .reverse()
        .find((q) => !failedIndicesRef.current.has(q.candidateIndex));
      if (lowerWorking && lowerWorking.candidateIndex !== indexToAdvance) {
        captureCurrentTime();
        setBuffering(true);
        setCandidateIndex(lowerWorking.candidateIndex);
        return;
      }

      const nextFallbackIdx = candidates.findIndex(
        (_u, i) => i > indexToAdvance && !failedIndicesRef.current.has(i)
      );
      if (nextFallbackIdx !== -1) {
        captureCurrentTime();
        setBuffering(true);
        setCandidateIndex(nextFallbackIdx);
        return;
      }

      const anyUntried = candidates.findIndex((_u, i) => !failedIndicesRef.current.has(i));
      if (anyUntried !== -1) {
        captureCurrentTime();
        setBuffering(true);
        setCandidateIndex(anyUntried);
        return;
      }

      setBuffering(false);
      onPlaybackErrorRef.current(reason);
    },
    [candidateQualities, candidates, captureCurrentTime]
  );

  const stepDownQualityForSlowData = useCallback(
    (reasonMsg: string) => {
      if (qualityPref !== 'auto') return false;
      const availableLower = [...candidateQualities]
        .reverse()
        .filter((q) => !failedIndicesRef.current.has(q.candidateIndex));
      if (availableLower.length === 0) return false;

      const activeH = currentCandidateHeight || 9999;
      const nextLower = availableLower.find((q) => q.height < activeH);
      if (!nextLower) return false;

      captureCurrentTime();
      setBuffering(true);
      setCandidateIndex(nextLower.candidateIndex);
      showNotice(`${reasonMsg} · Switched to ${nextLower.label}`);
      return true;
    },
    [candidateQualities, captureCurrentTime, currentCandidateHeight, qualityPref, showNotice]
  );

  const attemptVideoPlay = useCallback((videoEl: HTMLVideoElement) => {
    if (resumeTimeRef.current !== null && resumeTimeRef.current > 0.5) {
      const targetTime = resumeTimeRef.current;
      resumeTimeRef.current = null;
      try {
        if (!Number.isFinite(videoEl.duration) || targetTime < videoEl.duration) {
          videoEl.currentTime = targetTime;
        }
      } catch {
        // ignore seek timing edge cases
      }
    }
    const playPromise = videoEl.play();
    if (playPromise && typeof playPromise.catch === 'function') {
      playPromise.catch((err: any) => {
        if (err?.name === 'NotAllowedError' && !videoEl.muted) {
          videoEl.muted = true;
          setIsMuted(true);
          setMutedAutoplay(true);
          videoEl.play().catch(() => {});
        }
      });
    }
  }, []);

  // Keep React playback/time/volume UI synced to <video> element
  useEffect(() => {
    if (kind !== 'hls' && kind !== 'mp4') return;
    const videoEl = videoRef.current;
    if (!videoEl) return;

    const syncProgress = () => {
      setCurrentTime(Number.isFinite(videoEl.currentTime) ? videoEl.currentTime : 0);
      setDuration(Number.isFinite(videoEl.duration) ? videoEl.duration : 0);
      try {
        if (videoEl.buffered && videoEl.buffered.length > 0) {
          const cur = videoEl.currentTime || 0;
          let end = 0;
          for (let i = 0; i < videoEl.buffered.length; i++) {
            if (videoEl.buffered.start(i) <= cur + 1 && videoEl.buffered.end(i) > end) {
              end = videoEl.buffered.end(i);
            }
          }
          setBufferedEnd(end);
        }
      } catch {
        // ignore buffered inspection issues
      }
    };

    const onPlay = () => setIsPlaying(true);
    const onPause = () => setIsPlaying(false);
    const onVol = () => {
      setVolume(videoEl.volume);
      setIsMuted(videoEl.muted || videoEl.volume === 0);
      if (!videoEl.muted && videoEl.volume > 0) setMutedAutoplay(false);
    };
    const onRate = () => setPlaybackRate(videoEl.playbackRate || 1);

    videoEl.addEventListener('timeupdate', syncProgress);
    videoEl.addEventListener('progress', syncProgress);
    videoEl.addEventListener('durationchange', syncProgress);
    videoEl.addEventListener('loadedmetadata', syncProgress);
    videoEl.addEventListener('play', onPlay);
    videoEl.addEventListener('pause', onPause);
    videoEl.addEventListener('ended', onPause);
    videoEl.addEventListener('volumechange', onVol);
    videoEl.addEventListener('ratechange', onRate);

    syncProgress();
    onVol();
    return () => {
      videoEl.removeEventListener('timeupdate', syncProgress);
      videoEl.removeEventListener('progress', syncProgress);
      videoEl.removeEventListener('durationchange', syncProgress);
      videoEl.removeEventListener('loadedmetadata', syncProgress);
      videoEl.removeEventListener('play', onPlay);
      videoEl.removeEventListener('pause', onPause);
      videoEl.removeEventListener('ended', onPause);
      videoEl.removeEventListener('volumechange', onVol);
      videoEl.removeEventListener('ratechange', onRate);
    };
  }, [kind, currentUrl, candidateIndex]);

  // Preflight same-origin /api/stream-proxy URLs when type is unclear or before iframe render
  useEffect(() => {
    if (!currentUrl || kind !== 'iframe' || !currentUrl.startsWith('/api/stream-proxy')) return;
    const activeIdx = candidateIndex;
    const controller = new AbortController();

    fetch(currentUrl, {
      method: 'GET',
      credentials: 'include',
      headers: {
        Range: 'bytes=0-1',
        'X-Requested-With': 'XMLHttpRequest',
        ...(typeof window !== 'undefined' && window.location?.host
          ? { 'X-Client-Host': window.location.host }
          : {}),
        ...(deviceId ? { 'X-Device-ID': deviceId } : {}),
        ...(studyKeyPass ? { 'X-Study-Pass': studyKeyPass } : {})
      },
      signal: controller.signal
    })
      .then((res) => {
        if (res.status === 403) {
          controller.abort();
          setBuffering(false);
          onRequiresKeyVerificationRef.current?.();
          return;
        }
        if (!res.ok) {
          controller.abort();
          advanceOrFail(activeIdx, `Stream returned HTTP ${res.status}.`);
          return;
        }
        const ct = (res.headers.get('content-type') || '').toLowerCase();
        controller.abort();
        if (ct.includes('mpegurl')) {
          setKindOverrides((prev) => ({ ...prev, [activeIdx]: 'hls' }));
        } else if (ct.startsWith('video/')) {
          setKindOverrides((prev) => ({ ...prev, [activeIdx]: 'mp4' }));
        } else if (ct.includes('application/json') || ct.startsWith('text/plain') || ct.includes('text/html')) {
          advanceOrFail(activeIdx, 'Stream source is unavailable or expired.');
        } else {
          setBuffering(false);
        }
      })
      .catch((err) => {
        if (err?.name === 'AbortError') return;
        advanceOrFail(activeIdx, 'Failed to reach stream source.');
      });

    return () => {
      controller.abort();
    };
  }, [kind, currentUrl, candidateIndex, advanceOrFail, deviceId, studyKeyPass]);

  // Clear spinner safely for direct external embeds (e.g. YouTube live embeds)
  useEffect(() => {
    if (!currentUrl || kind !== 'iframe' || currentUrl.startsWith('/api/stream-proxy')) return;
    const timer = window.setTimeout(() => {
      setBuffering(false);
    }, 2500);
    return () => window.clearTimeout(timer);
  }, [kind, currentUrl]);

  // HLS playback via hls.js or native Safari HLS
  useEffect(() => {
    if (kind !== 'hls' || !currentUrl) return;
    const videoEl = videoRef.current;
    if (!videoEl) return;

    const activeIdx = candidateIndex;
    let hls: Hls | null = null;
    let disposed = false;
    let recoveredMedia = false;
    let recoveredNetwork = false;
    let slowFragStrikes = 0;

    setBuffering(true);
    setHlsLevels([]);

    if (Hls.isSupported()) {
      const isSlow = isSlowNetworkConnection();
      hls = new Hls({
        enableWorker: true,
        lowLatencyMode: false,
        startFragPrefetch: true,
        capLevelToPlayerSize: true,
        abrEwmaDefaultEstimate: isSlow ? 200000 : 480000,
        abrBandWidthFactor: 0.65,
        abrBandWidthUpFactor: 0.5,
        maxBufferLength: isSlow ? 14 : 22,
        maxMaxBufferLength: isSlow ? 30 : 45,
        liveSyncDurationCount: 3,
        liveMaxLatencyDurationCount: 10,
        manifestLoadingTimeOut: 6000,
        manifestLoadingMaxRetry: 1,
        levelLoadingTimeOut: 6000,
        levelLoadingMaxRetry: 1,
        fragLoadingTimeOut: 10000,
        fragLoadingMaxRetry: 2,
        xhrSetup: (xhr) => {
          try {
            xhr.withCredentials = true;
            xhr.setRequestHeader('X-Requested-With', 'XMLHttpRequest');
            if (typeof window !== 'undefined' && window.location?.host) {
              xhr.setRequestHeader('X-Client-Host', window.location.host);
            }
            if (deviceId) {
              xhr.setRequestHeader('X-Device-ID', deviceId);
            }
            if (studyKeyPass) {
              xhr.setRequestHeader('X-Study-Pass', studyKeyPass);
            }
          } catch {
            // ignore header restriction
          }
        }
      });
      hlsRef.current = hls;
      hls.loadSource(currentUrl);
      hls.attachMedia(videoEl);

      hls.on(Hls.Events.MANIFEST_PARSED, (_evt, data) => {
        if (disposed) return;
        const levels = Array.isArray(data?.levels) ? data.levels : [];
        if (levels.length > 1) {
          const parsedLevels: HlsLevelOption[] = levels
            .map((lvl: any, idx: number) => ({
              levelIndex: idx,
              height: Number(lvl?.height || 0),
              label: lvl?.height ? `${lvl.height}p` : `Level ${idx + 1}`
            }))
            .sort((a: HlsLevelOption, b: HlsLevelOption) => a.height - b.height);
          setHlsLevels(parsedLevels);

          if (qualityPrefRef.current !== 'auto') {
            const targetH = Number(qualityPrefRef.current);
            const match =
              parsedLevels.find((l) => l.height === targetH) ||
              [...parsedLevels].reverse().find((l) => l.height <= targetH) ||
              parsedLevels[0];
            if (match && hls) {
              hls.currentLevel = match.levelIndex;
              setActiveHlsLevel(match.levelIndex);
            }
          } else {
            setActiveHlsLevel(-1);
          }
        }
        setBuffering(false);
        attemptVideoPlay(videoEl);
      });

      hls.on(Hls.Events.LEVEL_SWITCHED, (_evt, data) => {
        if (disposed) return;
        const lvl = hls?.levels?.[data.level];
        if (lvl?.height) {
          setAutoHlsHeight(lvl.height);
        }
      });

      // Monitor real-time segment throughput for single-level Parmar streams in Auto mode
      hls.on(Hls.Events.FRAG_LOADED, (_evt, data) => {
        if (disposed || !hls) return;
        if (hls.levels.length > 1 || qualityPrefRef.current !== 'auto') return;
        const stats = data?.frag?.stats;
        if (!stats || !stats.loaded || !stats.loading) return;
        const durationSec = Math.max(0.05, (stats.loading.end - stats.loading.start) / 1000);
        const bps = (stats.loaded * 8) / durationSec;
        const lowestH = candidateQualities[0]?.height || 240;
        const curH = currentCandidateHeight || 480;

        if (curH > lowestH && bps < 340000) {
          slowFragStrikes++;
          if (slowFragStrikes >= 2) {
            slowFragStrikes = 0;
            stepDownQualityForSlowData('Slow connection');
          }
        } else {
          slowFragStrikes = 0;
        }
      });

      hls.on(Hls.Events.ERROR, (_event, data) => {
        if (disposed || !data?.fatal) return;

        const httpStatus = data?.response?.code;
        if (httpStatus === 403) {
          hls?.destroy();
          if (hlsRef.current === hls) hlsRef.current = null;
          setBuffering(false);
          onRequiresKeyVerificationRef.current?.();
          return;
        }
        if (data.type === Hls.ErrorTypes.MEDIA_ERROR && !recoveredMedia) {
          recoveredMedia = true;
          hls?.recoverMediaError();
          return;
        }
        if (
          data.type === Hls.ErrorTypes.NETWORK_ERROR &&
          !recoveredNetwork &&
          (!httpStatus || (httpStatus >= 500 && httpStatus < 600))
        ) {
          recoveredNetwork = true;
          hls?.startLoad();
          return;
        }

        hls?.destroy();
        if (hlsRef.current === hls) hlsRef.current = null;
        advanceOrFail(
          activeIdx,
          httpStatus ? `Stream source returned HTTP ${httpStatus}.` : 'Failed to initialize HLS stream.'
        );
      });
    } else if (videoEl.canPlayType('application/vnd.apple.mpegurl')) {
      videoEl.src = currentUrl;
      attemptVideoPlay(videoEl);
    } else {
      advanceOrFail(activeIdx, 'HLS playback is not supported in this browser.');
    }

    return () => {
      disposed = true;
      if (hls) {
        hls.destroy();
        if (hlsRef.current === hls) hlsRef.current = null;
      }
    };
  }, [
    kind,
    currentUrl,
    candidateIndex,
    advanceOrFail,
    attemptVideoPlay,
    candidateQualities,
    currentCandidateHeight,
    stepDownQualityForSlowData,
    deviceId,
    studyKeyPass
  ]);

  // Stall / rebuffer guard: step down quality automatically on slow data if buffering > 2.2s
  useEffect(() => {
    if ((kind !== 'mp4' && kind !== 'hls') || !currentUrl) return;
    const videoEl = videoRef.current;
    if (!videoEl) return;

    const activeIdx = candidateIndex;
    let loaded = videoEl.readyState >= 1;
    let rebufferDowngradeTimer: number | null = null;

    if (loaded) {
      setBuffering(false);
    }

    const clearRebufferTimer = () => {
      if (rebufferDowngradeTimer) {
        window.clearTimeout(rebufferDowngradeTimer);
        rebufferDowngradeTimer = null;
      }
    };

    const markLoaded = () => {
      loaded = true;
      clearRebufferTimer();
      setBuffering(false);
      if (resumeTimeRef.current !== null && resumeTimeRef.current > 0.5) {
        const target = resumeTimeRef.current;
        resumeTimeRef.current = null;
        try {
          if (!Number.isFinite(videoEl.duration) || target < videoEl.duration) {
            videoEl.currentTime = target;
          }
        } catch {
          // ignore
        }
      }
    };

    const onWaiting = () => {
      setBuffering(true);
      if (loaded && qualityPref === 'auto' && !rebufferDowngradeTimer) {
        rebufferDowngradeTimer = window.setTimeout(() => {
          rebufferDowngradeTimer = null;
          if (!videoEl.paused && videoEl.readyState < 3) {
            stepDownQualityForSlowData('Buffering detected');
          }
        }, 2200);
      }
    };

    const onPlaying = () => {
      clearRebufferTimer();
      setBuffering(false);
    };

    videoEl.addEventListener('loadedmetadata', markLoaded);
    videoEl.addEventListener('canplay', markLoaded);
    videoEl.addEventListener('playing', onPlaying);
    videoEl.addEventListener('waiting', onWaiting);

    const initTimer = window.setTimeout(() => {
      if (!loaded && videoEl.readyState === 0) {
        advanceOrFail(activeIdx, 'Stream initialization timed out.');
      }
    }, 8000);

    return () => {
      window.clearTimeout(initTimer);
      clearRebufferTimer();
      videoEl.removeEventListener('loadedmetadata', markLoaded);
      videoEl.removeEventListener('canplay', markLoaded);
      videoEl.removeEventListener('playing', onPlaying);
      videoEl.removeEventListener('waiting', onWaiting);
    };
  }, [kind, currentUrl, candidateIndex, advanceOrFail, qualityPref, stepDownQualityForSlowData]);

  // Trigger autoplay fallback cleanly for MP4 sources as well
  useEffect(() => {
    if (kind !== 'mp4' || !currentUrl) return;
    const videoEl = videoRef.current;
    if (!videoEl) return;
    setBuffering(true);
    const handleCanPlay = () => {
      setBuffering(false);
      attemptVideoPlay(videoEl);
    };
    videoEl.addEventListener('canplay', handleCanPlay);
    return () => {
      videoEl.removeEventListener('canplay', handleCanPlay);
    };
  }, [kind, currentUrl, candidateIndex, attemptVideoPlay]);

  const togglePlayPause = useCallback(() => {
    const videoEl = videoRef.current;
    if (!videoEl) return;
    revealControls();
    if (videoEl.paused) {
      videoEl.play().catch(() => {});
    } else {
      videoEl.pause();
    }
  }, [revealControls]);

  const seekBySeconds = useCallback(
    (delta: number) => {
      const videoEl = videoRef.current;
      if (!videoEl) return;
      revealControls();
      const maxTime = Number.isFinite(videoEl.duration) ? videoEl.duration : Infinity;
      const target = Math.max(0, Math.min(maxTime, (videoEl.currentTime || 0) + delta));
      videoEl.currentTime = target;
      setCurrentTime(target);
      setSeekBurst({ dir: delta < 0 ? 'back' : 'forward', sec: Math.abs(delta) });
      if (seekBurstTimerRef.current) window.clearTimeout(seekBurstTimerRef.current);
      seekBurstTimerRef.current = window.setTimeout(() => setSeekBurst(null), 650);
    },
    [revealControls]
  );

  const toggleMute = useCallback(() => {
    const videoEl = videoRef.current;
    if (!videoEl) return;
    revealControls();
    if (videoEl.muted || videoEl.volume === 0) {
      videoEl.muted = false;
      if (videoEl.volume === 0) videoEl.volume = 0.8;
      setMutedAutoplay(false);
    } else {
      videoEl.muted = true;
    }
  }, [revealControls]);

  const handleVolumeSlider = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      const videoEl = videoRef.current;
      if (!videoEl) return;
      revealControls();
      const val = Math.max(0, Math.min(1, Number(e.target.value)));
      videoEl.volume = val;
      videoEl.muted = val === 0;
      if (val > 0) setMutedAutoplay(false);
    },
    [revealControls]
  );

  const handleSelectSpeed = useCallback(
    (rate: number) => {
      const videoEl = videoRef.current;
      if (videoEl) {
        videoEl.playbackRate = rate;
      }
      setPlaybackRate(rate);
      setSpeedMenuOpen(false);
      revealControls();
    },
    [revealControls]
  );

  const togglePictureInPicture = useCallback(async () => {
    const videoEl = videoRef.current as any;
    if (!videoEl || !pipSupported) return;
    revealControls();
    try {
      if ((document as any).pictureInPictureElement) {
        await (document as any).exitPictureInPicture();
      } else if (typeof videoEl.requestPictureInPicture === 'function') {
        await videoEl.requestPictureInPicture();
      }
    } catch {
      // ignore unsupported PiP context
    }
  }, [pipSupported, revealControls]);

  const toggleFullscreen = useCallback(async () => {
    const wrapper = containerRef.current as any;
    const videoEl = videoRef.current as any;
    revealControls();
    try {
      const fsEl = document.fullscreenElement || (document as any).webkitFullscreenElement;
      if (fsEl) {
        if (document.exitFullscreen) await document.exitFullscreen();
        else if ((document as any).webkitExitFullscreen) (document as any).webkitExitFullscreen();
      } else if (wrapper?.requestFullscreen) {
        await wrapper.requestFullscreen();
      } else if (wrapper?.webkitRequestFullscreen) {
        await wrapper.webkitRequestFullscreen();
      } else if (videoEl?.webkitEnterFullscreen) {
        videoEl.webkitEnterFullscreen();
      }
    } catch {
      if (videoEl?.webkitEnterFullscreen) {
        try {
          videoEl.webkitEnterFullscreen();
        } catch {
          // ignore
        }
      }
    }
  }, [revealControls]);

  // Scrubber pointer interaction
  const scrubToClientX = useCallback((clientX: number) => {
    const bar = scrubberRef.current;
    const videoEl = videoRef.current;
    if (!bar || !videoEl || !Number.isFinite(videoEl.duration) || videoEl.duration <= 0) return;
    const rect = bar.getBoundingClientRect();
    const ratio = Math.max(0, Math.min(1, (clientX - rect.left) / Math.max(1, rect.width)));
    const nextTime = ratio * videoEl.duration;
    videoEl.currentTime = nextTime;
    setCurrentTime(nextTime);
  }, []);

  const handleScrubPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    e.stopPropagation();
    isScrubbingRef.current = true;
    (e.currentTarget as HTMLDivElement).setPointerCapture(e.pointerId);
    scrubToClientX(e.clientX);
    revealControls();
  };

  const handleScrubPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const bar = scrubberRef.current;
    if (bar) {
      const rect = bar.getBoundingClientRect();
      const ratio = Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(1, rect.width)));
      setHoverPercent(ratio * 100);
    }
    if (isScrubbingRef.current) {
      scrubToClientX(e.clientX);
    }
  };

  const handleScrubPointerUp = (e: React.PointerEvent<HTMLDivElement>) => {
    if (isScrubbingRef.current) {
      isScrubbingRef.current = false;
      try {
        (e.currentTarget as HTMLDivElement).releasePointerCapture(e.pointerId);
      } catch {
        // ignore
      }
      scheduleControlsHide();
    }
  };

  // Stage tap/double-tap handler (mobile double-tap +-10s, single tap play/reveal)
  const handleStageClick = (e: React.MouseEvent<HTMLDivElement>) => {
    if (kind !== 'hls' && kind !== 'mp4') return;
    const rect = e.currentTarget.getBoundingClientRect();
    const relX = (e.clientX - rect.left) / Math.max(1, rect.width);
    const zone: 'left' | 'right' | 'center' = relX < 0.28 ? 'left' : relX > 0.72 ? 'right' : 'center';
    const now = Date.now();

    if (zone !== 'center' && now - lastTapRef.current.time < 280 && lastTapRef.current.zone === zone) {
      if (tapTimerRef.current) {
        window.clearTimeout(tapTimerRef.current);
        tapTimerRef.current = null;
      }
      lastTapRef.current = { time: 0, zone };
      seekBySeconds(zone === 'left' ? -10 : 10);
      return;
    }

    lastTapRef.current = { time: now, zone };
    if (tapTimerRef.current) window.clearTimeout(tapTimerRef.current);
    tapTimerRef.current = window.setTimeout(() => {
      tapTimerRef.current = null;
      if (qualityMenuOpen || speedMenuOpen) {
        setQualityMenuOpen(false);
        setSpeedMenuOpen(false);
        return;
      }
      togglePlayPause();
    }, 220);
  };

  const handlePlayerKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (kind !== 'hls' && kind !== 'mp4') return;
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    const k = e.key.toLowerCase();
    if (k === ' ' || k === 'k') {
      e.preventDefault();
      togglePlayPause();
    } else if (k === 'arrowleft' || k === 'j') {
      e.preventDefault();
      seekBySeconds(-10);
    } else if (k === 'arrowright' || k === 'l') {
      e.preventDefault();
      seekBySeconds(10);
    } else if (k === 'm') {
      e.preventDefault();
      toggleMute();
    } else if (k === 'f') {
      e.preventDefault();
      void toggleFullscreen();
    }
  };

  const handleSelectAutoQuality = () => {
    setQualityPref('auto');
    savePreferredQuality('auto');
    setQualityMenuOpen(false);

    if (hlsLevels.length > 1 && hlsRef.current) {
      hlsRef.current.currentLevel = -1;
      setActiveHlsLevel(-1);
      showNotice('Quality set to Auto');
      return;
    }

    if (candidateQualities.length > 0) {
      const target = isSlowNetworkConnection()
        ? candidateQualities[0]
        : candidateQualities.find((q) => q.height === 480) ||
          candidateQualities.find((q) => q.height === 360) ||
          candidateQualities[0];
      if (target) {
        switchToCandidatePreserveTime(target.candidateIndex);
        showNotice(`Auto · ${target.label}`);
      }
    }
  };

  const handleSelectHlsLevel = (lvl: HlsLevelOption) => {
    const prefStr = lvl.height ? String(lvl.height) : 'auto';
    setQualityPref(prefStr);
    savePreferredQuality(prefStr);
    setQualityMenuOpen(false);
    if (hlsRef.current) {
      hlsRef.current.currentLevel = lvl.levelIndex;
      setActiveHlsLevel(lvl.levelIndex);
      showNotice(`Quality: ${lvl.label}`);
    }
  };

  const handleSelectCandidateQuality = (opt: QualityOption) => {
    const prefStr = String(opt.height);
    setQualityPref(prefStr);
    savePreferredQuality(prefStr);
    setQualityMenuOpen(false);
    switchToCandidatePreserveTime(opt.candidateIndex);
    showNotice(`Quality: ${opt.label}`);
  };

  if (!currentUrl) return null;

  const hasMultiHls = hlsLevels.length > 1;
  const hasCandidateQualities = candidateQualities.length > 1;
  const showQualityButton = (kind === 'hls' || kind === 'mp4') && (hasMultiHls || hasCandidateQualities);
  const lowestCandidateHeight = candidateQualities[0]?.height;
  const lowestHlsHeight = hlsLevels[0]?.height;

  let activeQualityBadge = 'Auto';
  if (hasMultiHls) {
    if (activeHlsLevel === -1) {
      activeQualityBadge = autoHlsHeight ? `Auto · ${autoHlsHeight}p` : 'Auto';
    } else {
      const matched = hlsLevels.find((l) => l.levelIndex === activeHlsLevel);
      activeQualityBadge = matched?.label || 'Auto';
    }
  } else if (hasCandidateQualities) {
    if (qualityPref === 'auto') {
      activeQualityBadge = currentCandidateHeight ? `Auto · ${currentCandidateHeight}p` : 'Auto';
    } else {
      activeQualityBadge = currentCandidateHeight ? `${currentCandidateHeight}p` : `${qualityPref}p`;
    }
  }

  const progressPct = duration > 0 ? Math.min(100, Math.max(0, (currentTime / duration) * 100)) : 0;
  const bufferedPct = duration > 0 ? Math.min(100, Math.max(0, (bufferedEnd / duration) * 100)) : 0;
  const hoverSeconds = hoverPercent !== null && duration > 0 ? (hoverPercent / 100) * duration : null;
  const isCustomMedia = kind === 'hls' || kind === 'mp4';

  return (
    <div
      ref={containerRef}
      tabIndex={0}
      onKeyDown={handlePlayerKeyDown}
      onMouseMove={revealControls}
      onMouseLeave={() => {
        if (isPlaying && !qualityMenuOpen && !speedMenuOpen) {
          setControlsVisible(false);
        }
      }}
      onContextMenu={(e) => e.preventDefault()}
      className="relative w-full h-full bg-black select-none outline-none overflow-hidden group/player"
    >
      {isCustomMedia ? (
        <video
          ref={videoRef}
          key={`${candidateIndex}:${currentUrl}`}
          src={kind === 'mp4' ? currentUrl : undefined}
          preload="auto"
          autoPlay
          playsInline
          controlsList="nodownload noplaybackrate"
          disablePictureInPicture={false}
          onContextMenu={(e) => e.preventDefault()}
          onError={() => {
            if (kind === 'mp4' && currentUrl.startsWith('/api/stream-proxy')) {
              const failedIdx = candidateIndex;
              fetch(currentUrl, {
                method: 'HEAD',
                credentials: 'include',
                headers: {
                  'X-Requested-With': 'XMLHttpRequest',
                  ...(typeof window !== 'undefined' && window.location?.host
                    ? { 'X-Client-Host': window.location.host }
                    : {}),
                  ...(deviceId ? { 'X-Device-ID': deviceId } : {}),
                  ...(studyKeyPass ? { 'X-Study-Pass': studyKeyPass } : {})
                }
              })
                .then((r) => {
                  if (r.status === 403) {
                    setBuffering(false);
                    onRequiresKeyVerificationRef.current?.();
                    return;
                  }
                  advanceOrFail(failedIdx, 'Video stream failed to load.');
                })
                .catch(() => advanceOrFail(failedIdx, 'Video stream failed to load.'));
              return;
            }
            advanceOrFail(candidateIndex, 'Video stream failed to load.');
          }}
          className="w-full h-full bg-black object-contain"
        />
      ) : (
        <iframe
          key={`${candidateIndex}:${currentUrl}`}
          src={currentUrl}
          title={title}
          className="w-full h-full border-0"
          allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; web-share; fullscreen"
          allowFullScreen
          referrerPolicy="strict-origin-when-cross-origin"
          onLoad={() => setBuffering(false)}
          onError={() => advanceOrFail(candidateIndex, 'Embedded video player failed to load.')}
        />
      )}

      {/* Interactive click / double-tap stage for custom player */}
      {isCustomMedia && (
        <div
          onClick={handleStageClick}
          onDoubleClick={(e) => {
            const rect = e.currentTarget.getBoundingClientRect();
            const relX = (e.clientX - rect.left) / Math.max(1, rect.width);
            if (relX > 0.28 && relX < 0.72) {
              void toggleFullscreen();
            }
          }}
          className="absolute inset-0 z-10 cursor-pointer"
        />
      )}

      {/* Top Scrim & Branded Cinema Header Overlay */}
      {isCustomMedia && (
        <div
          className={`pointer-events-none absolute inset-x-0 top-0 z-20 flex items-center justify-between gap-3 px-4 py-3 bg-gradient-to-b from-black/80 via-black/35 to-transparent transition-opacity duration-200 ${
            controlsVisible || buffering || !isPlaying ? 'opacity-100' : 'opacity-0'
          }`}
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="inline-flex items-center gap-1.5 shrink-0">
              <span className="w-5 h-5 rounded-md bg-amber-400 text-black flex items-center justify-center shadow-sm">
                <Play className="w-2.5 h-2.5 fill-current translate-x-[0.5px]" />
              </span>
              <span className="font-heading text-xs font-bold tracking-tight text-white whitespace-nowrap">
                L2R STUDY
              </span>
            </span>
            <span className="text-zinc-500 text-xs shrink-0" aria-hidden="true">
              ·
            </span>
            <span className="text-xs font-medium text-zinc-200 truncate">
              {title}
            </span>
          </div>
        </div>
      )}

      {/* Center Play / Pause & Seek Burst Feedback */}
      {isCustomMedia && !buffering && !isPlaying && (
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            togglePlayPause();
          }}
          aria-label="Play Video"
          className="absolute inset-0 m-auto z-20 w-16 h-16 rounded-full bg-amber-400 hover:bg-amber-300 text-black flex items-center justify-center shadow-2xl transition-transform duration-150 hover:scale-105 active:scale-95 cursor-pointer"
        >
          <Play className="w-7 h-7 fill-current translate-x-[1.5px]" />
        </button>
      )}

      {seekBurst && isCustomMedia && (
        <div
          className={`pointer-events-none absolute top-1/2 -translate-y-1/2 z-20 flex flex-col items-center gap-1 px-4 py-2.5 rounded-2xl bg-black/75 border border-white/15 backdrop-blur-md text-white shadow-xl ${
            seekBurst.dir === 'back' ? 'left-6 sm:left-12' : 'right-6 sm:right-12'
          }`}
        >
          {seekBurst.dir === 'back' ? (
            <RotateCcw className="w-5 h-5 text-amber-400" />
          ) : (
            <RotateCw className="w-5 h-5 text-amber-400" />
          )}
          <span className="text-xs font-semibold tabular-nums">
            {seekBurst.dir === 'back' ? `-${seekBurst.sec}s` : `+${seekBurst.sec}s`}
          </span>
        </div>
      )}

      {/* Subtle Loading / Buffering Overlay */}
      {buffering && (
        <div className="pointer-events-none absolute inset-0 z-20 flex flex-col items-center justify-center gap-2.5 bg-black/45">
          <div className="w-9 h-9 border-2 border-white/20 border-t-amber-400 rounded-full animate-spin" />
          <span className="text-xs font-medium text-zinc-200 px-3 py-1 rounded-lg bg-black/75 border border-white/10">
            {candidateIndex > 0
              ? currentCandidateHeight
                ? `Loading ${currentCandidateHeight}p stream...`
                : `Trying backup stream (${candidateIndex + 1}/${candidates.length})...`
              : 'Connecting L2R Cinema stream...'}
          </span>
        </div>
      )}

      {/* Brief Auto-Switch / Quality Feedback Notice */}
      {autoSwitchNotice && !buffering && (
        <div className="pointer-events-none absolute bottom-20 left-4 z-30 px-3 py-1.5 rounded-xl bg-black/85 border border-amber-400/35 text-amber-300 text-[11px] font-semibold flex items-center gap-1.5 backdrop-blur-md shadow-lg">
          <Wifi className="w-3.5 h-3.5 text-amber-400 shrink-0" />
          <span>{autoSwitchNotice}</span>
        </div>
      )}

      {/* Unmute Prompt if browser blocked unmuted autoplay */}
      {mutedAutoplay && isCustomMedia && (
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            const videoEl = videoRef.current;
            if (videoEl) {
              videoEl.muted = false;
              videoEl.play().catch(() => {});
            }
            setIsMuted(false);
            setMutedAutoplay(false);
          }}
          className="absolute top-12 left-4 z-30 px-3 py-1.5 rounded-xl bg-amber-400 hover:bg-amber-300 text-black text-xs font-bold flex items-center gap-1.5 shadow-lg cursor-pointer transition"
        >
          <VolumeX className="w-3.5 h-3.5" />
          <span>Tap to Unmute</span>
        </button>
      )}

      {/* Iframe-only fallback switcher */}
      {!isCustomMedia && candidates.length > 1 && (
        <div className="absolute top-3 right-3 z-20 flex items-center gap-2">
          <button
            type="button"
            onClick={() => {
              const nextIdx = (candidateIndex + 1) % candidates.length;
              failedIndicesRef.current.delete(nextIdx);
              switchToCandidatePreserveTime(nextIdx);
            }}
            className="px-2.5 py-1.5 rounded-xl bg-black/80 hover:bg-black text-zinc-200 border border-white/15 text-[11px] font-medium flex items-center gap-1.5 backdrop-blur-sm cursor-pointer transition whitespace-nowrap"
            title="Switch to alternate video stream backup source"
          >
            <RotateCw className="w-3 h-3 text-amber-400" />
            <span>Source {candidateIndex + 1}/{candidates.length}</span>
          </button>
        </div>
      )}

      {/* Custom Branded Bottom Cinema Control Dock */}
      {isCustomMedia && (
        <div
          onClick={(e) => e.stopPropagation()}
          className={`absolute inset-x-0 bottom-0 z-30 bg-gradient-to-t from-black/95 via-black/75 to-transparent pt-10 pb-2.5 px-3 sm:px-4 transition-opacity duration-200 ${
            controlsVisible || !isPlaying || qualityMenuOpen || speedMenuOpen
              ? 'opacity-100 pointer-events-auto'
              : 'opacity-0 pointer-events-none'
          }`}
        >
          {/* Precision Scrubber Bar */}
          <div
            ref={scrubberRef}
            onPointerDown={handleScrubPointerDown}
            onPointerMove={handleScrubPointerMove}
            onPointerUp={handleScrubPointerUp}
            onPointerLeave={() => setHoverPercent(null)}
            className="relative h-6 flex items-center cursor-pointer group/scrub touch-none"
          >
            {hoverPercent !== null && hoverSeconds !== null && (
              <div
                style={{ left: `${Math.min(94, Math.max(6, hoverPercent))}%` }}
                className="pointer-events-none -translate-x-1/2 absolute -top-6 px-2 py-0.5 rounded-md bg-zinc-950/95 border border-white/15 text-[11px] font-medium text-white tabular-nums shadow-lg"
              >
                {formatClockTime(hoverSeconds)}
              </div>
            )}

            <div className="relative w-full h-1 group-hover/scrub:h-1.5 bg-white/15 rounded-full overflow-hidden transition-[height] duration-150">
              <div
                className="absolute inset-y-0 left-0 bg-white/30 rounded-full"
                style={{ width: `${bufferedPct}%` }}
              />
              <div
                className="absolute inset-y-0 left-0 bg-amber-400 rounded-full"
                style={{ width: `${progressPct}%` }}
              />
            </div>

            <div
              className="pointer-events-none absolute w-3.5 h-3.5 rounded-full bg-amber-400 border-2 border-white shadow-md -translate-x-1/2 scale-0 group-hover/scrub:scale-100 transition-transform duration-150"
              style={{ left: `${progressPct}%` }}
            />
          </div>

          {/* Primary Control Row */}
          <div className="flex items-center justify-between gap-2 pt-0.5">
            {/* Left Transport Controls */}
            <div className="flex items-center gap-1 sm:gap-1.5 min-w-0">
              <button
                type="button"
                onClick={togglePlayPause}
                className="min-w-[38px] min-h-[38px] flex items-center justify-center rounded-lg text-white hover:bg-white/10 hover:text-amber-400 transition cursor-pointer"
                aria-label={isPlaying ? 'Pause' : 'Play'}
                title={isPlaying ? 'Pause (Space)' : 'Play (Space)'}
              >
                {isPlaying ? <Pause className="w-5 h-5 fill-current" /> : <Play className="w-5 h-5 fill-current" />}
              </button>

              <button
                type="button"
                onClick={() => seekBySeconds(-10)}
                className="min-w-[36px] min-h-[36px] px-1.5 flex items-center justify-center gap-0.5 rounded-lg text-zinc-200 hover:bg-white/10 hover:text-white transition cursor-pointer"
                aria-label="Rewind 10 seconds"
                title="Rewind 10s (J / Left Arrow)"
              >
                <RotateCcw className="w-4 h-4" />
                <span className="text-[10px] font-semibold tabular-nums hidden sm:inline">10</span>
              </button>

              <button
                type="button"
                onClick={() => seekBySeconds(10)}
                className="min-w-[36px] min-h-[36px] px-1.5 flex items-center justify-center gap-0.5 rounded-lg text-zinc-200 hover:bg-white/10 hover:text-white transition cursor-pointer"
                aria-label="Forward 10 seconds"
                title="Forward 10s (L / Right Arrow)"
              >
                <RotateCw className="w-4 h-4" />
                <span className="text-[10px] font-semibold tabular-nums hidden sm:inline">10</span>
              </button>

              {/* Volume Control */}
              <div className="flex items-center gap-1 group/vol">
                <button
                  type="button"
                  onClick={toggleMute}
                  className="min-w-[36px] min-h-[36px] flex items-center justify-center rounded-lg text-zinc-200 hover:bg-white/10 hover:text-white transition cursor-pointer"
                  aria-label={isMuted ? 'Unmute' : 'Mute'}
                  title={isMuted ? 'Unmute (M)' : 'Mute (M)'}
                >
                  {isMuted || volume === 0 ? (
                    <VolumeX className="w-4 h-4 text-zinc-400" />
                  ) : volume < 0.5 ? (
                    <Volume1 className="w-4 h-4" />
                  ) : (
                    <Volume2 className="w-4 h-4" />
                  )}
                </button>
                <input
                  type="range"
                  min={0}
                  max={1}
                  step={0.05}
                  value={isMuted ? 0 : volume}
                  onChange={handleVolumeSlider}
                  aria-label="Volume"
                  className="hidden sm:block w-0 opacity-0 group-hover/vol:w-16 group-hover/vol:opacity-100 focus:w-16 focus:opacity-100 transition-all duration-150 accent-amber-400 h-1 cursor-pointer"
                />
              </div>

              {/* Elapsed / Duration */}
              <div className="pl-1 text-[11px] sm:text-xs font-medium text-zinc-200 tabular-nums whitespace-nowrap">
                <span>{formatClockTime(currentTime)}</span>
                <span className="text-zinc-500 mx-1">/</span>
                <span className="text-zinc-400">{duration > 0 ? formatClockTime(duration) : '--:--'}</span>
              </div>
            </div>

            {/* Right Controls: Speed, Quality/Source, PiP, Fullscreen */}
            <div className="flex items-center gap-1 sm:gap-1.5 shrink-0">
              {/* Speed Selector */}
              <div className="relative" ref={speedMenuRef}>
                <button
                  type="button"
                  onClick={() => {
                    setSpeedMenuOpen((s) => !s);
                    setQualityMenuOpen(false);
                  }}
                  className="min-h-[34px] px-2.5 rounded-lg bg-white/8 hover:bg-white/15 border border-white/10 text-zinc-100 text-[11px] font-semibold flex items-center gap-1 transition cursor-pointer whitespace-nowrap tabular-nums"
                  title="Playback Speed"
                >
                  <Gauge className="w-3.5 h-3.5 text-amber-400 hidden sm:inline" />
                  <span>{playbackRate}x</span>
                </button>

                {speedMenuOpen && (
                  <div className="absolute right-0 bottom-full mb-2 w-32 rounded-xl bg-[#09090b]/95 border border-white/15 shadow-2xl backdrop-blur-xl py-1 z-40">
                    <div className="px-3 py-1 border-b border-white/10 text-[10px] font-semibold text-zinc-400">
                      Speed
                    </div>
                    {SPEED_OPTIONS.map((rate) => (
                      <button
                        key={rate}
                        type="button"
                        onClick={() => handleSelectSpeed(rate)}
                        className={`w-full px-3 py-1.5 text-left text-xs flex items-center justify-between transition cursor-pointer tabular-nums ${
                          playbackRate === rate
                            ? 'bg-amber-400/15 text-amber-300 font-semibold'
                            : 'text-zinc-200 hover:bg-white/5'
                        }`}
                      >
                        <span>{rate === 1 ? '1x Normal' : `${rate}x`}</span>
                        {playbackRate === rate && <Check className="w-3.5 h-3.5 text-amber-400" />}
                      </button>
                    ))}
                  </div>
                )}
              </div>

              {/* Quality & Backup Source Selector */}
              {(showQualityButton || candidates.length > 1) && (
                <div className="relative" ref={qualityMenuRef}>
                  <button
                    type="button"
                    onClick={() => {
                      if (showQualityButton) {
                        setQualityMenuOpen((o) => !o);
                        setSpeedMenuOpen(false);
                      } else {
                        const nextIdx = (candidateIndex + 1) % candidates.length;
                        failedIndicesRef.current.delete(nextIdx);
                        switchToCandidatePreserveTime(nextIdx);
                        showNotice(`Switched to source ${nextIdx + 1}/${candidates.length}`);
                      }
                    }}
                    className="min-h-[34px] px-2.5 rounded-lg bg-white/8 hover:bg-white/15 border border-white/10 text-zinc-100 text-[11px] font-semibold flex items-center gap-1.5 transition cursor-pointer whitespace-nowrap"
                    title={showQualityButton ? 'Video Quality & Source' : 'Switch Backup Source'}
                  >
                    {showQualityButton ? (
                      <>
                        <SlidersHorizontal className="w-3.5 h-3.5 text-amber-400" />
                        <span>{activeQualityBadge}</span>
                      </>
                    ) : (
                      <>
                        <RotateCw className="w-3 h-3 text-amber-400" />
                        <span>Src {candidateIndex + 1}/{candidates.length}</span>
                      </>
                    )}
                  </button>

                  {qualityMenuOpen && showQualityButton && (
                    <div className="absolute right-0 bottom-full mb-2 w-52 max-h-[210px] overflow-y-auto rounded-xl bg-[#09090b]/95 border border-white/15 shadow-2xl backdrop-blur-xl py-1.5 z-40">
                      <div className="px-3 py-1.5 border-b border-white/10 flex items-center justify-between">
                        <span className="text-[11px] font-semibold text-zinc-300">
                          Stream Quality
                        </span>
                        <span className="text-[10px] text-amber-400 font-medium">
                          Adaptive
                        </span>
                      </div>

                      <button
                        type="button"
                        onClick={handleSelectAutoQuality}
                        className={`w-full px-3 py-2 text-left text-xs flex items-center justify-between gap-2 transition cursor-pointer ${
                          qualityPref === 'auto'
                            ? 'bg-amber-400/15 text-amber-300 font-semibold'
                            : 'text-zinc-200 hover:bg-white/5'
                        }`}
                      >
                        <div>
                          <div>Auto</div>
                          <div className="text-[10px] text-zinc-400 font-normal">
                            Smooth on slow data
                          </div>
                        </div>
                        {qualityPref === 'auto' && <Check className="w-3.5 h-3.5 text-amber-400 shrink-0" />}
                      </button>

                      <div className="my-1 border-t border-white/10" />

                      {hasMultiHls
                        ? [...hlsLevels].reverse().map((lvl) => {
                            const isSelected = qualityPref !== 'auto' && activeHlsLevel === lvl.levelIndex;
                            const isLowest = lvl.height > 0 && lvl.height === lowestHlsHeight;
                            const isHd = lvl.height >= 720;
                            return (
                              <button
                                key={lvl.levelIndex}
                                type="button"
                                onClick={() => handleSelectHlsLevel(lvl)}
                                className={`w-full px-3 py-2 text-left text-xs flex items-center justify-between gap-2 transition cursor-pointer ${
                                  isSelected
                                    ? 'bg-amber-400/15 text-amber-300 font-semibold'
                                    : 'text-zinc-200 hover:bg-white/5'
                                }`}
                              >
                                <span className="tabular-nums">
                                  {lvl.label}
                                  {isHd ? ' · HD' : isLowest ? ' · Data Saver' : ''}
                                </span>
                                {isSelected && <Check className="w-3.5 h-3.5 text-amber-400 shrink-0" />}
                              </button>
                            );
                          })
                        : [...candidateQualities].reverse().map((opt) => {
                            const isSelected =
                              qualityPref !== 'auto' &&
                              (candidateIndex === opt.candidateIndex || Number(qualityPref) === opt.height);
                            const isLowest = opt.height === lowestCandidateHeight;
                            const isHd = opt.height >= 720;
                            return (
                              <button
                                key={opt.height}
                                type="button"
                                onClick={() => handleSelectCandidateQuality(opt)}
                                className={`w-full px-3 py-2 text-left text-xs flex items-center justify-between gap-2 transition cursor-pointer ${
                                  isSelected
                                    ? 'bg-amber-400/15 text-amber-300 font-semibold'
                                    : 'text-zinc-200 hover:bg-white/5'
                                }`}
                              >
                                <span className="tabular-nums">
                                  {opt.label}
                                  {isHd ? ' · HD' : isLowest ? ' · Data Saver' : ''}
                                </span>
                                {isSelected && <Check className="w-3.5 h-3.5 text-amber-400 shrink-0" />}
                              </button>
                            );
                          })}

                      {candidates.length > candidateQualities.length && (
                        <>
                          <div className="my-1 border-t border-white/10" />
                          <button
                            type="button"
                            onClick={() => {
                              setQualityMenuOpen(false);
                              const nextIdx = (candidateIndex + 1) % candidates.length;
                              failedIndicesRef.current.delete(nextIdx);
                              switchToCandidatePreserveTime(nextIdx);
                              showNotice('Switched backup server');
                            }}
                            className="w-full px-3 py-2 text-left text-[11px] text-zinc-400 hover:text-zinc-200 hover:bg-white/5 flex items-center gap-2 transition cursor-pointer"
                          >
                            <RotateCw className="w-3 h-3 text-amber-400" />
                            <span>Switch Backup Source</span>
                          </button>
                        </>
                      )}
                    </div>
                  )}
                </div>
              )}

              {pipSupported && (
                <button
                  type="button"
                  onClick={() => void togglePictureInPicture()}
                  className="hidden sm:flex min-w-[34px] min-h-[34px] items-center justify-center rounded-lg text-zinc-200 hover:bg-white/10 hover:text-white transition cursor-pointer"
                  aria-label="Picture in Picture"
                  title="Picture-in-Picture"
                >
                  <PictureInPicture2 className="w-4 h-4" />
                </button>
              )}

              <button
                type="button"
                onClick={() => void toggleFullscreen()}
                className="min-w-[36px] min-h-[36px] flex items-center justify-center rounded-lg text-zinc-100 hover:bg-white/10 hover:text-amber-400 transition cursor-pointer"
                aria-label={isFullscreen ? 'Exit Fullscreen' : 'Fullscreen'}
                title={isFullscreen ? 'Exit Fullscreen (F)' : 'Fullscreen (F)'}
              >
                {isFullscreen ? <Minimize className="w-4 h-4" /> : <Maximize className="w-4 h-4" />}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
