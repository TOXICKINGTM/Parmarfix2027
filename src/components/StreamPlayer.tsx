import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Hls from 'hls.js';
import { VolumeX, RotateCw, SlidersHorizontal, Check, Wifi } from 'lucide-react';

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
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const hlsRef = useRef<Hls | null>(null);
  const failedIndicesRef = useRef<Set<number>>(new Set());
  const resumeTimeRef = useRef<number | null>(null);
  const qualityMenuRef = useRef<HTMLDivElement | null>(null);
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
  const [autoSwitchNotice, setAutoSwitchNotice] = useState<string>('');

  const noticeTimerRef = useRef<number | null>(null);
  const showNotice = useCallback((msg: string) => {
    setAutoSwitchNotice(msg);
    if (noticeTimerRef.current) window.clearTimeout(noticeTimerRef.current);
    noticeTimerRef.current = window.setTimeout(() => {
      setAutoSwitchNotice('');
    }, 2800);
  }, []);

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
    setAutoSwitchNotice('');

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

  // Close quality menu when clicking outside
  useEffect(() => {
    if (!qualityMenuOpen) return;
    const onDown = (e: MouseEvent | TouchEvent) => {
      if (qualityMenuRef.current && !qualityMenuRef.current.contains(e.target as Node)) {
        setQualityMenuOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setQualityMenuOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('touchstart', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('touchstart', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [qualityMenuOpen]);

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
          setMutedAutoplay(true);
          videoEl.play().catch(() => {});
        }
      });
    }
  }, []);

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

  return (
    <div className="relative w-full h-full bg-black">
      {kind === 'hls' || kind === 'mp4' ? (
        <video
          ref={videoRef}
          key={`${candidateIndex}:${currentUrl}`}
          src={kind === 'mp4' ? currentUrl : undefined}
          preload="auto"
          controls
          autoPlay
          playsInline
          controlsList="nodownload"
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

      {/* Subtle Loading / Buffering Overlay */}
      {buffering && (
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center gap-2 bg-black/45">
          <div className="w-8 h-8 border-2 border-white/25 border-t-amber-400 rounded-full animate-spin" />
          <span className="text-[11px] font-medium text-zinc-200 px-3 py-1 rounded-lg bg-black/70 border border-white/10">
            {candidateIndex > 0
              ? currentCandidateHeight
                ? `Loading ${currentCandidateHeight}p stream...`
                : `Trying backup stream (${candidateIndex + 1}/${candidates.length})...`
              : 'Starting stream...'}
          </span>
        </div>
      )}

      {/* Brief Auto-Switch / Quality Feedback Banner */}
      {autoSwitchNotice && !buffering && (
        <div className="pointer-events-none absolute bottom-14 left-3 z-20 px-3 py-1.5 rounded-xl bg-black/80 border border-amber-400/35 text-amber-300 text-[11px] font-semibold flex items-center gap-1.5 backdrop-blur-md shadow-lg">
          <Wifi className="w-3.5 h-3.5 text-amber-400 shrink-0" />
          <span>{autoSwitchNotice}</span>
        </div>
      )}

      {/* Unmute Prompt if browser blocked unmuted autoplay */}
      {mutedAutoplay && (kind === 'hls' || kind === 'mp4') && (
        <button
          type="button"
          onClick={() => {
            const videoEl = videoRef.current;
            if (videoEl) {
              videoEl.muted = false;
              videoEl.play().catch(() => {});
            }
            setMutedAutoplay(false);
          }}
          className="absolute top-3 left-3 z-20 px-3 py-1.5 rounded-xl bg-amber-400 hover:bg-amber-300 text-black text-xs font-bold flex items-center gap-1.5 shadow-lg cursor-pointer transition"
        >
          <VolumeX className="w-3.5 h-3.5" />
          <span>Tap to Unmute</span>
        </button>
      )}

      {/* Top-Right Controls: Quality Selector + Backup Source Switcher */}
      <div className="absolute top-3 right-3 z-20 flex items-center gap-2" ref={qualityMenuRef}>
        {showQualityButton && (
          <div className="relative">
            <button
              type="button"
              onClick={() => setQualityMenuOpen((o) => !o)}
              className="px-2.5 py-1.5 rounded-xl bg-black/80 hover:bg-black text-white border border-white/20 hover:border-amber-400/60 text-[11px] font-semibold flex items-center gap-1.5 backdrop-blur-md shadow-lg cursor-pointer transition"
              title="Change Video Quality"
            >
              <SlidersHorizontal className="w-3.5 h-3.5 text-amber-400" />
              <span>{activeQualityBadge}</span>
            </button>

            {qualityMenuOpen && (
              <div className="absolute right-0 mt-2 w-52 max-h-[160px] sm:max-h-[280px] overflow-y-auto rounded-2xl bg-[#0d0d10]/95 border border-white/15 shadow-2xl backdrop-blur-xl py-1.5">
                <div className="px-3 py-1.5 border-b border-white/10 flex items-center justify-between">
                  <span className="text-[11px] font-bold uppercase tracking-wider text-zinc-400">
                    Video Quality
                  </span>
                  <span className="text-[10px] text-amber-400 font-medium">
                    Data Saver Ready
                  </span>
                </div>

                {/* Auto (Adaptive / Smooth on slow data) */}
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

                {/* Multi-level HLS qualities or Candidate qualities (highest -> lowest) */}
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
                          <div className="flex items-center gap-2">
                            <span>{lvl.label}</span>
                            {isHd && (
                              <span className="text-[10px] px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-300 font-semibold">
                                HD
                              </span>
                            )}
                            {isLowest && (
                              <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 font-semibold">
                                Data Saver
                              </span>
                            )}
                          </div>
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
                          <div className="flex items-center gap-2">
                            <span>{opt.label}</span>
                            {isHd && (
                              <span className="text-[10px] px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-300 font-semibold">
                                HD
                              </span>
                            )}
                            {isLowest && (
                              <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 font-semibold">
                                Data Saver
                              </span>
                            )}
                          </div>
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

        {!showQualityButton && candidates.length > 1 && (
          <button
            type="button"
            onClick={() => {
              const nextIdx = (candidateIndex + 1) % candidates.length;
              failedIndicesRef.current.delete(nextIdx);
              switchToCandidatePreserveTime(nextIdx);
            }}
            className="px-2.5 py-1.5 rounded-xl bg-black/75 hover:bg-black text-zinc-200 border border-white/15 text-[11px] font-medium flex items-center gap-1.5 backdrop-blur-sm cursor-pointer transition"
            title="Switch to alternate video stream backup source"
          >
            <RotateCw className="w-3 h-3 text-amber-400" />
            <span>Source {candidateIndex + 1}/{candidates.length}</span>
          </button>
        )}
      </div>
    </div>
  );
};
