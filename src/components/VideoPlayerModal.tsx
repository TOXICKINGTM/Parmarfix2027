import React, { useState, useEffect } from 'react';
import { X, ChevronLeft, ChevronRight, Maximize2, AlertCircle, RefreshCw, ShieldCheck } from 'lucide-react';
import { StreamPlayer } from './StreamPlayer';

interface VideoPlayerModalProps {
  isOpen: boolean;
  onClose: () => void;
  videoTitle: string;
  assetId: string;
  embedUrl?: string;
  videoUrl?: string;
  fallbackUrls?: string[];
  streamType?: 'hls' | 'mp4' | 'youtube' | 'direct' | 'tpstreams';
  loading?: boolean;
  error?: string;
  requiresAuth?: boolean;
  courseTitle?: string;
  lectureNumber?: number;
  onNextLecture?: () => void;
  onPrevLecture?: () => void;
  onRetry?: () => void;
  onOpenLogin?: () => void;
  hasNext?: boolean;
  hasPrev?: boolean;
  deviceId?: string;
  studyKeyPass?: string | null;
  onRequiresKeyVerification?: () => void;
}

export const VideoPlayerModal: React.FC<VideoPlayerModalProps> = ({
  isOpen,
  onClose,
  videoTitle,
  assetId,
  embedUrl,
  videoUrl,
  fallbackUrls,
  streamType,
  loading = false,
  error,
  requiresAuth = false,
  courseTitle,
  lectureNumber,
  onNextLecture,
  onPrevLecture,
  onRetry,
  onOpenLogin,
  hasNext,
  hasPrev,
  deviceId,
  studyKeyPass,
  onRequiresKeyVerification
}) => {
  const [isTheater, setIsTheater] = useState(false);
  const [playerError, setPlayerError] = useState<string>('');

  useEffect(() => {
    setPlayerError('');
  }, [assetId, embedUrl, videoUrl, error, loading]);

  if (!isOpen || !assetId) return null;

  const rawSrc = (embedUrl || videoUrl || '').trim();
  const playerSrc =
    /^https?:\/\//i.test(rawSrc) || (rawSrc.startsWith('/api/') && !rawSrc.startsWith('//'))
      ? rawSrc
      : '';
  const externalSafeUrl = [rawSrc, ...(fallbackUrls || [])].find((u) => /^https?:\/\//i.test(String(u || '').trim()));
  const displayError =
    error ||
    (playerError
      ? `${playerError} Try retrying or signing in with an enrolled Parmar Academy account.`
      : '');

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-2 sm:p-4 bg-black/90 backdrop-blur-md animate-in fade-in duration-200"
      onClick={onClose}
    >
      <div
        className={`relative w-full bg-[#060608] rounded-2xl sm:rounded-3xl border border-white/12 shadow-2xl overflow-hidden flex flex-col transition-all duration-300 ${
          isTheater ? 'max-w-6xl max-h-[98vh]' : 'max-w-4xl max-h-[92vh]'
        }`}
        onClick={(e) => e.stopPropagation()}
      >
        {/* Branded Cinema Header Bar */}
        <div className="px-4 py-3 sm:px-6 sm:py-3.5 bg-[#0a0a0d] border-b border-white/10 flex items-center justify-between gap-3 shrink-0 flex-wrap sm:flex-nowrap">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 text-xs text-zinc-400">
              <span className="font-heading font-bold text-white tracking-tight shrink-0">
                L2R STUDY
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-semibold text-amber-400 tabular-nums shrink-0">
                {lectureNumber ? `Lecture #${lectureNumber}` : 'Video Lecture'}
              </span>
              {courseTitle && (
                <>
                  <span className="hidden sm:inline" aria-hidden="true">·</span>
                  <span className="truncate hidden sm:inline">
                    {courseTitle}
                  </span>
                </>
              )}
            </div>
            <h3 className="text-sm sm:text-base font-semibold text-white font-heading truncate mt-0.5">
              {videoTitle || 'L2R STUDY Lecture Stream'}
            </h3>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              onClick={() => setIsTheater(!isTheater)}
              className="hidden sm:flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-white/10 text-xs font-medium transition cursor-pointer whitespace-nowrap shrink-0"
              title={isTheater ? 'Standard View' : 'Theater Mode'}
            >
              <Maximize2 className="w-3.5 h-3.5 text-amber-400" />
              <span>{isTheater ? 'Compact' : 'Theater'}</span>
            </button>

            <button
              onClick={onClose}
              className="min-w-[36px] min-h-[36px] flex items-center justify-center rounded-xl bg-zinc-900 hover:bg-zinc-800 text-zinc-300 hover:text-white border border-white/10 transition cursor-pointer shrink-0"
              aria-label="Close Player"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Video Player Area */}
        <div className="relative aspect-video w-full bg-black flex items-center justify-center overflow-hidden">
          {loading ? (
            <div className="flex flex-col items-center justify-center gap-3 p-6 text-center">
              <div className="w-9 h-9 border-2 border-white/20 border-t-amber-400 rounded-full animate-spin" />
              <p className="text-sm font-medium text-zinc-200 font-heading">
                Loading L2R STUDY stream...
              </p>
              <p className="text-xs text-zinc-500">
                Connecting Parmar Academy lecture stream
              </p>
            </div>
          ) : displayError || !playerSrc ? (
            <div className="flex flex-col items-center justify-center gap-4 p-6 sm:p-8 text-center max-w-md mx-auto">
              <div className="w-11 h-11 rounded-xl bg-zinc-900 border border-white/10 flex items-center justify-center text-rose-400">
                <AlertCircle className="w-5 h-5" />
              </div>
              <div>
                <h4 className="text-base font-semibold text-white font-heading">
                  Stream Unavailable
                </h4>
                <p className="text-xs text-zinc-400 mt-1.5 leading-relaxed">
                  {displayError || 'No playable stream was returned for this lecture.'}
                </p>
              </div>
              <div className="flex flex-wrap items-center justify-center gap-2.5">
                {requiresAuth && onOpenLogin && (
                  <button
                    onClick={onOpenLogin}
                    className="btn-white-primary py-2.5 px-5 rounded-xl font-semibold text-xs sm:text-sm flex items-center gap-2 cursor-pointer whitespace-nowrap"
                  >
                    <ShieldCheck className="w-4 h-4" />
                    <span>Sign In with Parmar Academy</span>
                  </button>
                )}
                <button
                  onClick={() => {
                    setPlayerError('');
                    onRetry?.();
                  }}
                  className="py-2.5 px-4 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-white/10 text-xs font-semibold flex items-center gap-1.5 transition cursor-pointer whitespace-nowrap"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>Retry Stream</span>
                </button>
                {externalSafeUrl && (
                  <a
                    href={externalSafeUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="py-2.5 px-4 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-white/10 text-xs font-semibold transition whitespace-nowrap"
                  >
                    Open Direct Link
                  </a>
                )}
              </div>
            </div>
          ) : (
            <StreamPlayer
              primarySrc={playerSrc}
              fallbackUrls={fallbackUrls}
              streamType={streamType}
              title={videoTitle}
              deviceId={deviceId}
              studyKeyPass={studyKeyPass}
              onRequiresKeyVerification={onRequiresKeyVerification}
              onPlaybackError={(reason) =>
                setPlayerError(reason || 'Unable to load the video stream inside the player.')
              }
            />
          )}
        </div>

        {/* Modal Footer Bar */}
        <div className="px-4 py-3 sm:px-6 bg-[#0a0a0d] border-t border-white/10 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs shrink-0">
          <div className="flex items-center gap-2 text-zinc-400">
            <span className="font-semibold text-zinc-200">
              {displayError ? 'Stream Fallback' : 'L2R STUDY Cinema'}
            </span>
            <span aria-hidden="true">·</span>
            <span>Protected Lecture Playback</span>
          </div>

          <div className="flex items-center gap-2">
            {hasPrev && onPrevLecture && (
              <button
                onClick={onPrevLecture}
                className="px-3 py-1.5 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-white/10 flex items-center gap-1 font-medium transition cursor-pointer whitespace-nowrap shrink-0"
              >
                <ChevronLeft className="w-4 h-4" />
                <span>Prev Lecture</span>
              </button>
            )}

            {hasNext && onNextLecture && (
              <button
                onClick={onNextLecture}
                className="btn-white-primary px-3.5 py-1.5 rounded-xl font-semibold flex items-center gap-1 cursor-pointer whitespace-nowrap shrink-0"
              >
                <span>Next Lecture</span>
                <ChevronRight className="w-4 h-4" />
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
