import React, { useEffect, useRef, useState } from 'react';
import {
  X,
  KeyRound,
  ExternalLink,
  ShieldCheck,
  CheckCircle2,
  AlertCircle,
  Play,
  FileText,
  Clock,
  ClipboardPaste,
  ArrowRight
} from 'lucide-react';

const VERIFY_LINK_URL = 'https://arolinks.com/NdxId';

interface StudyKeyModalProps {
  isOpen: boolean;
  onClose: () => void;
  pendingLabel?: string;
  pendingKind?: 'video' | 'pdf';
  authToken?: string | null;
  userId?: string;
  deviceId: string;
  onVerified: (expiresAt: number, passToken?: string) => void;
}

export const StudyKeyModal: React.FC<StudyKeyModalProps> = ({
  isOpen,
  onClose,
  pendingLabel,
  pendingKind = 'video',
  authToken,
  userId,
  deviceId,
  onVerified
}) => {
  const [keyInput, setKeyInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [clipboardHint, setClipboardHint] = useState('');
  const [unlockedSuccess, setUnlockedSuccess] = useState(false);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (isOpen) {
      setKeyInput('');
      setError('');
      setClipboardHint('');
      setUnlockedSuccess(false);
      setLoading(false);
      const t = window.setTimeout(() => {
        inputRef.current?.focus();
      }, 80);
      return () => window.clearTimeout(t);
    }
  }, [isOpen]);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !loading) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, loading, onClose]);

  if (!isOpen) return null;

  const handlePasteFromClipboard = async () => {
    setClipboardHint('');
    setError('');
    try {
      if (navigator.clipboard && typeof navigator.clipboard.readText === 'function') {
        const text = await navigator.clipboard.readText();
        if (text && text.trim()) {
          setKeyInput(text.trim());
          return;
        }
      }
      setClipboardHint('Tap the box and long-press Paste if your browser blocks auto-paste.');
      inputRef.current?.focus();
    } catch {
      setClipboardHint('Tap the input field and paste your copied key.');
      inputRef.current?.focus();
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = keyInput.trim();
    if (!cleaned) {
      setError('Please enter your verification key first.');
      inputRef.current?.focus();
      return;
    }

    setLoading(true);
    setError('');
    setClipboardHint('');

    try {
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        'X-Device-ID': deviceId
      };
      if (typeof window !== 'undefined' && window.location?.host) {
        headers['X-Client-Host'] = window.location.host;
      }
      if (authToken) {
        headers.Authorization = `Bearer ${authToken}`;
      }
      if (userId) {
        headers['X-User-ID'] = userId;
      }

      const res = await fetch('/api/study-key/verify', {
        method: 'POST',
        credentials: 'include',
        headers,
        body: JSON.stringify({ key: cleaned, deviceId })
      });

      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data?.success || !data?.expiresAt) {
        setError(
          data?.error ||
            'Invalid key. Please get a fresh key from the verification link and try again.'
        );
        return;
      }

      setUnlockedSuccess(true);
      const expiresAt = Number(data.expiresAt);
      const passToken = typeof data.passToken === 'string' && data.passToken ? data.passToken : undefined;
      window.setTimeout(() => {
        setKeyInput('');
        onVerified(expiresAt, passToken);
      }, 320);
    } catch {
      setError('Network error while verifying your key. Please check your connection and try again.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-4 bg-black/90 backdrop-blur-md animate-in fade-in duration-200"
      onClick={() => {
        if (!loading) onClose();
      }}
    >
      <div
        className="relative w-full max-w-md bg-[#09090b] rounded-3xl border border-white/15 shadow-[0_24px_80px_rgba(0,0,0,0.85)] overflow-hidden flex flex-col"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
        aria-labelledby="study-key-modal-title"
      >
        {/* Header with subtle ambient gold sheen */}
        <div className="relative px-5 pt-5 pb-4 sm:px-6 sm:pt-6 bg-[#0d0d10] bg-[radial-gradient(ellipse_at_top,rgba(245,158,11,0.12),transparent_70%)] border-b border-white/10">
          <button
            type="button"
            onClick={onClose}
            disabled={loading}
            className="absolute top-4 right-4 sm:top-5 sm:right-5 min-w-[44px] min-h-[44px] flex items-center justify-center rounded-xl bg-zinc-900/90 hover:bg-zinc-800 text-zinc-400 hover:text-white border border-white/10 transition cursor-pointer disabled:opacity-50"
            aria-label="Close Verification Modal"
          >
            <X className="w-4 h-4" />
          </button>

          <div className="flex items-center gap-3.5 pr-12">
            <div className="w-11 h-11 rounded-xl bg-[#221a09] border border-[#4a3810] flex items-center justify-center text-amber-400 shrink-0">
              <KeyRound className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <span className="block text-[10px] sm:text-[11px] font-semibold uppercase tracking-[0.2em] text-[#e6d59f]">
                24-Hour Device Pass
              </span>
              <h3
                id="study-key-modal-title"
                className="text-lg font-bold text-white font-heading leading-tight mt-0.5"
              >
                Verify Key to Continue
              </h3>
            </div>
          </div>

          {pendingLabel && (
            <div className="mt-3.5 px-3 py-2 rounded-xl bg-black/70 border border-white/10 flex items-center gap-2.5 text-xs">
              {pendingKind === 'pdf' ? (
                <FileText className="w-4 h-4 text-emerald-400 shrink-0" />
              ) : (
                <Play className="w-4 h-4 text-amber-400 shrink-0" />
              )}
              <span className="text-zinc-400 shrink-0">
                {pendingKind === 'pdf' ? 'Opening PDF:' : 'Playing Lecture:'}
              </span>
              <span className="text-zinc-100 font-medium truncate">{pendingLabel}</span>
            </div>
          )}
        </div>

        {/* Body */}
        <div className="p-5 sm:p-6 space-y-4">
          {unlockedSuccess ? (
            <div className="py-6 text-center space-y-3 animate-in fade-in duration-150">
              <div className="w-14 h-14 mx-auto rounded-2xl bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center text-emerald-400">
                <CheckCircle2 className="w-7 h-7" />
              </div>
              <h4 className="text-base font-bold text-white font-heading">
                Key Verified Successfully
              </h4>
              <p className="text-xs text-zinc-400">
                All lectures and PDFs on this device are unlocked for 24 hours. Opening now...
              </p>
            </div>
          ) : (
            <>
              {/* Step 1: Get Verification Key */}
              <div className="p-4 rounded-2xl bg-[#0d0d10] border border-white/10 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-white font-heading">
                    Step 1 · Generate Key
                  </span>
                  <span className="text-[11px] text-amber-400 font-medium tabular-nums">
                    Valid for 24 hrs
                  </span>
                </div>

                <p className="text-xs text-zinc-400 leading-relaxed">
                  Complete the quick link verification to receive your access key, then paste it below.
                </p>

                <a
                  href={VERIFY_LINK_URL}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="w-full min-h-[46px] px-4 rounded-xl bg-gradient-to-r from-amber-400 to-yellow-300 hover:from-amber-300 hover:to-yellow-200 text-black font-semibold text-sm flex items-center justify-center gap-2 transition active:scale-[0.99] shadow-[0_8px_24px_rgba(245,158,11,0.2)]"
                >
                  <ShieldCheck className="w-4 h-4 shrink-0" />
                  <span>Get Verification Key</span>
                  <ExternalLink className="w-3.5 h-3.5 shrink-0" />
                </a>
              </div>

              {/* Step 2: Enter & Verify Key */}
              <form onSubmit={handleSubmit} className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <label
                    htmlFor="study-key-input"
                    className="text-xs font-semibold text-white font-heading"
                  >
                    Step 2 · Enter Key
                  </label>
                  <button
                    type="button"
                    onClick={handlePasteFromClipboard}
                    className="min-h-[32px] px-2.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-white/10 text-zinc-300 hover:text-white text-[11px] font-medium inline-flex items-center gap-1.5 transition cursor-pointer"
                  >
                    <ClipboardPaste className="w-3.5 h-3.5 text-amber-400" />
                    <span>Paste Key</span>
                  </button>
                </div>

                <div className="relative">
                  <KeyRound className="w-4 h-4 text-zinc-500 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    id="study-key-input"
                    ref={inputRef}
                    type="text"
                    value={keyInput}
                    onChange={(e) => {
                      setKeyInput(e.target.value);
                      if (error) setError('');
                      if (clipboardHint) setClipboardHint('');
                    }}
                    placeholder="L2R-STUDY-Testbook XXXX"
                    autoComplete="off"
                    spellCheck={false}
                    className="w-full min-h-[48px] pl-10 pr-10 py-3 rounded-xl bg-[#0d0d10] border border-white/15 text-white placeholder-zinc-500 text-sm font-mono tracking-wide focus:outline-none focus:border-amber-400/60 transition"
                  />
                  {keyInput && (
                    <button
                      type="button"
                      onClick={() => {
                        setKeyInput('');
                        setError('');
                        inputRef.current?.focus();
                      }}
                      className="absolute right-2 top-1/2 -translate-y-1/2 min-w-[32px] min-h-[32px] flex items-center justify-center rounded-lg text-zinc-400 hover:text-white cursor-pointer"
                      aria-label="Clear key"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>

                {clipboardHint && !error && (
                  <p className="text-[11px] text-amber-300/90 px-1">{clipboardHint}</p>
                )}

                {error && (
                  <div className="p-3 rounded-xl bg-rose-950/50 border border-rose-500/40 text-rose-300 text-xs flex items-start gap-2">
                    <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                    <span className="leading-relaxed">{error}</span>
                  </div>
                )}

                <button
                  type="submit"
                  disabled={loading || !keyInput.trim()}
                  className="w-full min-h-[48px] btn-white-primary py-3 px-5 rounded-xl font-semibold text-sm flex items-center justify-center gap-2 disabled:opacity-45 disabled:cursor-not-allowed cursor-pointer"
                >
                  {loading ? (
                    <div className="w-4 h-4 border-2 border-black/30 border-t-black rounded-full animate-spin" />
                  ) : (
                    <>
                      <span>Verify &amp; Unlock</span>
                      <ArrowRight className="w-4 h-4" />
                    </>
                  )}
                </button>
              </form>
            </>
          )}
        </div>

        {/* Footer */}
        <div className="px-5 py-3 bg-[#0d0d10] border-t border-white/10 flex items-center justify-between gap-2 text-[11px] text-zinc-400">
          <span className="inline-flex items-center gap-1.5">
            <Clock className="w-3.5 h-3.5 text-amber-400 shrink-0" />
            <span className="tabular-nums">
              1 key unlocks all videos &amp; PDFs on this device for 24h
            </span>
          </span>
          <span className="text-zinc-500 font-medium shrink-0">L2R STUDY</span>
        </div>
      </div>
    </div>
  );
};
