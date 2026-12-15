import React, { useCallback, useEffect, useRef, useState } from 'react';
import * as pdfjsLib from 'pdfjs-dist';
import pdfWorkerUrl from 'pdfjs-dist/build/pdf.worker.min.mjs?url';
import {
  X,
  Printer,
  Download,
  FileText,
  CheckCircle2,
  ZoomIn,
  ZoomOut,
  ChevronLeft,
  ChevronRight,
  RefreshCw,
  AlertCircle,
  RotateCcw
} from 'lucide-react';

pdfjsLib.GlobalWorkerOptions.workerSrc = pdfWorkerUrl;

interface PdfModalProps {
  isOpen: boolean;
  onClose: () => void;
  title: string;
  link?: string;
  loading?: boolean;
  courseTitle?: string;
  chapterTitle?: string;
  pdfIndex?: number;
  deviceId?: string;
  studyKeyPass?: string | null;
  onRequiresKeyVerification?: () => void;
}

function getGoogleDrivePreviewUrl(url: string): string | null {
  try {
    const parsed = new URL(url);
    if (!parsed.hostname.includes('drive.google.com')) return null;
    const match = parsed.pathname.match(/\/file\/d\/([^/]+)/);
    const fileId = match?.[1] || parsed.searchParams.get('id');
    if (fileId) {
      return `https://drive.google.com/file/d/${fileId}/preview`;
    }
  } catch {
    // ignore
  }
  return null;
}

interface PdfPageCanvasProps {
  pdfDoc: pdfjsLib.PDFDocumentProxy;
  pageNumber: number;
  targetWidth: number;
  defaultAspectRatio: number;
  totalPages: number;
  scrollRoot: HTMLDivElement | null;
  onPageBecomeVisible: (pageNumber: number, ratio: number) => void;
  registerPageRef: (pageNumber: number, el: HTMLDivElement | null) => void;
}

const PdfPageCanvas: React.FC<PdfPageCanvasProps> = ({
  pdfDoc,
  pageNumber,
  targetWidth,
  defaultAspectRatio,
  totalPages,
  scrollRoot,
  onPageBecomeVisible,
  registerPageRef
}) => {
  const wrapperRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [shouldRender, setShouldRender] = useState(pageNumber <= 2);
  const [renderedKey, setRenderedKey] = useState<string>('');
  const [pageSize, setPageSize] = useState<{ width: number; height: number }>(() => ({
    width: targetWidth,
    height: Math.round(targetWidth * defaultAspectRatio)
  }));

  useEffect(() => {
    setPageSize((prev) => {
      const ratio = prev.width > 0 ? prev.height / prev.width : defaultAspectRatio;
      return {
        width: targetWidth,
        height: Math.round(targetWidth * ratio)
      };
    });
  }, [targetWidth, defaultAspectRatio]);

  // Lazy-render pages near the viewport & free distant canvases on huge PDFs
  useEffect(() => {
    const el = wrapperRef.current;
    if (!el || !scrollRoot) return;

    const renderObserver = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            setShouldRender(true);
          } else if (totalPages > 35 && pageNumber > 2) {
            setShouldRender(false);
            setRenderedKey('');
          }
        }
      },
      {
        root: scrollRoot,
        rootMargin: '900px 0px'
      }
    );

    const visibilityObserver = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          onPageBecomeVisible(pageNumber, entry.isIntersecting ? entry.intersectionRatio : 0);
        }
      },
      {
        root: scrollRoot,
        threshold: [0.1, 0.35, 0.65]
      }
    );

    renderObserver.observe(el);
    visibilityObserver.observe(el);

    return () => {
      renderObserver.disconnect();
      visibilityObserver.disconnect();
    };
  }, [scrollRoot, pageNumber, totalPages, onPageBecomeVisible]);

  useEffect(() => {
    if (!shouldRender) return;
    const canvas = canvasRef.current;
    if (!canvas) return;

    let cancelled = false;
    let renderTask: pdfjsLib.RenderTask | null = null;
    const renderKey = `${pageNumber}:${targetWidth}`;

    (async () => {
      try {
        const page = await pdfDoc.getPage(pageNumber);
        if (cancelled) return;

        const baseViewport = page.getViewport({ scale: 1 });
        const scale = Math.max(0.25, targetWidth / Math.max(1, baseViewport.width));
        const viewport = page.getViewport({ scale });
        const cssWidth = Math.round(viewport.width);
        const cssHeight = Math.round(viewport.height);

        setPageSize({ width: cssWidth, height: cssHeight });

        const dpr = Math.min(window.devicePixelRatio || 1, 2.2);
        canvas.width = Math.max(1, Math.floor(cssWidth * dpr));
        canvas.height = Math.max(1, Math.floor(cssHeight * dpr));
        canvas.style.width = `${cssWidth}px`;
        canvas.style.height = `${cssHeight}px`;

        const ctx = canvas.getContext('2d', { alpha: false });
        if (!ctx || cancelled) return;

        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, cssWidth, cssHeight);

        renderTask = page.render({
          canvasContext: ctx,
          canvas,
          viewport
        });
        await renderTask.promise;

        if (!cancelled) {
          setRenderedKey(renderKey);
        }
      } catch (err: any) {
        if (err?.name !== 'RenderingCancelledException' && !cancelled) {
          // keep clean placeholder if a page render was interrupted
        }
      }
    })();

    return () => {
      cancelled = true;
      if (renderTask) {
        try {
          renderTask.cancel();
        } catch {
          // ignore
        }
      }
    };
  }, [pdfDoc, pageNumber, targetWidth, shouldRender]);

  const isReady = renderedKey === `${pageNumber}:${targetWidth}`;

  return (
    <div
      ref={(el) => {
        wrapperRef.current = el;
        registerPageRef(pageNumber, el);
      }}
      style={{ width: pageSize.width, minHeight: pageSize.height }}
      className="relative mx-auto rounded-lg overflow-hidden bg-white shadow-[0_12px_36px_rgba(0,0,0,0.65)] border border-white/10 shrink-0"
    >
      <canvas
        ref={canvasRef}
        className={`block transition-opacity duration-150 ${isReady ? 'opacity-100' : 'opacity-0'}`}
      />
      {!isReady && (
        <div className="absolute inset-0 flex flex-col items-center justify-center gap-2 bg-zinc-900/95 text-zinc-400">
          <div className="w-5 h-5 border-2 border-white/20 border-t-emerald-400 rounded-full animate-spin" />
          <span className="text-[11px] font-medium">Page {pageNumber}</span>
        </div>
      )}
      <div className="pointer-events-none absolute bottom-2 right-2 px-2 py-0.5 rounded-md bg-black/70 text-[10px] font-semibold text-zinc-200 border border-white/10 tabular-nums">
        {pageNumber} / {totalPages}
      </div>
    </div>
  );
};

export const PdfModal: React.FC<PdfModalProps> = ({
  isOpen,
  onClose,
  title,
  link,
  loading = false,
  courseTitle,
  chapterTitle,
  pdfIndex,
  deviceId,
  studyKeyPass,
  onRequiresKeyVerification
}) => {
  const trimmedLink = String(link || '').trim();
  const isRelativeProxy = trimmedLink.startsWith('/api/stream-proxy');
  const safeLink = isRelativeProxy || /^https?:\/\//i.test(trimmedLink) ? trimmedLink : '';
  const drivePreviewUrl = safeLink && !isRelativeProxy ? getGoogleDrivePreviewUrl(safeLink) : null;
  const proxiedPdfUrl = isRelativeProxy
    ? safeLink
    : safeLink && !drivePreviewUrl
      ? `/api/stream-proxy?url=${encodeURIComponent(safeLink)}`
      : '';

  const scrollContainerRef = useRef<HTMLDivElement | null>(null);
  const pageRefs = useRef<Map<number, HTMLDivElement>>(new Map());
  const visibilityRatiosRef = useRef<Map<number, number>>(new Map());

  const [scrollRootEl, setScrollRootEl] = useState<HTMLDivElement | null>(null);
  const [containerWidth, setContainerWidth] = useState<number>(360);
  const [zoom, setZoom] = useState<number>(1);
  const [pdfDoc, setPdfDoc] = useState<pdfjsLib.PDFDocumentProxy | null>(null);
  const [numPages, setNumPages] = useState<number>(0);
  const [currentPage, setCurrentPage] = useState<number>(1);
  const [defaultAspectRatio, setDefaultAspectRatio] = useState<number>(1.414);
  const [loadingPdf, setLoadingPdf] = useState<boolean>(false);
  const [loadingProgressText, setLoadingProgressText] = useState<string>('Opening PDF...');
  const [pdfError, setPdfError] = useState<string>('');
  const [imageFallbackUrl, setImageFallbackUrl] = useState<string>('');
  const [downloading, setDownloading] = useState<boolean>(false);
  const [reloadNonce, setReloadNonce] = useState<number>(0);

  const attachScrollRef = useCallback((el: HTMLDivElement | null) => {
    scrollContainerRef.current = el;
    setScrollRootEl(el);
  }, []);

  // Measure viewport width so PDF pages fit cleanly on any screen size
  useEffect(() => {
    if (!isOpen || !scrollRootEl) return;

    const updateWidth = () => {
      const w = scrollRootEl.clientWidth;
      if (w > 0) setContainerWidth(w);
    };
    updateWidth();

    const ro = new ResizeObserver(() => updateWidth());
    ro.observe(scrollRootEl);
    return () => ro.disconnect();
  }, [isOpen, scrollRootEl]);

  // Load PDF document in-app using PDF.js
  useEffect(() => {
    if (!isOpen || !proxiedPdfUrl || drivePreviewUrl) {
      setPdfDoc(null);
      setNumPages(0);
      setCurrentPage(1);
      setPdfError('');
      setImageFallbackUrl('');
      setLoadingPdf(false);
      return;
    }

    let cancelled = false;
    let activeTask: pdfjsLib.PDFDocumentLoadingTask | null = null;
    let activeDoc: pdfjsLib.PDFDocumentProxy | null = null;

    setPdfDoc(null);
    setNumPages(0);
    setCurrentPage(1);
    setZoom(1);
    setPdfError('');
    setImageFallbackUrl('');
    setLoadingPdf(true);
    setLoadingProgressText('Loading PDF notes...');
    visibilityRatiosRef.current.clear();

    const initPdf = async () => {
      const docHeaders: Record<string, string> = {
        'X-Requested-With': 'XMLHttpRequest',
        ...(typeof window !== 'undefined' && window.location?.host
          ? { 'X-Client-Host': window.location.host }
          : {}),
        ...(deviceId ? { 'X-Device-ID': deviceId } : {}),
        ...(studyKeyPass ? { 'X-Study-Pass': studyKeyPass } : {})
      };

      try {
        activeTask = pdfjsLib.getDocument({
          url: proxiedPdfUrl,
          rangeChunkSize: 262144,
          httpHeaders: docHeaders,
          withCredentials: true
        });

        activeTask.onProgress = ({ loaded, total }: { loaded: number; total: number }) => {
          if (cancelled) return;
          if (total > 0) {
            const pct = Math.min(99, Math.round((loaded / total) * 100));
            setLoadingProgressText(`Loading PDF... ${pct}%`);
          } else if (loaded > 0) {
            const mb = (loaded / (1024 * 1024)).toFixed(1);
            setLoadingProgressText(`Loading PDF... ${mb} MB`);
          }
        };

        const doc = await activeTask.promise;
        if (cancelled) {
          doc.cleanup().catch(() => {});
          return;
        }
        activeDoc = doc;

        try {
          const firstPage = await doc.getPage(1);
          if (!cancelled) {
            const vp = firstPage.getViewport({ scale: 1 });
            if (vp.width > 0 && vp.height > 0) {
              setDefaultAspectRatio(vp.height / vp.width);
            }
          }
        } catch {
          // keep A4 fallback ratio
        }

        if (!cancelled) {
          setPdfDoc(doc);
          setNumPages(doc.numPages);
          setCurrentPage(1);
          setLoadingPdf(false);
        }
      } catch (primaryErr: any) {
        if (cancelled) return;

        // Fallback: direct full fetch into ArrayBuffer (handles servers with tricky range responses or images)
        try {
          setLoadingProgressText('Loading document...');
          const resp = await fetch(proxiedPdfUrl, {
            credentials: 'include',
            headers: docHeaders
          });
          if (resp.status === 403) {
            const errJson = await resp.json().catch(() => null);
            if (!cancelled && (errJson?.requiresKeyVerification || resp.status === 403)) {
              onRequiresKeyVerification?.();
              return;
            }
          }
          if (!resp.ok) {
            throw new Error(`Document returned HTTP ${resp.status}`);
          }
          const ct = (resp.headers.get('content-type') || '').toLowerCase();
          if (ct.startsWith('image/')) {
            if (!cancelled) {
              setImageFallbackUrl(proxiedPdfUrl);
              setLoadingPdf(false);
            }
            return;
          }

          const bytes = new Uint8Array(await resp.arrayBuffer());
          if (cancelled) return;

          const fallbackTask = pdfjsLib.getDocument({
            data: bytes
          });
          activeTask = fallbackTask;
          const doc = await fallbackTask.promise;
          if (cancelled) {
            doc.cleanup().catch(() => {});
            return;
          }
          activeDoc = doc;
          setPdfDoc(doc);
          setNumPages(doc.numPages);
          setCurrentPage(1);
          setLoadingPdf(false);
        } catch (fallbackErr: any) {
          if (!cancelled) {
            if (primaryErr?.status === 403 || fallbackErr?.status === 403) {
              onRequiresKeyVerification?.();
              return;
            }
            setPdfError(
              fallbackErr?.message ||
                primaryErr?.message ||
                'Unable to display this PDF inside the viewer.'
            );
            setLoadingPdf(false);
          }
        }
      }
    };

    void initPdf();

    return () => {
      cancelled = true;
      if (activeTask) {
        activeTask.destroy().catch(() => {});
      }
      if (activeDoc) {
        activeDoc.cleanup().catch(() => {});
      }
    };
  }, [isOpen, proxiedPdfUrl, drivePreviewUrl, reloadNonce, deviceId, studyKeyPass, onRequiresKeyVerification]);

  const registerPageRef = useCallback((pageNumber: number, el: HTMLDivElement | null) => {
    if (el) {
      pageRefs.current.set(pageNumber, el);
    } else {
      pageRefs.current.delete(pageNumber);
    }
  }, []);

  const onPageBecomeVisible = useCallback((pageNumber: number, ratio: number) => {
    visibilityRatiosRef.current.set(pageNumber, ratio);
    let bestPage = 1;
    let bestRatio = -1;
    for (const [p, r] of visibilityRatiosRef.current.entries()) {
      if (r > bestRatio) {
        bestRatio = r;
        bestPage = p;
      }
    }
    if (bestRatio > 0) {
      setCurrentPage(bestPage);
    }
  }, []);

  const scrollToPage = (targetPage: number) => {
    const clamped = Math.max(1, Math.min(numPages || 1, targetPage));
    const el = pageRefs.current.get(clamped);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
      setCurrentPage(clamped);
    }
  };

  const handleDownloadPdf = async () => {
    if (!proxiedPdfUrl || downloading) return;
    const filename = `${(title || 'notes').replace(/[^a-zA-Z0-9_-]+/g, '_')}.pdf`;
    setDownloading(true);
    try {
      const resp = await fetch(proxiedPdfUrl, {
        credentials: 'include',
        headers: {
          'X-Requested-With': 'XMLHttpRequest',
          ...(typeof window !== 'undefined' && window.location?.host
            ? { 'X-Client-Host': window.location.host }
            : {}),
          ...(deviceId ? { 'X-Device-ID': deviceId } : {}),
          ...(studyKeyPass ? { 'X-Study-Pass': studyKeyPass } : {})
        }
      });
      if (resp.status === 403) {
        onRequiresKeyVerification?.();
        return;
      }
      if (!resp.ok) throw new Error('Download failed');
      const blob = await resp.blob();
      const blobUrl = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = blobUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(blobUrl), 10000);
    } catch {
      const a = document.createElement('a');
      a.href = proxiedPdfUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
    } finally {
      setDownloading(false);
    }
  };

  if (!isOpen) return null;

  const baseFitWidth = Math.max(260, Math.min(containerWidth - 24, 860));
  const targetPageWidth = Math.round(baseFitWidth * zoom);

  const handlePrint = () => {
    window.print();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-1.5 sm:p-4 bg-black/85 backdrop-blur-md animate-in fade-in duration-200"
      onClick={onClose}
    >
      <div
        className="relative w-full max-w-4xl bg-[#09090b] rounded-2xl sm:rounded-3xl border border-white/15 shadow-2xl overflow-hidden flex flex-col h-[92vh] sm:h-[90vh]"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="px-3.5 py-2.5 sm:px-6 sm:py-3.5 bg-[#0d0d10] border-b border-white/10 flex items-center justify-between gap-2.5 shrink-0">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 text-[11px] sm:text-xs text-zinc-400">
              <span className="font-semibold text-emerald-400">
                {pdfIndex ? `PDF #${pdfIndex}` : 'Study PDF'}
              </span>
              <span className="truncate">L2R STUDY · Parmar Academy Notes</span>
            </div>
            <h3 className="text-sm sm:text-base font-semibold text-white font-heading truncate mt-0.5">
              {title || 'Lecture Notes'}
            </h3>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {safeLink ? (
              <button
                type="button"
                onClick={handleDownloadPdf}
                disabled={downloading}
                className="btn-white-primary px-3 py-1.5 rounded-xl font-semibold text-xs flex items-center gap-1.5 cursor-pointer disabled:opacity-60"
                title="Save PDF to device"
              >
                <Download className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">{downloading ? 'Saving...' : 'Download PDF'}</span>
              </button>
            ) : (
              <button
                type="button"
                onClick={handlePrint}
                className="btn-white-primary px-3 py-1.5 rounded-xl font-semibold text-xs flex items-center gap-1.5 cursor-pointer"
                title="Print or Save as PDF"
              >
                <Printer className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Print / Save PDF</span>
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              className="min-w-[36px] min-h-[36px] flex items-center justify-center rounded-xl bg-zinc-900 hover:bg-zinc-800 text-zinc-300 hover:text-white border border-white/10 transition cursor-pointer"
              aria-label="Close"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* In-App PDF Controls Toolbar (Page Nav + Zoom) */}
        {safeLink && !drivePreviewUrl && !imageFallbackUrl && numPages > 0 && (
          <div className="px-3 py-2 bg-[#0b0b0e] border-b border-white/10 flex items-center justify-between gap-2 text-xs shrink-0">
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => scrollToPage(currentPage - 1)}
                disabled={currentPage <= 1}
                className="p-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-white/10 disabled:opacity-40 cursor-pointer transition"
                title="Previous Page"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
              </button>
              <span className="px-2 py-1 rounded-lg bg-zinc-900/90 border border-white/10 text-zinc-200 font-semibold tabular-nums text-[11px]">
                Page {currentPage} / {numPages}
              </span>
              <button
                type="button"
                onClick={() => scrollToPage(currentPage + 1)}
                disabled={currentPage >= numPages}
                className="p-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-white/10 disabled:opacity-40 cursor-pointer transition"
                title="Next Page"
              >
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => setZoom((z) => Math.max(0.75, Number((z - 0.25).toFixed(2))))}
                disabled={zoom <= 0.75}
                className="p-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-white/10 disabled:opacity-40 cursor-pointer transition"
                title="Zoom Out"
              >
                <ZoomOut className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => setZoom(1)}
                className="px-2 py-1 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-white/10 text-zinc-200 font-semibold tabular-nums text-[11px] cursor-pointer transition flex items-center gap-1"
                title="Reset Zoom to Fit Screen"
              >
                {zoom !== 1 && <RotateCcw className="w-3 h-3 text-amber-400" />}
                <span>{Math.round(zoom * 100)}%</span>
              </button>
              <button
                type="button"
                onClick={() => setZoom((z) => Math.min(2.25, Number((z + 0.25).toFixed(2))))}
                disabled={zoom >= 2.25}
                className="p-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-white/10 disabled:opacity-40 cursor-pointer transition"
                title="Zoom In"
              >
                <ZoomIn className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        )}

        {/* Body: In-App PDF.js Canvas Reader (no external Chrome PDF redirect) */}
        {loading ? (
          <div className="flex-1 min-h-[260px] bg-[#070709] flex flex-col items-center justify-center gap-3 text-center p-6">
            <div className="w-9 h-9 border-2 border-white/20 border-t-emerald-400 rounded-full animate-spin" />
            <p className="text-sm font-medium text-zinc-200 font-heading">
              Preparing PDF notes...
            </p>
            <p className="text-xs text-zinc-500">
              Verifying 24-hour device access pass
            </p>
          </div>
        ) : safeLink ? (
          drivePreviewUrl ? (
            <div className="flex-1 bg-black flex flex-col min-h-0">
              <iframe
                src={drivePreviewUrl}
                title={title}
                className="w-full flex-1 border-0 bg-zinc-950"
                allow="autoplay; fullscreen"
              />
            </div>
          ) : (
            <div
              ref={attachScrollRef}
              className="flex-1 min-h-0 overflow-auto bg-[#070709] p-3 sm:p-5"
            >
              {loadingPdf ? (
                <div className="h-full min-h-[260px] flex flex-col items-center justify-center gap-3 text-center">
                  <div className="w-9 h-9 border-2 border-white/20 border-t-emerald-400 rounded-full animate-spin" />
                  <p className="text-sm font-medium text-zinc-200 font-heading">
                    {loadingProgressText}
                  </p>
                  <p className="text-xs text-zinc-500">
                    Rendering notes directly inside L2R STUDY
                  </p>
                </div>
              ) : pdfError ? (
                <div className="h-full min-h-[260px] flex flex-col items-center justify-center gap-4 p-6 text-center max-w-md mx-auto">
                  <div className="w-11 h-11 rounded-xl bg-zinc-900 border border-white/10 flex items-center justify-center text-rose-400">
                    <AlertCircle className="w-5 h-5" />
                  </div>
                  <div>
                    <h4 className="text-base font-semibold text-white font-heading">
                      Unable to Load PDF
                    </h4>
                    <p className="text-xs text-zinc-400 mt-1.5 leading-relaxed">{pdfError}</p>
                  </div>
                  <div className="flex items-center gap-2.5">
                    <button
                      type="button"
                      onClick={() => setReloadNonce((n) => n + 1)}
                      className="btn-white-primary py-2 px-4 rounded-xl text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      <span>Retry</span>
                    </button>
                    <button
                      type="button"
                      onClick={handleDownloadPdf}
                      className="py-2 px-4 rounded-xl bg-zinc-900 hover:bg-zinc-800 text-zinc-200 border border-white/10 text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>Save File</span>
                    </button>
                  </div>
                </div>
              ) : imageFallbackUrl ? (
                <div className="flex justify-center">
                  <img
                    src={imageFallbackUrl}
                    alt={title}
                    className="max-w-full rounded-lg border border-white/10 shadow-xl"
                  />
                </div>
              ) : pdfDoc && numPages > 0 ? (
                <div className="flex flex-col items-center gap-3 sm:gap-4 pb-4">
                  {Array.from({ length: numPages }, (_, i) => i + 1).map((pageNo) => (
                    <PdfPageCanvas
                      key={pageNo}
                      pdfDoc={pdfDoc}
                      pageNumber={pageNo}
                      targetWidth={targetPageWidth}
                      defaultAspectRatio={defaultAspectRatio}
                      totalPages={numPages}
                      scrollRoot={scrollRootEl}
                      onPageBecomeVisible={onPageBecomeVisible}
                      registerPageRef={registerPageRef}
                    />
                  ))}
                </div>
              ) : null}
            </div>
          )
        ) : (
          <div className="p-4 sm:p-8 overflow-y-auto bg-black text-zinc-200 flex-1 space-y-6">
            <div className="max-w-2xl mx-auto bg-[#09090b] border border-white/10 rounded-2xl p-5 sm:p-7">
              <div className="border-b border-white/10 pb-4 mb-5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <h4 className="font-bold text-lg sm:text-xl text-white font-heading">
                    {title}
                  </h4>
                  {chapterTitle && (
                    <p className="text-xs text-zinc-400 mt-1">
                      {chapterTitle}
                    </p>
                  )}
                  {courseTitle && (
                    <p className="text-xs text-amber-400 mt-0.5">
                      {courseTitle}
                    </p>
                  )}
                </div>
                <div className="shrink-0 flex items-center gap-1.5 text-xs font-medium text-emerald-400">
                  <CheckCircle2 className="w-4 h-4" />
                  <span>Parmar Academy Notes</span>
                </div>
              </div>

              <div className="space-y-4 text-sm text-zinc-300 leading-relaxed">
                <div className="p-3.5 rounded-xl bg-[#0d0d10] border border-white/10">
                  <p className="font-semibold text-white text-xs sm:text-sm mb-1 flex items-center gap-1.5">
                    <FileText className="w-4 h-4 text-amber-400" />
                    SSC, Railway &amp; Competitive Exam Study Material
                  </p>
                  <p className="text-xs text-zinc-400">
                    Sign in with your Parmar Academy account to unlock direct encrypted PDF downloads for enrolled batches.
                  </p>
                </div>

                <div className="pt-2 flex justify-center">
                  <button
                    type="button"
                    onClick={handlePrint}
                    className="w-full sm:w-auto btn-white-primary py-2.5 px-6 rounded-xl font-semibold text-xs sm:text-sm flex items-center justify-center gap-2 cursor-pointer"
                  >
                    <Download className="w-4 h-4" />
                    <span>Save PDF / Print Notes</span>
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Footer */}
        <div className="px-4 py-2.5 bg-[#0d0d10] border-t border-white/10 flex items-center justify-between gap-2 text-xs text-zinc-400 shrink-0">
          <span className="truncate">
            {courseTitle ? `${courseTitle} · ` : ''}
            {chapterTitle || 'Parmar Academy Material'}
          </span>
          <span className="text-emerald-400 font-medium shrink-0">
            {numPages > 0 ? `${numPages} Pages · In-App Viewer` : 'L2R STUDY Reader'}
          </span>
        </div>
      </div>
    </div>
  );
};
