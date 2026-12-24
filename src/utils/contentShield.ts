// Standalone screen text-selection & copy shield.
// Keeps login/search/study-key inputs usable while preventing screen text selection, copy, cut, drag, print, and DevTools source extraction.

let shieldInstalled = false;

function isEditableInput(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName.toLowerCase();
  return tag === 'input' || tag === 'textarea' || tag === 'select' || target.isContentEditable;
}

function clearSelectionSafely(): void {
  try {
    const sel = window.getSelection();
    if (sel && sel.rangeCount > 0 && !sel.isCollapsed) {
      sel.removeAllRanges();
    }
  } catch {
    // ignore selection errors
  }
}

export function installContentCopyShield(): void {
  if (typeof window === 'undefined' || typeof document === 'undefined' || shieldInstalled) return;
  shieldInstalled = true;

  // Block text selection start outside editable inputs
  document.addEventListener(
    'selectstart',
    (e) => {
      if (!isEditableInput(e.target)) {
        e.preventDefault();
        clearSelectionSafely();
      }
    },
    { capture: true }
  );

  // Block copy & cut everywhere (even if triggered programmatically or from browser menu)
  const blockCopyCut = (e: ClipboardEvent) => {
    e.preventDefault();
    e.stopPropagation();
    try {
      e.clipboardData?.clearData?.();
      e.clipboardData?.setData('text/plain', '');
    } catch {
      // ignore read-only clipboardData
    }
    clearSelectionSafely();
  };
  document.addEventListener('copy', blockCopyCut, { capture: true });
  document.addEventListener('cut', blockCopyCut, { capture: true });

  // Block drag-out and context menu outside inputs
  document.addEventListener(
    'dragstart',
    (e) => {
      if (!isEditableInput(e.target)) {
        e.preventDefault();
      }
    },
    { capture: true }
  );

  document.addEventListener(
    'contextmenu',
    (e) => {
      if (!isEditableInput(e.target)) {
        e.preventDefault();
      }
    },
    { capture: true }
  );

  // Block copy / cut / select-all / print / view-source / save shortcuts cleanly
  window.addEventListener(
    'keydown',
    (e) => {
      const key = (e.key || '').toLowerCase();
      const ctrlOrMeta = e.ctrlKey || e.metaKey;
      const inInput = isEditableInput(e.target);

      // Block Ctrl/Cmd+C and Ctrl/Cmd+X everywhere so nothing can be copied off the screen
      if (ctrlOrMeta && (key === 'c' || key === 'x') && !e.shiftKey) {
        e.preventDefault();
        e.stopPropagation();
        clearSelectionSafely();
        return;
      }

      // Block Ctrl/Cmd+A (Select All) outside form inputs
      if (ctrlOrMeta && key === 'a' && !inInput) {
        e.preventDefault();
        e.stopPropagation();
        clearSelectionSafely();
        return;
      }

      // Block Save Page, View Source, Print
      if (ctrlOrMeta && !e.shiftKey && (key === 's' || key === 'u' || key === 'p')) {
        e.preventDefault();
        e.stopPropagation();
        return;
      }

      // Block PrintScreen key
      if (key === 'printscreen') {
        e.preventDefault();
        clearSelectionSafely();
      }
    },
    { capture: true }
  );

  // Clear selection immediately if user attempts to print or loses focus
  window.addEventListener('beforeprint', clearSelectionSafely, { capture: true });
}
