/**
 * HR-OS Unified Mouse & Single-Finger Touch Pointer Drag Helpers
 * ==============================================================
 * Bridges `mousedown`/`mousemove`/`mouseup` and `touchstart`/`touchmove`/
 * `touchend`/`touchcancel` behind strongly-typed helpers while leaving
 * multi-touch (`touches.length > 1`) completely untouched for pinch/scroll.
 */

export type DragInputKind = 'mouse' | 'touch';

export interface DragPoint {
  readonly clientX: number;
  readonly clientY: number;
  readonly kind: DragInputKind;
  readonly target: EventTarget | null;
  readonly buttons?: number;
  readonly touchIdentifier?: number;
  readonly preventDefault: () => void;
  readonly stopPropagation: () => void;
}

export interface DragSessionOptions {
  readonly kind?: DragInputKind;
  readonly touchIdentifier?: number;
}

export interface DragSessionHandle {
  readonly stop: () => void;
}

const PRIMARY_MOUSE_BUTTON = 0;
const SINGLE_TOUCH_COUNT = 1;
const GHOST_MOUSE_SUPPRESS_MS = 500;
const NON_PASSIVE_LISTENER_OPTS: AddEventListenerOptions = { passive: false };

function buildMouseDragPoint(e: MouseEvent): DragPoint {
  return {
    clientX: e.clientX,
    clientY: e.clientY,
    kind: 'mouse',
    target: e.target,
    buttons: typeof e.buttons === 'number' ? e.buttons : undefined,
    preventDefault: () => {
      if (typeof e.preventDefault === 'function') e.preventDefault();
    },
    stopPropagation: () => {
      if (typeof e.stopPropagation === 'function') e.stopPropagation();
    },
  };
}

function buildTouchDragPoint(e: TouchEvent, touch: Touch): DragPoint {
  return {
    clientX: touch.clientX,
    clientY: touch.clientY,
    kind: 'touch',
    target: e.target,
    touchIdentifier: typeof touch.identifier === 'number' ? touch.identifier : undefined,
    preventDefault: () => {
      if (typeof e.preventDefault === 'function') e.preventDefault();
    },
    stopPropagation: () => {
      if (typeof e.stopPropagation === 'function') e.stopPropagation();
    },
  };
}

function findTrackedTouch(touches: TouchList, touchId?: number): Touch | null {
  if (!touches || touches.length !== SINGLE_TOUCH_COUNT) return null;
  const primary = touches[0];
  if (!primary) return null;
  if (touchId !== undefined && typeof primary.identifier === 'number' && primary.identifier !== touchId) {
    return null;
  }
  return primary;
}

function hasTrackedTouchRemaining(touches: TouchList | undefined, touchId?: number): boolean {
  if (!touches || touches.length === 0) return false;
  if (touchId === undefined) return true;
  for (let i = 0; i < touches.length; i++) {
    if (touches[i] && touches[i].identifier === touchId) return true;
  }
  return false;
}

/**
 * Binds primary mouse (`button === 0`) and primary single-finger touch (`touches.length === 1`)
 * drag start handlers on `el`. Multi-touch gestures (`touches.length > 1`) are ignored so pinch
 * zoom and two-finger scroll remain unobstructed.
 */
export function bindDragStart(
  el: HTMLElement,
  onStart: (point: DragPoint) => void
): () => void {
  if (typeof el.addEventListener !== 'function') {
    return () => {};
  }
  let lastTouchStartMs = 0;

  const onMouseDown = (e: MouseEvent): void => {
    if (typeof e.button === 'number' && e.button !== PRIMARY_MOUSE_BUTTON) return;
    if (lastTouchStartMs > 0 && Date.now() - lastTouchStartMs < GHOST_MOUSE_SUPPRESS_MS) return;
    onStart(buildMouseDragPoint(e));
  };

  const onTouchStart = (e: TouchEvent): void => {
    if (!e.touches || e.touches.length !== SINGLE_TOUCH_COUNT) return;
    const primary = e.touches[0];
    if (!primary) return;
    const point = buildTouchDragPoint(e, primary);
    let prevented = false;
    const wrappedPoint: DragPoint = {
      ...point,
      preventDefault: () => {
        prevented = true;
        point.preventDefault();
      },
    };
    onStart(wrappedPoint);
    if (prevented) {
      lastTouchStartMs = Date.now();
    }
  };

  el.addEventListener('mousedown', onMouseDown as EventListener);
  el.addEventListener('touchstart', onTouchStart as EventListener, NON_PASSIVE_LISTENER_OPTS);

  return () => {
    if (typeof el.removeEventListener === 'function') {
      el.removeEventListener('mousedown', onMouseDown as EventListener);
      el.removeEventListener('touchstart', onTouchStart as EventListener);
    }
  };
}

/**
 * Tracks an active drag or resize session across both mouse (`mousemove`/`mouseup`) and
 * single-finger touch (`touchmove`/`touchend`/`touchcancel`), calling `preventDefault()` on
 * active single-finger `touchmove` (`{ passive: false }`) and ignoring multi-touch moves.
 */
export function trackDragSession(
  onMove: (point: DragPoint) => void,
  onEnd: () => void,
  options?: DragSessionOptions
): DragSessionHandle {
  const target: EventTarget =
    typeof window !== 'undefined' && typeof window.addEventListener === 'function'
      ? window
      : document;
  const allowedKind = options?.kind;
  const trackedTouchId = options?.touchIdentifier;
  let active = true;

  const finish = (): void => {
    if (!active) return;
    active = false;
    if (typeof target.removeEventListener === 'function') {
      target.removeEventListener('mousemove', onMouseMove as EventListener);
      target.removeEventListener('mouseup', onMouseUp as EventListener);
      target.removeEventListener('touchmove', onTouchMove as EventListener);
      target.removeEventListener('touchend', onTouchEnd as EventListener);
      target.removeEventListener('touchcancel', onTouchCancel as EventListener);
      target.removeEventListener('blur', onWindowBlur as EventListener);
    }
    onEnd();
  };

  const onMouseMove = (e: MouseEvent): void => {
    if (!active || allowedKind === 'touch') return;
    onMove(buildMouseDragPoint(e));
  };

  const onMouseUp = (): void => {
    if (!active || allowedKind === 'touch') return;
    finish();
  };

  const onTouchMove = (e: TouchEvent): void => {
    if (!active || allowedKind === 'mouse') return;
    const primary = findTrackedTouch(e.touches, trackedTouchId);
    if (!primary) return;
    if (typeof e.preventDefault === 'function') e.preventDefault();
    onMove(buildTouchDragPoint(e, primary));
  };

  const onTouchEnd = (e: TouchEvent): void => {
    if (!active || allowedKind === 'mouse') return;
    if (hasTrackedTouchRemaining(e.touches, trackedTouchId)) return;
    finish();
  };

  const onTouchCancel = (): void => {
    if (!active || allowedKind === 'mouse') return;
    finish();
  };

  const onWindowBlur = (): void => {
    finish();
  };

  if (typeof target.addEventListener === 'function') {
    if (allowedKind !== 'touch') {
      target.addEventListener('mousemove', onMouseMove as EventListener);
      target.addEventListener('mouseup', onMouseUp as EventListener);
    }
    if (allowedKind !== 'mouse') {
      target.addEventListener('touchmove', onTouchMove as EventListener, NON_PASSIVE_LISTENER_OPTS);
      target.addEventListener('touchend', onTouchEnd as EventListener);
      target.addEventListener('touchcancel', onTouchCancel as EventListener);
    }
    target.addEventListener('blur', onWindowBlur as EventListener);
  }

  return { stop: finish };
}
