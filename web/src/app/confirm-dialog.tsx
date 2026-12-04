import * as React from "react";

import { Button, type ButtonVariant } from "../components/ui/primitives";

const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/**
 * Own a modal's whole focus lifecycle: remember what opened it, move focus
 * inside, keep Tab within it, and hand focus back on close. `aria-modal` tells
 * assistive tech the rest of the page is inert; without a trap that is a
 * promise we do not keep.
 *
 * The hook does the initial focus itself, and the dialog's controls must NOT
 * use `autoFocus`. React applies `autoFocus` during commit, before a passive
 * effect runs — so a dialog that autofocused its own control would leave this
 * effect reading that control as the "invoker", and focus would never return
 * to the trigger.
 */
function useModalFocus<T extends HTMLElement>(): React.RefObject<T | null> {
  const ref = React.useRef<T | null>(null);
  React.useEffect(() => {
    const node = ref.current;
    if (!node) {
      return;
    }
    const invoker = document.activeElement as HTMLElement | null;
    const firstFocusable = node.querySelector<HTMLElement>(FOCUSABLE_SELECTOR);
    firstFocusable?.focus();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Tab") {
        return;
      }
      const items = Array.from(node.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
      if (items.length === 0) {
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      const active = document.activeElement;
      if (event.shiftKey && (active === first || !node.contains(active))) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && active === last) {
        event.preventDefault();
        first.focus();
      }
    };
    node.addEventListener("keydown", onKeyDown);
    return () => {
      node.removeEventListener("keydown", onKeyDown);
      // Returning focus to the trigger keeps the keyboard user where they were,
      // instead of dumping them at the top of the document.
      if (invoker && typeof invoker.focus === "function" && document.contains(invoker)) {
        invoker.focus();
      }
    };
  }, []);
  return ref;
}

/**
 * The console's own confirmation dialog, for destructive actions that need a
 * deliberate second act but no typed-token ceremony. It replaces
 * `window.confirm`, which cannot be styled, focus-managed, or asserted in a
 * test — the backend step-up grant remains the real gate; this is misclick
 * protection.
 */
export function ConfirmDialog({
  title,
  body,
  confirmLabel,
  confirmVariant = "primary",
  busy = false,
  id,
  onCancel,
  onConfirm
}: {
  title: string;
  body: React.ReactNode;
  confirmLabel: string;
  confirmVariant?: Extract<ButtonVariant, "primary" | "danger">;
  busy?: boolean;
  id: string;
  onCancel: () => void;
  onConfirm: () => void;
}): React.ReactElement {
  const titleId = `${id}-confirm-title`;
  return (
    <ModalShell id={id} titleId={titleId} busy={busy} onCancel={onCancel}>
      <div data-omcp-dialog={id}>
        <h3 id={titleId} className="text-base font-semibold text-[var(--om-text-bright)]">
          {title}
        </h3>
        <p className="mt-2 text-sm text-[var(--om-text-muted)]">{body}</p>
        <div className="mt-4 flex flex-wrap gap-2">
          {/* No autoFocus: useModalFocus moves focus here itself, after it has
              recorded the trigger to return focus to. Cancel is first, so the
              safe choice is what receives focus. */}
          <Button type="button" variant="secondary" disabled={busy} onClick={onCancel}>
            Cancel
          </Button>
          <Button type="button" variant={confirmVariant} disabled={busy} onClick={onConfirm}>
            {busy ? "Working" : confirmLabel}
          </Button>
        </div>
      </div>
    </ModalShell>
  );
}

export function ModalShell({
  id,
  titleId,
  busy,
  onCancel,
  children
}: {
  id: string;
  titleId: string;
  busy: boolean;
  onCancel: () => void;
  children: React.ReactNode;
}): React.ReactElement {
  const dialogRef = useModalFocus<HTMLDivElement>();
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[color-mix(in_srgb,var(--om-bg)_80%,transparent)] p-4"
      data-omcp-dialog-backdrop={id}
    >
      <div
        ref={dialogRef}
        className="w-full max-w-lg rounded-md border border-[var(--om-control-border)] bg-[var(--om-surface)] p-4 shadow-lg"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onKeyDown={(event) => {
          if (event.key === "Escape" && !busy) onCancel();
        }}
      >
        {children}
      </div>
    </div>
  );
}
