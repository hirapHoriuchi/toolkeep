// Small shared building blocks for the admin pages.
import { useCallback, useEffect, useId, useRef, useState, type ReactNode } from "react";
import { t } from "./i18n";

/** useLoad runs load on mount and on reload(), tracking loading and error state. */
export function useLoad<T>(load: () => Promise<T>) {
  const [data, setData] = useState<T | undefined>();
  const [error, setError] = useState("");
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let live = true;
    load()
      .then((d) => live && (setData(d), setError("")))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tick]);
  const reload = useCallback(() => setTick((n) => n + 1), []);
  return { data, error, reload };
}

/** run executes an action, reporting failures through setError. */
export async function run(action: () => Promise<unknown>, setError: (s: string) => void): Promise<boolean> {
  try {
    await action();
    setError("");
    return true;
  } catch (e) {
    setError((e as Error).message);
    return false;
  }
}

export function ErrorText({ error }: { error: string }) {
  return error ? (
    <p className="error" role="alert">
      {t("error")}: {error}
    </p>
  ) : null;
}

export function Page({ title, actions, children }: { title: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <section>
      <header className="page-head">
        <h1>{title}</h1>
        <div>{actions}</div>
      </header>
      {children}
    </section>
  );
}

// Open dialogs, innermost last, so that Escape closes only the one on top.
const openDialogs: number[] = [];
let lastDialog = 0;

/** useTopmost registers a dialog and calls onEscape when Escape is pressed while it is on top. */
function useTopmost(onEscape: () => void) {
  const handler = useRef(onEscape);
  handler.current = onEscape;
  useEffect(() => {
    const id = ++lastDialog;
    openDialogs.push(id);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && openDialogs[openDialogs.length - 1] === id) {
        e.preventDefault();
        handler.current();
      }
    };
    addEventListener("keydown", onKey);
    return () => {
      removeEventListener("keydown", onKey);
      openDialogs.splice(openDialogs.indexOf(id), 1);
    };
  }, []);
}

/**
 * Modal is a dialog box. A dirty one (unsaved input) does not close on a click outside,
 * and asks before Escape or × throws the input away. One that is not dismissible closes
 * only through its own buttons: for content that cannot be shown again.
 */
export function Modal({
  title,
  onClose,
  dirty = false,
  dismissible = true,
  children,
}: {
  title: string;
  onClose: () => void;
  dirty?: boolean;
  dismissible?: boolean;
  children: ReactNode;
}) {
  const titleId = useId();
  const requestClose = async () => {
    if (dismissible && (await confirmDiscard(dirty))) onClose();
  };
  useTopmost(() => void requestClose());
  return (
    <div
      className="backdrop"
      // Only a press that starts on the backdrop counts, so selecting text in a field
      // and letting go outside does not close the dialog.
      onMouseDown={(e) => e.target === e.currentTarget && dismissible && !dirty && onClose()}
    >
      <div className="modal" role="dialog" aria-modal="true" aria-labelledby={titleId}>
        <header className="modal-head">
          <h2 id={titleId}>{title}</h2>
          {dismissible && (
            <button className="close" aria-label={t("close")} title={t("close")} onClick={() => void requestClose()}>
              ×
            </button>
          )}
        </header>
        {children}
      </div>
    </div>
  );
}

export interface ConfirmOptions {
  title: string;
  body?: ReactNode;
  confirmLabel: string;
  danger?: boolean;
  /** typeToConfirm, when set, must be typed before the action can be confirmed. */
  typeToConfirm?: string;
}

let showConfirm: ((o: ConfirmOptions, resolve: (ok: boolean) => void) => void) | null = null;

/** confirmAction asks the administrator to confirm an action, naming what it does. */
export function confirmAction(o: ConfirmOptions): Promise<boolean> {
  return new Promise((resolve) => (showConfirm ? showConfirm(o, resolve) : resolve(window.confirm(o.title))));
}

/** confirmDiscard asks before unsaved input is thrown away; it is true when there is none. */
export function confirmDiscard(dirty: boolean): Promise<boolean> {
  if (!dirty) return Promise.resolve(true);
  return confirmAction({ title: t("discardTitle"), body: t("discardBody"), confirmLabel: t("discard"), danger: true });
}

/** confirmDelete asks before deleting name, saying what else goes with it. */
export function confirmDelete(name: string, impact?: string): Promise<boolean> {
  return confirmAction({
    title: t("deleteTitle").replace("{name}", name),
    body: (
      <>
        {impact && <p>{impact}</p>}
        <p>{t("cannotUndo")}</p>
      </>
    ),
    confirmLabel: t("deleteConfirm"),
    danger: true,
  });
}

/** ConfirmHost shows the dialogs that confirmAction asks for; App renders it once. */
export function ConfirmHost() {
  const [current, setCurrent] = useState<{ o: ConfirmOptions; resolve: (ok: boolean) => void } | null>(null);
  useEffect(() => {
    showConfirm = (o, resolve) => setCurrent({ o, resolve });
    return () => {
      showConfirm = null;
    };
  }, []);
  if (!current) return null;
  return (
    <ConfirmDialog
      key={current.o.title}
      {...current.o}
      onDone={(ok) => {
        current.resolve(ok);
        setCurrent(null);
      }}
    />
  );
}

function ConfirmDialog({ title, body, confirmLabel, danger, typeToConfirm, onDone }: ConfirmOptions & { onDone: (ok: boolean) => void }) {
  const [typed, setTyped] = useState("");
  const cancel = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  const bodyId = useId();
  useTopmost(() => onDone(false));
  // Focus starts on Cancel, so that Enter pressed out of habit does not confirm.
  useEffect(() => {
    if (!typeToConfirm) cancel.current?.focus();
  }, [typeToConfirm]);
  const ready = !typeToConfirm || typed.trim() === typeToConfirm;
  return (
    <div className="backdrop over" onMouseDown={(e) => e.target === e.currentTarget && onDone(false)}>
      <div className="modal confirm" role="alertdialog" aria-modal="true" aria-labelledby={titleId} aria-describedby={body ? bodyId : undefined}>
        <h2 id={titleId}>{title}</h2>
        {body && (
          <div id={bodyId} className="confirm-body">
            {body}
          </div>
        )}
        {typeToConfirm && (
          <Field label={t("typeToConfirm").replace("{name}", typeToConfirm)}>
            <input value={typed} autoFocus onChange={(e) => setTyped(e.target.value)} onKeyDown={(e) => e.key === "Enter" && ready && onDone(true)} />
          </Field>
        )}
        <div className="buttons end">
          <button ref={cancel} className="secondary" onClick={() => onDone(false)}>
            {t("cancel")}
          </button>
          <button className={danger ? "danger solid" : ""} disabled={!ready} onClick={() => onDone(true)}>
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
    </label>
  );
}

/** lines splits a textarea into trimmed, non-empty lines. */
export function lines(s: string): string[] {
  return s
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
}

/** parsePairs reads "Name: value" lines into an object. */
export function parsePairs(s: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const l of lines(s)) {
    const i = l.indexOf(":");
    if (i > 0) out[l.slice(0, i).trim()] = l.slice(i + 1).trim();
  }
  return out;
}

/** pairErrors lists the lines of a "Name: value" textarea that have no name. */
export function pairErrors(s: string): string[] {
  return lines(s).filter((l) => l.indexOf(":") <= 0);
}
