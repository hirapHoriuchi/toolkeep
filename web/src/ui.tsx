// Small shared building blocks for the admin pages.
import { useCallback, useEffect, useState, type ReactNode } from "react";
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

export function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    addEventListener("keydown", onKey);
    return () => removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="backdrop" onClick={onClose}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={title} onClick={(e) => e.stopPropagation()}>
        <h2>{title}</h2>
        {children}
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

export function confirmDelete(): boolean {
  return confirm(t("confirmDelete"));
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
