import { useEffect, useRef, useState } from "react";
import { api, type AuditEvent } from "../api";
import { t } from "../i18n";
import { ErrorText, Page } from "../ui";

const outcomes = ["", "ok", "denied", "failed"] as const;
const outcomeLabel = (o: string) => t(("outcome_" + o) as "outcome_ok");

/** hasDetails is false for details that say nothing, such as {} or null. */
const hasDetails = (d: unknown) => d != null && !(typeof d === "object" && Object.keys(d as object).length === 0);

// Audit pages backwards through the audit log, newest first.
export function Audit() {
  const [q, setQ] = useState("");
  const [action, setAction] = useState("");
  const [outcome, setOutcome] = useState("");
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [more, setMore] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  // generation advances with every filter change; answers to older requests are dropped,
  // so a slow search can never overwrite or extend the results of a newer one.
  const generation = useRef(0);

  async function load(before?: number) {
    const mine = generation.current;
    setLoading(true);
    try {
      const page = await api.audit({ q, action, outcome, before });
      if (mine !== generation.current) return;
      setEvents((prev) => (before ? [...prev, ...page.events] : page.events));
      setMore(page.more);
      setError("");
    } catch (e) {
      if (mine === generation.current) setError((e as Error).message);
    } finally {
      if (mine === generation.current) setLoading(false);
    }
  }

  // Reload from the newest event whenever a filter changes, after a short pause in typing.
  useEffect(() => {
    generation.current++;
    setMore(false);
    const timer = setTimeout(() => void load(), 250);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q, action, outcome]);

  return (
    <Page title={t("nav_audit")}>
      <div className="filters">
        <input className="search" placeholder={t("auditSearch")} value={q} onChange={(e) => setQ(e.target.value)} />
        <input className="search" placeholder={t("auditAction")} value={action} onChange={(e) => setAction(e.target.value)} />
        <select value={outcome} onChange={(e) => setOutcome(e.target.value)} aria-label={t("auditOutcome")}>
          {outcomes.map((o) => (
            <option key={o} value={o}>
              {o ? outcomeLabel(o) : t("auditAll")}
            </option>
          ))}
        </select>
      </div>
      <ErrorText error={error} />
      {events.length === 0 ? (
        <p className="muted">{loading ? t("loading") : t("none")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("auditWhen")}</th>
              <th>{t("auditOutcome")}</th>
              <th>{t("auditWho")}</th>
              <th>{t("auditWhat")}</th>
            </tr>
          </thead>
          <tbody>
            {events.map((e) => (
              <tr key={e.id} className={e.outcome === "ok" ? "" : e.outcome}>
                <td className="small mono">{new Date(e.at).toLocaleString()}</td>
                <td>
                  <span className={"tag " + e.outcome}>{outcomeLabel(e.outcome)}</span>
                </td>
                <td className="small">
                  {e.actorEmail || "-"}
                  {e.remote && <div className="muted mono">{e.remote}</div>}
                </td>
                <td className="small break">
                  <span className="mono">{e.action}</span> {e.target}
                  {hasDetails(e.details) && <div className="muted mono">{JSON.stringify(e.details)}</div>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {more && (
        <button className="secondary" disabled={loading} onClick={() => load(events[events.length - 1].id)}>
          {t("auditMore")}
        </button>
      )}
    </Page>
  );
}
