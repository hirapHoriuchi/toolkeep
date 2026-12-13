import { useState } from "react";
import { api, type Matrix as MatrixData } from "../api";
import { t } from "../i18n";
import { ErrorText, Page, run, useLoad } from "../ui";

type Cell = MatrixData["cells"][number];

// Matrix shows which groups may use which tool sets. A box attaches the tool set's
// managed policy to the group; the line under it says what the group's other policies
// already allow or deny of the tool set, so an empty box is not mistaken for no access.
export function Matrix() {
  const { data, error, reload } = useLoad(api.matrix);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState("");
  if (!data) return <Page title={t("nav_matrix")}>{error ? <ErrorText error={error} /> : <p>{t("loading")}</p>}</Page>;
  const { groups, toolsets, cells } = data;
  const cell = (groupId: string, toolsetId: string) => cells.find((c) => c.groupId === groupId && c.toolsetId === toolsetId);

  async function toggle(policyId: string, groupId: string, on: boolean) {
    setBusy(policyId + groupId);
    await run(() => api.setAttachment({ policyId, principalType: "group", principalId: groupId }, on), setErr);
    setBusy("");
    reload();
  }

  return (
    <Page title={t("nav_matrix")}>
      <p className="muted">{t("matrixHelp")}</p>
      <ErrorText error={error || err} />
      {groups.length === 0 || toolsets.length === 0 ? (
        <p className="muted">{t("none")}</p>
      ) : (
        <>
          <div className="matrix-wrap">
            <table className="matrix">
              <thead>
                <tr>
                  <th />
                  {toolsets.map((ts) => (
                    <th key={ts.id} title={ts.description}>
                      {ts.name}
                      {ts.items === 0 && <div className="muted small">{t("matrixEmpty")}</div>}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {groups.map((g) => (
                  <tr key={g.id}>
                    <th title={g.description}>{g.name}</th>
                    {toolsets.map((ts) => {
                      const c = cell(g.id, ts.id);
                      const policyId = ts.policyId ?? "";
                      return (
                        <td key={ts.id}>
                          <input
                            type="checkbox"
                            aria-label={`${g.name} × ${ts.name}`}
                            title={policyId ? undefined : t("matrixNoPolicy")}
                            checked={!!c?.attached}
                            disabled={!policyId || busy === policyId + g.id}
                            onChange={() => toggle(policyId, g.id, !c?.attached)}
                          />
                          {c && <CellNote c={c} />}
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="legend muted small">
            <span>☑ {t("matrixLegendTick")}</span>
            <span className="ok-text">{t("matrixLegendVia")}</span>
            <span className="error">{t("matrixLegendDenied")}</span>
          </div>
          {toolsets.some((ts) => !ts.policyId) && <p className="muted small">{t("matrixNoPolicy")}</p>}
        </>
      )}
    </Page>
  );
}

/** CellNote says what other policies already do to a group's use of a tool set. */
function CellNote({ c }: { c: Cell }) {
  const names = (list: string[]) => list.join(", ");
  if (c.deniedBy.length > 0) {
    const text = t("matrixDenied").replace("{names}", names(c.deniedBy));
    return (
      <a href="#/policies" className="via denied" title={text}>
        {text}
      </a>
    );
  }
  if (c.via.length === 0) return null;
  const text = t(c.full ? "matrixViaFull" : "matrixViaPartial").replace("{names}", names(c.via));
  return (
    <a href="#/policies" className={"via" + (c.full ? " full" : "")} title={text}>
      {text}
    </a>
  );
}
