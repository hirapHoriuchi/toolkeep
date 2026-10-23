import { useState } from "react";
import { api } from "../api";
import { t } from "../i18n";
import { ErrorText, Page, run, useLoad } from "../ui";

// Matrix shows which groups may use which tool sets. A cell attaches the tool set's
// managed policy to the group.
export function Matrix() {
  const load = () => Promise.all([api.groups(), api.toolsets(), api.attachments()]);
  const { data, error, reload } = useLoad(load);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState("");
  if (!data) return <Page title={t("nav_matrix")}>{error ? <ErrorText error={error} /> : <p>{t("loading")}</p>}</Page>;
  const [groups, toolsets, attachments] = data;
  const has = (policyId: string, groupId: string) =>
    attachments.some((a) => a.policyId === policyId && a.principalType === "group" && a.principalId === groupId);

  async function toggle(policyId: string, groupId: string, on: boolean) {
    const key = policyId + groupId;
    setBusy(key);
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
        <div className="matrix-wrap">
          <table className="matrix">
            <thead>
              <tr>
                <th />
                {toolsets.map((ts) => (
                  <th key={ts.ID} title={ts.Description}>
                    {ts.Name}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {groups.map((g) => (
                <tr key={g.ID}>
                  <th>{g.Name}</th>
                  {toolsets.map((ts) => {
                    const on = has(ts.policyId, g.ID);
                    return (
                      <td key={ts.ID}>
                        <input
                          type="checkbox"
                          aria-label={`${g.Name} × ${ts.Name}`}
                          checked={on}
                          disabled={!ts.policyId || busy === ts.policyId + g.ID}
                          onChange={() => toggle(ts.policyId, g.ID, !on)}
                        />
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Page>
  );
}
