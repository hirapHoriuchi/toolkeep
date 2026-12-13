import { useState } from "react";
import { api, type Attachment, type Policy } from "../api";
import { t } from "../i18n";
import { ErrorText, Field, Modal, Page, confirmDelete, confirmDiscard, run, useLoad } from "../ui";

const example = {
  statements: [
    { effect: "Allow", actions: ["mcp:CallTool"], resources: ["mgw:server/wiki"] },
    { effect: "Deny", actions: ["mcp:CallTool"], resources: ["mgw:tool/wiki/delete_*"] },
  ],
};

export function Policies() {
  const load = () => Promise.all([api.policies(), api.attachments(), api.directory()]);
  const { data, error, reload } = useLoad(load);
  const [editing, setEditing] = useState<Policy | "new" | null>(null);
  const [attaching, setAttaching] = useState<Policy | null>(null);
  const [err, setErr] = useState("");
  if (!data) return <Page title={t("nav_policies")}>{error ? <ErrorText error={error} /> : <p>{t("loading")}</p>}</Page>;
  const [policies, attachments, { groups, users }] = data;
  const principal = (a: Attachment) =>
    a.principalType === "group" ? "👥 " + (groups.find((g) => g.ID === a.principalId)?.Name ?? "?") : users.find((u) => u.id === a.principalId)?.email ?? "?";

  return (
    <Page title={t("nav_policies")} actions={<button onClick={() => setEditing("new")}>{t("add")}</button>}>
      <ErrorText error={error || err} />
      <table>
        <thead>
          <tr>
            <th>{t("name")}</th>
            <th>{t("attachedTo")}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {policies.map((p) => (
            <tr key={p.ID}>
              <td>
                <strong>{p.Name}</strong> {p.Builtin && <span className="tag">{t("builtin")}</span>}
                <div className="muted small">{p.Description}</div>
              </td>
              <td className="small">
                {attachments
                  .filter((a) => a.policyId === p.ID)
                  .map(principal)
                  .join(", ")}
              </td>
              <td className="actions">
                <button className="secondary" onClick={() => setAttaching(p)}>
                  {t("attach")}
                </button>
                {!p.Builtin && (
                  <>
                    <button className="secondary" onClick={() => setEditing(p)}>
                      {t("edit")}
                    </button>
                    <button
                      className="danger"
                      onClick={async () => {
                        const to = attachments.filter((a) => a.policyId === p.ID).map(principal);
                        const impact = to.length ? t("policyDeleteImpact").replace("{list}", to.join(", ")) : undefined;
                        if ((await confirmDelete(p.Name, impact)) && (await run(() => api.deletePolicy(p.ID), setErr))) reload();
                      }}
                    >
                      {t("delete")}
                    </button>
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {editing && (
        <PolicyForm
          policy={editing === "new" ? undefined : editing}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            reload();
          }}
        />
      )}
      {attaching && (
        <Modal title={`${t("attach")}: ${attaching.Name}`} onClose={() => setAttaching(null)}>
          <ErrorText error={err} />
          <h3>{t("groups")}</h3>
          <AttachList
            items={groups.map((g) => ({ id: g.ID, label: g.Name, type: "group" as const }))}
            policyId={attaching.ID}
            attachments={attachments}
            onChange={async (a, on) => (await run(() => api.setAttachment(a, on), setErr)) && reload()}
          />
          <h3>{t("nav_users")}</h3>
          <AttachList
            items={users.filter((u) => !u.root).map((u) => ({ id: u.id, label: u.email, type: "user" as const }))}
            policyId={attaching.ID}
            attachments={attachments}
            onChange={async (a, on) => (await run(() => api.setAttachment(a, on), setErr)) && reload()}
          />
        </Modal>
      )}
    </Page>
  );
}

function AttachList({
  items,
  policyId,
  attachments,
  onChange,
}: {
  items: { id: string; label: string; type: "user" | "group" }[];
  policyId: string;
  attachments: Attachment[];
  onChange: (a: Attachment, on: boolean) => void;
}) {
  return (
    <div className="checklist">
      {items.map((i) => {
        const on = attachments.some((a) => a.policyId === policyId && a.principalType === i.type && a.principalId === i.id);
        return (
          <label key={i.id} className="check">
            <input type="checkbox" checked={on} onChange={() => onChange({ policyId, principalType: i.type, principalId: i.id }, !on)} /> {i.label}
          </label>
        );
      })}
    </div>
  );
}

function PolicyForm({ policy, onClose, onSaved }: { policy?: Policy; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(policy?.Name ?? "");
  const [description, setDescription] = useState(policy?.Description ?? "");
  const [initialDoc] = useState(() => JSON.stringify(policy?.Document ?? example, null, 2));
  const [doc, setDoc] = useState(initialDoc);
  const [err, setErr] = useState("");
  const dirty = name !== (policy?.Name ?? "") || description !== (policy?.Description ?? "") || doc !== initialDoc;
  async function save() {
    let parsed: unknown;
    try {
      parsed = JSON.parse(doc);
    } catch (e) {
      setErr((e as Error).message);
      return;
    }
    if (await run(() => api.savePolicy(policy?.ID ?? "", { name, description, document: parsed }), setErr)) onSaved();
  }
  return (
    <Modal title={policy ? `${t("edit")}: ${policy.Name}` : t("add")} onClose={onClose} dirty={dirty}>
      <ErrorText error={err} />
      <Field label={t("name")}>
        <input value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      <Field label={t("description")}>
        <input value={description} onChange={(e) => setDescription(e.target.value)} />
      </Field>
      <Field label={t("document")}>
        <textarea rows={14} className="mono" spellCheck={false} value={doc} onChange={(e) => setDoc(e.target.value)} />
      </Field>
      <div className="buttons">
        <button onClick={save}>{t("save")}</button>
        <button className="secondary" onClick={async () => (await confirmDiscard(dirty)) && onClose()}>
          {t("cancel")}
        </button>
      </div>
    </Modal>
  );
}
