import { useState } from "react";
import { api, type Directory, type Group } from "../api";
import { t } from "../i18n";
import { ErrorText, Field, Modal, Page, confirmDelete, confirmDiscard, run, useLoad } from "../ui";

export function Groups() {
  const groups = useLoad(api.groups);
  const dir = useLoad(api.directory);
  const [editing, setEditing] = useState<Group | "new" | null>(null);
  const [err, setErr] = useState("");
  const email = (id: string) => dir.data?.users.find((u) => u.id === id)?.email ?? id;
  return (
    <Page title={t("nav_groups")} actions={<button onClick={() => setEditing("new")}>{t("add")}</button>}>
      <ErrorText error={groups.error || dir.error || err} />
      {!groups.data ? (
        <p>{t("loading")}</p>
      ) : groups.data.length === 0 ? (
        <p className="muted">{t("none")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("name")}</th>
              <th>{t("members")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {groups.data.map((g) => (
              <tr key={g.ID}>
                <td>
                  <strong>{g.Name}</strong>
                  <div className="muted small">{g.Description}</div>
                </td>
                <td className="small">{g.Members.map(email).join(", ")}</td>
                <td className="actions">
                  <button className="secondary" onClick={() => setEditing(g)}>
                    {t("edit")}
                  </button>
                  <button
                    className="danger"
                    onClick={async () =>
                      (await confirmDelete(g.Name, t("groupDeleteImpact").replace("{n}", String(g.Members.length)))) &&
                      (await run(() => api.deleteGroup(g.ID), setErr)) &&
                      groups.reload()
                    }
                  >
                    {t("delete")}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {editing && dir.data && (
        <GroupForm
          group={editing === "new" ? undefined : editing}
          users={dir.data.users}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            groups.reload();
          }}
        />
      )}
    </Page>
  );
}

function GroupForm({ group, users, onClose, onSaved }: { group?: Group; users: Directory["users"]; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(group?.Name ?? "");
  const [description, setDescription] = useState(group?.Description ?? "");
  const [members, setMembers] = useState(new Set(group?.Members ?? []));
  const [filter, setFilter] = useState("");
  const [err, setErr] = useState("");
  const toggle = (id: string) => {
    const next = new Set(members);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setMembers(next);
  };
  const shown = users.filter((u) => !u.root && u.email.toLowerCase().includes(filter.toLowerCase()));
  const dirty =
    name !== (group?.Name ?? "") ||
    description !== (group?.Description ?? "") ||
    [...members].sort().join() !== [...(group?.Members ?? [])].sort().join();
  return (
    <Modal title={group ? `${t("edit")}: ${group.Name}` : t("add")} onClose={onClose} dirty={dirty}>
      <ErrorText error={err} />
      <Field label={t("name")}>
        <input value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      <Field label={t("description")}>
        <input value={description} onChange={(e) => setDescription(e.target.value)} />
      </Field>
      <Field label={t("members")}>
        <input className="search" placeholder={t("search")} value={filter} onChange={(e) => setFilter(e.target.value)} />
      </Field>
      <div className="checklist">
        {shown.map((u) => (
          <label key={u.id} className="check">
            <input type="checkbox" checked={members.has(u.id)} onChange={() => toggle(u.id)} /> {u.email}
            {u.disabled && <span className="muted small"> ({t("disabled")})</span>}
          </label>
        ))}
      </div>
      <div className="buttons">
        <button onClick={async () => (await run(() => api.saveGroup(group?.ID ?? "", { name, description, members: [...members] }), setErr)) && onSaved()}>
          {t("save")}
        </button>
        <button className="secondary" onClick={async () => (await confirmDiscard(dirty)) && onClose()}>
          {t("cancel")}
        </button>
      </div>
    </Modal>
  );
}
