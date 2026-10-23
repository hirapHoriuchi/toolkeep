import { useEffect, useState } from "react";
import { api, type User } from "../api";
import { t } from "../i18n";
import { ErrorText, Field, Modal, Page, run, useLoad } from "../ui";

export function Users() {
  const users = useLoad(api.users);
  const dir = useLoad(api.directory);
  const [adding, setAdding] = useState(false);
  const [inspect, setInspect] = useState<User | null>(null);
  const [filter, setFilter] = useState("");
  const [err, setErr] = useState("");
  const groupName = (id: string) => dir.data?.groups.find((g) => g.ID === id)?.Name ?? id;
  const shown = (users.data ?? []).filter((u) => (u.email + " " + u.displayName).toLowerCase().includes(filter.toLowerCase()));
  return (
    <Page title={t("nav_users")} actions={<button onClick={() => setAdding(true)}>{t("add")}</button>}>
      <ErrorText error={users.error || err} />
      <input className="search" placeholder={t("search")} value={filter} onChange={(e) => setFilter(e.target.value)} />
      <table>
        <thead>
          <tr>
            <th>{t("email")}</th>
            <th>{t("groups")}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {shown.map((u) => (
            <tr key={u.id} className={u.disabled ? "dim" : ""}>
              <td>
                {u.email} {u.root && <span className="tag">{t("root")}</span>} {u.disabled && <span className="tag">{t("disabled")}</span>}
                <div className="muted small">{u.displayName}</div>
              </td>
              <td className="small">{u.groups.map(groupName).join(", ")}</td>
              <td className="actions">
                {!u.root && (
                  <>
                    <button className="secondary" onClick={() => setInspect(u)}>
                      {t("canUse")}
                    </button>
                    <button
                      className={u.disabled ? "secondary" : "danger"}
                      onClick={async () => (await run(() => api.updateUser(u.id, { disabled: !u.disabled }), setErr)) && users.reload()}
                    >
                      {u.disabled ? t("enable") : t("disable")}
                    </button>
                    <button className="secondary" onClick={async () => (await run(() => api.updateUser(u.id, { unlinkSSO: true }), setErr)) && users.reload()}>
                      {t("unlink")}
                    </button>
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {adding && <AddUser onClose={() => setAdding(false)} onSaved={() => (setAdding(false), users.reload())} />}
      {inspect && <UserAccess user={inspect} onClose={() => setInspect(null)} />}
    </Page>
  );
}

function AddUser({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [err, setErr] = useState("");
  return (
    <Modal title={t("add")} onClose={onClose}>
      <ErrorText error={err} />
      <Field label={t("email")}>
        <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoFocus />
      </Field>
      <Field label={t("displayName")}>
        <input value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      <div className="buttons">
        <button onClick={async () => (await run(() => api.addUser(email, name), setErr)) && onSaved()}>{t("save")}</button>
        <button className="secondary" onClick={onClose}>
          {t("cancel")}
        </button>
      </div>
    </Modal>
  );
}

function UserAccess({ user, onClose }: { user: User; onClose: () => void }) {
  const [data, setData] = useState<Awaited<ReturnType<typeof api.userAccess>> | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    api.userAccess(user.id).then(setData, (e: Error) => setErr(e.message));
  }, [user]);
  return (
    <Modal title={`${t("canUse")}: ${user.email}`} onClose={onClose}>
      <ErrorText error={err} />
      {!data ? (
        <p>{t("loading")}</p>
      ) : (
        <>
          {data.tools.length === 0 ? (
            <p className="muted">{t("none")}</p>
          ) : (
            <ul className="plain">
              {data.tools.map((r) => (
                <li key={r.server + "/" + r.tool}>
                  <span className="mono">
                    {r.server}/{r.tool}
                  </span>{" "}
                  <span className="muted small">← {r.allowedBy.join(", ")}</span>
                </li>
              ))}
            </ul>
          )}
          {(data.perUserServers ?? []).length > 0 && (
            <>
              <h3>{t("perUserServers")}</h3>
              <p className="mono">{(data.perUserServers ?? []).join(", ")}</p>
            </>
          )}
        </>
      )}
    </Modal>
  );
}
