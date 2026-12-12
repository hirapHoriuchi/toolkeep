import { useEffect, useState } from "react";
import { api, type IssuedToken, type User, type UserTokens as TokenList } from "../api";
import { t } from "../i18n";
import { ErrorText, Field, Modal, Page, run, useLoad } from "../ui";

export function Users() {
  const users = useLoad(api.users);
  const dir = useLoad(api.directory);
  const [adding, setAdding] = useState(false);
  const [inspect, setInspect] = useState<User | null>(null);
  const [tokensOf, setTokensOf] = useState<User | null>(null);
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
                    <button className="secondary" onClick={() => setTokensOf(u)}>
                      {t("tokens")}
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
      {tokensOf && <UserTokens user={tokensOf} onClose={() => setTokensOf(null)} />}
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

function UserTokens({ user, onClose }: { user: User; onClose: () => void }) {
  const me = useLoad(api.me);
  const [list, setList] = useState<TokenList | null>(null);
  const [issued, setIssued] = useState<IssuedToken | null>(null);
  const [name, setName] = useState("");
  const [days, setDays] = useState(0);
  const [err, setErr] = useState("");
  const load = () =>
    api.userTokens(user.id).then((l) => {
      setList(l);
      setDays((d) => d || l.defaultDays || 0);
    }, (e: Error) => setErr(e.message));
  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [user]);
  const when = (s: string) => new Date(s).toLocaleString();
  const canIssue = list?.enabled && (me.data?.root || me.data?.actions.includes("admin:IssueTokens"));
  const issue = () =>
    run(async () => {
      setIssued(await api.issueUserToken(user.id, name, days));
      setName("");
      void load();
    }, setErr);
  if (issued) return <IssuedTokenView issued={issued} user={user} onDone={() => setIssued(null)} />;
  return (
    <Modal title={`${t("tokensOf")}: ${user.email}`} onClose={onClose}>
      <p className="muted small">{t("tokensHelp")}</p>
      <ErrorText error={err} />
      {!list ? (
        <p>{t("loading")}</p>
      ) : list.tokens.length === 0 ? (
        <p className="muted">{t("none")}</p>
      ) : (
        <table>
          <tbody>
            {list.tokens.map((tok) => (
              <tr key={tok.id} className={new Date(tok.expiresAt) <= new Date() ? "dim" : ""}>
                <td>
                  {tok.name}
                  <div className="muted small">
                    {t("tokenExpires")} {when(tok.expiresAt)} · {tok.lastUsedAt ? `${t("tokenLastUsed")} ${when(tok.lastUsedAt)}` : t("tokenNeverUsed")}
                  </div>
                </td>
                <td className="actions">
                  <button className="danger" onClick={async () => (await run(() => api.revokeUserToken(user.id, tok.id), setErr)) && load()}>
                    {t("revoke")}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {list && !list.enabled && <p className="muted small">{t("tokensOff")}</p>}
      {canIssue && !user.disabled && (
        <>
          <h3>{t("tokenIssue")}</h3>
          <Field label={t("tokenName")}>
            <input value={name} maxLength={100} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field label={t("tokenDays")}>
            <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
              {(list.days ?? []).map((d) => (
                <option key={d} value={d}>
                  {t("tokenNDays").replace("{n}", String(d))}
                </option>
              ))}
            </select>
          </Field>
          <div className="buttons">
            <button disabled={!name.trim()} onClick={issue}>
              {t("tokenIssueButton")}
            </button>
          </div>
        </>
      )}
    </Modal>
  );
}

/** IssuedTokenView shows a new token once, with what the user puts in their MCP client. */
function IssuedTokenView({ issued, user, onDone }: { issued: IssuedToken; user: User; onDone: () => void }) {
  const header = "Authorization: Bearer " + issued.token;
  const desktop = JSON.stringify(
    {
      mcpServers: {
        drawbridge: {
          command: "npx",
          // Claude Desktop on Windows does not quote arguments, so the value with its
          // space travels in an environment variable that mcp-remote expands.
          args: ["-y", "mcp-remote", issued.mcpUrl, "--header", "Authorization:${DRAWBRIDGE_AUTH}"],
          env: { DRAWBRIDGE_AUTH: "Bearer " + issued.token },
        },
      },
    },
    null,
    2,
  );
  const rows: [string, string][] = [
    [t("tokenURL"), issued.mcpUrl],
    [t("tokenValue"), issued.token],
    [t("tokenHeader"), header],
    [t("tokenClaudeCode"), `claude mcp add --transport http drawbridge ${issued.mcpUrl} --header "${header}"`],
    [t("tokenDesktop"), desktop],
  ];
  return (
    <Modal title={`${issued.info.name}: ${user.email}`} onClose={onDone}>
      <p className="note">{t("tokenOnce")}</p>
      <p className="muted small">
        {t("tokenExpires")} {new Date(issued.info.expiresAt).toLocaleString()}
      </p>
      {rows.map(([label, value]) => (
        <Copyable key={label} label={label} value={value} />
      ))}
      <div className="buttons">
        <button onClick={onDone}>{t("tokenDone")}</button>
      </div>
    </Modal>
  );
}

function Copyable({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="field">
      <span>{label}</span>
      <div className="copyable">
        <pre className="mono">{value}</pre>
        <button
          className="secondary"
          onClick={() =>
            navigator.clipboard.writeText(value).then(
              () => setCopied(true),
              () => setCopied(false),
            )
          }
        >
          {copied ? t("copied") : t("copy")}
        </button>
      </div>
    </div>
  );
}
