import { useState } from "react";
import { api, type AuthConfig, type Server, type ServerInput } from "../api";
import { t } from "../i18n";
import { ErrorText, Field, Modal, Page, confirmDelete, lines, parsePairs, run, useLoad } from "../ui";

type AuthType = NonNullable<AuthConfig["type"]>;

interface Form {
  name: string;
  url: string;
  timeout: string;
  enabled: boolean;
  authType: AuthType;
  clientId: string;
  clientSecret: string;
  scopes: string;
  authServer: string;
  headers: string;
  secretHeaders: string;
  fields: string;
  existing: boolean;
}

function toForm(s?: Server): Form {
  return {
    name: s?.name ?? "",
    url: s?.url ?? "https://",
    timeout: s?.timeout ?? "",
    enabled: s?.enabled ?? true,
    authType: s?.auth?.type ?? "",
    clientId: s?.auth?.clientId ?? "",
    clientSecret: "",
    scopes: (s?.auth?.scopes ?? []).join(" "),
    authServer: s?.auth?.authorizationServer ?? "",
    headers: Object.entries(s?.headers ?? {})
      .map(([k, v]) => `${k}: ${v}`)
      .join("\n"),
    secretHeaders: "",
    fields: (s?.auth?.fields ?? []).map((f) => (f.label ? `${f.header} | ${f.label}` : f.header)).join("\n"),
    existing: !!s,
  };
}

export function Servers() {
  const { data, error, reload } = useLoad(api.servers);
  const [form, setForm] = useState<Form | null>(null);
  const [err, setErr] = useState("");

  async function save(f: Form) {
    const auth: AuthConfig = { type: f.authType };
    if (f.clientId) auth.clientId = f.clientId;
    if (f.scopes.trim()) auth.scopes = f.scopes.trim().split(/\s+/);
    if (f.authServer) auth.authorizationServer = f.authServer;
    if (f.authType === "user_headers") {
      auth.fields = lines(f.fields).map((l) => {
        const [header, label] = l.split("|").map((x) => x.trim());
        return { header, label: label || undefined, secret: true };
      });
    }
    // Send only the secrets that were entered: the server keeps the others.
    const secretHeaders = parsePairs(f.secretHeaders);
    const secrets: ServerInput["secrets"] = {};
    if (!f.existing || Object.keys(secretHeaders).length > 0) secrets.headers = secretHeaders;
    if (f.clientSecret !== "") secrets.clientSecret = f.clientSecret;
    const input = {
      name: f.name,
      url: f.url,
      timeout: f.timeout || undefined,
      headers: parsePairs(f.headers),
      auth,
      enabled: f.enabled,
      secrets,
    };
    if (await run(() => (f.existing ? api.updateServer(input) : api.createServer(input)), setErr)) {
      setForm(null);
      reload();
    }
  }

  return (
    <Page title={t("nav_servers")} actions={<button onClick={() => setForm(toForm())}>{t("add")}</button>}>
      <ErrorText error={error || err} />
      {!data ? (
        <p>{t("loading")}</p>
      ) : data.length === 0 ? (
        <p className="muted">{t("none")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("name")}</th>
              <th>{t("url")}</th>
              <th>{t("authType")}</th>
              <th>{t("toolCount")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data.map((s) => (
              <tr key={s.name} className={s.enabled ? "" : "dim"}>
                <td>
                  <strong>{s.name}</strong>
                  {s.source === "file" && <div className="muted small">{t("readOnly")}</div>}
                </td>
                <td className="mono">{s.url}</td>
                <td>{t(("auth_" + (s.auth?.type || "none")) as "auth_none")}</td>
                <td>{s.auth?.type === "oauth_user" || s.auth?.type === "user_headers" ? "—" : s.tools}</td>
                <td className="actions">
                  {s.source === "admin" && (
                    <>
                      <button className="secondary" onClick={() => setForm(toForm(s))}>
                        {t("edit")}
                      </button>
                      <button
                        className="danger"
                        onClick={async () => confirmDelete() && (await run(() => api.deleteServer(s.name), setErr)) && reload()}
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
      )}
      {form && <ServerForm form={form} onCancel={() => setForm(null)} onSave={save} error={err} />}
    </Page>
  );
}

function ServerForm({ form, onCancel, onSave, error }: { form: Form; onCancel: () => void; onSave: (f: Form) => void; error: string }) {
  const [f, setF] = useState(form);
  const set = <K extends keyof Form>(k: K, v: Form[K]) => setF({ ...f, [k]: v });
  return (
    <Modal title={form.existing ? `${t("edit")}: ${form.name}` : t("add")} onClose={onCancel}>
      <ErrorText error={error} />
      <Field label={t("name")}>
        <input value={f.name} disabled={f.existing} onChange={(e) => set("name", e.target.value)} placeholder="wiki" />
      </Field>
      <Field label={t("url")}>
        <input value={f.url} onChange={(e) => set("url", e.target.value)} />
      </Field>
      <Field label={t("timeout")}>
        <input value={f.timeout} onChange={(e) => set("timeout", e.target.value)} placeholder="60s" />
      </Field>
      <Field label={t("authType")}>
        <select value={f.authType} onChange={(e) => set("authType", e.target.value as AuthType)}>
          <option value="">{t("auth_none")}</option>
          <option value="oauth_user">{t("auth_oauth_user")}</option>
          <option value="oauth_client">{t("auth_oauth_client")}</option>
          <option value="user_headers">{t("auth_user_headers")}</option>
        </select>
      </Field>
      {(f.authType === "oauth_user" || f.authType === "oauth_client") && (
        <>
          <Field label={t("clientId")}>
            <input value={f.clientId} onChange={(e) => set("clientId", e.target.value)} />
          </Field>
          <Field label={t("clientSecret")}>
            <input type="password" value={f.clientSecret} placeholder={f.existing ? t("keepSecret") : ""} onChange={(e) => set("clientSecret", e.target.value)} />
          </Field>
          <Field label={t("scopes")}>
            <input value={f.scopes} onChange={(e) => set("scopes", e.target.value)} />
          </Field>
          <Field label={t("authServer")}>
            <input value={f.authServer} onChange={(e) => set("authServer", e.target.value)} placeholder="https://" />
          </Field>
        </>
      )}
      {f.authType === "user_headers" && (
        <Field label={t("userFields")}>
          <textarea rows={3} value={f.fields} onChange={(e) => set("fields", e.target.value)} placeholder="X-Api-Key | API key" />
        </Field>
      )}
      <Field label={t("headersShared")}>
        <textarea rows={2} value={f.headers} onChange={(e) => set("headers", e.target.value)} />
      </Field>
      <Field label={t("secretHeaders")}>
        <textarea rows={2} value={f.secretHeaders} placeholder={f.existing ? t("keepSecret") : "Authorization: Bearer …"} onChange={(e) => set("secretHeaders", e.target.value)} />
      </Field>
      <label className="check">
        <input type="checkbox" checked={f.enabled} onChange={(e) => set("enabled", e.target.checked)} /> {t("enabled")}
      </label>
      <div className="buttons">
        <button onClick={() => onSave(f)}>{t("save")}</button>
        <button className="secondary" onClick={onCancel}>
          {t("cancel")}
        </button>
      </div>
    </Modal>
  );
}
