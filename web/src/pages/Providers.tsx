import { useState } from "react";
import { api, type Provider } from "../api";
import { t } from "../i18n";
import { ErrorText, Field, Modal, Page, confirmAction, confirmDiscard, run, useLoad } from "../ui";

type Kind = Provider["kind"];

export function Providers() {
  const { data, error, reload } = useLoad(api.providers);
  const [editing, setEditing] = useState<Provider | "new" | null>(null);
  const [err, setErr] = useState("");
  const [redirect, setRedirect] = useState("");
  return (
    <Page title={t("nav_providers")} actions={<button onClick={() => setEditing("new")}>{t("add")}</button>}>
      <ErrorText error={error || err} />
      {redirect && (
        <p className="note">
          {t("redirectUri")} <code>{redirect}</code>
        </p>
      )}
      {!data ? (
        <p>{t("loading")}</p>
      ) : data.length === 0 ? (
        <p className="muted">{t("none")}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("name")}</th>
              <th>{t("kind")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data.map((p) => (
              <tr key={p.id} className={p.enabled ? "" : "dim"}>
                <td>
                  <strong>{p.name}</strong>
                  <div className="muted small mono">{p.issuer}</div>
                </td>
                <td>{p.kind}</td>
                <td className="actions">
                  <button className="secondary" onClick={() => setEditing(p)}>
                    {t("edit")}
                  </button>
                  <button
                    className="danger"
                    onClick={async () => (await confirmDeleteProvider(p, data)) && (await run(() => api.deleteProvider(p.id), setErr)) && reload()}
                  >
                    {t("delete")}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {editing && (
        <ProviderForm
          provider={editing === "new" ? undefined : editing}
          onClose={() => setEditing(null)}
          onSaved={(uri) => {
            setEditing(null);
            setRedirect(uri);
            reload();
          }}
        />
      )}
    </Page>
  );
}

// Deleting a provider ends sign-in through it; deleting the last enabled one leaves
// only root able to sign in, so that one has to be confirmed by typing its name.
function confirmDeleteProvider(p: Provider, all: Provider[]) {
  const last = p.enabled && !all.some((o) => o.id !== p.id && o.enabled);
  return confirmAction({
    title: t("deleteTitle").replace("{name}", p.name),
    body: (
      <>
        <p>{t(last ? "providerLastImpact" : "providerDeleteImpact").replace("{name}", p.name)}</p>
        <p>{t("cannotUndo")}</p>
      </>
    ),
    confirmLabel: t("deleteConfirm"),
    danger: true,
    typeToConfirm: last ? p.name : undefined,
  });
}

function tenantOf(p?: Provider): string {
  const m = p?.issuer.match(/login\.microsoftonline\.com\/([^/]+)\//);
  return m ? m[1] : "";
}

function ProviderForm({ provider, onClose, onSaved }: { provider?: Provider; onClose: () => void; onSaved: (redirectUri: string) => void }) {
  const [kind, setKind] = useState<Kind>(provider?.kind ?? "microsoft");
  const [name, setName] = useState(provider?.name ?? "");
  const [tenant, setTenant] = useState(tenantOf(provider));
  const [issuer, setIssuer] = useState(provider?.kind === "oidc" ? provider.issuer : "");
  const [clientId, setClientId] = useState(provider?.clientId ?? "");
  const [clientSecret, setClientSecret] = useState("");
  const [enabled, setEnabled] = useState(provider?.enabled ?? true);
  const [err, setErr] = useState("");
  const dirty =
    kind !== (provider?.kind ?? "microsoft") ||
    name !== (provider?.name ?? "") ||
    tenant !== tenantOf(provider) ||
    issuer !== (provider?.kind === "oidc" ? provider.issuer : "") ||
    clientId !== (provider?.clientId ?? "") ||
    clientSecret !== "" ||
    enabled !== (provider?.enabled ?? true);
  async function save() {
    let uri = "";
    const ok = await run(async () => {
      uri = (await api.saveProvider(provider?.id ?? "", { kind, name, tenant, issuer, clientId, clientSecret, enabled })).redirectUri;
    }, setErr);
    if (ok) onSaved(uri);
  }
  return (
    <Modal title={provider ? `${t("edit")}: ${provider.name}` : t("add")} onClose={onClose} dirty={dirty}>
      <ErrorText error={err} />
      <Field label={t("kind")}>
        <select value={kind} onChange={(e) => setKind(e.target.value as Kind)}>
          <option value="microsoft">Microsoft Entra ID</option>
          <option value="google">Google</option>
          <option value="oidc">OpenID Connect</option>
        </select>
      </Field>
      <Field label={t("name")}>
        <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Microsoft 365" />
      </Field>
      {kind === "microsoft" && (
        <Field label={t("tenant")}>
          <input value={tenant} onChange={(e) => setTenant(e.target.value)} />
        </Field>
      )}
      {kind === "oidc" && (
        <Field label={t("issuer")}>
          <input value={issuer} onChange={(e) => setIssuer(e.target.value)} placeholder="https://" />
        </Field>
      )}
      <Field label="Client ID">
        <input value={clientId} onChange={(e) => setClientId(e.target.value)} />
      </Field>
      <Field label={t("clientSecret")}>
        <input type="password" value={clientSecret} placeholder={provider ? t("keepSecret") : ""} onChange={(e) => setClientSecret(e.target.value)} />
      </Field>
      <label className="check">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> {t("enabled")}
      </label>
      <div className="buttons">
        <button onClick={save}>{t("save")}</button>
        <button className="secondary" onClick={async () => (await confirmDiscard(dirty)) && onClose()}>
          {t("cancel")}
        </button>
      </div>
    </Modal>
  );
}
