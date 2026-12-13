import { useEffect, useState, type ComponentType } from "react";
import { api } from "./api";
import { t } from "./i18n";
import { ConfirmHost, ErrorText, useLoad } from "./ui";
import { Audit } from "./pages/Audit";
import { Groups } from "./pages/Groups";
import { Matrix } from "./pages/Matrix";
import { Policies } from "./pages/Policies";
import { Providers } from "./pages/Providers";
import { Servers } from "./pages/Servers";
import { Skills } from "./pages/Skills";
import { Tools } from "./pages/Tools";
import { Toolsets } from "./pages/Toolsets";
import { Users } from "./pages/Users";

interface Route {
  path: string;
  label: Parameters<typeof t>[0];
  action: string; // the admin action the page needs
  page: ComponentType;
}

const routes: Route[] = [
  { path: "servers", label: "nav_servers", action: "admin:ManageServers", page: Servers },
  { path: "tools", label: "nav_tools", action: "admin:ManageToolsets", page: Tools },
  { path: "toolsets", label: "nav_toolsets", action: "admin:ManageToolsets", page: Toolsets },
  { path: "skills", label: "nav_skills", action: "admin:ManageToolsets", page: Skills },
  { path: "groups", label: "nav_groups", action: "admin:ManageGroups", page: Groups },
  { path: "matrix", label: "nav_matrix", action: "admin:ManagePolicies", page: Matrix },
  { path: "policies", label: "nav_policies", action: "admin:ManagePolicies", page: Policies },
  { path: "users", label: "nav_users", action: "admin:ManageUsers", page: Users },
  { path: "providers", label: "nav_providers", action: "admin:ManageSSO", page: Providers },
  { path: "audit", label: "nav_audit", action: "admin:ViewAuditLog", page: Audit },
];

function useHash(): string {
  const [hash, setHash] = useState(location.hash.slice(2));
  useEffect(() => {
    const on = () => setHash(location.hash.slice(2));
    addEventListener("hashchange", on);
    return () => removeEventListener("hashchange", on);
  }, []);
  return hash;
}

export function App() {
  const { data: me, error } = useLoad(api.me);
  const hash = useHash();
  if (!me) return <main className="center">{error ? <ErrorText error={error} /> : <p>{t("loading")}</p>}</main>;

  const allowed = routes.filter((r) => me.root || me.actions.includes(r.action));
  const current = allowed.find((r) => r.path === hash) ?? allowed[0];
  const Page = current?.page;
  return (
    <div className="shell">
      <nav>
        <div className="brand">Drawbridge</div>
        {allowed.map((r) => (
          <a key={r.path} href={"#/" + r.path} className={r === current ? "active" : ""}>
            {t(r.label)}
          </a>
        ))}
        <div className="me">
          <span className="muted small">{t("signedIn")}</span>
          <span className="small">{me.email}</span>
          <a href="/account" className="small">
            {t("account")}
          </a>
          <form method="post" action="/logout">
            <button type="submit" className="secondary small">
              {t("signOut")}
            </button>
          </form>
        </div>
      </nav>
      <main>{Page ? <Page /> : <p className="muted">{t("none")}</p>}</main>
      <ConfirmHost />
    </div>
  );
}
