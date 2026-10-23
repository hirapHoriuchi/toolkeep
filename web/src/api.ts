// Typed client for the gateway's admin API. Requests carry the session cookie; the
// server checks permissions on every call.

export interface Me {
  email: string;
  root: boolean;
  actions: string[];
}

export interface HeaderField {
  header: string;
  label?: string;
  secret?: boolean;
}

export interface AuthConfig {
  type?: "" | "oauth_user" | "oauth_client" | "user_headers";
  clientId?: string;
  scopes?: string[];
  authorizationServer?: string;
  fields?: HeaderField[];
}

export interface Server {
  name: string;
  url: string;
  timeout?: string;
  headers?: Record<string, string>;
  auth?: AuthConfig;
  source: "file" | "admin";
  enabled: boolean;
  secretHeaderKeys: string[] | null;
  hasClientSecret: boolean;
  tools: number;
}

export interface ServerInput {
  name: string;
  url: string;
  timeout?: string;
  headers?: Record<string, string>;
  auth?: AuthConfig;
  enabled: boolean;
  /** Secrets per kind; a kind left out keeps what is stored. */
  secrets?: { headers?: Record<string, string>; clientSecret?: string };
}

export interface Tool {
  server: string;
  name: string;
  title?: string;
  description?: string;
}

export interface Toolset {
  ID: string;
  Name: string;
  Description: string;
  Items: string[];
  policyId: string;
}

export interface Group {
  ID: string;
  Name: string;
  Description: string;
  Members: string[];
}

export interface Policy {
  ID: string;
  Name: string;
  Description: string;
  Document: unknown;
  Builtin: boolean;
}

export interface Attachment {
  policyId: string;
  principalType: "user" | "group";
  principalId: string;
}

export interface User {
  id: string;
  email: string;
  displayName: string;
  root: boolean;
  disabled: boolean;
  groups: string[];
}

export interface Provider {
  id: string;
  kind: "google" | "microsoft" | "oidc";
  name: string;
  issuer: string;
  clientId: string;
  enabled: boolean;
}

export interface Skill {
  name: string;
  description: string;
  item: string;
  files: string[];
}

export interface AuditEvent {
  id: number;
  at: string;
  actorId?: string;
  actorEmail: string;
  action: string;
  target: string;
  outcome: "ok" | "denied" | "failed";
  remote: string;
  details: unknown;
}

/** Directory holds the names every admin page may show, whatever its permissions. */
export interface Directory {
  users: Pick<User, "id" | "email" | "root" | "disabled">[];
  groups: Pick<Group, "ID" | "Name" | "Description">[];
  toolsets: Pick<Toolset, "ID" | "Name" | "Description" | "policyId">[];
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch("/api/admin" + path, {
    method,
    credentials: "same-origin",
    headers: body === undefined ? {} : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401) {
    location.href = "/login?next=" + encodeURIComponent(location.pathname + location.hash);
    throw new ApiError(401, "sign in first");
  }
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, (data as { error?: string }).error ?? res.statusText);
  return data as T;
}

const enc = encodeURIComponent;

export const api = {
  me: () => call<Me>("GET", "/me"),
  directory: () => call<Directory>("GET", "/directory"),

  servers: () => call<Server[]>("GET", "/servers"),
  createServer: (s: ServerInput) => call<{ name: string }>("POST", "/servers", s),
  updateServer: (s: ServerInput) => call<{ name: string }>("PUT", "/servers/" + enc(s.name), s),
  deleteServer: (name: string) => call<void>("DELETE", "/servers/" + enc(name)),

  tools: (q: string, server: string, offset: number, limit: number) =>
    call<{ total: number; items: Tool[] }>(
      "GET",
      `/tools?q=${enc(q)}&server=${enc(server)}&offset=${offset}&limit=${limit}`,
    ),

  skills: () => call<Skill[]>("GET", "/skills"),
  toolsets: () => call<Toolset[]>("GET", "/toolsets"),
  saveToolset: (id: string, t: { name: string; description: string; items: string[] }) =>
    id ? call<{ id: string }>("PUT", "/toolsets/" + enc(id), t) : call<{ id: string }>("POST", "/toolsets", t),
  deleteToolset: (id: string) => call<void>("DELETE", "/toolsets/" + enc(id)),

  groups: () => call<Group[]>("GET", "/groups"),
  saveGroup: (id: string, g: { name: string; description: string; members: string[] }) =>
    id ? call<{ id: string }>("PUT", "/groups/" + enc(id), g) : call<{ id: string }>("POST", "/groups", g),
  deleteGroup: (id: string) => call<void>("DELETE", "/groups/" + enc(id)),

  policies: () => call<Policy[]>("GET", "/policies"),
  savePolicy: (id: string, p: { name: string; description: string; document: unknown }) =>
    id ? call<{ id: string }>("PUT", "/policies/" + enc(id), p) : call<{ id: string }>("POST", "/policies", p),
  deletePolicy: (id: string) => call<void>("DELETE", "/policies/" + enc(id)),
  attachments: () => call<Attachment[]>("GET", "/attachments"),
  setAttachment: (a: Attachment, attached: boolean) => call<void>("PUT", "/attachments", { ...a, attached }),

  users: () => call<User[]>("GET", "/users"),
  addUser: (email: string, displayName: string) => call<{ id: string }>("POST", "/users", { email, displayName }),
  updateUser: (id: string, patch: { disabled?: boolean; unlinkSSO?: boolean }) =>
    call<void>("PATCH", "/users/" + enc(id), patch),
  userAccess: (id: string) =>
    call<{ tools: { server: string; tool: string; allowedBy: string[] }[]; perUserServers: string[] | null }>(
      "GET",
      "/users/" + enc(id) + "/access",
    ),
  toolAccess: (server: string, tool: string) =>
    call<{ id: string; email: string; allowedBy: string[] | null }[]>(
      "GET",
      "/tool-access/" + enc(server) + "/" + enc(tool),
    ),

  audit: (f: { q: string; action: string; outcome: string; before?: number }) =>
    call<{ events: AuditEvent[]; more: boolean }>(
      "GET",
      `/audit?q=${enc(f.q)}&action=${enc(f.action)}&outcome=${enc(f.outcome)}&before=${f.before ?? 0}`,
    ),

  providers: () => call<Provider[]>("GET", "/providers"),
  saveProvider: (
    id: string,
    p: { kind: string; name: string; tenant: string; issuer: string; clientId: string; clientSecret: string; enabled: boolean },
  ) =>
    id
      ? call<{ id: string; redirectUri: string }>("PUT", "/providers/" + enc(id), p)
      : call<{ id: string; redirectUri: string }>("POST", "/providers", p),
  deleteProvider: (id: string) => call<void>("DELETE", "/providers/" + enc(id)),
};
