# Access control

Drawbridge decides every tool call, skill and administrative action with IAM-style
policies. Everything is denied by default; an `Allow` grants; a matching `Deny` always
wins.

## Building blocks

| | What it is |
| - | - |
| **User** | A person invited by e-mail, signing in through single sign-on or with a password and a second factor. |
| **Group** | A set of users ("who"). |
| **Tool set** | A named set of tools and skills ("what"), e.g. `wiki/get_*`, `ads/report_*`, `mgw:skill/code-review`. |
| **Policy** | A JSON document of Allow/Deny statements, attached to users or groups. |

Every tool set has a managed policy, `toolset-<name>`, that allows it. The **access
matrix** in the admin console attaches these to groups, so most access is a checkbox.
Under each box the matrix also names the group's other policies that already allow part
or all of the tool set, or deny part of it, so an empty box does not mean "no access".

## Policy documents

```json
{
  "statements": [
    { "effect": "Allow", "actions": ["mcp:CallTool"], "resources": ["mgw:server/wiki"] },
    { "effect": "Deny",  "actions": ["mcp:CallTool"], "resources": ["mgw:tool/wiki/delete_*"] },
    { "effect": "Allow", "actions": ["mcp:CallTool", "skill:Use"], "resources": ["mgw:toolset/ad-ops"] }
  ]
}
```

Resources:

| Resource | Means |
| - | - |
| `mgw:tool/SERVER/TOOL` | One tool; `*` wildcards allowed anywhere. |
| `mgw:server/SERVER` | Every tool of a server. |
| `mgw:toolset/NAME` | Every item of a tool set. |
| `mgw:skill/NAME` | An Agent Skill. |
| `mgw:admin` | The admin console. |
| `*` | Everything. |

Actions:

| Action | Allows |
| - | - |
| `mcp:CallTool` | Seeing and calling tools. |
| `skill:Use` | Seeing and reading skills. |
| `admin:AccessUI` | Opening the admin console (needed for every action below). |
| `admin:ManageServers` | Upstream servers. |
| `admin:ManageToolsets` | Tool sets and the tool catalog. |
| `admin:ManageGroups` | Groups and their members. |
| `admin:ManagePolicies` | Policies, attachments and the access matrix. |
| `admin:ManageUsers` | Users, and the "who can use what" lookups. |
| `admin:IssueTokens` | Issuing personal access tokens for users (see below). |
| `admin:ManageSSO` | Identity providers (rename or disable only; see below). |
| `admin:ViewAuditLog` | The audit log. |

Built-in policies: `AdministratorAccess` (every admin action) and `AllTools` (every tool).

Users only ever see the tools they may call. When a policy changes, connected clients
are told through `notifications/tools/list_changed` and calls are checked again when
they arrive.

## Administrators

Root can do everything. Other administrators hold `admin:*` actions through policies,
and cannot raise anyone's administrative rights, including their own. Only root may:

- create, change, delete, attach or detach a policy that mentions any `admin:` action
  (as Allow or Deny, directly or through a wildcard);
- change the members of, or delete, a group that carries such a policy;
- add identity providers, enable them, or change their issuer, client or secret;
- disable the root account;
- issue a personal access token for another user who holds any `admin:` action.

These checks run inside the same database transaction as the change.

`admin:ManageUsers` also lists a user's personal access tokens (never the tokens
themselves) and revokes them, for example one that may have leaked, without disabling
the user. Issuing a token needs `admin:IssueTokens` as well: the issuer sees the token
once and could act as that user with it, so it is kept apart from managing users.
Administrators with `admin:IssueTokens` may issue tokens for themselves: such a token
has their own access and opens only the MCP endpoint, not the admin console.

## Managing access as code

The same rules can be applied from a file, which suits review in Git:

```sh
drawbridge access export > access.json        # current rules
drawbridge access apply -f access.json -prune  # make the rules match the file
drawbridge access check ann@example.com wiki/search   # explain a decision
```

```json
{
  "groups":   [{ "name": "marketing", "members": ["ann@example.com"] }],
  "toolsets": [{ "name": "ad-ops", "items": ["ads/*", "wiki/get_*", "mgw:skill/campaign-review"] }],
  "policies": [{ "name": "AdOps", "document": { "statements": [
                 { "effect": "Allow", "actions": ["mcp:CallTool", "skill:Use"], "resources": ["mgw:toolset/ad-ops"] }] } }],
  "attachments": [{ "policy": "AdOps", "group": "marketing" }]
}
```

Tool sets applied from a file get their managed policy too, so the access matrix can
grant them; `-prune` removes the managed policies of the tool sets it removes.

Policy names starting with `toolset-` are reserved for tool sets.
