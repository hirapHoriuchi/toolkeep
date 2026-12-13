# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](../../security/advisories/new) for this repository, not in public
issues. Include the version, how to reproduce the problem and its impact. We aim to
acknowledge reports within a few working days and will credit reporters who wish to be
named.

## Supported versions

Security fixes are made for the latest release.

## Scope

Drawbridge is an authorization boundary: issues that let a user see or call tools,
skills or upstream credentials they were not granted, raise their administrative
rights, bypass sign-in, or read secrets are in scope. Denial of service through
legitimate heavy use is generally not.

## Deployment notes

- Serve the gateway over HTTPS and keep `DRAWBRIDGE_ENCRYPTION_KEY` secret and backed up.
- Give root a shared mailbox and a second factor; use it only to recover.
- Prefer per-user upstream credentials over shared ones where the upstream supports it.
- Personal access tokens are long-lived bearer secrets. Keep
  `DRAWBRIDGE_PERSONAL_TOKEN_MAX_DAYS` short, or set it to `0` if every client you use
  supports OAuth sign-in. Whoever issues a token sees it once and could act as its user,
  so grant `admin:IssueTokens` sparingly (administrators may issue tokens for
  themselves, but only root may issue them for other users with administrative
  rights), and hand tokens over through a channel you trust. Resetting a user's
  password or second factors revokes all of their tokens.
