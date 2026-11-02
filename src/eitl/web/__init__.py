"""The EITL web service (optional; `uv sync --group web`): server-rendered pages
and a JSON API over the register's commands, OpenID Connect sign-in, and a
fresh sign-in at every signature. The core library never imports this package.

- `config`: identity providers, per-profile access, the governed people table.
- `oidc`: the relying party (code + PKCE) and ID token verification.
- `auth`: server-side sessions, sign-in flows, the register's identity adapter.
- `app`: the ASGI application; `python -m eitl.web` serves it with uvicorn.
"""
