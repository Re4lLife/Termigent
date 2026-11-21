"""Zero-config pairing auth for Termigent.

Termigent acts as a minimal OAuth 2.1 authorization server (dynamic client
registration + PKCE). MCP clients/bridges that support OAuth (e.g. mcp-remote)
run the flow automatically: the first connection opens a browser page asking
for a pairing code that is printed in the Termigent terminal. After pairing,
tokens are stored by the client and reused (and refreshed) with no user action.
Nobody has to generate or copy a key into a config file.
"""

import hashlib
import hmac
import html
import json
import os
import secrets
import time
from pathlib import Path
from urllib.parse import parse_qs

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

ACCESS_TTL = 7 * 24 * 3600
REFRESH_TTL = 90 * 24 * 3600
CODE_TTL = 300
PAIR_TTL = 300
MAX_ATTEMPTS = 5
MAX_PENDING = 10
MAX_CLIENTS = 100

YELLOW = "\033[33m"
GREEN = "\033[32m"
RESET = "\033[0m"


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _clean(text: str, limit: int = 60) -> str:
    return "".join(c for c in text if c.isprintable())[:limit] or "unknown client"


def _state_path() -> Path:
    base = os.environ.get("TERMIGENT_HOME") or str(Path.home() / ".termigent")
    return Path(base) / "auth.json"


class _Pending:
    def __init__(self, client, params, code):
        self.client = client
        self.params = params
        self.code = code
        self.attempts = 0
        self.expires = time.time() + PAIR_TTL


class PairingProvider:
    def __init__(self, public_url: str, path: Path | None = None):
        self.public_url = public_url
        self._path = path or _state_path()
        self._pending: dict[str, _Pending] = {}
        self._codes: dict[str, AuthorizationCode] = {}
        self._s = {"clients": {}, "access": {}, "refresh": {}}
        try:
            data = json.loads(self._path.read_text())
            for k in self._s:
                self._s[k] = data.get(k, {})
        except (OSError, ValueError):
            pass

    # ---- persistence -------------------------------------------------
    def _save(self) -> None:
        now = time.time()
        for kind in ("access", "refresh"):
            self._s[kind] = {
                k: v for k, v in self._s[kind].items() if v["expires_at"] > now
            }
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self._s, f)
        os.replace(tmp, self._path)

    def _expire(self) -> None:
        now = time.time()
        self._pending = {k: v for k, v in self._pending.items() if v.expires > now}
        self._codes = {k: v for k, v in self._codes.items() if v.expires_at > now}

    # ---- client registration ----------------------------------------
    async def get_client(self, client_id: str):
        data = self._s["clients"].get(client_id)
        return OAuthClientInformationFull(**data) if data else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        clients = self._s["clients"]
        clients[client_info.client_id] = client_info.model_dump(
            mode="json", exclude_none=True
        )
        while len(clients) > MAX_CLIENTS:
            clients.pop(next(iter(clients)))
        self._save()

    # ---- authorization (pairing) ------------------------------------
    async def authorize(self, client, params: AuthorizationParams) -> str:
        self._expire()
        if len(self._pending) >= MAX_PENDING:
            raise AuthorizeError(
                "temporarily_unavailable", "Too many pending pairing requests"
            )
        pid = secrets.token_urlsafe(24)
        code = f"{secrets.randbelow(10**8):08d}"
        self._pending[pid] = _Pending(client, params, code)
        name = _clean(client.client_name or "")
        print(
            f"{YELLOW}🔐 Pairing request from \"{name}\". "
            f"Code: {code[:4]}-{code[4:]} (valid {PAIR_TTL // 60} min){RESET}",
            flush=True,
        )
        return f"{self.public_url}/approve?pid={pid}"

    async def approve(self, request: Request) -> Response:
        self._expire()
        if request.method == "POST":
            body = parse_qs((await request.body()).decode(errors="ignore"))
            pid = (body.get("pid") or [""])[0]
            entered = "".join(c for c in (body.get("code") or [""])[0] if c.isdigit())
        else:
            pid = request.query_params.get("pid", "")
            entered = None
        pending = self._pending.get(pid)
        if pending is None:
            return _page("Request expired", "<p>Start the connection again from your client.</p>", 410)

        name = html.escape(_clean(pending.client.client_name or ""))
        if entered is not None:
            pending.attempts += 1
            if hmac.compare_digest(entered, pending.code):
                del self._pending[pid]
                return self._grant(pending)
            if pending.attempts >= MAX_ATTEMPTS:
                del self._pending[pid]
                print(f"{YELLOW}Pairing request cancelled: too many wrong codes.{RESET}", flush=True)
                return _page("Cancelled", "<p>Too many wrong codes. Start again from your client.</p>", 403)
            err = "<p style='color:#b00'>Wrong code, try again.</p>"
        else:
            err = ""
        form = (
            f"<p><b>{name}</b> wants to run shell commands on this machine.</p>"
            "<p>Enter the pairing code shown in the Termigent terminal.</p>"
            f"{err}<form method='post'><input type='hidden' name='pid' value='{html.escape(pid)}'>"
            "<input name='code' inputmode='numeric' autocomplete='off' autofocus "
            "style='font-size:1.4em;width:9em'> <button style='font-size:1.2em'>Pair</button></form>"
        )
        return _page("Pair with Termigent", form)

    def _grant(self, p: _Pending) -> Response:
        code = secrets.token_urlsafe(32)
        self._codes[code] = AuthorizationCode(
            code=code,
            scopes=p.params.scopes or [],
            expires_at=time.time() + CODE_TTL,
            client_id=p.client.client_id,
            code_challenge=p.params.code_challenge,
            redirect_uri=p.params.redirect_uri,
            redirect_uri_provided_explicitly=p.params.redirect_uri_provided_explicitly,
            resource=p.params.resource,
        )
        print(f"{GREEN}✅ Paired with \"{_clean(p.client.client_name or '')}\"{RESET}", flush=True)
        url = construct_redirect_uri(
            str(p.params.redirect_uri), code=code, state=p.params.state
        )
        return RedirectResponse(url, status_code=302, headers={"Cache-Control": "no-store"})

    # ---- code / token exchange --------------------------------------
    async def load_authorization_code(self, client, authorization_code: str):
        self._expire()
        c = self._codes.get(authorization_code)
        return c if c and c.client_id == client.client_id else None

    def _issue(self, client_id: str, scopes: list[str], resource: str | None) -> OAuthToken:
        gid = secrets.token_hex(8)
        access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        now = time.time()
        base = {"client_id": client_id, "scopes": scopes, "resource": resource, "gid": gid}
        self._s["access"][_h(access)] = {**base, "expires_at": int(now + ACCESS_TTL)}
        self._s["refresh"][_h(refresh)] = {**base, "expires_at": int(now + REFRESH_TTL)}
        self._save()
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=ACCESS_TTL,
            scope=" ".join(scopes) or None,
            refresh_token=refresh,
        )

    def _drop_gid(self, gid: str) -> None:
        for kind in ("access", "refresh"):
            self._s[kind] = {k: v for k, v in self._s[kind].items() if v["gid"] != gid}

    async def exchange_authorization_code(self, client, authorization_code) -> OAuthToken:
        self._codes.pop(authorization_code.code, None)
        return self._issue(client.client_id, authorization_code.scopes, authorization_code.resource)

    async def load_refresh_token(self, client, refresh_token: str):
        e = self._s["refresh"].get(_h(refresh_token))
        if not e or e["client_id"] != client.client_id or e["expires_at"] <= time.time():
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=e["client_id"],
            scopes=e["scopes"],
            expires_at=e["expires_at"],
            resource=e["resource"],
        )

    async def exchange_refresh_token(self, client, refresh_token, scopes: list[str]) -> OAuthToken:
        e = self._s["refresh"].get(_h(refresh_token.token))
        if not e:
            raise TokenError("invalid_grant", "unknown refresh token")
        self._drop_gid(e["gid"])
        granted = [s for s in scopes if s in refresh_token.scopes] or refresh_token.scopes
        return self._issue(client.client_id, granted, refresh_token.resource)

    async def load_access_token(self, token: str):
        e = self._s["access"].get(_h(token))
        if not e or e["expires_at"] <= time.time():
            return None
        return AccessToken(
            token=token,
            client_id=e["client_id"],
            scopes=e["scopes"],
            expires_at=e["expires_at"],
            resource=e["resource"],
        )

    async def revoke_token(self, token) -> None:
        h = _h(token.token)
        for kind in ("access", "refresh"):
            e = self._s[kind].get(h)
            if e:
                self._drop_gid(e["gid"])
                break
        self._save()


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    doc = (
        f"<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>"
        f"<title>{html.escape(title)}</title>"
        f"<body style='font-family:sans-serif;max-width:32em;margin:3em auto;padding:0 1em'>"
        f"<h2>{html.escape(title)}</h2>{body}</body>"
    )
    return HTMLResponse(
        doc,
        status_code=status,
        headers={
            "Cache-Control": "no-store",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        },
    )
