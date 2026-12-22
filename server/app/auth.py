"""Single-user OAuth for the connector: one login password, Claude callbacks only."""

import hashlib
import hmac
import html
import json
import os
import re
import secrets
import time
from pathlib import Path

from mcp.server.auth.provider import (
    AccessToken, AuthorizationCode, AuthorizationParams,
    OAuthAuthorizationServerProvider, RefreshToken, RegistrationError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

SCOPE = "mail"
ALLOWED_REDIRECTS = {
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
}
# Claude Code finishes its login on a temporary port on the user's own computer.
LOOPBACK_REDIRECT = re.compile(r"http://(localhost|127\.0\.0\.1):\d{1,5}/callback")
ACCESS_TTL = 3600
REFRESH_TTL = 60 * 86400
ROTATION_GRACE = 120  # an old refresh token survives briefly in case a reply is lost
LOGIN_TTL = 600
MAX_FAILURES, FAILURE_WINDOW = 10, 900
MAX_CLIENTS = 200


def redirect_allowed(uri: str) -> bool:
    return uri in ALLOWED_REDIRECTS or LOOPBACK_REDIRECT.fullmatch(uri) is not None


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def check_password(password: str, path: Path) -> bool:
    """File format: salt_hex:scrypt_hex, written by setup.sh."""
    try:
        salt, expected = path.read_text().strip().split(":")
        actual = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**15, r=8, p=1,
                                maxmem=64 * 1024 * 1024)
        return hmac.compare_digest(actual, bytes.fromhex(expected))
    except (FileNotFoundError, ValueError):
        return False


class Provider(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    def __init__(self, base_url: str, state_file: Path, password_file: Path):
        self.base_url = base_url
        self.state_file = state_file
        self.password_file = password_file
        self.pending: dict[str, tuple[float, str, AuthorizationParams]] = {}
        self.codes: dict[str, AuthorizationCode] = {}
        self.failures: list[float] = []
        self.state = {"clients": {}, "access": {}, "refresh": {}}
        if state_file.exists():
            self.state = json.loads(state_file.read_text())

    def _save(self):
        now = time.time()
        for kind in ("access", "refresh"):
            self.state[kind] = {k: v for k, v in self.state[kind].items() if v["expires_at"] > now}
        tmp = self.state_file.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.state, f)
        os.replace(tmp, self.state_file)

    # --- clients ---
    async def get_client(self, client_id: str):
        data = self.state["clients"].get(client_id)
        return OAuthClientInformationFull.model_validate(data) if data else None

    async def register_client(self, client_info: OAuthClientInformationFull):
        uris = {str(u) for u in client_info.redirect_uris or []}
        if not uris or not all(redirect_allowed(u) for u in uris):
            raise RegistrationError("invalid_redirect_uri", "Only Claude callback addresses are allowed.")
        clients = self.state["clients"]
        if len(clients) >= MAX_CLIENTS:
            in_use = {t["client_id"] for t in self.state["refresh"].values()}
            for cid in [c for c in clients if c not in in_use][:MAX_CLIENTS // 2]:
                del clients[cid]
        clients[client_info.client_id] = client_info.model_dump(mode="json")
        self._save()

    # --- login ---
    async def authorize(self, client, params: AuthorizationParams) -> str:
        now = time.time()
        self.pending = {k: v for k, v in self.pending.items() if v[0] > now}
        while len(self.pending) >= 500:
            self.pending.pop(next(iter(self.pending)))
        txn = secrets.token_urlsafe(32)
        self.pending[txn] = (now + LOGIN_TTL, client.client_id, params)
        return f"{self.base_url}/login?txn={txn}"

    async def login(self, request: Request) -> Response:
        if request.method == "POST":
            form = await request.form()
            txn, password = str(form.get("txn", "")), str(form.get("password", ""))
        else:
            txn, password = request.query_params.get("txn", ""), None
        entry = self.pending.get(txn)
        now = time.time()
        if not entry or entry[0] < now:
            return self._page("This login has expired. Start again from Claude.", None, 400)
        if password is None:
            return self._page("", txn)
        self.failures = [t for t in self.failures if t > now - FAILURE_WINDOW]
        if len(self.failures) >= MAX_FAILURES:
            return self._page("Too many wrong passwords. Try again in 15 minutes.", txn, 429)
        if len(password) > 1024 or not check_password(password, self.password_file):
            self.failures.append(now)
            return self._page("Wrong password.", txn, 401)

        del self.pending[txn]
        _, client_id, params = entry
        code = secrets.token_urlsafe(32)
        self.codes = {k: v for k, v in self.codes.items() if v.expires_at > now}
        self.codes[code] = AuthorizationCode(
            code=code, scopes=[SCOPE], expires_at=now + 300, client_id=client_id,
            code_challenge=params.code_challenge, redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=params.resource,
        )
        return RedirectResponse(
            construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state),
            status_code=302, headers={"Cache-Control": "no-store"},
        )

    def _page(self, message: str, txn: str | None, status: int = 200) -> Response:
        form = "" if txn is None else f"""
<form method="post" action="/login"><input type="hidden" name="txn" value="{html.escape(txn)}">
<label>Connector password<br><input type="password" name="password" autocomplete="current-password" autofocus required></label>
<button>Allow access</button></form>"""
        return HTMLResponse(f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>iCloud mail connector</title>
<style>body{{font:16px system-ui;max-width:24rem;margin:15vh auto;padding:0 1rem}}
input,button{{font:inherit;padding:.6rem;width:100%;box-sizing:border-box;margin:.4rem 0}}</style>
<h1>iCloud mail connector</h1><p>Claude will be able to read and organize your mail. It can't send or permanently delete.</p>
<p role="alert"><b>{html.escape(message)}</b></p>{form}</html>""", status_code=status, headers={
            "Cache-Control": "no-store", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        })

    # --- tokens ---
    def _issue(self, client_id: str, scopes: list[str], resource: str | None) -> OAuthToken:
        access, refresh, now = secrets.token_urlsafe(32), secrets.token_urlsafe(32), int(time.time())
        common = {"client_id": client_id, "scopes": scopes, "resource": resource}
        self.state["access"][_hash(access)] = {**common, "expires_at": now + ACCESS_TTL}
        self.state["refresh"][_hash(refresh)] = {**common, "expires_at": now + REFRESH_TTL}
        self._save()
        return OAuthToken(access_token=access, token_type="Bearer", expires_in=ACCESS_TTL,
                          refresh_token=refresh, scope=" ".join(scopes))

    async def load_authorization_code(self, client, authorization_code: str):
        code = self.codes.get(authorization_code)
        return code if code and code.client_id == client.client_id else None

    async def exchange_authorization_code(self, client, authorization_code: AuthorizationCode):
        self.codes.pop(authorization_code.code, None)
        resource = str(authorization_code.resource) if authorization_code.resource else None
        return self._issue(client.client_id, authorization_code.scopes, resource)

    async def load_refresh_token(self, client, refresh_token: str):
        data = self.state["refresh"].get(_hash(refresh_token))
        if not data or data["client_id"] != client.client_id or data["expires_at"] < time.time():
            return None
        return RefreshToken(token=refresh_token, client_id=data["client_id"],
                            scopes=data["scopes"], expires_at=data["expires_at"])

    async def exchange_refresh_token(self, client, refresh_token: RefreshToken, scopes: list[str]):
        old = self.state["refresh"][_hash(refresh_token.token)]
        old["expires_at"] = min(old["expires_at"], int(time.time()) + ROTATION_GRACE)
        return self._issue(client.client_id, scopes or refresh_token.scopes, old["resource"])

    async def load_access_token(self, token: str):
        data = self.state["access"].get(_hash(token))
        if not data or data["expires_at"] < time.time():
            return None
        return AccessToken(token=token, client_id=data["client_id"], scopes=data["scopes"],
                           expires_at=data["expires_at"], resource=data["resource"])

    async def revoke_token(self, token):
        # Revoking either token signs that client out completely.
        for kind in ("access", "refresh"):
            self.state[kind] = {k: v for k, v in self.state[kind].items()
                                if v["client_id"] != token.client_id}
        self._save()
