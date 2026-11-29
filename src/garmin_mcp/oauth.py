"""Single-user OAuth 2.1 authorization server for the HTTP transports.

claude.ai, Claude Desktop and the Claude mobile apps reach a remote MCP server
from Anthropic's cloud and authenticate with OAuth: a static bearer header
(GARMIN_MCP_HTTP_TOKEN) is only configurable there for a limited set of
organizations. With GARMIN_MCP_OAUTH_PASSWORD and GARMIN_MCP_PUBLIC_URL set the
server becomes its own authorization server:

* The MCP SDK serves the protocol endpoints (/authorize, /token, /register,
  /revoke and the RFC 8414 / RFC 9728 metadata documents) and enforces PKCE.
* This module supplies the storage behind them and the one piece the SDK
  leaves open: who is allowed to approve an authorization request. There is
  a single resource owner, the person whose Garmin account the server holds,
  and they prove it by typing the password on /oauth/login.

Clients register themselves (RFC 7591), so registering one grants nothing: no
token is issued until the password has been entered for that request.

Tokens are opaque random strings. Only their SHA-256 digests are written to
the state file, so a leaked file does not yield usable credentials.
"""

import hashlib
import hmac
import html
import json
import os
import secrets
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlparse

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

LOGIN_PATH = "/oauth/login"

MIN_PASSWORD_LENGTH = 12
ACCESS_TOKEN_TTL = 60 * 60
REFRESH_TOKEN_TTL = 60 * 24 * 60 * 60
AUTH_CODE_TTL = 5 * 60
PENDING_TTL = 10 * 60

# Registration is unauthenticated, so bound what strangers can make us store.
MAX_CLIENTS = 200
MAX_PENDING = 500

# After this many consecutive wrong passwords the form locks, doubling each
# time up to the cap. One user, so the lock is global rather than per address
# (behind a reverse proxy every request shares the proxy's address anyway).
LOCKOUT_THRESHOLD = 5
LOCKOUT_BASE_SECONDS = 60
LOCKOUT_MAX_SECONDS = 60 * 60

DEFAULT_STATE_PATH = "~/.garmin-mcp/oauth_state.json"

_LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


@dataclass(frozen=True)
class OAuthConfig:
    public_url: str  # externally visible origin, no trailing slash
    password: str
    state_path: str


class LoginError(Exception):
    """A login attempt that must not issue a code. ``status`` is the HTTP code."""

    def __init__(self, message: str, status: int):
        super().__init__(message)
        self.status = status


def resolve_oauth_config(password: str | None) -> OAuthConfig | None:
    """Build the OAuth config from the environment; None when OAuth is off.

    ``password`` is GARMIN_MCP_OAUTH_PASSWORD (or the contents of its _FILE
    twin), already read by the caller. Raises ValueError on a half-configured
    or unsafe setup so the server refuses to start instead of serving an
    endpoint that looks protected and is not.
    """
    public_url = os.getenv("GARMIN_MCP_PUBLIC_URL", "").strip().rstrip("/")
    password = (password or "").strip()
    if not password and not public_url:
        return None
    if not password:
        raise ValueError(
            "GARMIN_MCP_PUBLIC_URL is set but GARMIN_MCP_OAUTH_PASSWORD is not; "
            "set both to enable OAuth, or neither."
        )
    if not public_url:
        raise ValueError(
            "GARMIN_MCP_OAUTH_PASSWORD is set but GARMIN_MCP_PUBLIC_URL is not; "
            "set it to the HTTPS origin clients use, e.g. https://garmin.example.com"
        )
    if os.getenv("GARMIN_MCP_HTTP_TOKEN", "").strip():
        raise ValueError(
            "GARMIN_MCP_OAUTH_PASSWORD and GARMIN_MCP_HTTP_TOKEN are mutually "
            "exclusive; choose OAuth or the static bearer token."
        )
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"GARMIN_MCP_OAUTH_PASSWORD must be at least {MIN_PASSWORD_LENGTH} "
            "characters; it is the only thing between the internet and the "
            "Garmin account. Generate one with `openssl rand -base64 24`."
        )
    parsed = urlparse(public_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(
            f"Invalid GARMIN_MCP_PUBLIC_URL {public_url!r}; expected an origin "
            "such as https://garmin.example.com"
        )
    if parsed.path or parsed.query or parsed.fragment:
        raise ValueError(
            f"Invalid GARMIN_MCP_PUBLIC_URL {public_url!r}; give the origin only, "
            "without a path (the server adds /mcp itself)."
        )
    if parsed.scheme != "https" and parsed.hostname not in _LOCAL_HOSTS:
        raise ValueError(
            "GARMIN_MCP_PUBLIC_URL must use https:// (plain http is accepted "
            "for localhost only)."
        )
    state_path = os.path.expanduser(
        os.getenv("GARMIN_MCP_OAUTH_STATE", "").strip() or DEFAULT_STATE_PATH
    )
    return OAuthConfig(public_url=public_url, password=password, state_path=state_path)


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class SinglePasswordOAuthProvider:
    """Storage and approval for the SDK's OAuth endpoints. One resource owner."""

    def __init__(self, config: OAuthConfig, clock=time.time):
        self._config = config
        self._clock = clock
        self._lock = threading.Lock()
        # Persisted: registered clients and issued tokens (by digest).
        self._clients: dict[str, dict] = {}
        self._access: dict[str, dict] = {}
        self._refresh: dict[str, dict] = {}
        # In memory only: both are short-lived and safe to lose on restart.
        self._pending: dict[str, dict] = {}
        self._codes: dict[str, AuthorizationCode] = {}
        self._failures = 0
        self._locked_until = 0.0
        self._load()

    # --- persistence ---------------------------------------------------------

    def _load(self) -> None:
        try:
            with open(self._config.state_path, "r", encoding="utf-8") as fh:
                state = json.load(fh)
        except FileNotFoundError:
            return
        except (OSError, ValueError) as exc:
            # Starting empty only costs a re-login; refusing to start would
            # take the server down over a file it can regenerate.
            print(
                f"WARNING: ignoring unreadable OAuth state file "
                f"'{self._config.state_path}': {exc}",
                file=sys.stderr,
            )
            return
        if isinstance(state, dict):
            self._clients = dict(state.get("clients") or {})
            self._access = dict(state.get("access") or {})
            self._refresh = dict(state.get("refresh") or {})

    def _save(self) -> None:
        """Write the state atomically, owner-readable only. Caller holds the lock."""
        directory = os.path.dirname(self._config.state_path) or "."
        os.makedirs(directory, mode=0o700, exist_ok=True)
        payload = {
            "clients": self._clients,
            "access": self._access,
            "refresh": self._refresh,
        }
        fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".oauth_state.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:  # mkstemp: mode 0600
                json.dump(payload, fh)
            os.replace(tmp_path, self._config.state_path)
        except BaseException:
            _unlink_quietly(tmp_path)
            raise

    def _prune(self) -> bool:
        """Drop expired entries. Returns True when persisted state changed."""
        now = self._clock()
        changed = False
        for store in (self._access, self._refresh):
            for key in [k for k, v in store.items() if v["expires_at"] < now]:
                del store[key]
                changed = True
        for key in [k for k, v in self._pending.items() if v["expires_at"] < now]:
            del self._pending[key]
        for key in [k for k, v in self._codes.items() if v.expires_at < now]:
            del self._codes[key]
        return changed

    # --- clients -------------------------------------------------------------

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        with self._lock:
            raw = self._clients.get(client_id)
        return OAuthClientInformationFull.model_validate(raw) if raw else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        with self._lock:
            self._prune()
            if len(self._clients) >= MAX_CLIENTS:
                self._evict_idle_clients()
            if len(self._clients) >= MAX_CLIENTS:
                raise RegistrationError(
                    "invalid_client_metadata", "Too many registered clients."
                )
            self._clients[client_info.client_id] = client_info.model_dump(
                mode="json", exclude_none=True
            )
            self._save()

    def _evict_idle_clients(self) -> None:
        """Forget the oldest clients that hold no live token."""
        in_use = {v["client_id"] for v in self._access.values()}
        in_use |= {v["client_id"] for v in self._refresh.values()}
        in_use |= {v["client_id"] for v in self._pending.values()}
        in_use |= {code.client_id for code in self._codes.values()}
        idle = sorted(
            (cid for cid in self._clients if cid not in in_use),
            key=lambda cid: self._clients[cid].get("client_id_issued_at") or 0,
        )
        for cid in idle[: max(1, len(self._clients) - MAX_CLIENTS // 2)]:
            del self._clients[cid]

    # --- authorization -------------------------------------------------------

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        """Park the request and send the browser to the password form."""
        with self._lock:
            self._prune()
            if len(self._pending) >= MAX_PENDING:
                raise AuthorizeError(
                    "temporarily_unavailable", "Too many pending sign-ins; retry shortly."
                )
            txn = secrets.token_urlsafe(32)
            self._pending[txn] = {
                "client_id": client.client_id,
                "client_name": client.client_name,
                "params": params,
                "expires_at": self._clock() + PENDING_TTL,
            }
        return f"{self._config.public_url}{LOGIN_PATH}?txn={txn}"

    def pending_request(self, txn: str) -> dict | None:
        """The parked authorization request for ``txn``, or None if unknown/expired."""
        with self._lock:
            self._prune()
            return self._pending.get(txn)

    def complete_login(self, txn: str, password: str) -> str:
        """Check the password for a parked request; return the client redirect URL.

        Raises LoginError when the request is unknown, the form is locked, or
        the password is wrong.
        """
        with self._lock:
            self._prune()
            pending = self._pending.get(txn)
            if pending is None:
                raise LoginError(
                    "This sign-in request has expired. Start again from Claude.", 400
                )
            now = self._clock()
            if now < self._locked_until:
                wait = int(self._locked_until - now) + 1
                raise LoginError(
                    f"Too many wrong passwords. Try again in {wait} seconds.", 429
                )
            if not hmac.compare_digest(
                password.encode("utf-8"), self._config.password.encode("utf-8")
            ):
                self._failures += 1
                if self._failures >= LOCKOUT_THRESHOLD:
                    exponent = self._failures - LOCKOUT_THRESHOLD
                    self._locked_until = now + min(
                        LOCKOUT_BASE_SECONDS * (2**exponent), LOCKOUT_MAX_SECONDS
                    )
                print("OAuth: wrong password on the sign-in form.", file=sys.stderr)
                raise LoginError("Wrong password.", 401)

            self._failures = 0
            self._locked_until = 0.0
            del self._pending[txn]
            params: AuthorizationParams = pending["params"]
            code = secrets.token_urlsafe(32)
            self._codes[code] = AuthorizationCode(
                code=code,
                scopes=params.scopes or [],
                expires_at=now + AUTH_CODE_TTL,
                client_id=pending["client_id"],
                code_challenge=params.code_challenge,
                redirect_uri=params.redirect_uri,
                redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
                resource=params.resource,
            )
            print(
                f"OAuth: sign-in approved for client "
                f"{pending['client_name'] or pending['client_id']!r}.",
                file=sys.stderr,
            )
        return construct_redirect_uri(
            str(params.redirect_uri), code=code, state=params.state
        )

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        with self._lock:
            self._prune()
            code = self._codes.get(authorization_code)
        if code is None or code.client_id != client.client_id:
            return None
        return code

    # --- tokens --------------------------------------------------------------

    def _issue(self, client_id: str, scopes: list[str], resource: str | None) -> OAuthToken:
        """Mint and store an access/refresh pair. Caller holds the lock."""
        now = int(self._clock())
        access_token = secrets.token_urlsafe(32)
        refresh_token = secrets.token_urlsafe(32)
        access_key, refresh_key = _digest(access_token), _digest(refresh_token)
        self._access[access_key] = {
            "client_id": client_id,
            "scopes": scopes,
            "resource": resource,
            "expires_at": now + ACCESS_TOKEN_TTL,
        }
        self._refresh[refresh_key] = {
            "client_id": client_id,
            "scopes": scopes,
            "resource": resource,
            "expires_at": now + REFRESH_TOKEN_TTL,
            "access": access_key,
        }
        self._save()
        return OAuthToken(
            access_token=access_token,
            token_type="Bearer",
            expires_in=ACCESS_TOKEN_TTL,
            scope=" ".join(scopes) or None,
            refresh_token=refresh_token,
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        with self._lock:
            # Single use: a replayed code finds nothing to exchange.
            if self._codes.pop(authorization_code.code, None) is None:
                raise TokenError("invalid_grant", "Authorization code already used.")
            return self._issue(
                client.client_id, authorization_code.scopes, authorization_code.resource
            )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        with self._lock:
            self._prune()
            record = self._refresh.get(_digest(refresh_token))
        if record is None or record["client_id"] != client.client_id:
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=record["client_id"],
            scopes=record["scopes"],
            expires_at=record["expires_at"],
        )

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        with self._lock:
            record = self._refresh.pop(_digest(refresh_token.token), None)
            if record is None:
                raise TokenError("invalid_grant", "Refresh token already used.")
            # Rotate: the old pair stops working the moment the new one exists.
            self._access.pop(record.get("access"), None)
            return self._issue(client.client_id, scopes, record.get("resource"))

    async def load_access_token(self, token: str) -> AccessToken | None:
        with self._lock:
            record = self._access.get(_digest(token))
            if record is None:
                return None
            if record["expires_at"] < self._clock():
                return None
        return AccessToken(
            token=token,
            client_id=record["client_id"],
            scopes=record["scopes"],
            expires_at=record["expires_at"],
            resource=record.get("resource"),
        )

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        key = _digest(token.token)
        with self._lock:
            refresh = self._refresh.pop(key, None)
            if refresh is not None:
                self._access.pop(refresh.get("access"), None)
            elif self._access.pop(key, None) is not None:
                for refresh_key in [
                    k for k, v in self._refresh.items() if v.get("access") == key
                ]:
                    del self._refresh[refresh_key]
            else:
                return
            self._save()


def _unlink_quietly(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


# --- sign-in page ------------------------------------------------------------

_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Garmin MCP sign-in</title>
<style>
  body {{ font-family: system-ui, sans-serif; background: #f4f4f2; color: #1a1a1a;
         margin: 0; padding: 16px; }}
  main {{ max-width: 380px; margin: 12vh auto 0; background: #fff; padding: 24px;
         border-radius: 12px; box-shadow: 0 1px 4px rgba(0,0,0,.12); }}
  h1 {{ font-size: 1.25rem; margin: 0 0 12px; }}
  p {{ line-height: 1.45; margin: 0 0 14px; }}
  .error {{ color: #a12020; font-weight: 600; }}
  label {{ display: block; font-weight: 600; margin-bottom: 6px; }}
  input {{ width: 100%; box-sizing: border-box; padding: 11px; font-size: 1rem;
          border: 1px solid #999; border-radius: 8px; }}
  button {{ width: 100%; margin-top: 14px; padding: 12px; font-size: 1rem; border: 0;
           border-radius: 8px; background: #1a1a1a; color: #fff; cursor: pointer; }}
  @media (prefers-color-scheme: dark) {{
    body {{ background: #161616; color: #eee; }}
    main {{ background: #232323; box-shadow: none; }}
    input {{ background: #161616; color: #eee; border-color: #666; }}
    button {{ background: #eee; color: #161616; }}
    .error {{ color: #ff8a8a; }}
  }}
</style>
</head>
<body>
<main>
<h1>Garmin MCP sign-in</h1>
{body}
</main>
</body>
</html>
"""

_FORM = """<p><strong>{client}</strong> is asking for full read and write access to
your Garmin Connect data through this server. After you approve, it returns to
<strong>{redirect_host}</strong>.</p>
{error}
<form method="post" action="{action}">
<input type="hidden" name="txn" value="{txn}">
<label for="password">Server password</label>
<input id="password" name="password" type="password" autocomplete="current-password"
       required autofocus>
<button type="submit">Approve access</button>
</form>
"""

_PAGE_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; "
        "base-uri 'none'"
    ),
}


def _render(body: str, status: int):
    from starlette.responses import HTMLResponse

    return HTMLResponse(_PAGE.format(body=body), status_code=status, headers=_PAGE_HEADERS)


def _message(text: str, status: int):
    return _render(f'<p class="error">{html.escape(text)}</p>', status)


def _form(pending: dict, txn: str, error: str | None, status: int):
    params: AuthorizationParams = pending["params"]
    return _render(
        _FORM.format(
            client=html.escape(pending["client_name"] or "An MCP client"),
            redirect_host=html.escape(params.redirect_uri.host or str(params.redirect_uri)),
            error=f'<p class="error">{html.escape(error)}</p>' if error else "",
            action=LOGIN_PATH,
            txn=html.escape(txn, quote=True),
        ),
        status,
    )


def install_login_route(fastmcp, provider: SinglePasswordOAuthProvider) -> None:
    """Serve the password form that approves a parked authorization request."""
    from starlette.requests import Request
    from starlette.responses import RedirectResponse

    @fastmcp.custom_route(LOGIN_PATH, methods=["GET", "POST"])
    async def oauth_login(request: Request):
        expired = "This sign-in request has expired. Start again from Claude."
        if request.method == "GET":
            txn = request.query_params.get("txn", "")
            pending = provider.pending_request(txn)
            if pending is None:
                return _message(expired, 400)
            return _form(pending, txn, None, 200)

        form = await request.form()
        txn = str(form.get("txn") or "")
        password = str(form.get("password") or "")
        pending = provider.pending_request(txn)
        if pending is None:
            return _message(expired, 400)
        try:
            redirect_url = provider.complete_login(txn, password)
        except LoginError as exc:
            return _form(pending, txn, str(exc), exc.status)
        return RedirectResponse(
            redirect_url, status_code=302, headers={"Cache-Control": "no-store"}
        )
