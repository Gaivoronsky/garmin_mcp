"""GARMIN_MCP_OAUTH_PASSWORD turns the HTTP server into a single-user OAuth server."""

import base64
import hashlib
import json
import os
import stat
from unittest.mock import Mock
from urllib.parse import parse_qs, urlparse

import pytest
from mcp.server.fastmcp import FastMCP
from starlette.testclient import TestClient

import garmin_mcp
from garmin_mcp import oauth

PASSWORD = "correct horse battery staple"
PUBLIC_URL = "https://garmin.example.com"
REDIRECT = "https://claude.ai/api/mcp/auth_callback"
VERIFIER = "v" * 64
CHALLENGE = (
    base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()
)

_ENV = (
    "GARMIN_MCP_HOST", "GARMIN_MCP_PORT", "GARMIN_MCP_HTTP_TOKEN",
    "GARMIN_MCP_STATELESS_HTTP", "GARMIN_ENABLED_TOOLS", "GARMIN_DISABLED_TOOLS",
    "GARMIN_MCP_OAUTH_PASSWORD", "GARMIN_MCP_OAUTH_PASSWORD_FILE",
    "GARMIN_MCP_PUBLIC_URL", "GARMIN_MCP_OAUTH_STATE", "GARMIN_TOOL_PROFILE",
)


@pytest.fixture
def env(monkeypatch, tmp_path):
    for name in _ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GARMIN_MCP_OAUTH_STATE", str(tmp_path / "state" / "oauth.json"))
    monkeypatch.setattr(garmin_mcp, "init_api", lambda _email, _password: Mock())
    return monkeypatch


@pytest.fixture
def oauth_env(env):
    env.setenv("GARMIN_MCP_OAUTH_PASSWORD", PASSWORD)
    env.setenv("GARMIN_MCP_PUBLIC_URL", PUBLIC_URL)
    return env


def _build(monkeypatch, transport="streamable-http"):
    built = {}

    def capture_run(self, **_kwargs):
        built["app"] = self.streamable_http_app() if transport == "streamable-http" else self.sse_app()

    monkeypatch.setenv("GARMIN_MCP_TRANSPORT", transport)
    monkeypatch.setattr(FastMCP, "run", capture_run)
    garmin_mcp.main()
    return built["app"]


def _client(app):
    # The public hostname as Host: what a reverse proxy forwards.
    return TestClient(app, base_url=PUBLIC_URL, follow_redirects=False)


def _register(client):
    response = client.post(
        "/register",
        json={
            "client_name": "Claude",
            "redirect_uris": [REDIRECT],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["client_id"]


def _start_authorization(client, client_id, state="xyz"):
    response = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
            "state": state,
        },
    )
    assert response.status_code == 302, response.text
    location = urlparse(response.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == f"{PUBLIC_URL}/oauth/login"
    return parse_qs(location.query)["txn"][0]


def _approve(client, txn, password=PASSWORD):
    return client.post("/oauth/login", data={"txn": txn, "password": password})


def _code_from(response):
    assert response.status_code == 302, response.text
    location = urlparse(response.headers["location"])
    assert response.headers["location"].startswith(REDIRECT)
    query = parse_qs(location.query)
    assert query["state"] == ["xyz"]
    return query["code"][0]


def _exchange(client, client_id, code, verifier=VERIFIER):
    return client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": REDIRECT,
        },
    )


def _sign_in(client):
    client_id = _register(client)
    code = _code_from(_approve(client, _start_authorization(client, client_id)))
    tokens = _exchange(client, client_id, code)
    assert tokens.status_code == 200, tokens.text
    return client_id, tokens.json()


def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_metadata_advertises_the_public_endpoints(oauth_env):
    with _client(_build(oauth_env)) as client:
        server = client.get("/.well-known/oauth-authorization-server").json()
        resource = client.get("/.well-known/oauth-protected-resource/mcp").json()

    assert server["issuer"].rstrip("/") == PUBLIC_URL
    assert server["authorization_endpoint"] == f"{PUBLIC_URL}/authorize"
    assert server["token_endpoint"] == f"{PUBLIC_URL}/token"
    assert server["registration_endpoint"] == f"{PUBLIC_URL}/register"
    assert "S256" in server["code_challenge_methods_supported"]
    assert resource["resource"] == f"{PUBLIC_URL}/mcp"
    assert [a.rstrip("/") for a in resource["authorization_servers"]] == [PUBLIC_URL]


def test_mcp_requires_a_token_and_points_at_the_metadata(oauth_env):
    with _client(_build(oauth_env)) as client:
        anonymous = client.post("/mcp", json={})
        garbage = client.post("/mcp", json={}, headers=_bearer("not-a-token"))
        probe = client.get("/healthz")
        ready = client.get("/readyz")

    assert anonymous.status_code == 401
    assert "resource_metadata=" in anonymous.headers["WWW-Authenticate"]
    assert garbage.status_code == 401
    assert probe.status_code == 200
    assert ready.status_code in (200, 503)


def test_full_flow_issues_a_working_token(oauth_env):
    with _client(_build(oauth_env)) as client:
        _client_id, tokens = _sign_in(client)
        response = client.post("/mcp", json={}, headers=_bearer(tokens["access_token"]))

    assert tokens["token_type"] == "Bearer"
    assert tokens["expires_in"] == oauth.ACCESS_TOKEN_TTL
    assert tokens["refresh_token"]
    # The handshake rejects an empty body, but auth let it through.
    assert response.status_code not in (401, 403, 421)


def test_public_hostname_is_accepted_when_bound_to_loopback(oauth_env):
    """Behind a reverse proxy the Host header is the public name, not localhost."""
    oauth_env.setenv("GARMIN_MCP_HOST", "127.0.0.1")
    with _client(_build(oauth_env)) as client:
        _client_id, tokens = _sign_in(client)
        response = client.post(
            "/mcp",
            headers={**_bearer(tokens["access_token"]), "Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )

    assert response.status_code != 421


def test_login_page_shows_the_client_and_escapes_its_name(oauth_env):
    with _client(_build(oauth_env)) as client:
        registered = client.post(
            "/register",
            json={
                "client_name": "<script>alert(1)</script>",
                "redirect_uris": [REDIRECT],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            },
        ).json()
        page = client.get("/oauth/login", params={"txn": _start_authorization(client, registered["client_id"])})

    assert page.status_code == 200
    assert "<script>alert(1)" not in page.text
    assert "&lt;script&gt;" in page.text
    assert "claude.ai" in page.text
    assert page.headers["X-Frame-Options"] == "DENY"
    assert page.headers["Cache-Control"] == "no-store"


def test_wrong_password_issues_no_code(oauth_env):
    with _client(_build(oauth_env)) as client:
        client_id = _register(client)
        txn = _start_authorization(client, client_id)
        wrong = _approve(client, txn, "wrong password!")
        # The request survives a typo: the right password still works.
        right = _approve(client, txn)

    assert wrong.status_code == 401
    assert "location" not in wrong.headers
    assert "Wrong password" in wrong.text
    assert _code_from(right)


def test_unknown_or_reused_txn_is_rejected(oauth_env):
    with _client(_build(oauth_env)) as client:
        client_id = _register(client)
        txn = _start_authorization(client, client_id)
        _code_from(_approve(client, txn))
        reused = _approve(client, txn)
        unknown_get = client.get("/oauth/login", params={"txn": "nope"})
        unknown_post = _approve(client, "nope")

    assert reused.status_code == 400
    assert unknown_get.status_code == 400
    assert unknown_post.status_code == 400


def test_repeated_wrong_passwords_lock_the_form(oauth_env):
    with _client(_build(oauth_env)) as client:
        client_id = _register(client)
        txn = _start_authorization(client, client_id)
        for _ in range(oauth.LOCKOUT_THRESHOLD):
            assert _approve(client, txn, "wrong password!").status_code == 401
        locked = _approve(client, txn)

    assert locked.status_code == 429
    assert "location" not in locked.headers


def test_code_is_single_use_and_bound_to_the_pkce_verifier(oauth_env):
    with _client(_build(oauth_env)) as client:
        client_id = _register(client)
        code = _code_from(_approve(client, _start_authorization(client, client_id)))
        bad_verifier = _exchange(client, client_id, code, "w" * 64)
        first = _exchange(client, client_id, code)
        replay = _exchange(client, client_id, code)

    assert bad_verifier.status_code == 400
    assert first.status_code == 200
    assert replay.status_code == 400


def test_refresh_rotates_both_tokens(oauth_env):
    with _client(_build(oauth_env)) as client:
        client_id, tokens = _sign_in(client)
        refresh = {"grant_type": "refresh_token", "client_id": client_id,
                   "refresh_token": tokens["refresh_token"]}
        renewed = client.post("/token", data=refresh)
        replay = client.post("/token", data=refresh)
        old_access = client.post("/mcp", json={}, headers=_bearer(tokens["access_token"]))
        new_access = client.post("/mcp", json={}, headers=_bearer(renewed.json()["access_token"]))

    assert renewed.status_code == 200
    assert renewed.json()["refresh_token"] != tokens["refresh_token"]
    assert replay.status_code == 400
    assert old_access.status_code == 401
    assert new_access.status_code != 401


def test_revoked_token_stops_working(oauth_env):
    # A confidential client: the SDK's /revoke requires a client_secret field.
    with _client(_build(oauth_env)) as client:
        registered = client.post(
            "/register",
            json={
                "client_name": "Claude",
                "redirect_uris": [REDIRECT],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            },
        ).json()
        creds = {"client_id": registered["client_id"], "client_secret": registered["client_secret"]}
        code = _code_from(_approve(client, _start_authorization(client, creds["client_id"])))
        tokens = client.post(
            "/token",
            data={**creds, "grant_type": "authorization_code", "code": code,
                  "code_verifier": VERIFIER, "redirect_uri": REDIRECT},
        ).json()
        revoked = client.post("/revoke", data={**creds, "token": tokens["access_token"]})
        after = client.post("/mcp", json={}, headers=_bearer(tokens["access_token"]))
        refresh = client.post(
            "/token",
            data={**creds, "grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]},
        )

    assert revoked.status_code == 200
    assert after.status_code == 401
    assert refresh.status_code == 400


def test_tokens_survive_a_restart_and_are_stored_hashed(oauth_env):
    with _client(_build(oauth_env)) as client:
        _client_id, tokens = _sign_in(client)

    state_path = os.environ["GARMIN_MCP_OAUTH_STATE"]
    raw = open(state_path).read()
    assert tokens["access_token"] not in raw
    assert tokens["refresh_token"] not in raw
    assert stat.S_IMODE(os.stat(state_path).st_mode) == 0o600
    assert json.loads(raw)["clients"]

    with _client(_build(oauth_env)) as client:
        response = client.post("/mcp", json={}, headers=_bearer(tokens["access_token"]))
    assert response.status_code != 401


def test_expired_access_token_is_rejected(tmp_path):
    now = [1_000_000.0]
    config = oauth.OAuthConfig(PUBLIC_URL, PASSWORD, str(tmp_path / "s.json"))
    provider = oauth.SinglePasswordOAuthProvider(config, clock=lambda: now[0])
    with provider._lock:
        token = provider._issue("client", [], None)

    import asyncio

    assert asyncio.run(provider.load_access_token(token.access_token)) is not None
    now[0] += oauth.ACCESS_TOKEN_TTL + 1
    assert asyncio.run(provider.load_access_token(token.access_token)) is None


def test_corrupt_state_file_starts_empty(tmp_path, capsys):
    path = tmp_path / "s.json"
    path.write_text("{not json")
    provider = oauth.SinglePasswordOAuthProvider(oauth.OAuthConfig(PUBLIC_URL, PASSWORD, str(path)))
    assert provider._clients == {}
    assert "ignoring unreadable OAuth state file" in capsys.readouterr().err


def test_sse_transport_is_protected_too(oauth_env):
    with _client(_build(oauth_env, "sse")) as client:
        anonymous = client.post("/messages/", json={})
        resource = client.get("/.well-known/oauth-protected-resource/sse").json()

    assert anonymous.status_code == 401
    assert resource["resource"] == f"{PUBLIC_URL}/sse"


def test_oauth_is_off_by_default(env):
    with _client(_build(env)) as client:
        assert client.post("/mcp", json={}).status_code != 401
        assert client.get("/oauth/login").status_code == 404


def test_password_can_come_from_a_file(env, tmp_path):
    secret = tmp_path / "pw"
    secret.write_text(PASSWORD + "\n")
    env.setenv("GARMIN_MCP_OAUTH_PASSWORD_FILE", str(secret))
    env.setenv("GARMIN_MCP_PUBLIC_URL", PUBLIC_URL)
    with _client(_build(env)) as client:
        _sign_in(client)


@pytest.mark.parametrize(
    "password, public_url, http_token, expected",
    [
        (PASSWORD, "", "", "GARMIN_MCP_PUBLIC_URL is not"),
        ("", PUBLIC_URL, "", "GARMIN_MCP_OAUTH_PASSWORD is not"),
        ("short", PUBLIC_URL, "", "at least"),
        (PASSWORD, "http://garmin.example.com", "", "must use https://"),
        (PASSWORD, "https://garmin.example.com/mcp", "", "origin only"),
        (PASSWORD, "garmin.example.com", "", "Invalid GARMIN_MCP_PUBLIC_URL"),
        (PASSWORD, PUBLIC_URL, "static-token", "mutually exclusive"),
    ],
)
def test_unsafe_configuration_refuses_to_start(env, capsys, password, public_url, http_token, expected):
    env.setenv("GARMIN_MCP_OAUTH_PASSWORD", password)
    env.setenv("GARMIN_MCP_PUBLIC_URL", public_url)
    env.setenv("GARMIN_MCP_HTTP_TOKEN", http_token)
    with pytest.raises(SystemExit) as exit_info:
        _build(env)
    assert exit_info.value.code == 1
    assert expected in capsys.readouterr().err


def test_localhost_may_use_plain_http(env):
    env.setenv("GARMIN_MCP_PUBLIC_URL", "http://localhost:8000")
    assert oauth.resolve_oauth_config(PASSWORD).public_url == "http://localhost:8000"


def test_stdio_ignores_oauth_settings(oauth_env):
    oauth_env.setenv("GARMIN_MCP_TRANSPORT", "stdio")
    ran = {}
    oauth_env.setattr(FastMCP, "run", lambda self, **kwargs: ran.update(kwargs))
    garmin_mcp.main()
    assert ran == {"transport": "stdio"}
