"""Single-service HTTP app with MCP and embedded OAuth endpoints."""

from __future__ import annotations

from contextlib import AsyncExitStack, asynccontextmanager
from datetime import timedelta
from pathlib import Path
from secrets import token_urlsafe
from typing import Any
from urllib.parse import urlencode
from urllib.request import Request as UrlRequest
from urllib.request import urlopen
import asyncio
import json

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Mount, Route

from repolens.audit import AuditLogger
from repolens.auth.feishu import explain_stored_fields, normalize_feishu_profile
from repolens.auth.models import AuthorizationCode as LocalAuthorizationCode
from repolens.auth.oauth import (
    AuditIdentityMiddleware,
    RepoLensTokenVerifier,
    StateSigner,
    bootstrap_static_clients,
    build_redirect_uri,
    parse_basic_auth_header,
    resolve_audience,
    resolve_issuer,
    validate_client_secret,
)
from repolens.auth.store import AuthStore, utcnow
from repolens.auth.tokens import TokenManager
from repolens.config import AppConfig, load_config
from repolens.mcp_server import create_service, resolve_config_path


def create_http_app(config_path: str | Path, host: str = "127.0.0.1", port: int = 18765) -> Starlette:
    """Create the Starlette app that hosts OAuth and MCP endpoints."""
    config_path = resolve_config_path(config_path)
    config = load_config(config_path)
    if not config.auth.enabled:
        raise RuntimeError("HTTP auth app requires [auth].enabled = true in the RepoLens config.")
    if not config.auth.feishu.enabled:
        raise RuntimeError("HTTP auth app requires [auth.feishu].enabled = true in the RepoLens config.")
    if not config.auth.session_secret:
        raise RuntimeError("HTTP auth app requires [auth].session_secret.")
    if not config.auth.signing_key:
        raise RuntimeError("HTTP auth app requires [auth].signing_key.")
    if not config.auth.base_url:
        raise RuntimeError("HTTP auth app requires [auth].base_url.")

    service = create_service(config_path)
    audit = service.audit
    store = AuthStore(config.auth.sqlite_path)
    store.initialize()
    bootstrap_static_clients(store, config.auth)

    issuer = resolve_issuer(config.auth)
    audience = resolve_audience(config.auth)
    token_manager = TokenManager(
        issuer=issuer,
        audience=audience,
        signing_key=config.auth.signing_key,
        access_ttl_seconds=config.auth.token_ttl_seconds,
        refresh_ttl_seconds=config.auth.refresh_token_ttl_seconds,
        store=store,
    )
    state_signer = StateSigner(config.auth.session_secret)
    feishu_client = FeishuClient(config)
    mcp = _create_http_mcp_server(service, issuer=issuer, resource_server_url=config.auth.base_url, token_manager=token_manager, host=host, port=port)
    mcp.settings.streamable_http_path = "/"
    mcp_app = AuditIdentityMiddleware(mcp.streamable_http_app(), audit=audit, token_manager=token_manager)

    @asynccontextmanager
    async def lifespan(app: Starlette):
        async with AsyncExitStack() as stack:
            await stack.enter_async_context(mcp.session_manager.run())
            yield

    async def oauth_metadata(_: Request) -> Response:
        base = config.auth.base_url.rstrip("/")
        return JSONResponse(
            {
                "issuer": issuer,
                "authorization_endpoint": f"{base}/authorize",
                "token_endpoint": f"{base}/token",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
                "code_challenge_methods_supported": ["S256", "plain"],
                "scopes_supported": sorted({scope for client in config.auth.clients for scope in client.scopes} or {"repolens.read"}),
            }
        )

    async def healthz(_: Request) -> Response:
        return JSONResponse({"ok": True, "auth_enabled": True, "base_url": config.auth.base_url})

    async def auth_info(_: Request) -> Response:
        return JSONResponse(explain_stored_fields(config.auth))

    async def authorize(request: Request) -> Response:
        _enforce_https_if_needed(request, config)
        params = request.query_params
        if params.get("response_type") != "code":
            return _oauth_error("unsupported_response_type", "Only response_type=code is supported.", status_code=400)

        client_id = params.get("client_id")
        redirect_uri = params.get("redirect_uri")
        if not client_id or not redirect_uri:
            return _oauth_error("invalid_request", "client_id and redirect_uri are required.", status_code=400)

        client = store.get_client(client_id)
        if client is None:
            return _oauth_error("unauthorized_client", "Unknown OAuth client.", status_code=401)
        if redirect_uri not in client.redirect_uris:
            return _oauth_error("invalid_request", "redirect_uri is not registered for this client.", status_code=400)

        requested_scope = params.get("scope") or " ".join(client.scopes)
        if not _scope_subset(requested_scope, client.scopes):
            return _oauth_error("invalid_scope", "Requested scope is not allowed for this client.", status_code=400)

        resource = params.get("resource") or audience
        state = state_signer.sign(
            {
                "client_id": client.client_id,
                "redirect_uri": redirect_uri,
                "requested_scope": requested_scope,
                "resource": resource,
                "client_state": params.get("state"),
                "code_challenge": params.get("code_challenge"),
                "code_challenge_method": params.get("code_challenge_method", "plain"),
            }
        )
        target = feishu_client.build_authorize_url(state)
        return RedirectResponse(target, status_code=302)

    async def feishu_callback(request: Request) -> Response:
        _enforce_https_if_needed(request, config)
        error = request.query_params.get("error")
        if error:
            return PlainTextResponse(f"Feishu login failed: {error}", status_code=400)

        code = request.query_params.get("code")
        signed_state = request.query_params.get("state")
        if not code or not signed_state:
            return PlainTextResponse("Missing code or state.", status_code=400)

        try:
            state = state_signer.verify(signed_state)
        except ValueError as exc:
            return PlainTextResponse(str(exc), status_code=400)

        profile = await feishu_client.exchange_code_for_profile(code)
        normalized = normalize_feishu_profile(profile, config.auth)
        user = store.upsert_user(**normalized)
        auth_code = LocalAuthorizationCode(
            code=token_urlsafe(32),
            client_id=str(state["client_id"]),
            user_id=user.user_id,
            redirect_uri=str(state["redirect_uri"]),
            code_challenge=_optional_str(state.get("code_challenge")),
            code_challenge_method=_optional_str(state.get("code_challenge_method")),
            scope=str(state["requested_scope"]),
            resource=_optional_str(state.get("resource")),
            expires_at=utcnow() + timedelta(minutes=10),
            created_at=utcnow(),
        )
        store.put_authorization_code(auth_code)

        redirect_target = build_redirect_uri(
            auth_code.redirect_uri,
            code=auth_code.code,
            state=_optional_str(state.get("client_state")),
        )
        return RedirectResponse(redirect_target, status_code=302)

    async def token(request: Request) -> Response:
        _enforce_https_if_needed(request, config)
        form = _parse_form_body(await request.body())
        header_client_id, header_client_secret = parse_basic_auth_header(request.headers.get("authorization"))
        client_id = header_client_id or form.get("client_id")
        client_secret = header_client_secret if header_client_id else form.get("client_secret")
        if not client_id:
            return _oauth_error("invalid_client", "client authentication is required.", status_code=401)

        client = store.get_client(client_id)
        if client is None or not validate_client_secret(client, client_secret):
            return _oauth_error("invalid_client", "Invalid client credentials.", status_code=401)

        grant_type = form.get("grant_type")
        if grant_type == "authorization_code":
            code = form.get("code")
            redirect_uri = form.get("redirect_uri")
            if not code or not redirect_uri:
                return _oauth_error("invalid_request", "code and redirect_uri are required.", status_code=400)
            authorization_code = store.pop_authorization_code(code)
            if authorization_code is None:
                return _oauth_error("invalid_grant", "Unknown authorization code.", status_code=400)
            if authorization_code.client_id != client.client_id:
                return _oauth_error("invalid_grant", "Authorization code was issued to a different client.", status_code=400)
            if authorization_code.redirect_uri != redirect_uri:
                return _oauth_error("invalid_grant", "redirect_uri mismatch.", status_code=400)
            if authorization_code.expires_at <= utcnow():
                return _oauth_error("invalid_grant", "Authorization code has expired.", status_code=400)
            if authorization_code.code_challenge:
                verifier = form.get("code_verifier")
                if not verifier or not _pkce_matches(
                    verifier,
                    authorization_code.code_challenge,
                    authorization_code.code_challenge_method or "plain",
                ):
                    return _oauth_error("invalid_grant", "code_verifier is invalid.", status_code=400)
            user = store.get_user(authorization_code.user_id)
            if user is None:
                return _oauth_error("invalid_grant", "User no longer exists.", status_code=400)
            access_token = token_manager.issue_access_token(user, client.client_id, authorization_code.scope, authorization_code.resource)
            refresh_token, _ = token_manager.issue_refresh_token(user, client.client_id, authorization_code.scope, authorization_code.resource)
            return JSONResponse(
                {
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": config.auth.token_ttl_seconds,
                    "refresh_token": refresh_token,
                    "scope": authorization_code.scope,
                }
            )

        if grant_type == "refresh_token":
            refresh_token = form.get("refresh_token")
            if not refresh_token:
                return _oauth_error("invalid_request", "refresh_token is required.", status_code=400)
            try:
                record = token_manager.rotate_refresh_token(refresh_token)
            except ValueError as exc:
                return _oauth_error("invalid_grant", str(exc), status_code=400)
            if record.client_id != client.client_id:
                return _oauth_error("invalid_grant", "Refresh token was issued to another client.", status_code=400)
            user = store.get_user(record.user_id)
            if user is None:
                return _oauth_error("invalid_grant", "User no longer exists.", status_code=400)
            scope = form.get("scope") or record.scope
            if not _scope_subset(scope, client.scopes):
                return _oauth_error("invalid_scope", "Requested scope is not allowed for this client.", status_code=400)
            access_token = token_manager.issue_access_token(user, client.client_id, scope, record.resource)
            new_refresh_token, _ = token_manager.issue_refresh_token(user, client.client_id, scope, record.resource)
            return JSONResponse(
                {
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": config.auth.token_ttl_seconds,
                    "refresh_token": new_refresh_token,
                    "scope": scope,
                }
            )

        return _oauth_error("unsupported_grant_type", "Only authorization_code and refresh_token are supported.", status_code=400)

    app = Starlette(
        routes=[
            Route("/.well-known/oauth-authorization-server", oauth_metadata),
            Route("/authorize", authorize),
            Route(config.auth.feishu.redirect_path, feishu_callback),
            Route("/token", token, methods=["POST"]),
            Route("/auth/info", auth_info),
            Route("/healthz", healthz),
            Mount("/mcp", app=mcp_app),
        ],
        lifespan=lifespan,
    )
    return app


def _create_http_mcp_server(service, *, issuer: str, resource_server_url: str, token_manager: TokenManager, host: str, port: int):
    from mcp.server.auth.settings import AuthSettings
    from pydantic import AnyHttpUrl

    from repolens.mcp_server import build_mcp_server

    return build_mcp_server(
        service=service,
        host=host,
        port=port,
        json_response=True,
        stateless_http=True,
        token_verifier=RepoLensTokenVerifier(token_manager),
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(issuer),
            resource_server_url=AnyHttpUrl(resource_server_url),
            required_scopes=["repolens.read"],
        ),
    )


def _oauth_error(error: str, description: str, *, status_code: int) -> JSONResponse:
    return JSONResponse({"error": error, "error_description": description}, status_code=status_code)


def _parse_form_body(body: bytes) -> dict[str, str]:
    from urllib.parse import parse_qs

    parsed = parse_qs(body.decode("utf-8"), keep_blank_values=True)
    return {key: values[0] for key, values in parsed.items()}


def _scope_subset(requested: str, allowed: tuple[str, ...]) -> bool:
    requested_set = {scope for scope in requested.split() if scope}
    allowed_set = set(allowed)
    return requested_set.issubset(allowed_set)


def _pkce_matches(verifier: str, challenge: str, method: str) -> bool:
    if method.upper() == "S256":
        digest = sha256(verifier.encode("utf-8")).digest()
        encoded = urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        return encoded == challenge
    return verifier == challenge


def _enforce_https_if_needed(request: Request, config: AppConfig) -> None:
    if not config.auth.require_https:
        return
    if request.url.scheme == "https":
        return
    if request.url.hostname in {"127.0.0.1", "localhost"}:
        return
    raise RuntimeError("HTTPS is required for OAuth endpoints.")


def _optional_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


class FeishuClient:
    """Minimal Feishu OAuth client for server-side code exchange."""

    def __init__(self, config: AppConfig):
        self.config = config
        self.auth = config.auth
        self.feishu = config.auth.feishu

    def build_authorize_url(self, state: str) -> str:
        params = {
            "response_type": "code",
            "client_id": self.feishu.client_id,
            "app_id": self.feishu.client_id,
            "redirect_uri": self._redirect_uri(),
            "state": state,
            "scope": " ".join(self.feishu.scope),
        }
        return self.feishu.authorize_url + "?" + urlencode({key: value for key, value in params.items() if value})

    async def exchange_code_for_profile(self, code: str) -> dict[str, Any]:
        token_payload = await self._post_json(
            self.feishu.token_url,
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self._redirect_uri(),
                "client_id": self.feishu.client_id,
                "app_id": self.feishu.client_id,
                "client_secret": self.feishu.client_secret,
                "app_secret": self.feishu.client_secret,
            },
        )
        access_token = (
            _nested_get(token_payload, "access_token")
            or _nested_get(token_payload, "user_access_token")
            or _nested_get(token_payload, "data", "access_token")
            or _nested_get(token_payload, "data", "user_access_token")
        )
        if not access_token:
            raise RuntimeError("Feishu token response did not include a user access token.")
        return await self._get_json(self.feishu.userinfo_url, bearer=access_token)

    async def _post_json(self, url: str, payload: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps({key: value for key, value in payload.items() if value is not None}).encode("utf-8")
        headers = {"Content-Type": "application/json; charset=utf-8"}
        return await asyncio.to_thread(_urlopen_json, UrlRequest(url, data=body, headers=headers, method="POST"))

    async def _get_json(self, url: str, *, bearer: str | None = None) -> dict[str, Any]:
        headers = {"Accept": "application/json"}
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        return await asyncio.to_thread(_urlopen_json, UrlRequest(url, headers=headers, method="GET"))

    def _redirect_uri(self) -> str:
        return self.auth.base_url.rstrip("/") + self.feishu.redirect_path


def _urlopen_json(request: UrlRequest) -> dict[str, Any]:
    with urlopen(request, timeout=10) as response:
        return json.loads(response.read().decode("utf-8"))


def _nested_get(value: dict[str, Any], *keys: str) -> Any:
    current: Any = value
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current
