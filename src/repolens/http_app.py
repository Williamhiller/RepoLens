"""Single-service HTTP app with MCP and embedded OAuth endpoints."""

from __future__ import annotations

from contextlib import AsyncExitStack, asynccontextmanager
from datetime import timedelta
from html import escape
from pathlib import Path
from secrets import token_urlsafe
from typing import Any
from urllib.parse import urlencode
import json

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Mount, Route

from repolens.admin import AdminService
from repolens.admin import mask_phone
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
from repolens.config import AppConfig
from repolens.mcp_server import build_mcp_server, create_service_with_overrides, resolve_config_path
from repolens.memory import MemoryStore
from repolens.repo_refresh import RepoRefreshScheduler


def create_http_app(
    config_path: str | Path,
    host: str = "127.0.0.1",
    port: int = 18765,
    search_backend: str | None = None,
) -> Starlette:
    """Create the Starlette app that hosts OAuth and MCP endpoints."""
    config_path = resolve_config_path(config_path)
    admin = AdminService(config_path)
    config = admin.config
    service = create_service_with_overrides(config_path, search_backend=search_backend)
    audit = service.audit
    auth_mode_enabled = config.auth.enabled
    session_signer = StateSigner(config.auth.session_secret or f"repolens-admin:{config_path}", ttl_seconds=60 * 60 * 24 * 7)
    scheduler: RepoRefreshScheduler | None = None

    def _ensure_oauth_runtime() -> tuple[AuthStore, TokenManager, StateSigner]:
        if not config.auth.session_secret:
            raise RuntimeError("HTTP auth app requires [auth].session_secret.")
        if not config.auth.signing_key:
            raise RuntimeError("HTTP auth app requires [auth].signing_key.")
        if not config.auth.base_url:
            raise RuntimeError("HTTP auth app requires [auth].base_url.")

        oauth_store = AuthStore(config.auth.sqlite_path)
        oauth_store.initialize()
        bootstrap_static_clients(oauth_store, config.auth)
        issuer = resolve_issuer(config.auth)
        audience = resolve_audience(config.auth)
        oauth_tokens = TokenManager(
            issuer=issuer,
            audience=audience,
            signing_key=config.auth.signing_key,
            access_ttl_seconds=config.auth.token_ttl_seconds,
            refresh_ttl_seconds=config.auth.refresh_token_ttl_seconds,
            store=oauth_store,
        )
        return oauth_store, oauth_tokens, StateSigner(config.auth.session_secret)

    if auth_mode_enabled:
        store, token_manager, state_signer = _ensure_oauth_runtime()
        issuer = resolve_issuer(config.auth)
        audience = resolve_audience(config.auth)
        mcp = _create_http_mcp_server(
            service,
            issuer=issuer,
            resource_server_url=config.auth.base_url,
            token_manager=token_manager,
            host=host,
            port=port,
        )
        mcp.settings.streamable_http_path = "/"
        mcp_app = AuditIdentityMiddleware(mcp.streamable_http_app(), audit=audit, token_manager=token_manager)
    else:
        store = None
        token_manager = None
        state_signer = None
        audience = None
        mcp = build_mcp_server(service=service, host=host, port=port, json_response=True, stateless_http=True)
        mcp.settings.streamable_http_path = "/"
        mcp_app = mcp.streamable_http_app()

    def refresh_runtime() -> None:
        nonlocal admin, config, audit, store, token_manager, state_signer, audience, scheduler

        admin.reload()
        config = admin.config
        refreshed = create_service_with_overrides(config_path, search_backend=search_backend)
        service.config = refreshed.config
        service.audit = refreshed.audit
        service.memory = MemoryStore(refreshed.config.memory)
        service._commit_cache = {}
        audit = service.audit
        if auth_mode_enabled:
            store, token_manager, state_signer = _ensure_oauth_runtime()
            audience = resolve_audience(config.auth)
        if scheduler is not None:
            scheduler.reset()

    @asynccontextmanager
    async def lifespan(app: Starlette):
        nonlocal scheduler
        async with AsyncExitStack() as stack:
            if mcp is not None:
                await stack.enter_async_context(mcp.session_manager.run())
            scheduler = RepoRefreshScheduler(admin, on_refresh=refresh_runtime)
            scheduler.start()
            yield
            if scheduler is not None:
                scheduler.stop()

    async def oauth_metadata(_: Request) -> Response:
        if not config.auth.enabled:
            return JSONResponse({"error": "auth_disabled"}, status_code=404)
        base = config.auth.base_url.rstrip("/")
        issuer = resolve_issuer(config.auth)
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
        return JSONResponse(
            {
                "ok": True,
                "auth_enabled": config.auth.enabled,
                "base_url": config.auth.base_url,
                "search_backend": config.search.backend,
                "fallback_backend": config.search.fallback_backend,
            }
        )

    async def auth_info(_: Request) -> Response:
        return JSONResponse(
            {
                "auth_enabled": config.auth.enabled,
                "provider": "local-name-phone",
                "stores_phone": True,
                "stores_name": True,
                "login_hint": "Users sign in with a name and phone number configured by the admin.",
                "search_backend": config.search.backend,
            }
        )

    async def auth_debug_callback(request: Request) -> Response:
        if not config.auth.enabled:
            return JSONResponse({"error": "auth_disabled"}, status_code=404)
        return HTMLResponse(
            _render_auth_debug_callback(
                code=request.query_params.get("code"),
                state=request.query_params.get("state"),
                error=request.query_params.get("error"),
                error_description=request.query_params.get("error_description"),
            )
        )

    async def authorize(request: Request) -> Response:
        if not config.auth.enabled or state_signer is None or store is None or audience is None:
            return JSONResponse({"error": "auth_disabled"}, status_code=404)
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
        return RedirectResponse("/auth/login?" + urlencode({"state": state}), status_code=303)

    async def auth_login_page(request: Request) -> Response:
        if not config.auth.enabled:
            return JSONResponse({"error": "auth_disabled"}, status_code=404)
        signed_state = request.query_params.get("state", "")
        if not signed_state or state_signer is None:
            return PlainTextResponse("Missing OAuth state.", status_code=400)
        try:
            state_signer.verify(signed_state)
        except ValueError as exc:
            return PlainTextResponse(str(exc), status_code=400)
        return HTMLResponse(_render_auth_login(error=request.query_params.get("error"), state=signed_state))

    async def auth_login(request: Request) -> Response:
        if not config.auth.enabled or state_signer is None or store is None:
            return JSONResponse({"error": "auth_disabled"}, status_code=404)
        _enforce_https_if_needed(request, config)
        form = _parse_form_body(await request.body())
        signed_state = form.get("state", "")
        if not signed_state:
            return PlainTextResponse("Missing OAuth state.", status_code=400)
        try:
            state = state_signer.verify(signed_state)
        except ValueError as exc:
            return PlainTextResponse(str(exc), status_code=400)

        matched = admin.find_auth_user(form.get("name", ""), form.get("phone", ""))
        if matched is None:
            return HTMLResponse(
                _render_auth_login(
                    error="姓名或手机号不在允许名单中。",
                    state=signed_state,
                    form_data={"name": form.get("name", ""), "phone": form.get("phone", "")},
                ),
                status_code=401,
            )

        provider_user_id = f"{matched['name']}::{matched['phone']}"
        user = store.upsert_user(
            provider="local",
            provider_user_id=provider_user_id,
            name=matched["name"],
            email=None,
            avatar_url=None,
            phone=matched["phone"],
            tenant_key=None,
            raw_profile_json=json.dumps({"provider": "local", "name": matched["name"], "phone": matched["phone"]}),
        )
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
        if not config.auth.enabled or store is None or token_manager is None:
            return JSONResponse({"error": "auth_disabled"}, status_code=404)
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

    async def admin_root(request: Request) -> Response:
        if not _is_admin_authenticated(request, session_signer):
            return RedirectResponse("/admin/login", status_code=303)
        return HTMLResponse(_render_admin_dashboard(admin, config, request))

    async def admin_login_page(request: Request) -> Response:
        if _is_admin_authenticated(request, session_signer):
            return RedirectResponse("/admin", status_code=303)
        return HTMLResponse(_render_admin_login(error=request.query_params.get("error")))

    async def admin_login(request: Request) -> Response:
        form = _parse_form_body(await request.body())
        password = form.get("password", "")
        if password != admin.get_admin_password():
            return HTMLResponse(_render_admin_login(error="密码不正确。"), status_code=401)
        admin.record_admin_event("admin_login")
        response = RedirectResponse("/admin", status_code=303)
        response.set_cookie(
            "repolens_admin_session",
            session_signer.sign({"role": "admin"}),
            httponly=True,
            samesite="lax",
            secure=False,
            max_age=60 * 60 * 24 * 7,
        )
        return response

    async def admin_logout(_: Request) -> Response:
        response = RedirectResponse("/admin/login", status_code=303)
        response.delete_cookie("repolens_admin_session")
        return response

    async def admin_add_repo(request: Request) -> Response:
        if not _is_admin_authenticated(request, session_signer):
            return RedirectResponse("/admin/login", status_code=303)
        form = _parse_form_body(await request.body())
        tags = [part.strip() for part in (form.get("tags") or "").split(",") if part.strip()]
        try:
            admin.add_repo(
                name=form.get("name", ""),
                root=form.get("root", ""),
                description=form.get("description", ""),
                guidance=form.get("guidance", ""),
                tags=tags,
                default_branch=form.get("default_branch") or None,
                auto_pull_enabled=_parse_checkbox(form, "auto_pull_enabled", default=True),
                auto_pull_interval_minutes=int(form.get("auto_pull_interval_minutes") or 60),
            )
            admin.record_admin_event("admin_add_repo", repo=form.get("name"), root=form.get("root"))
            refresh_runtime()
            return RedirectResponse("/admin?panel=repos&message=repo-added", status_code=303)
        except Exception as exc:
            return HTMLResponse(_render_admin_dashboard(admin, config, request, error=str(exc), form_data=form), status_code=400)

    async def admin_switch_branch(request: Request) -> Response:
        if not _is_admin_authenticated(request, session_signer):
            return RedirectResponse("/admin/login", status_code=303)
        form = _parse_form_body(await request.body())
        repo_name = form.get("repo", "")
        branch = form.get("branch", "")
        try:
            admin.switch_repo_branch(repo_name, branch)
            admin.record_admin_event("admin_switch_branch", repo=repo_name, branch=branch)
            refresh_runtime()
            return RedirectResponse("/admin?panel=repos&message=branch-switched", status_code=303)
        except Exception as exc:
            return HTMLResponse(_render_admin_dashboard(admin, config, request, error=str(exc)), status_code=400)

    async def admin_update_repo_settings(request: Request) -> Response:
        if not _is_admin_authenticated(request, session_signer):
            return RedirectResponse("/admin/login", status_code=303)
        form = _parse_form_body(await request.body())
        repo_name = form.get("repo", "")
        try:
            admin.update_repo_auto_pull(
                repo_name,
                enabled=_parse_checkbox(form, "auto_pull_enabled", default=False),
                interval_minutes=int(form.get("auto_pull_interval_minutes") or 60),
            )
            admin.record_admin_event(
                "admin_update_repo_settings",
                repo=repo_name,
                auto_pull_enabled=_parse_checkbox(form, "auto_pull_enabled", default=False),
                auto_pull_interval_minutes=form.get("auto_pull_interval_minutes"),
            )
            refresh_runtime()
            return RedirectResponse("/admin?panel=repos&message=repo-settings-updated", status_code=303)
        except Exception as exc:
            return HTMLResponse(_render_admin_dashboard(admin, config, request, error=str(exc)), status_code=400)

    async def admin_repull_branch(request: Request) -> Response:
        if not _is_admin_authenticated(request, session_signer):
            return RedirectResponse("/admin/login", status_code=303)
        form = _parse_form_body(await request.body())
        repo_name = form.get("repo", "")
        branch = form.get("branch", "")
        try:
            payload = admin.repull_repo_branch(repo_name, branch or None)
            admin.record_admin_event(
                "admin_repull_branch",
                repo=repo_name,
                branch=payload["branch"],
                commit=payload["commit"],
            )
            refresh_runtime()
            return RedirectResponse("/admin?panel=repos&message=branch-repulled", status_code=303)
        except Exception as exc:
            return HTMLResponse(_render_admin_dashboard(admin, config, request, error=str(exc)), status_code=400)

    async def admin_add_auth_user(request: Request) -> Response:
        if not _is_admin_authenticated(request, session_signer):
            return RedirectResponse("/admin/login", status_code=303)
        form = _parse_form_body(await request.body())
        try:
            admin.add_auth_user(name=form.get("name", ""), phone=form.get("phone", ""))
            admin.record_admin_event("admin_add_auth_user", name=form.get("name"), phone=mask_phone(form.get("phone", "")))
            refresh_runtime()
            return RedirectResponse("/admin?message=user-added", status_code=303)
        except Exception as exc:
            return HTMLResponse(_render_admin_dashboard(admin, config, request, error=str(exc), form_data=form), status_code=400)

    app = Starlette(
        routes=[
            Route("/admin", admin_root),
            Route("/admin/login", admin_login_page, methods=["GET"]),
            Route("/admin/login", admin_login, methods=["POST"]),
            Route("/admin/logout", admin_logout, methods=["POST"]),
            Route("/admin/repos", admin_add_repo, methods=["POST"]),
            Route("/admin/branch", admin_switch_branch, methods=["POST"]),
            Route("/admin/repo-settings", admin_update_repo_settings, methods=["POST"]),
            Route("/admin/repull", admin_repull_branch, methods=["POST"]),
            Route("/admin/users", admin_add_auth_user, methods=["POST"]),
            Route("/.well-known/oauth-authorization-server", oauth_metadata),
            Route("/authorize", authorize),
            Route("/auth/login", auth_login_page, methods=["GET"]),
            Route("/auth/login", auth_login, methods=["POST"]),
            Route("/auth/debug/callback", auth_debug_callback, methods=["GET"]),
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


def _is_admin_authenticated(request: Request, signer: StateSigner) -> bool:
    token = request.cookies.get("repolens_admin_session")
    if not token:
        return False
    try:
        payload = signer.verify(token)
    except ValueError:
        return False
    return payload.get("role") == "admin"


def _render_admin_login(*, error: str | None = None) -> str:
    error_html = f'<div class="alert error">{escape(error)}</div>' if error else ""
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>RepoLens Admin Login</title>
  <style>{_admin_css()}</style>
</head>
<body class="auth-page auth-page-centered">
  <main class="auth-layout auth-layout-login">
    <section class="auth-slogan">
      <p class="auth-slogan-kicker">RepoLens Internal Console</p>
      <p class="auth-slogan-text">统一维护远程登录白名单、项目目录、分支切换和审计日志。</p>
    </section>
    <section class="auth-panel auth-panel-login">
      <div class="auth-login-head">
        <h1>管理员登录</h1>
        <p>仅管理员可进入当前控制台。</p>
      </div>
      {error_html}
      <form method="post" action="/admin/login" class="form-stack">
        <label>
          <span>管理员密码</span>
          <input type="password" name="password" placeholder="输入密码" required autofocus>
        </label>
        <div class="form-actions form-actions-stretch">
          <button type="submit" class="button-primary button-block">进入后台</button>
        </div>
      </form>
    </section>
  </main>
</body>
</html>"""


def _render_auth_login(*, error: str | None = None, state: str, form_data: dict[str, str] | None = None) -> str:
    error_html = f'<div class="alert error">{escape(error)}</div>' if error else ""
    data = form_data or {}
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>RepoLens Sign In</title>
  <style>{_admin_css()}</style>
</head>
<body class="auth-page auth-page-centered">
  <main class="auth-layout auth-layout-login">
    <section class="auth-slogan">
      <p class="auth-slogan-kicker">RepoLens MCP Gateway</p>
      <p class="auth-slogan-text">面向远程 Agent 的只读代码访问入口，验证通过后会签发当前 MCP 会话所需授权。</p>
    </section>
    <section class="auth-panel auth-panel-login">
      <div class="auth-login-head">
        <h1>用户验证</h1>
        <p>输入预先登记的姓名和手机号继续授权。</p>
      </div>
      {error_html}
      <form method="post" action="/auth/login" class="form-stack">
        <input type="hidden" name="state" value="{escape(state)}">
        <label>
          <span>姓名</span>
          <input type="text" name="name" value="{escape(data.get('name', ''))}" placeholder="输入姓名" required autofocus>
        </label>
        <label>
          <span>手机号</span>
          <input type="tel" name="phone" value="{escape(data.get('phone', ''))}" placeholder="输入手机号" required>
        </label>
        <div class="form-actions form-actions-stretch">
          <button type="submit" class="button-primary button-block">继续授权</button>
        </div>
      </form>
    </section>
  </main>
</body>
</html>"""


def _render_auth_debug_callback(
    *,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
    error_description: str | None = None,
) -> str:
    status_title = "授权完成" if code and not error else "授权返回"
    description = "这个页面用于本地调试 OAuth 授权流程。" if code and not error else "如果授权失败，错误信息会直接显示在下面。"
    details = []
    if code:
        details.append(("Authorization Code", code))
    if state:
        details.append(("State", state))
    if error:
        details.append(("Error", error))
    if error_description:
        details.append(("Error Description", error_description))
    rows = "".join(
        f'<div class="debug-kv"><span>{escape(label)}</span><code>{escape(value)}</code></div>'
        for label, value in details
    ) or '<div class="empty-list-row">当前没有可展示的授权参数。</div>'
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>RepoLens OAuth Debug Callback</title>
  <style>{_admin_css()}</style>
</head>
<body class="auth-page">
  <header class="app-header">
    <div class="header-title">OAuth 调试回调</div>
  </header>
  <main class="auth-layout">
    <section class="auth-copy">
      <h1>{status_title}</h1>
      <p class="auth-note">{description}</p>
    </section>
    <section class="auth-panel">
      <div class="section-head compact">
        <div>
          <h2>返回参数</h2>
          <p>成功时你会在这里看到 `code`，之后可以继续去 `/token` 换访问令牌。</p>
        </div>
      </div>
      <div class="debug-callback-list">
        {rows}
      </div>
    </section>
  </main>
</body>
</html>"""


def _render_admin_dashboard(admin: AdminService, config: AppConfig, request: Request, error: str | None = None, form_data: dict[str, str] | None = None) -> str:
    repos = admin.list_repos()
    auth_users = admin.list_auth_users()
    active_panel = (request.query_params.get("panel") or "users").strip().lower()
    if active_panel not in {"users", "repos", "audit", "config", "system"}:
        active_panel = "users"
    selected_day = (request.query_params.get("day") or "").strip() or None
    audit_dates = admin.list_audit_dates()
    entries = admin.read_audit_entries(selected_day, limit=200)
    active_day = selected_day or (audit_dates[0] if audit_dates else "")
    message = request.query_params.get("message")
    config_text = admin.read_config_text()
    system_status = admin.get_system_status()
    add_form = form_data or {}

    repo_cards = "\n".join(_render_repo_card(repo) for repo in repos) or '<div class="empty">当前没有已配置项目。</div>'
    audit_options = "\n".join(
        f'<option value="{escape(day)}"{" selected" if day == active_day else ""}>{escape(day)}</option>' for day in audit_dates
    )
    audit_rows = "\n".join(_render_audit_row(entry) for entry in entries) or '<tr><td colspan="5" class="empty-cell">当天没有日志</td></tr>'
    error_html = f'<div class="alert error">{escape(error)}</div>' if error else ""
    message_html = ""
    if message == "repo-added":
        message_html = '<div class="alert success">项目已新增，并已写入配置文件。</div>'
    elif message == "branch-switched":
        message_html = '<div class="alert success">分支已切换，并更新为默认分支。</div>'
    elif message == "branch-repulled":
        message_html = '<div class="alert success">本地分支已删除并按远端重新拉取。</div>'
    elif message == "repo-settings-updated":
        message_html = '<div class="alert success">项目自动拉取设置已更新。</div>'
    elif message == "user-added":
        message_html = '<div class="alert success">允许登录的用户已新增。</div>'

    auth_user_rows = "\n".join(_render_auth_user_row(user) for user in auth_users) or '<div class="empty-list-row">当前没有允许登录的用户</div>'
    active_panel_html = _render_admin_panel(
        active_panel=active_panel,
        add_form=add_form,
        auth_user_rows=auth_user_rows,
        repo_cards=repo_cards,
        audit_options=audit_options,
        audit_rows=audit_rows,
        active_day=active_day,
        config=config,
        config_text=config_text,
        system_status=system_status,
    )

    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>RepoLens Admin</title>
  <style>{_admin_css()}</style>
</head>
<body>
  <header class="app-header admin-header">
    <div class="header-title">管理后台</div>
    <form method="post" action="/admin/logout">
      <button class="button-secondary" type="submit">退出登录</button>
    </form>
  </header>
  <main class="workspace-shell">
    <aside class="sidebar">
      <div class="sidebar-title">导航</div>
      <nav class="sidebar-nav">
        <a class="nav-item{" nav-item-active" if active_panel == "users" else ""}" href="/admin?panel=users">用户管理</a>
        <a class="nav-item{" nav-item-active" if active_panel == "repos" else ""}" href="/admin?panel=repos">项目管理</a>
        <a class="nav-item{" nav-item-active" if active_panel == "audit" else ""}" href="/admin?panel=audit">审计日志</a>
        <a class="nav-item{" nav-item-active" if active_panel == "config" else ""}" href="/admin?panel=config">配置预览</a>
        <a class="nav-item{" nav-item-active" if active_panel == "system" else ""}" href="/admin?panel=system">系统状态</a>
      </nav>
    </aside>
    <section class="workspace-content">
      {message_html}
      {error_html}
      {active_panel_html}
    </section>
  </main>
</body>
</html>"""


def _render_admin_panel(
    *,
    active_panel: str,
    add_form: dict[str, str],
    auth_user_rows: str,
    repo_cards: str,
    audit_options: str,
    audit_rows: str,
    active_day: str,
    config: AppConfig,
    config_text: str,
    system_status: dict[str, Any],
) -> str:
    if active_panel == "users":
        return f"""<section class="content-section content-section-active" id="users">
  <div class="settings-list">
    <div class="setting-row">
      <div class="setting-copy">
        <h3 class="setting-title">新增允许登录用户</h3>
        <p>新增一组姓名和手机号，用于远程登录验证。</p>
      </div>
      <div class="setting-action setting-panel">
        <form method="post" action="/admin/users" class="form-stack">
          <div class="field-row">
            <label><span>姓名</span><input name="name" value="{escape(add_form.get('name', ''))}" placeholder="例如 张三" required></label>
            <label><span>手机号</span><input name="phone" value="{escape(add_form.get('phone', ''))}" placeholder="例如 13800138000" required></label>
          </div>
          <div class="form-actions">
            <button type="submit" class="button-primary">新增用户</button>
          </div>
        </form>
      </div>
    </div>
    <div class="setting-row">
      <div class="setting-copy">
        <h3 class="setting-title">当前允许登录用户</h3>
        <p>只有下列姓名和手机号组合可以完成远程 MCP 登录。</p>
      </div>
      <div class="setting-action">
        <div class="simple-list">
          <div class="simple-list-head">
            <span>姓名</span>
            <span>手机号</span>
          </div>
          <div class="simple-list-body">
            {auth_user_rows}
          </div>
        </div>
      </div>
    </div>
    <div class="setting-row">
      <div class="setting-copy">
        <h3 class="setting-title">登录方式说明</h3>
        <p>验证通过后，由 RepoLens 继续签发 OAuth 授权码与访问令牌。</p>
      </div>
      <div class="setting-action setting-value">
        姓名 + 手机号白名单
      </div>
    </div>
  </div>
</section>"""

    if active_panel == "repos":
        return f"""<section class="content-section content-section-active" id="repos">
  <div class="repo-section-stack">
    <div class="setting-row repo-section-row">
      <div class="setting-copy">
        <h3 class="setting-title">已配置项目</h3>
        <p>按项目查看分支、同步状态和常用维护操作。</p>
      </div>
      <div class="setting-action">
        <div class="repo-list">{repo_cards}</div>
      </div>
    </div>
    <div class="setting-row repo-create-row">
      <div class="setting-copy">
        <h3 class="setting-title">新增项目</h3>
        <p>补充一个本地 Git 目录，默认会启用定时拉取。</p>
      </div>
      <div class="setting-action setting-panel">
        <form method="post" action="/admin/repos" class="form-stack repo-create-form">
          <div class="field-row repo-create-grid">
            <label><span>项目标识</span><input name="name" value="{escape(add_form.get('name', ''))}" placeholder="tab-manager" required></label>
            <label><span>本地目录</span><input name="root" value="{escape(add_form.get('root', ''))}" placeholder="/Users/you/project" required></label>
          </div>
          <div class="field-row repo-create-grid">
            <label><span>描述</span><input name="description" value="{escape(add_form.get('description', ''))}" placeholder="项目用途说明"></label>
            <label><span>默认分支</span><input name="default_branch" value="{escape(add_form.get('default_branch', ''))}" placeholder="留空自动读取"></label>
          </div>
          <label><span>引导说明</span><textarea name="guidance" rows="3" placeholder="给 Agent 的使用说明">{escape(add_form.get('guidance', ''))}</textarea></label>
          <div class="field-row repo-create-grid repo-create-grid-bottom">
            <label><span>标签</span><input name="tags" value="{escape(add_form.get('tags', ''))}" placeholder="python, react, internal"></label>
            <label><span>拉取间隔（分钟）</span><input type="number" min="1" name="auto_pull_interval_minutes" value="{escape(add_form.get('auto_pull_interval_minutes', '60'))}"></label>
          </div>
          <div class="repo-create-actions">
            <label class="toggle-field"><input type="checkbox" name="auto_pull_enabled" value="true"{" checked" if _checkbox_checked(add_form, "auto_pull_enabled", True) else ""}><span>开启定时拉取代码</span></label>
            <button type="submit" class="button-primary">新增项目</button>
          </div>
        </form>
      </div>
    </div>
  </div>
</section>"""

    if active_panel == "audit":
        return f"""<section class="content-section content-section-active" id="audit">
  <div class="section-head split-head">
    <div>
      <h2>审计日志</h2>
      <p>按天查看 MCP 调用和管理员动作记录。</p>
    </div>
    <form method="get" action="/admin" class="inline-form">
      <input type="hidden" name="panel" value="audit">
      <select name="day">
        <option value="">最新日期</option>
        {audit_options}
      </select>
      <button type="submit" class="button-secondary">查看</button>
    </form>
  </div>
  <div class="table-wrap">
    <table>
      <thead>
        <tr><th>时间</th><th>工具</th><th>项目</th><th>用户</th><th>详情</th></tr>
      </thead>
      <tbody>
        {audit_rows}
      </tbody>
    </table>
  </div>
</section>"""

    if active_panel == "system":
        zoekt_health = system_status.get("zoekt_healthy")
        zoekt_label = "未配置"
        if zoekt_health is True:
            zoekt_label = "已连接"
        elif zoekt_health is False:
            zoekt_label = "不可用"
        return f"""<section class="content-section content-section-active" id="system">
  <div class="settings-list">
    <div class="setting-row">
      <div class="setting-copy">
        <h3 class="setting-title">搜索后端</h3>
        <p>查看当前查询链路、Zoekt 连通状态和回退策略。</p>
      </div>
      <div class="setting-action">
        <div class="repo-list">
          <article class="repo-row">
            <div class="repo-row-main">
              <div class="repo-title-line">
                <h3>当前运行状态</h3>
                <span class="repo-branch-chip">{escape(str(system_status.get("search_backend") or ""))}</span>
              </div>
              <div class="repo-info-grid">
                <span><strong>主搜索后端</strong>{escape(str(system_status.get("search_backend") or ""))}</span>
                <span><strong>回退后端</strong>{escape(str(system_status.get("fallback_backend") or ""))}</span>
                <span><strong>Zoekt 地址</strong>{escape(str(system_status.get("zoekt_base_url") or "未配置"))}</span>
                <span><strong>Zoekt 状态</strong>{escape(zoekt_label)}</span>
                <span><strong>Zoekt 详情</strong>{escape(str(system_status.get("zoekt_detail") or "-"))}</span>
                <span><strong>已配置项目数</strong>{escape(str(system_status.get("repo_count") or 0))}</span>
                <span><strong>Docker 工作区约定</strong>容器内统一挂载到 /workspace，后台新增项目时请填写该目录下路径。</span>
              </div>
            </div>
          </article>
        </div>
      </div>
    </div>
  </div>
</section>"""

    return f"""<section class="content-section content-section-active" id="config">
  <div class="section-head">
    <div>
      <h2>配置预览</h2>
      <p>当前运行配置文件与审计日志位置。仅用于查看，不直接在此页编辑。</p>
    </div>
  </div>
  <div class="meta-line">日志文件: {escape(str(getattr(config, "audit").path))}</div>
  <pre class="code-view">{escape(config_text)}</pre>
</section>"""


def _render_auth_user_row(user: dict[str, str]) -> str:
    return (
        '<div class="simple-list-row">'
        f'<span class="simple-list-primary">{escape(user["name"])}</span>'
        f'<span class="simple-list-secondary">{escape(mask_phone(user["phone"]))}</span>'
        "</div>"
    )


def _render_repo_card(repo: dict[str, Any]) -> str:
    branches = repo.get("branches") or []
    remote_branches = repo.get("remote_branches") or []
    options = "\n".join(
        f'<option value="{escape(branch)}"{" selected" if branch == repo.get("default_branch") else ""}>{escape(branch)}</option>'
        for branch in branches
    )
    tags = ", ".join(escape(str(tag)) for tag in repo.get("tags") or []) or "无标签"
    branch_count = len(branches)
    auto_pull_enabled = bool(repo.get("auto_pull_enabled"))
    auto_pull_interval_minutes = escape(str(repo.get("auto_pull_interval_minutes") or 60))
    remote_text = ", ".join(escape(str(branch)) for branch in remote_branches[:3]) or "未发现 origin 分支"
    description = escape(str(repo.get("description") or "无描述"))
    root = escape(str(repo.get("root") or ""))
    current_branch = escape(str(repo.get("current_branch") or "未知"))
    default_branch = escape(str(repo.get("default_branch") or ""))
    commit = escape(str(repo.get("commit") or "未知"))
    return f"""<article class="repo-row">
  <div class="repo-row-main">
    <div class="repo-title-line">
      <h3>{escape(str(repo.get("name") or ""))}</h3>
      <span class="repo-branch-chip">{current_branch}</span>
      <span class="repo-inline-meta">{branch_count} 个本地分支</span>
    </div>
    <p class="repo-summary">{description}</p>
    <div class="repo-info-grid">
      <span><strong>目录</strong>{root}</span>
      <span><strong>提交</strong>{commit}</span>
      <span><strong>默认分支</strong>{default_branch}</span>
      <span><strong>自动拉取</strong>{"已开启" if auto_pull_enabled else "已关闭"} / {auto_pull_interval_minutes} 分钟</span>
      <span><strong>远端分支</strong>{remote_text}</span>
      <span><strong>标签</strong>{tags}</span>
    </div>
  </div>
  <div class="repo-actions">
    <form method="post" action="/admin/branch" class="repo-branch-form repo-action-card">
      <div class="repo-action-copy">
        <span class="repo-action-title">切换分支</span>
        <span class="repo-action-note">切到指定分支，并同步更新默认分支。</span>
      </div>
      <input type="hidden" name="repo" value="{escape(str(repo.get("name") or ""))}">
      <select name="branch">{options}</select>
      <button type="submit" class="button-secondary">切换分支</button>
    </form>
    <form method="post" action="/admin/repull" class="repo-branch-form repo-action-card repo-branch-form-danger">
      <div class="repo-action-copy">
        <span class="repo-action-title">重拉分支</span>
        <span class="repo-action-note">先删本地分支，再按远端同名分支重建。</span>
      </div>
      <input type="hidden" name="repo" value="{escape(str(repo.get("name") or ""))}">
      <select name="branch">{options}</select>
      <button type="submit" class="button-secondary button-danger">删除本地分支后重拉</button>
    </form>
    <form method="post" action="/admin/repo-settings" class="repo-settings-form repo-action-card">
      <div class="repo-action-copy">
        <span class="repo-action-title">同步设置</span>
        <span class="repo-action-note">控制是否自动拉取，以及自动拉取间隔。</span>
      </div>
      <input type="hidden" name="repo" value="{escape(str(repo.get("name") or ""))}">
      <label class="toggle-field"><input type="checkbox" name="auto_pull_enabled" value="true"{" checked" if auto_pull_enabled else ""}><span>定时拉取代码</span></label>
      <label><span>间隔（分钟）</span><input type="number" min="1" name="auto_pull_interval_minutes" value="{auto_pull_interval_minutes}"></label>
      <button type="submit" class="button-secondary">保存设置</button>
    </form>
  </div>
</article>"""


def _render_audit_row(entry: dict[str, Any]) -> str:
    metadata = entry.get("metadata")
    if isinstance(metadata, dict):
        details = ", ".join(f"{key}={value}" for key, value in metadata.items() if value not in (None, "", [], {}))
    else:
        details = ""
    return (
        "<tr>"
        f"<td>{escape(str(entry.get('ts') or '-'))}</td>"
        f"<td>{escape(str(entry.get('tool') or '-'))}</td>"
        f"<td>{escape(str(entry.get('repo') or '-'))}</td>"
        f"<td>{escape(str(entry.get('user') or '-'))}</td>"
        f"<td>{escape(details or str(entry.get('reason') or '-'))}</td>"
        "</tr>"
    )


def _admin_css() -> str:
    return """
:root {
  --bg: #f5f1e8;
  --surface: rgba(255, 252, 246, 0.92);
  --surface-strong: rgba(255, 255, 255, 0.96);
  --surface-soft: #fff0c9;
  --surface-muted: #faf5ec;
  --text: #1d1915;
  --muted: #70675f;
  --line: rgba(57, 45, 33, 0.12);
  --line-strong: rgba(57, 45, 33, 0.2);
  --accent: #b56318;
  --accent-soft: #ffe3a2;
  --accent-deep: #7f4310;
  --success: #286c42;
  --shadow: 0 24px 60px rgba(49, 31, 12, 0.08);
  --sidebar-width: 240px;
}
* { box-sizing: border-box; }
body {
  overflow-x: hidden;
  overflow-y: hidden;
  margin: 0;
  width: 100%;
  max-width: 100vw;
  height: 100vh;
  color: var(--text);
  background:
    radial-gradient(circle at top left, rgba(255, 205, 115, 0.22), transparent 28rem),
    radial-gradient(circle at bottom right, rgba(149, 103, 43, 0.14), transparent 30rem),
    linear-gradient(180deg, #f9f5eb 0%, #f3ede3 100%);
  font-family: "PingFang SC", "Hiragino Sans GB", "Noto Sans SC", "Microsoft YaHei", sans-serif;
}
.app-header {
  height: 78px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 18px;
  padding: 14px 22px;
  border-bottom: 1px solid var(--line);
  background: rgba(255, 252, 246, 0.82);
  backdrop-filter: blur(16px);
  position: sticky;
  top: 0;
  z-index: 5;
  width: 100%;
  max-width: 100%;
}
.header-title {
  font-size: 1.55rem;
  font-weight: 780;
  letter-spacing: -0.04em;
}
.eyebrow {
  margin: 0;
  font-size: 0.76rem;
  letter-spacing: 0.16em;
  text-transform: uppercase;
  color: var(--accent-deep);
}
.workspace-shell {
  display: grid;
  grid-template-columns: var(--sidebar-width) minmax(0, 1fr);
  min-height: calc(100vh - 78px);
  min-width: 0;
  width: 100%;
  max-width: 100%;
  align-items: stretch;
  height: calc(100vh - 78px);
  overflow: hidden;
}
.sidebar {
  padding: 22px 16px;
  border-right: 1px solid var(--line);
  background: rgba(255, 252, 246, 0.88);
  backdrop-filter: blur(10px);
  min-width: 0;
  height: 100%;
  overflow: hidden;
}
.sidebar-title {
  margin-bottom: 14px;
  font-size: 0.88rem;
  color: var(--muted);
}
.sidebar-nav {
  display: grid;
  gap: 10px;
}
.nav-item {
  display: flex;
  align-items: center;
  min-height: 46px;
  padding: 0 14px;
  border: 1px solid transparent;
  border-radius: 12px;
  color: var(--text);
  text-decoration: none;
  font-size: 0.92rem;
  font-weight: 600;
  transition: background 140ms ease, border-color 140ms ease, transform 140ms ease;
}
.nav-item:hover {
  background: rgba(255, 247, 231, 0.9);
  border-color: rgba(181, 99, 24, 0.12);
  transform: translateX(3px);
}
.nav-item-active {
  background: var(--surface-soft);
  border-color: #ecd796;
  color: var(--accent);
}
.workspace-content {
  padding: 20px 24px 40px;
  min-width: 0;
  width: 100%;
  max-width: 100%;
  height: 100%;
  overflow-y: auto;
  overflow-x: hidden;
}
.content-section-active {
  width: 100%;
  max-width: 100%;
}
.auth-copy h1 {
  margin: 0;
  font-size: clamp(1.7rem, 3vw, 2.5rem);
  line-height: 0.96;
  letter-spacing: -0.05em;
}
.auth-note {
  margin: 8px 0 0;
  max-width: 880px;
  color: var(--muted);
  line-height: 1.5;
  font-size: 0.9rem;
}
.content-section {
  padding: 6px 0 0;
  border-bottom: none;
}
.section-head {
  display: flex;
  justify-content: space-between;
  gap: 16px;
  align-items: flex-start;
  margin-bottom: 14px;
}
.section-head.compact {
  margin-bottom: 10px;
}
.section-head h2,
.repo-row h3,
.auth-panel h2 {
  margin: 0;
  font-size: 1.12rem;
  letter-spacing: -0.03em;
}
.section-head p,
.auth-panel p {
  margin: 6px 0 0;
  color: var(--muted);
  line-height: 1.45;
  font-size: 0.88rem;
}
.form-stack {
  display: grid;
  gap: 10px;
}
.field-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}
label span {
  display: block;
  margin-bottom: 4px;
  font-size: 0.88rem;
}
input, textarea, select, button {
  font: inherit;
}
input, textarea, select {
  width: 100%;
  min-height: 42px;
  padding: 8px 12px;
  border-radius: 12px;
  border: 1px solid var(--line-strong);
  background: var(--surface-strong);
  color: var(--text);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.7);
  font-size: 0.9rem;
}
textarea {
  resize: vertical;
  min-height: 96px;
}
select {
  padding-right: 42px;
}
button {
  min-height: 40px;
  padding: 0 14px;
  border-radius: 12px;
  border: 1px solid var(--line-strong);
  background: var(--surface-strong);
  color: var(--text);
  cursor: pointer;
  transition: background 120ms ease, border-color 120ms ease, color 120ms ease, transform 120ms ease, box-shadow 120ms ease;
}
button:hover {
  border-color: #cabf9b;
  transform: translateY(-1px);
}
.button-primary {
  background: linear-gradient(135deg, var(--accent-soft), #ffd882);
  border-color: #e2c36f;
  color: var(--accent-deep);
  font-weight: 700;
  box-shadow: 0 14px 28px rgba(181, 99, 24, 0.14);
}
.button-secondary {
  background: var(--surface-strong);
}
.form-actions {
  display: flex;
  justify-content: flex-start;
  padding-top: 4px;
}
.form-actions-stretch {
  width: 100%;
}
.button-block {
  width: 100%;
  justify-content: center;
}
.field-row-compact {
  align-items: end;
}
.settings-list {
  border-top: 1px solid var(--line);
}
.repo-section-stack {
  display: grid;
  gap: 20px;
}
.setting-row {
  display: grid;
  grid-template-columns: 1fr;
  gap: 12px;
  align-items: start;
  padding: 20px 0 22px;
  border-bottom: 1px solid var(--line);
  min-width: 0;
}
.setting-title {
  margin: 0;
  font-size: 1.02rem;
  line-height: 1.25;
}
.setting-copy p {
  margin: 8px 0 0;
  color: var(--muted);
  line-height: 1.5;
  font-size: 0.88rem;
}
.setting-copy {
  max-width: 760px;
}
.setting-action {
  min-width: 0;
}
.setting-panel {
  max-width: 100%;
  padding: 0;
  border: none;
  border-radius: 0;
  background: transparent;
  box-shadow: none;
}
.setting-value {
  font-size: 0.94rem;
  font-weight: 600;
  color: var(--text);
  padding: 4px 0 0;
  border-radius: 0;
  background: transparent;
  border: none;
}
.setting-action > * {
  max-width: 100%;
}
.field-row {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
  min-width: 0;
}
.simple-list {
  border-top: 1px solid var(--line);
  border-radius: 0;
  background: transparent;
  padding: 0;
  box-shadow: none;
}
.simple-list-head,
.simple-list-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(100px, 150px);
  gap: 12px;
  align-items: center;
  padding: 12px 0;
  min-width: 0;
}
.simple-list-head {
  color: var(--muted);
  font-size: 0.78rem;
  font-weight: 600;
  letter-spacing: 0.02em;
}
.simple-list-row {
  border-top: 1px solid var(--line);
}
.simple-list-primary {
  font-weight: 600;
}
.simple-list-secondary {
  color: var(--muted);
}
.empty-list-row {
  padding: 18px 0;
  color: var(--muted);
}
.debug-callback-list {
  display: grid;
  gap: 10px;
}
.debug-kv {
  display: grid;
  gap: 6px;
  padding: 12px 14px;
  border: 1px solid rgba(57, 45, 33, 0.08);
  border-radius: 14px;
  background: rgba(255, 255, 255, 0.72);
}
.debug-kv span {
  color: var(--muted);
  font-size: 0.8rem;
}
.debug-kv code {
  font-family: "SFMono-Regular", Menlo, Consolas, monospace;
  font-size: 0.8rem;
  word-break: break-all;
  overflow-wrap: anywhere;
}
.repo-list {
  display: grid;
  gap: 14px;
}
.repo-row {
  display: grid;
  grid-template-columns: 1fr;
  gap: 12px;
  padding: 16px 16px 18px;
  border: 1px solid rgba(57, 45, 33, 0.1);
  border-radius: 18px;
  background: rgba(255, 252, 246, 0.68);
  box-shadow: 0 10px 24px rgba(49, 31, 12, 0.04);
  min-width: 0;
}
.repo-row-main {
  min-width: 0;
}
.repo-title-line {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.repo-branch-chip {
  display: inline-flex;
  align-items: center;
  min-height: 26px;
  padding: 0 9px;
  border-radius: 999px;
  background: rgba(255, 227, 162, 0.82);
  color: var(--accent-deep);
  font-size: 0.78rem;
  font-weight: 700;
}
.repo-inline-meta {
  color: var(--muted);
  font-size: 0.8rem;
}
.repo-summary {
  margin: 4px 0 0;
  color: var(--muted);
  line-height: 1.45;
  font-size: 0.86rem;
}
.repo-info-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px 14px;
  margin-top: 8px;
  color: var(--muted);
  font-size: 0.82rem;
}
.repo-info-grid span,
.meta-line {
  word-break: break-word;
  overflow-wrap: anywhere;
}
.repo-info-grid strong {
  display: block;
  margin-bottom: 3px;
  color: var(--text);
  font-size: 0.76rem;
  font-weight: 700;
}
.repo-branch-form {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 168px auto;
  align-items: end;
  gap: 10px;
  min-width: 0;
  width: 100%;
  padding-top: 0;
}
.repo-actions {
  display: grid;
  gap: 10px;
  max-width: 100%;
}
.repo-settings-form {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 220px) 152px auto;
  gap: 10px;
  align-items: end;
  width: 100%;
  min-width: 0;
}
.repo-action-card {
  padding: 12px 14px;
  border: 1px solid rgba(57, 45, 33, 0.08);
  border-radius: 14px;
  background: rgba(255, 255, 255, 0.76);
}
.repo-action-copy {
  display: grid;
  gap: 4px;
  min-width: 0;
}
.repo-action-title {
  font-size: 0.88rem;
  font-weight: 700;
}
.repo-action-note {
  color: var(--muted);
  font-size: 0.8rem;
  line-height: 1.4;
}
.toggle-field {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  min-height: 42px;
}
.toggle-field input[type="checkbox"] {
  width: 18px;
  min-width: 18px;
  height: 18px;
  min-height: 18px;
  margin: 0;
  padding: 0;
}
.toggle-field span {
  margin-bottom: 0;
}
.button-danger {
  border-color: rgba(214, 124, 84, 0.32);
  color: #8a2f1a;
  background: #fff6f1;
}
.button-danger:hover {
  border-color: rgba(214, 124, 84, 0.48);
}
.repo-create-row {
  padding-top: 12px;
}
.repo-create-form {
  padding: 14px 16px 16px;
  border: 1px solid rgba(57, 45, 33, 0.08);
  border-radius: 18px;
  background: rgba(255, 252, 246, 0.7);
}
.repo-create-grid {
  grid-template-columns: repeat(2, minmax(0, 1fr));
}
.repo-create-grid-bottom {
  align-items: end;
}
.repo-create-actions {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding-top: 2px;
}
.inline-form {
  display: flex;
  gap: 10px;
  align-items: center;
  flex-wrap: wrap;
  min-width: 0;
}
.code-view {
  margin: 0;
  padding: 12px;
  border: 1px solid rgba(26, 21, 16, 0.18);
  border-radius: 14px;
  background: #16120f;
  color: #f7edd9;
  overflow: auto;
  font-family: "SFMono-Regular", Menlo, Consolas, monospace;
  font-size: 0.72rem;
  line-height: 1.42;
  min-height: 220px;
  box-shadow: 0 26px 50px rgba(14, 10, 7, 0.18);
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.meta-line {
  margin-bottom: 14px;
  color: var(--muted);
}
.table-wrap {
  overflow: auto;
  border-top: 1px solid var(--line);
  border-radius: 0;
  background: transparent;
  box-shadow: none;
  max-width: 100%;
}
table {
  width: 100%;
  border-collapse: collapse;
}
th, td {
  padding: 11px 6px;
  border-bottom: 1px solid var(--line);
  text-align: left;
  vertical-align: top;
  font-size: 0.82rem;
}
th {
  font-size: 0.74rem;
  font-weight: 700;
  color: var(--muted);
  background: rgba(250, 245, 236, 0.96);
}
.alert {
  margin: 18px 0 0;
  padding: 15px 18px;
  border: 1px solid var(--line);
  border-radius: 18px;
  background: rgba(255, 252, 246, 0.92);
}
.alert.error {
  color: #8a2f1a;
  border-color: rgba(214, 124, 84, 0.26);
  background: #fff5ef;
}
.alert.success {
  color: var(--success);
  border-color: rgba(125, 178, 142, 0.28);
  background: #f3fbf5;
}
.muted {
  color: var(--muted);
}
.empty, .empty-cell {
  color: var(--muted);
}
.empty-cell {
  text-align: center;
  padding: 26px 10px;
}
.auth-page {
  min-height: 100vh;
  position: relative;
  overflow: hidden;
}
.auth-page-centered {
  display: grid;
  place-items: center;
}
.auth-glow {
  position: fixed;
  width: 34rem;
  height: 34rem;
  border-radius: 999px;
  filter: blur(30px);
  opacity: 0.5;
  pointer-events: none;
}
.auth-glow-left {
  top: -12rem;
  left: -10rem;
  background: rgba(255, 205, 115, 0.42);
}
.auth-glow-right {
  right: -10rem;
  bottom: -12rem;
  background: rgba(205, 141, 75, 0.26);
}
.auth-layout {
  min-height: 100vh;
  padding: 24px 16px 32px;
  display: grid;
  grid-template-columns: minmax(240px, 340px) minmax(280px, 390px);
  gap: 18px;
  align-content: center;
  justify-content: center;
  position: relative;
  z-index: 1;
  min-width: 0;
  width: 100%;
  max-width: 100%;
}
.auth-layout-single {
  min-height: auto;
  width: min(100%, 760px);
  padding: 24px 18px;
  grid-template-columns: 1fr;
  gap: 14px;
  align-content: center;
}
.auth-layout-login {
  min-height: auto;
  width: min(100%, 460px);
  padding: 20px 16px;
  grid-template-columns: 1fr;
  gap: 12px;
  align-content: center;
}
.auth-slogan {
  width: 100%;
  max-width: 420px;
  margin: 0 auto;
  text-align: center;
}
.auth-slogan-kicker {
  margin: 0;
  color: var(--accent-deep);
  font-size: 0.78rem;
  font-weight: 700;
  letter-spacing: 0.14em;
  text-transform: uppercase;
}
.auth-slogan-text {
  margin: 8px 0 0;
  color: var(--muted);
  font-size: 0.88rem;
  line-height: 1.45;
}
.auth-copy,
.auth-panel {
  padding: 18px 0;
}
.auth-copy {
  padding-right: 20px;
}
.auth-copy-centered {
  padding: 0;
  text-align: left;
}
.auth-panel {
  max-width: 100%;
  padding: 16px;
  border: 1px solid var(--line);
  border-radius: 16px;
  background: rgba(255, 252, 246, 0.86);
  backdrop-filter: blur(16px);
  box-shadow: 0 30px 70px rgba(30, 19, 9, 0.12);
}
.auth-panel-compact {
  width: 100%;
  max-width: 720px;
  margin: 0 auto;
  padding: 22px 24px 24px;
}
.auth-panel-login {
  width: 100%;
  max-width: 420px;
  margin: 0 auto;
  padding: 28px 24px 24px;
  border-radius: 20px;
}
.auth-login-head {
  display: grid;
  gap: 6px;
  margin-bottom: 12px;
}
.auth-login-head h1 {
  margin: 0;
  font-size: 1.7rem;
  line-height: 1.04;
  letter-spacing: -0.04em;
}
.auth-login-head p {
  margin: 0;
  color: var(--muted);
  line-height: 1.45;
  font-size: 0.9rem;
}
.auth-panel-head {
  padding-bottom: 12px;
  border-bottom: 1px solid var(--line);
}
.auth-copy-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  margin-top: 12px;
}
.auth-stat {
  padding: 10px 12px;
  border: 1px solid var(--line);
  border-radius: 14px;
  background: rgba(255, 248, 232, 0.7);
}
.auth-stat strong {
  display: block;
  margin-top: 4px;
  font-size: 0.84rem;
  letter-spacing: -0.02em;
}
.auth-stat-label {
  color: var(--muted);
  font-size: 0.72rem;
}
.split-head {
  align-items: center;
}
@media (max-width: 1500px) {
  .auth-layout,
  .repo-row {
    grid-template-columns: 1fr;
  }
  .repo-settings-form {
    grid-template-columns: 1fr;
  }
  .repo-branch-form {
    grid-template-columns: 1fr;
  }
  .auth-copy {
    padding-right: 0;
    padding-bottom: 12px;
  }
}
@media (max-width: 900px) {
  .workspace-shell,
  .field-grid,
  .field-row,
  .repo-create-grid,
  .repo-info-grid,
  .simple-list-head,
  .simple-list-row {
    grid-template-columns: 1fr;
  }
  .app-header,
  .repo-branch-form,
  .repo-create-actions,
  .inline-form,
  .header-group {
    align-items: stretch;
  }
  .app-header,
  .repo-branch-form,
  .repo-create-actions,
  .inline-form {
    flex-direction: column;
  }
  .auth-copy {
    padding-right: 0;
    padding-bottom: 16px;
  }
  .auth-copy-grid {
    grid-template-columns: 1fr;
  }
  .workspace-content {
    padding: 18px 14px 40px;
  }
}
"""


def _oauth_error(error: str, description: str, *, status_code: int) -> JSONResponse:
    return JSONResponse({"error": error, "error_description": description}, status_code=status_code)


def _parse_form_body(body: bytes) -> dict[str, str]:
    from urllib.parse import parse_qs

    parsed = parse_qs(body.decode("utf-8"), keep_blank_values=True)
    return {key: values[0] for key, values in parsed.items()}


def _parse_checkbox(form: dict[str, str], key: str, *, default: bool = False) -> bool:
    value = form.get(key)
    if value is None:
        return default
    return value.lower() in {"1", "true", "on", "yes"}


def _checkbox_checked(form: dict[str, str], key: str, default: bool) -> bool:
    if key not in form:
        return default
    return _parse_checkbox(form, key, default=default)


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
