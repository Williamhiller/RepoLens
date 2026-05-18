# RepoLens

RepoLens is a read-only MCP gateway for policy-controlled source code access.

The first version intentionally keeps the platform small:

- users connect their own MCP-capable agent;
- the agent spends the user's model tokens;
- RepoLens only returns code that passes repository and path policy;
- all tools are read-only;
- authentication can be embedded for remote HTTP deployments, with RepoLens acting as both MCP resource server and OAuth authorization server.

## Tools

- `list_repos`
- `get_gateway_context`
- `get_repo_context`
- `list_tree`
- `list_dir`
- `find_files`
- `search_code`
- `search_for_pattern`
- `read_snippet`
- `get_file_metadata`
- `get_symbols_overview`
- `find_symbol`
- `find_references`

Several search-oriented tools support token-saving filters such as `include_glob`,
`exclude_glob`, `file_extensions`, `max_preview_chars`, `files_only`, and `compact`.
RepoLens also injects the configured repo index into MCP tool descriptions at server
creation time, so clients that expose tool schemas to Agents can show repo names,
descriptions, tags, and guidance before any tool call is made.

## Configuration

Copy the example config and edit repository roots and policy rules:

```bash
cp config/repolens.example.toml config/repolens.toml
```

The example config shows how to register repositories such as:

- `serena`: `/path/to/serena`
- `tab-manager`: `/path/to/tab-manager`

Important policy rules:

- `description`, `guidance`, and `tags` describe when an Agent should use a repo;
- `allow` defines the visible path set;
- `deny` has priority over `allow`;
- absolute paths and `..` traversal are rejected;
- snippets are line-limited and response-limited;
- obvious secret-like assignments are redacted.

### Embedded HTTP Auth

RepoLens can run as a single HTTP service with built-in OAuth for remote MCP clients.

- Feishu is used only as the upstream identity provider.
- RepoLens issues its own access and refresh tokens for `/mcp`.
- By default, RepoLens stores only `name`, `email`, and `avatar_url`.
- Phone numbers are **not stored by default**. To store them, explicitly add `phone` to `auth.collect_fields` and set `auth.phone_storage` to `masked` or `plain`.

Remote OAuth clients are configured statically under `[[auth.clients]]`.

### Search Backends

RepoLens now supports two lexical search modes:

- `ripgrep`
  Local Python startup default. Keeps the stack simple and requires only `ripgrep`.
- `zoekt`
  Docker-first indexed code search mode. RepoLens queries Zoekt first and can fall back to `ripgrep`.

Configured under `[search]`:

```toml
[search]
backend = "ripgrep"         # or "zoekt"
fallback_backend = "ripgrep"
zoekt_base_url = "http://127.0.0.1:6070"
```

The CLI can also override the backend at runtime:

```bash
./bin/repolens-mcp --search-backend ripgrep
./bin/repolens-mcp --search-backend zoekt
```

## Run

### Local stdio

Use this when the MCP client runs on the same machine as RepoLens:

```bash
./bin/repolens-mcp
```

Equivalent development command:

```bash
PYTHONPATH=src python3 -m repolens.mcp_server
```

After installing the package, the command is also:

```bash
repolens-mcp
```

Example MCP client command configuration:

```json
{
  "mcpServers": {
    "repolens": {
      "command": "/path/to/RepoLens/bin/repolens-mcp"
    }
  }
}
```

### Local HTTP (Python only)

This keeps the old lightweight mode and defaults to the current `ripgrep` search path:

```bash
PYTHONPATH=src python3 -m repolens.mcp_server \
  --config config/repolens.toml \
  --transport streamable-http \
  --host 127.0.0.1 \
  --port 18765
```

Or explicitly:

```bash
PYTHONPATH=src python3 -m repolens.mcp_server \
  --config config/repolens.toml \
  --transport streamable-http \
  --search-backend ripgrep
```

### One-command Docker + Zoekt

If you want indexed search and one-command startup, use:

First prepare `.env`:

```bash
cp .env.example .env
```

Fill in:

- `REPOLENS_WORKSPACE_ROOT`

This host path is mounted into the containers as `/workspace`.

That means Docker mode is now generic:

- add repos from the admin UI
- point them at paths under `/workspace/...`
- example:
  - host path: `/Users/Williamhiler/Documents/github/serena`
  - container path: `/workspace/github/serena`

Then start:

```bash
./bin/start
```

This starts:

- `RepoLens` in Docker
- `Zoekt` in Docker

And uses:

- `config/repolens.docker.toml`
- `search.backend = "zoekt"`
- `fallback_backend = "ripgrep"`

The Docker path is no longer hardcoded to two demo repositories. It uses the admin-configured repo list and one shared mounted workspace root.

Stop the stack with:

```bash
./bin/stop
```

After startup:

- Admin: `http://127.0.0.1:18765/admin/login`
- OAuth debug entry:
  `http://127.0.0.1:18765/authorize?response_type=code&client_id=local-debug&redirect_uri=http%3A%2F%2F127.0.0.1%3A18765%2Fauth%2Fdebug%2Fcallback&scope=repolens.read&state=debug-1`
- System status:
  `http://127.0.0.1:18765/admin?panel=system`

The Docker stack includes health checks for both:

- RepoLens `/healthz`
- Zoekt `/healthz`

Notes for Docker mode:

- `REPOLENS_WORKSPACE_ROOT` must point to a real host directory before `./bin/start` will run.
- Repositories added from the admin UI must use container paths under `/workspace/...`.
- The whole `config/` directory is mounted into the app container so admin changes persist back to the host.
- Zoekt now prewarms indexes in the background so the webserver can become healthy without waiting for a full workspace scan.

### Remote HTTP

Use `streamable-http` when users connect from another machine or a remote Agent:

```bash
./bin/repolens-mcp \
  --transport streamable-http \
  --host 0.0.0.0
```

The remote MCP URL is:

```text
http://<server-host>:18765/mcp
```

When `[auth].enabled = true`, the same process also exposes:

- `/.well-known/oauth-authorization-server`
- `/authorize`
- `/token`
- `/oauth/feishu/callback`
- `/auth/info`

Clients authenticate with RepoLens-issued bearer tokens for `/mcp`.

Some clients still use SSE. For those clients, start:

```bash
./bin/repolens-mcp \
  --transport sse \
  --host 0.0.0.0
```

The SSE URL is:

```text
http://<server-host>:18765/sse
```

Remote deployment notes:

- enable HTTPS in front of RepoLens for non-local deployments;
- Feishu login proves user identity, but RepoLens does not forward Feishu access tokens to MCP clients;
- users can only receive code allowed by `config/repolens.toml`, but allowed code will still be sent to their Agent/model context.

## Verify

```bash
python -m unittest discover -s tests
```
