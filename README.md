# RepoLens

RepoLens is a read-only MCP gateway for policy-controlled source code access.

The first version intentionally keeps the platform small:

- users connect their own MCP-capable agent;
- the agent spends the user's model tokens;
- RepoLens only returns code that passes repository and path policy;
- all tools are read-only;
- authentication is reserved in configuration but disabled for the MVP.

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

- this MVP has no authentication yet, so only expose it on a trusted network or behind VPN/reverse proxy;
- put TLS, IP allowlist, and SSO/API-token auth at the proxy layer until native auth is implemented;
- users can only receive code allowed by `config/repolens.toml`, but allowed code will still be sent to their Agent/model context.

## Verify

```bash
python -m unittest discover -s tests
```
