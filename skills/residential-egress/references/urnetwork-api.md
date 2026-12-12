# URnetwork Operator API & MCPv2 Reference

Consult the [upstream schema](https://ur.io/openapi.yml) for changes. This reference
describes the CLI contract. Plan limits, prices and availability can change.

- **API Base URL:** `https://api.bringyour.com`
- **MCPv2 Endpoint:** `https://mcp.bringyour.com` (streamable HTTP, OAuth discovery at `/.well-known/oauth-protected-resource`)
- **OpenAPI Spec:** `https://ur.io/openapi.yml`
- **Harness Guides:** `https://ur.io/agents.md`

---

## 1. Before a change

Use `urnetwork list` for the current plan and active proxies. The masked view keeps
numeric and boolean plan fields. Check the provider dashboard for the full plan.
Do not assume an available slot or support for SOCKS5, WireGuard or unique exits.
Use `urnetwork create --country JP --dry-run --json` to inspect the request offline.

For authenticated calls, `--token-env NAME` selects one variable exclusively.
Otherwise the CLI checks `URNETWORK_API_KEY`, `URNETWORK_JWT`, then the saved file.
Locations are anonymous by default. Use `--token-env` to opt into authenticated
discovery. A saved JWT login replaces previously saved API keys locally. It does
not revoke old keys at the provider. Check for environment overrides after login.

## 2. Endpoints and payloads

### A. Auth Code -> JWT (`POST /auth/code-login`)

Generate a single-use 5-minute auth code at `https://ur.io/app/account/settings`:

```json
{
  "auth_code": "<5_MIN_CODE>",
  "request_id": "<OPTIONAL_UUID_FOR_IDEMPOTENT_RETRY>"
}
```

Returns `{"by_jwt": "<JWT>"}`.

### B. Mint Long-Lived API Key (`POST /account/api-key`)

Requires an account JWT (client JWTs return `403 ClientJwtRefused`):

```json
{
  "name": "residential-egress-agent"
}
```

Returns `{"id": "<UUID>", "api_key": "urn_...", "name": "..."}`. Store with `chmod 600`.

### C. Search Locations (`POST /network/find-provider-locations`)

```json
{
  "query": "United States",
  "rank_mode": "quality"
}
```

Filter `locations[]` by `location_type` (`"country"`, `"region"`, or `"city"`). A query like `"Japan"` returns cities and regions too. `location_id` values are stable and safe to cache.

Alternatively, `GET /network/provider-locations` returns all active locations and promoted groups without auth.

### D. Enumerate Individual Providers (`POST /network/find-providers2`)

```json
{
  "specs": [
    { "location_id": "<LOCATION_ID>" }
  ],
  "count": 10,
  "rank_mode": "quality",
  "exclude_client_ids": []
}
```

Each item in `providers[]` contains:
- `client_id` — pass this to `connect_location_id.client_id` to pin a proxy to one specific volunteer exit.
- `tier` — `0` is best (passed health probes with high speed/reliability). Higher tiers indicate degraded or borrowed-bucket providers.
- `estimated_bytes_per_second` (when `has_estimated_bytes_per_second` is `true`).

### E. Provision Hosted Proxy (`POST /network/auth-client`)

**Important:** Location MUST live under `proxy_config.initial_device_state`. Passing a top-level `location` or `country_code` outside `initial_device_state` fails with `"Invalid location"`.

Choose **one** target selector inside `initial_device_state`:

```json
{
  "description": "agent-us-pinned",
  "proxy_config": {
    "lock_caller_ip": false,
    "initial_device_state": {
      "location": {
        "connect_location_id": {
          "client_id": "<PROVIDER_CLIENT_ID>"
        }
      }
    }
  }
}
```

Other valid `connect_location_id` shapes:
- Country/region/city pool: `{"location_id": "<LOCATION_ID>"}`
- Location group: `{"location_group_id": "<GROUP_ID>"}`
- Anywhere healthy: `{"best_available": true}`
- Two-letter ISO shortcut (directly under `initial_device_state`, if `location` is omitted): `{"country_code": "US"}`

UR Pro optional fields inside `proxy_config`:
- `"unique_exit": true` (cannot be combined with `connect_location_id.client_id`)
- `"unique_exit_replace": "auto" | "manual" | "strict"` (`strict` fails closed until verified)
- `"exit_class": "residential"`
- `"enable_wg": true`, `"wg_preshared_key": true`

### F. Proxy URLs Returned in `proxy_config_result`

| Protocol | Format | Auth |
| --- | --- | --- |
| **HTTPS (Recommended)** | `https://<auth_token>.<proxy_host>:<https_proxy_port>` (`https_proxy_url`) | None needed when connecting over TLS |
| **HTTPS (Host + Basic)** | `https://<proxy_host>:<https_proxy_port>` | Basic username=`auth_token`, empty password |
| **HTTP (Plain)** | `http://<proxy_host>:<http_proxy_port>` (`http_proxy_url`) | Basic username=`auth_token`, empty password (**set `tls: false`**) |
| **SOCKS5 (Pro)** | `socks5h://<proxy_host>:<socks_proxy_port>` (`socks_proxy_url`) | Username=`auth_token`, empty password |
| **WireGuard (Pro)** | `wg_config.config` | Full WireGuard config (shown once when `wg_preshared_key: true`) |

Note `keepalive_seconds`: the proxy URL remains valid until the client is removed, but idle proxy devices may be evicted from host memory and recreated on the next request using `initial_device_state`.

### G. List, Remove, and Rotate

- **List proxies:** `GET /network/proxies` -> inspect `clients[]` (each contains `client_id`, `description`, `proxy_client`, `exit`, `pro_features`) and top-level `plan`.
- **Remove proxy:** `POST /network/remove-client` with `{"client_id": "<CLIENT_ID>"}`.
- **Rotate unique exit (Pro):** `POST /network/proxy/rotate-exit` with `{"client_id": "<CLIENT_ID>"}` when supported by the plan.

---

## 3. API errors and payments

`/network/auth-client` reports plan limits as **HTTP 200** containing an `error` object:

```json
{
  "error": {
    "client_limit_exceeded": true,
    "upgrade_required": true,
    "message": "..."
  }
}
```

Inspect `details.http_status`, `details.api_error` and `details.hint`. Only known
boolean error flags are retained. A slot or quota limit never authorizes cleanup,
upgrades or billing. The CLI makes no x402 purchases. If a change times out,
check server state before attempting any further change.

### Exporting privately

Use `urnetwork export --client-id ID --format clash --out NEW_PATH` to write a
live credential file (0600). Omit `--out` for a masked preview. The curl format
now produces a configuration file for `curl -q -K FILE`, not a shell command.
Plain HTTP and SOCKS5 do not add transport encryption to the proxy link.

## 4. MCPv2 Threat Model Reminder

When using `https://mcp.bringyour.com`:
- `providerLocations` (`mcp:read`) is read-only location discovery.
- `fetch` (`mcp:fetch`) executes on URnetwork's MCP server and passes site cookies back through the caller; URnetwork's server sees the requested URL, page content, and cookies.
- For any authenticated or privacy-sensitive HTTPS target where URnetwork should not read page payloads, use a hosted HTTPS proxy via `api.bringyour.com` with `https://` target URLs so end-to-end TLS remains between your client and the destination site.
