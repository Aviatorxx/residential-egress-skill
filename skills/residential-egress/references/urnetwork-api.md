# URnetwork Operator API & MCPv2 Reference

Verified against the official OpenAPI specification (`https://ur.io/openapi.yml`) and official skill (`https://github.com/urnetwork/skill`) as of December 2026.

- **API Base URL:** `https://api.bringyour.com`
- **MCPv2 Endpoint:** `https://mcp.bringyour.com` (streamable HTTP, OAuth discovery at `/.well-known/oauth-protected-resource`)
- **OpenAPI Spec:** `https://ur.io/openapi.yml`
- **Harness Guides:** `https://ur.io/agents.md`

---

## 1. Free Tier vs. UR Pro Matrix

| Capability | Free Tier | UR Pro ($5/mo or $40/yr) |
| --- | --- | --- |
| Daily data allowance | **30 GiB / day** (no credit card) | Higher / paid data packs |
| Active hosted proxies | **1 active proxy** (legacy accounts may still have older slots) | Up to 20–1,000 (per live plan response) |
| Proxy creation rate | **~5 new proxies / minute** | **20 / minute** |
| HTTPS Proxy (`https_proxy_url`) | Included | Included |
| SOCKS5 (`socks_proxy_url`) | Not issued (empty string, no error) | Included |
| WireGuard (`enable_wg: true`) | Not issued (`null`, no error) | Included (supports `wg_preshared_key`) |
| Dedicated unique exit (`unique_exit: true`) | Not available | Included (`auto` / `manual` / `strict`, `exit_class: "residential"`, `/network/proxy/rotate-exit`) |

Always confirm current account plan enforcement from `GET /network/proxies` (`plan` object) and `https://ur.io`.

---

## 2. Exact Verified Endpoints & Payloads

All endpoints expect `Content-Type: application/json`. Except `/auth/code-login` and `GET /network/provider-locations`, send `Authorization: Bearer <API_KEY_OR_JWT>`.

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
- **Rotate unique exit (Pro):** `POST /network/proxy/rotate-exit` with `{"client_id": "<CLIENT_ID>"}` (rate limit: 1/min, 60/day; allow ~20s to settle).

---

## 3. HTTP 200 Error Contract & x402 Safety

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

- `upgrade_required: true`: Free plan cap reached (1 active proxy, create rate, or Pro feature). Free a slot via `/network/remove-client` or ask the human to upgrade. **Never retry in a tight loop.**
- `client_limit_exceeded: true` without `upgrade_required`: Hard 100-client cap. Release unused clients.
- `no_unique_supply: true`: No available unique exit in that location; pick a broader region.
- **x402 inline payment (`X-UR-X402: 1`)**: Only use if the user explicitly enabled autonomous spending and configured a ceiling (`URNETWORK_X402_MAX`). Never pay twice for the same 402 or pay above the cap. `data_*` SKUs add bandwidth only — they do not unlock Pro proxy caps.

---

## 4. MCPv2 Threat Model Reminder

When using `https://mcp.bringyour.com`:
- `providerLocations` (`mcp:read`) is read-only location discovery.
- `fetch` (`mcp:fetch`) executes on URnetwork's MCP server and passes site cookies back through the caller; URnetwork's server sees the requested URL, page content, and cookies.
- For any authenticated or privacy-sensitive HTTPS target where URnetwork should not read page payloads, use a hosted HTTPS proxy via `api.bringyour.com` with `https://` target URLs so end-to-end TLS remains between your client and the destination site.
