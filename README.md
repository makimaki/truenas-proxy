# truenas-proxy

Narrow HTTP proxy for the TrueNAS JSON-RPC API. Holds the TrueNAS API key
locally (env) and exposes a small HTTP API with Bearer token auth:

- `GET /health`
- `POST /rpc {"method": "...", "params": [...]}` — allowlisted methods only;
  `app.update` is restricted to `services.*.image` changes inside
  `custom_compose_config`, verified against the current config
- `POST /logs {"app_name", "container_id", "tail_lines"}` — bounded tail via
  the `app.container_log_follow` event source

Why: TrueNAS removed the REST API in the 26 line, and JSON-RPC auth requires
the API key inside the WebSocket payload, which some clients cannot provide.
This proxy keeps the key on the NAS and lets clients call a narrow HTTP API
with a separate bearer token.

## Environment

| Variable | Required | Description |
|---|---|---|
| `TRUENAS_HOST` | no | TrueNAS host (default `nas.makimaki.jp`) |
| `TRUENAS_USERNAME` | yes | TrueNAS username for API key auth |
| `TRUENAS_API_KEY` | yes | TrueNAS API key |
| `PROXY_TOKEN` | yes | Bearer token clients must present |
| `TRUENAS_TLS_VERIFY` | no | Set `0` to skip TLS verification |
| `PORT` | no | Listen port (default `8787`) |

## Run

```sh
docker run -d --name truenas-proxy -p 30310:8787 \
  -e TRUENAS_HOST=nas.example.com \
  -e TRUENAS_USERNAME=admin \
  -e TRUENAS_API_KEY=... \
  -e PROXY_TOKEN=... \
  ghcr.io/makimaki/truenas-proxy:v0.1.0
```

## Security notes

- The API key never leaves the NAS; clients only hold `PROXY_TOKEN`.
- Only allowlisted JSON-RPC methods pass. No system update, reboot, or
  delete.
- Put it behind a reverse proxy with network restrictions; do not expose
  it to the internet.
