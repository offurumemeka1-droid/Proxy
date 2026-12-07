# M365 Sign-in Clone

Two modes from one tree.

| | Static | Proxy |
|---|---|---|
| Host | GitHub Pages | Cloudflare Worker |
| Credentials | yes | yes |
| Fingerprint | yes | yes |
| Cookies | no | yes, incl. HttpOnly |
| Survives MFA | no | yes |
| Files | `index.html`, `assets/` | `worker/` |

`/` resolves differently per host: Pages serves `index.html`, the Worker
serves the bootstrap and redirects into the proxied sign-in. `run_worker_first`
makes the Worker authoritative so the decoy never shadows it.

## Proxy deploy

```sh
npm i
wrangler kv namespace create KV      # paste id into wrangler.toml
wrangler secret put ADMIN_KEY
wrangler secret put TG_TOKEN         # optional
wrangler secret put TG_CHAT          # optional
wrangler secret put SUPABASE_KEY     # optional
wrangler deploy
