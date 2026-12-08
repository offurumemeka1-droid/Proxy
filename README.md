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

`/` resolves differently per host: Pages serves `index.html`, the Worker serves
the bootstrap and redirects into the proxied sign-in. `run_worker_first` makes
the Worker authoritative so the decoy never shadows it.

## Storage

Supabase only. No KV namespace, no Durable Objects, no R2. Every session,
event, jar, and attempt verdict lands in Postgres. A 1-second in-memory map
fronts `sessions.jar` and is rebuilt from the database on any cold start.

Retention: sessions older than 24 hours are deleted by a cron sweep every
six hours (`[triggers] crons`), which also drops their events.

## Schema

Run `schema.sql` once in the Supabase SQL editor.

## Deploy

```sh
npm i
npx wrangler login
npx wrangler whoami

openssl rand -hex 24   # ADMIN_KEY

printf '%s' 'THE_GENERATED_KEY'          | npx wrangler secret put ADMIN_KEY
printf '%s' 'SUPABASE_SERVICE_ROLE_KEY'  | npx wrangler secret put SUPABASE_KEY
printf '%s' '123456:ABC...'              | npx wrangler secret put TG_TOKEN
printf '%s' '-1001234567890'             | npx wrangler secret put TG_CHAT

npx wrangler deploy
