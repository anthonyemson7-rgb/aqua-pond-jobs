# Aqua Pond Jobs

Job book for Aqua Pond: clients, booked visits with checklists, and recurring maintenance plans.
Node + Express + Postgres, made to run on Render.

## Render setup
- Web service: Node, build `npm install`, start `node server.js`
- Environment: `DATABASE_URL` (Render Postgres internal URL), `NODE_ENV=production`
- First visit creates the owner account. The owner adds team members under **Team**.

## Data
- Owner can download a JSON backup and import a backup under **Team → Backup and import**.
- Client data lives only in the database, never in this repo.

## iPhone
Open the site in Safari → Share → Add to Home Screen. It opens full screen with its own icon.

## Cloudflare (live at https://jobs.aquapond.co.uk)
The live app runs on Cloudflare Workers with a D1 database (`aqua-pond-jobs`).
- `worker/src.js`: the API (same routes as `server.js`), `worker/schema.sql`: the D1 tables
- `public/` is served as static assets; `public/_headers` sets security headers
- Deploy: `cd worker && npx wrangler deploy` (config in `worker/wrangler.toml`)
