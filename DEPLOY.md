# Live demo deployment — Vercel (frontend) + Render (backend)

Goal: a public link anyone can open to explore the dashboard with the
sample investigation already loaded.

```
Visitor ──▶ Vercel (Next.js frontend, frontend/)
              │  NEXT_PUBLIC_API_URL
              ▼
            Render free web service (FastAPI backend, backend/Dockerfile)
              DEMO_MODE=true → sample case auto-seeded on startup
              anonymous visitors = read-only; admin login unlocks changes
```

Total time: about 15 minutes, most of it waiting for first builds.
You need: the GitHub repo pushed up to date, a Render account
(render.com, sign up with GitHub), and your existing Vercel account.

---

## Step 0 — Push the latest code to GitHub

Make sure the repo on GitHub contains `render.yaml`, `DEPLOY.md`,
`backend/Dockerfile` and the current `frontend/` + `backend/` code.
Both Render and Vercel deploy from the GitHub repo, so anything not
pushed will not be deployed.

## Step 1 — Backend on Render (Blueprint)

1. Go to **dashboard.render.com** → **New** (top right) → **Blueprint**.
2. Connect GitHub if asked, then select the repository
   **Ehram28/Endpoint-Artifact-Intelligence-Dashboard-Public**.
3. Render reads `render.yaml` from the repo root and shows one service:
   **endpoint-artifact-dashboard-api** (Docker, free plan).
4. It will prompt for `CORS_ORIGINS`, `ADMIN_USERNAME` and
   `ADMIN_PASSWORD`.
   - Leave `CORS_ORIGINS` **blank for now** — you will fill it in
     Step 3, after Vercel gives you the frontend URL.
   - Set `ADMIN_USERNAME` to your chosen admin username.
   - Set `ADMIN_PASSWORD` to a strong password of at least 12
     characters that only you know. Type it directly into Render;
     never commit it to GitHub or share it in chat/screenshots.
   These bootstrap the first admin only when the database has no
   users.
5. Click **Apply** / **Create Blueprint** and wait for the first deploy
   to finish (first Docker build takes a few minutes).
6. Open the service and copy its URL from the top of the page. It looks
   like `https://endpoint-artifact-dashboard-api.onrender.com`.
7. Verify the backend: open `<backend URL>/health` in a browser. You
   should see `{"status":"ok",...,"demo_mode":true,"auth_enabled":true}`.
   On the free tier
   the first request after idle can take about a minute (cold start) —
   that is normal, keep refreshing.

The backend auto-seeds the sample case on startup (`DEMO_MODE=true` in
`render.yaml`), so it is never empty even though the free-tier disk is
ephemeral. Anonymous demo visitors are read-only; the bootstrapped
admin (and any analyst/admin users the admin creates) must log in to
make changes.

### Existing Render service (already deployed before Phase 6)

After pushing Phase 6, open **endpoint-artifact-dashboard-api →
Environment** in Render and add `ADMIN_USERNAME` and `ADMIN_PASSWORD`
yourself if they are not already present, then **Save Changes** so the
service redeploys. Set the password directly in Render and do not
commit or share it. Because the free-tier database is ephemeral, the
admin is bootstrapped again from these variables whenever the database
resets. If a database already contains users, changing
`ADMIN_PASSWORD` does not reset the existing admin password; use the
dashboard's Change password form instead.

## Step 2 — Frontend on Vercel

1. Go to **vercel.com** → **Add New…** → **Project**.
2. **Import** the same GitHub repository
   (**Ehram28/Endpoint-Artifact-Intelligence-Dashboard-Public**).
3. On the configure screen, set **Root Directory** to `frontend`
   (click **Edit** next to Root Directory and choose the `frontend`
   folder). This is the step people miss — without it Vercel tries to
   build the repo root and fails.
4. Framework Preset should auto-detect as **Next.js**. Leave the build
   and output settings at their defaults.
5. Expand **Environment Variables** and add:
   - **Key:** `NEXT_PUBLIC_API_URL`
   - **Value:** your Render backend URL from Step 1, e.g.
     `https://endpoint-artifact-dashboard-api.onrender.com`
     (no trailing slash)
6. Click **Deploy** and wait for the build.
7. Copy the production URL Vercel gives you, e.g.
   `https://endpoint-artifact-dashboard.vercel.app`.

Note: `NEXT_PUBLIC_API_URL` is baked in at build time. If you ever
change the backend URL, update the variable in Vercel
(**Settings → Environment Variables**) and redeploy
(**Deployments → ⋯ → Redeploy**).

## Step 3 — Allow the frontend origin on the backend (CORS)

The browser will block API calls until the backend allows your Vercel
origin.

1. In Render, open **endpoint-artifact-dashboard-api** →
   **Environment** (left sidebar).
2. Set **CORS_ORIGINS** to your Vercel URL from Step 2, e.g.
   `https://endpoint-artifact-dashboard.vercel.app`
   (no trailing slash; comma-separate if you add a custom domain or a
   preview URL later).
3. Click **Save Changes**. Render redeploys automatically; wait until
   the deploy shows **Live**, then check `<backend URL>/health` again.

## Step 4 — Verification checklist

Open your Vercel URL and confirm:

- [ ] Dashboard loads and the header shows **Backend online** (give the
      free backend up to a minute to wake on the first visit; the
      offline panel explains this and reconnects by itself).
- [ ] The **Sample case — WS-FINANCE-07** is selected automatically,
      showing **40 artifacts / 23 flagged / 9 IOC matches**.
- [ ] **Timeline** tab shows the 18 Dec 2026 storyline in order.
- [ ] **Artifact Explorer** search and filters work (try searching
      `INVOICE_VIEWER`).
- [ ] **IOCs** tab lists the three sample IOCs with match counts.
- [ ] **PDF report** button downloads a report.
- [ ] Before login, the **Demo — read-only** banner is visible and
      mutation controls (upload, sample load, new/delete case, IOC
      editing, notes/bookmarks) are hidden or disabled.
- [ ] Click **Log in**, sign in with the Render-bootstrapped admin,
      and confirm the header shows your username and `admin` role.
- [ ] As admin, open **Users** and confirm you can create analyst /
      viewer accounts if needed.
- [ ] Upload a small evidence file (e.g. a `.lnk` or a JSON import)
      into a new case you create — it ingests and appears.
- [ ] Log out and confirm the dashboard returns to read-only demo
      access.
- [ ] Put the live link in the README **Live demo** section and on
      your portfolio.

## Free-tier caveats (know these before sharing the link)

- **Cold starts:** Render free services sleep after ~15 minutes idle.
  The first visitor waits roughly 30–60 seconds while it wakes; the
  dashboard shows a "waking up" offline panel and reconnects itself.
- **Ephemeral disk:** the SQLite database resets on every restart or
  redeploy. `DEMO_MODE` re-seeds the sample case and the admin is
  bootstrapped again from `ADMIN_USERNAME` / `ADMIN_PASSWORD`, so the
  demo always comes back — but cases, notes, IOCs, uploads and extra
  users created through the UI are wiped. Never put real evidence on
  the public demo.
- **It is public but read-only:** anyone with the link can explore the
  fictional sample case and download CSV/JSON/PDF exports. Anonymous
  visitors cannot upload evidence or change cases, notes, bookmarks or
  IOCs; those actions require an analyst/admin login. Logged-in
  uploads remain capped at 25 MB (`MAX_UPLOAD_MB`).
- **Bandwidth/build minutes:** both free tiers are generous for a
  portfolio link; a viral post could hit Render's free limits and the
  service would pause until the next month.

## Updating the demo later

Push to GitHub → both platforms redeploy automatically (Render from
`render.yaml`, Vercel from the `frontend/` root directory). The sample
case re-seeds itself if the database was reset.

## Environment variables reference

Backend (Render, set in `render.yaml` / dashboard):

| Variable | Value | Purpose |
|---|---|---|
| `DEMO_MODE` | `true` | Auto-seed sample case on startup |
| `CORS_ORIGINS` | Vercel URL | Browser origins allowed to call the API |
| `MAX_UPLOAD_MB` | `25` | Evidence upload size cap (413 above it) |
| `ADMIN_USERNAME` | owner-chosen | Bootstrap first admin when no users exist |
| `ADMIN_PASSWORD` | owner-set secret | Bootstrap admin password (min. 12 chars; never commit) |
| `PORT` | injected by Render | uvicorn binds `0.0.0.0:$PORT` |
| `EAID_DB_PATH` | unset | Optional SQLite path override |

Frontend (Vercel):

| Variable | Value | Purpose |
|---|---|---|
| `NEXT_PUBLIC_API_URL` | Render backend URL | API base URL (build-time) |

Local development needs none of these: backend on
`uvicorn app.main:app --port 8000`, frontend defaults to
`http://localhost:8000`, localhost CORS is always allowed. With no
users and `DEMO_MODE` off, local development runs in open mode and
`/health` reports `auth_enabled:false`; do not expose that mode on a
public server. To test login locally, set `ADMIN_USERNAME` and
`ADMIN_PASSWORD` before starting the backend on a fresh database.
