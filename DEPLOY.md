# NDX PANEL — setup and hosting guide

This guide covers three things:

1. running the panel locally,
2. deploying the same code to Railway,
3. pointing the Android / AndLua+ app at the deployed server.

The server code (`app.py`, `reseller.py`, `api_v1.py`, `secure_store.py`) is unchanged and works the same locally and on Railway.

---

## 1. Run locally

### First time

```bash
cd ndx-panel
python3 -m venv .venv          # only once
.venv/bin/pip install -r requirements.txt
cp .env.example .env.local     # then edit .env.local
./run-local.sh
```

`run-local.sh` loads `.env.local` and starts gunicorn on `127.0.0.1:5000` (localhost only). Open:

- Admin panel: <http://127.0.0.1:5000/>
- Reseller portal: <http://127.0.0.1:5000/reseller/login>
- Health check: <http://127.0.0.1:5000/health>

### `.env.local`

```ini
ADMIN_KEY="a long private password"
FLASK_SECRET_KEY="64 random hex characters"
DATA_ENCRYPTION_KEY="exactly 64 hex characters"
DATA_DIR="/absolute/path/to/ndx-panel/data"
COOKIE_SECURE="0"
PORT="5000"
```

Generate the two secrets with:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

- `COOKIE_SECURE=0` is required for plain `http://127.0.0.1`, otherwise the browser rejects the session cookie.
- `DATA_ENCRYPTION_KEY` must stay unchanged for the life of the database. If it is lost, licenses, settings and uploaded files cannot be decrypted.
- `.env.local` is git-ignored. Never commit it.

### Daily use

```bash
cd ndx-panel
./run-local.sh
```

Stop it with `Ctrl+C`. Running it again is safe: SQLite and uploads are kept in `DATA_DIR`.

---

## 2. Deploy to Railway

### 2.1 Put the code on GitHub

Create an empty repository at <https://github.com/new>, then from the folder that contains `ndx-panel`:

```bash
git remote add origin https://github.com/YOUR-USER/YOUR-REPO.git
git branch -M main
git push -u origin main
```

Do not commit `.env.local`, `data/` or any secret. The included `.gitignore` already excludes them.

### 2.2 Create the Railway service

1. Sign in at <https://railway.com>.
2. **New Project → Deploy from GitHub repo** and pick the repository.
3. If the repository contains `ndx-panel` as a subfolder, open the service → **Settings → Source → Root Directory** and set `ndx-panel`.
4. Railway reads `requirements.txt` (Nixpacks), `Procfile` / `railway.json` (start command) and `railway.json` (health check `/health`) automatically. No build command is needed.

### 2.3 Add the persistent volume (required)

Service → **Settings → Volumes → New Volume**, mount path:

```
/data
```

Without this volume, the database and uploads are lost on every redeploy.

### 2.4 Add the variables

Service → **Variables → Raw editor**, paste:

```ini
ADMIN_KEY=<long private password>
FLASK_SECRET_KEY=<64 random hex>
DATA_ENCRYPTION_KEY=<exactly 64 random hex>
DATA_DIR=/data
COOKIE_SECURE=1
```

Generate each random value separately (never reuse one value for two variables):

```bash
python -c "import secrets; print(secrets.token_hex(32))"   # encryption key / flask secret
python -c "import secrets; print(secrets.token_urlsafe(32))" # admin key
```

Keep a copy of all three in a password manager. `DATA_ENCRYPTION_KEY` cannot be changed later without losing the data.

Click **Deploy** after adding the variables.

### 2.5 Create the public domain

Service → **Settings → Networking → Generate Domain**. Railway asks for the port your app listens on: use `8080` (the default value of Railway's injected `PORT`; you can confirm `PORT` in the Variables tab).

After the deploy is green:

- `https://YOUR-DOMAIN/health` should return `{"ok":true}`
- `https://YOUR-DOMAIN/` is the admin panel
- `https://YOUR-DOMAIN/reseller/login` is the reseller portal

Log in with `ADMIN_KEY`.

### Alternative: Railway CLI

```bash
npm i -g @railway/cli
railway login
railway init
railway up
```

Then add the volume, variables and domain from the Railway dashboard as described above.

---

## 3. First-run checklist in the admin panel

1. **Overview** — confirm the server pill says online and all counters are zero.
2. **License keys** — generate one short test key (30 days, Free, any device). Copy it.
3. Test the client endpoint from a terminal or phone:

   ```bash
   curl -s https://YOUR-DOMAIN/api/public/verify-key \
     -H "Content-Type: application/json" \
     -d '{"key":"NDX-XXXX-XXXX","deviceId":"test-device-01"}'
   ```

   Expected: `{"valid":true,"status":"active",...}`.

4. **Resellers** — set key prices per plan (days / free / paid) and press **Save prices**, then create a reseller account. Send them the `/reseller/login` link and password.
5. **Brand & overlay**, **UI & text**, **App update** — set your identity and text.
6. **Developer API** — create scoped API keys only if an external bot or website needs the REST API.
7. **Files & live code** — upload `floating.lua` only after the matching APK is installed on devices.

---

## 4. Connect the Android / AndLua+ app

This package contains the **server only**. The Android project is not inside this zip; use the AndLua+ sources from your app package (the README refers to `config.lua`, `main.lua`, `livefloating.lua`, etc.).

1. Open the app's `config.lua` and set the API base URL to the Railway domain:

   ```lua
   BASE_URL = "https://YOUR-DOMAIN"
   ```

   No trailing slash. The app calls `/api/public/config`, `/api/public/verify-key` and `/api/public/remote/*`.

2. Never put `ADMIN_KEY`, `FLASK_SECRET_KEY` or `DATA_ENCRYPTION_KEY` in the APK. The client only needs the public URL.
3. Keep Android TLS certificate validation enabled — Railway serves HTTPS automatically.
4. Rebuild the APK, install it and verify a test key on a real device.
5. If you use live panels, install a build that supports them once, then upload `floating.lua` / `main.lua` from the admin panel.

---

## 5. Operations and backups

- Back up three things together: `/data` (SQLite + uploads + any runtime files) **and** `DATA_ENCRYPTION_KEY`.
- Use Railway volume snapshots/backups if your plan provides them, or copy `/data` out regularly (`railway ssh`, then archive `/data`).
- Keep `ADMIN_KEY` private: it can push Lua code to every device.
- Redeploys are safe as long as the volume stays mounted at `/data` and `DATA_DIR=/data` is unchanged.
- To reset a test installation, delete the volume contents — never rotate `DATA_ENCRYPTION_KEY` on a database you want to keep.

---

## 6. Troubleshooting

| Symptom | Fix |
| --- | --- |
| `RuntimeError` about missing variables at startup | `ADMIN_KEY`, `FLASK_SECRET_KEY` and `DATA_ENCRYPTION_KEY` must all be set before the app starts. |
| `DATA_ENCRYPTION_KEY must be 64 hex characters` | Generate it with `secrets.token_hex(32)`; it must be exactly 64 characters `0-9a-f`. |
| Login succeeds but the panel immediately returns to the login screen | `COOKIE_SECURE=1` on HTTPS; use `0` only for local `http://`. |
| Data disappears after a redeploy | The volume is missing or `DATA_DIR` does not point at its mount path (`/data`). |
| Railway shows the app as unhealthy | Health check path must be `/health`; the start command must bind `0.0.0.0:$PORT`. |
| Reseller sees "Prices changed" | The admin changed plan prices while the reseller page was open; refresh and retry. |
| Old keys cannot be read after moving servers | `DATA_ENCRYPTION_KEY` differs from the one used to create them. Restore the original key. |
