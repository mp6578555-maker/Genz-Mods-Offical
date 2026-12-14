# NDX PANEL Secure Server & API (AndLua+ + Railway)

This package adds AES-256-GCM encryption at rest to the Railway admin backend and Android Keystore-backed encryption for the optional saved license key on the device.

> **New here?** See [`DEPLOY.md`](DEPLOY.md) for a step-by-step guide to running the panel locally, deploying it to Railway, and pointing the Android app at it.

## 1. Railway deployment / required variables

Keep the existing Railway Volume mounted at `/data` and keep `DATA_DIR=/data`.

Set these Railway Variables:

- `ADMIN_KEY` — long, private admin login password; never put it in the APK.
- `FLASK_SECRET_KEY` — separate random secret used only to sign Flask sessions.
- `DATA_ENCRYPTION_KEY` — exactly 64 hexadecimal characters (32 random bytes) for AES-256-GCM encryption at rest.
- `DATA_DIR=/data`
- `COOKIE_SECURE=1`

Generate `DATA_ENCRYPTION_KEY` once in Termux or a trusted Python terminal:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Copy the output into Railway Variables as `DATA_ENCRYPTION_KEY`. Store a backup in a secure offline password manager. **Do not change or lose this key**: the database records and uploaded files cannot be decrypted without it. Do not commit it to GitHub or add it to the Android project.

`FLASK_SECRET_KEY` should be a different random value, for example generated with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

## 2. What is encrypted

- License records, switch settings, app settings and branding/update configuration: AES-256-GCM before SQLite storage.
- Uploaded files: AES-256-GCM on disk; decrypted only when served to the client.
- Existing plaintext JSON rows and old uploaded files are migrated to encrypted form at server startup.
- The optional remembered license key in the Android app is encrypted using an AES key generated and held by Android Keystore. The key itself is not written to Lua source or SharedPreferences.

The AES-GCM implementation uses a fresh random 96-bit nonce for every encryption and authenticates each record with its table/record context. Never reuse a nonce with the same key.

## 3. Android / AndLua+ project

Copy all files from `andlua_project/` into the root of the existing AndLua+ project, replacing same-named files. Keep `main.lua`, `init.lua`, `config.lua`, `secure.lua`, `keystore.lua`, and the other Lua modules together in the same project folder.

The Railway base URL in `config.lua` is intentionally not treated as a secret: API hostnames are public information and any URL embedded in an APK can be recovered. No `ADMIN_KEY`, `FLASK_SECRET_KEY`, or `DATA_ENCRYPTION_KEY` is included in the client.

The `secure.lua` compatibility function is used only for the bundled logo asset. Its embedded value is recoverable and must not be used for API authentication or backend encryption.

## 4. API and security notes

- Client traffic uses HTTPS; Android's normal TLS certificate validation must remain enabled.
- License decisions and admin authorization remain server-side.
- Public key verification does not require an admin credential. Do not add an admin password or server master key to the APK.
- Use a persistent Railway Volume at `/data`; without it, SQLite and encrypted uploads can be lost on redeploy.
- Back up the database, encrypted uploads, and `DATA_ENCRYPTION_KEY` together.

## 5. Test status / limits

The Python files are syntax-checked, and the full Flask app was booted locally against a throwaway `DATA_DIR` to exercise the real routes: admin login, admin state/resellers/API-keys, key generation/update/toggle, reseller plans, reseller login/state/key creation with credit deduction (including the `expectedCost` guard), credit ledger, password change and API-key creation. All frontend assets are served by Flask and the JavaScript files pass `node --check`. The `AndLua+` project has not been executed on an Android device in this environment. Test it on the target device before production release, especially Android Keystore initialization and saved-key migration.

This improves protection of stored data and removes server master credentials from the APK. It does not make the APK unmodifiable or prevent a rooted/compromised device from inspecting app behavior while it runs.

## 6. Redesigned interface

The admin and reseller front-ends were rebuilt from scratch on top of the unchanged API. Nothing in `app.py`, `reseller.py`, `api_v1.py` or `secure_store.py` changed, so the Android app keeps working exactly as before.

- **Design system** (`static/theme.css`): dark "control room" surface with aurora glows, indigo/violet accent for admin and a distinct teal accent for resellers, glass cards, custom switches, chips, dialogs and toasts. Fonts: Plus Jakarta Sans, Inter and JetBrains Mono (system fallbacks included).
- **Overview dashboard** (new, admin): live KPI tiles (licenses, paid keys, resellers, credits, switches, files, API keys, app update), license-health donut, recent keys, live app-code status, quick actions and system health.
- **Navigation**: grouped sidebar (Workspace / Experience / System) with live counters, sticky top bar with section title, server-status pill and refresh, plus an off-canvas drawer on phones.
- **License keys**: ticket-style cards with progress ring, status/binding metadata and inline actions; summary filters double as status tabs; generator with live preview of key, plan, expiry and binding.
- **Everything else preserved**: resellers, credit ledger, plan prices, switches, app update, brand/overlay, UI & text editor, files/live Lua and developer API tabs keep their features and API calls.
- **Reseller portal** (`templates/reseller.html`): same design language with a teal identity, credit balance hero, plan picker with running total, key cards, ledger timeline and password change.
- Pages are responsive down to small phones, respect `prefers-reduced-motion`, and use only local JS/CSS plus optional Google Fonts (graceful fallbacks offline).

## 7. Reseller panel

- Reseller login: `https://YOUR-DOMAIN/reseller/login` (replace YOUR-DOMAIN with your Railway domain). Admin panel stays at `/`.
- Admin → **Resellers**: add an account (username, password, credits), add or remove credits, view history, set a new password, disable or delete it, and set key prices in credits.
- Resellers create keys with their credits and see only their own keys. By default each key is locked to one device ID; allow "any-device" keys per reseller.
- Credits are not refunded when a key is disabled. Use "Add credits" to refund by hand.
- Disabling a reseller blocks their login; their existing keys keep working. When deleting a reseller you can also disable their keys.
- If the admin disables a reseller's key, the reseller cannot enable it again.
- No new Railway Variables are needed. New tables are created automatically in the existing database.
- Upload the new files together: `app.py`, `reseller.py`, `static/`, `templates/`.

## 8. UI & Text (admin-controlled app text, colours and floating panel)

- Admin → **UI & text**: edit every app text (login screen, floating panel, info card), the floating panel colours, panel width and visible rows, and add your own **extra text or link buttons** (Telegram etc.) to the floating panel (top / bottom / one tab / every tab, with align, size, colour, order).
- Empty field = the app's built-in default text. **Reset all to default** removes every change.
- Saved as the `ui` settings section (encrypted like the others) and served in `/api/public/config`. No new Railway variables are needed.
- The app (`uiconf.lua`) checks it with the brand poll (~10 s): the floating panel is rebuilt live; the login screen shows new texts from the next app launch.

## 9. Live floating.lua (admin-uploaded app panel code)

- Admin → **Files & live code** → **Live floating.lua**: choose your `floating.lua` and press **Upload and push live**. Apps replace their panel code within ~10 seconds and rebuild the floating panel by themselves; no new APK is needed.
- **Revert to built-in** removes the uploaded file; apps go back to the `floating.lua` that is inside the APK.
- Stored encrypted at rest (AES-256-GCM, like the other uploads). The app downloads it from `/api/public/remote/floating` and only accepts it when its SHA-256 matches the value in `/api/public/config` → `remote.floating`.
- The app keeps the built-in `floating.lua` as a fallback: a download that is corrupted, has a Lua syntax error, or fails when the panel is created is ignored.
- The uploaded file must be plain UTF-8 Lua source (max 400 KB) that defines `Floating.new` and ends with `return Floating`. It can `require` only modules that already exist in the APK (`license`, `snow`, `hud`, `bg`, `prefs`, `haptic`, `speak`, `logo`, `brand`, `uiconf`).
- **Security:** whoever has `ADMIN_KEY` can run code inside every user's app through this feature. Keep the key private and use a long one.
- Needs the app side too: copy `livefloating.lua` and the new `main.lua` into the AndLua+ project and release one new APK. Only installs of that APK (or newer) receive live updates.
- No new Railway variables are needed.


## Admin-managed main.lua
The Files tab now has a separate **Main.lua** uploader. It accepts the full app UTF-8 Lua source (typically `main_builtin.lua`, not the bootstrap entrypoint) up to 1 MB, stores it encrypted at rest, and publishes SHA-256 metadata through `/api/public/config` (`remote.main`). The public download endpoint is `/api/public/remote/main`. Supported app builds stage the update and activate it on the next launch; they do not replace the running screen. Use **Revert to bundled main.lua** to clear the remote release. A bootstrap-enabled APK must be installed once before this feature is available on devices.


## 10. NDX PANEL Developer REST API (`/api/v1/*`)

- Open the **Developer API** tab in the Admin Panel (`/`) to create scoped API keys (`ndx_live_...`), revoke/delete keys, and copy ready-to-use `curl` examples.
- Authenticate protected `/api/v1/*` requests with either:
  - `X-API-Key: ndx_live_...`
  - `Authorization: Bearer ndx_live_...`
- **Public endpoints:**
  - `GET /api/v1/health`
  - `GET /api/v1/openapi.json`
  - `POST /api/v1/public/verify-key`
  - `GET /api/v1/public/config`
- **Protected endpoints (by scope):**
  - `keys:read` / `keys:write`: `GET /api/v1/stats`, `GET/POST /api/v1/keys`, `GET/PATCH/DELETE /api/v1/keys/<key>`, `POST /api/v1/keys/<key>/reset-device`
  - `switches:read` / `switches:write`: `GET /api/v1/switches`, `PUT/PATCH/DELETE /api/v1/switches/<switch_id>`
  - `config:read` / `config:write`: `GET /api/v1/settings`, `PUT /api/v1/settings/<section>`
  - `resellers:read` / `resellers:write`: `GET /api/v1/resellers`, `POST /api/v1/resellers/<reseller_id>/credits`
