"""External Developer REST API (/api/v1/*) and Admin API Key management for NDX PANEL."""
import hashlib
import json
import secrets
import time
import uuid
from functools import wraps

from flask import Blueprint, g, jsonify, request

from secure_store import decrypt_json, encrypt_json

KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
VALID_SCOPES = {
    "keys:read",
    "keys:write",
    "switches:read",
    "switches:write",
    "config:read",
    "config:write",
    "resellers:read",
    "resellers:write",
}


def _now():
    return int(time.time() * 1000)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _extract_bearer() -> str:
    api_key = request.headers.get("X-API-Key", "").strip()
    if api_key:
        return api_key
    auth = request.headers.get("Authorization", "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def _parse_scopes(raw) -> list[str]:
    if not isinstance(raw, list):
        return sorted(VALID_SCOPES)
    cleaned = [str(s).strip() for s in raw if str(s).strip() in VALID_SCOPES or str(s).strip() == "*"]
    return sorted(set(cleaned)) if cleaned else []


def create_api_v1_blueprint(db, admin_required, clean_ui_fn):
    bp = Blueprint("api_v1", __name__)

    with db() as con:
        con.execute("""
        CREATE TABLE IF NOT EXISTS api_keys (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          key_prefix TEXT NOT NULL,
          key_hash TEXT NOT NULL UNIQUE,
          scopes TEXT NOT NULL,
          active INTEGER NOT NULL DEFAULT 1,
          created_at INTEGER NOT NULL,
          last_used_at INTEGER NOT NULL DEFAULT 0
        );
        """)

    def require_api_key(scope: str):
        def decorator(fn):
            @wraps(fn)
            def wrapper(*args, **kwargs):
                token = _extract_bearer()
                if not token:
                    return jsonify(ok=False, error="Missing API key. Pass X-API-Key or Authorization: Bearer <key>."), 401
                token_hash = _hash_token(token)
                with db() as con:
                    row = con.execute(
                        "SELECT id, name, scopes, active FROM api_keys WHERE key_hash=?",
                        (token_hash,),
                    ).fetchone()
                    if not row:
                        return jsonify(ok=False, error="Invalid API key."), 401
                    if not row["active"]:
                        return jsonify(ok=False, error="API key is revoked/disabled."), 403
                    try:
                        scopes = json.loads(row["scopes"])
                    except Exception:
                        scopes = []
                    if "*" not in scopes and scope not in scopes:
                        return jsonify(ok=False, error=f"API key lacks required scope: {scope}."), 403
                    con.execute("UPDATE api_keys SET last_used_at=? WHERE id=?", (_now(), row["id"]))
                    g.api_key = {"id": row["id"], "name": row["name"], "scopes": scopes}
                return fn(*args, **kwargs)
            return wrapper
        return decorator

    # -------------------- Admin API Key Management --------------------
    @bp.get("/api/admin/api-keys")
    @admin_required
    def admin_list_api_keys():
        with db() as con:
            rows = con.execute(
                "SELECT id, name, key_prefix, scopes, active, created_at, last_used_at FROM api_keys ORDER BY created_at DESC"
            ).fetchall()
        items = []
        for r in rows:
            try:
                scopes = json.loads(r["scopes"])
            except Exception:
                scopes = []
            items.append({
                "id": r["id"],
                "name": r["name"],
                "prefix": r["key_prefix"],
                "scopes": scopes,
                "active": bool(r["active"]),
                "createdAt": r["created_at"],
                "lastUsedAt": r["last_used_at"],
            })
        return jsonify(ok=True, apiKeys=items, availableScopes=sorted(VALID_SCOPES))

    @bp.post("/api/admin/api-keys")
    @admin_required
    def admin_create_api_key():
        p = request.get_json(silent=True) or {}
        name = str(p.get("name", "")).strip()[:60]
        if not name:
            return jsonify(error="API key name is required."), 400
        scopes = _parse_scopes(p.get("scopes"))
        if not scopes:
            return jsonify(error="Select at least one valid scope."), 400
        raw_token = f"ndx_live_{secrets.token_urlsafe(28)}"
        key_id = uuid.uuid4().hex[:16]
        prefix = raw_token[:16] + "..."
        now = _now()
        with db() as con:
            con.execute(
                "INSERT INTO api_keys(id, name, key_prefix, key_hash, scopes, active, created_at, last_used_at) VALUES(?,?,?,?,?,1,?,0)",
                (key_id, name, prefix, _hash_token(raw_token), json.dumps(scopes), now),
            )
        return jsonify(ok=True, id=key_id, name=name, prefix=prefix, scopes=scopes, apiKey=raw_token, createdAt=now), 201

    @bp.patch("/api/admin/api-keys/<key_id>")
    @admin_required
    def admin_update_api_key(key_id):
        p = request.get_json(silent=True) or {}
        with db() as con:
            row = con.execute("SELECT id, name, scopes, active FROM api_keys WHERE id=?", (key_id,)).fetchone()
            if not row:
                return jsonify(error="API key not found."), 404
            name = str(p.get("name", row["name"])).strip()[:60] or row["name"]
            active = 1 if p.get("active", bool(row["active"])) else 0
            scopes = _parse_scopes(p["scopes"]) if "scopes" in p else json.loads(row["scopes"])
            if not scopes:
                return jsonify(error="Scopes cannot be empty."), 400
            con.execute(
                "UPDATE api_keys SET name=?, scopes=?, active=? WHERE id=?",
                (name, json.dumps(scopes), active, key_id),
            )
        return jsonify(ok=True)

    @bp.delete("/api/admin/api-keys/<key_id>")
    @admin_required
    def admin_delete_api_key(key_id):
        with db() as con:
            cur = con.execute("DELETE FROM api_keys WHERE id=?", (key_id,))
            if cur.rowcount == 0:
                return jsonify(error="API key not found."), 404
        return jsonify(ok=True)

    # -------------------- Public v1 Endpoints --------------------
    @bp.get("/api/v1/health")
    def v1_health():
        return jsonify(ok=True, service="KRISHNA MODS", version="1.0", timestamp=_now())

    @bp.get("/api/v1/openapi.json")
    def v1_openapi():
        base_url = request.host_url.rstrip("/")
        spec = {
            "openapi": "3.0.3",
            "info": {
                "title": "KRISHNA MODS API",
                "version": "1.0.0",
                "description": "REST API for KRISHNA PANEL license key management, switches, resellers, and remote app configuration.",
            },
            "servers": [{"url": base_url}],
            "components": {
                "securitySchemes": {
                    "ApiKeyHeader": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
                    "BearerAuth": {"type": "http", "scheme": "bearer"},
                }
            },
            "paths": {
                "/api/v1/health": {"get": {"summary": "Health check", "responses": {"200": {"description": "OK"}}}},
                "/api/v1/public/verify-key": {"post": {"summary": "Verify a license key (public client endpoint)", "responses": {"200": {"description": "Verification result"}}}},
                "/api/v1/public/config": {"get": {"summary": "Fetch public app configuration", "responses": {"200": {"description": "Config payload"}}}},
                "/api/v1/stats": {"get": {"summary": "Panel statistics", "security": [{"ApiKeyHeader": []}, {"BearerAuth": []}], "responses": {"200": {"description": "Stats"}}}},
                "/api/v1/keys": {
                    "get": {"summary": "List license keys", "security": [{"ApiKeyHeader": []}, {"BearerAuth": []}], "responses": {"200": {"description": "List of keys"}}},
                    "post": {"summary": "Generate license keys", "security": [{"ApiKeyHeader": []}, {"BearerAuth": []}], "responses": {"201": {"description": "Generated keys"}}},
                },
                "/api/v1/keys/{key}": {
                    "get": {"summary": "Get license key details", "security": [{"ApiKeyHeader": []}, {"BearerAuth": []}], "responses": {"200": {"description": "Key details"}}},
                    "patch": {"summary": "Update license key", "security": [{"ApiKeyHeader": []}, {"BearerAuth": []}], "responses": {"200": {"description": "Updated"}}},
                    "delete": {"summary": "Delete license key", "security": [{"ApiKeyHeader": []}, {"BearerAuth": []}], "responses": {"200": {"description": "Deleted"}}},
                },
                "/api/v1/keys/{key}/reset-device": {"post": {"summary": "Reset device binding", "security": [{"ApiKeyHeader": []}, {"BearerAuth": []}], "responses": {"200": {"description": "Reset"}}}},
                "/api/v1/switches": {"get": {"summary": "List switches", "security": [{"ApiKeyHeader": []}, {"BearerAuth": []}], "responses": {"200": {"description": "Switches"}}}},
                "/api/v1/switches/{switch_id}": {
                    "put": {"summary": "Create or replace switch", "security": [{"ApiKeyHeader": []}, {"BearerAuth": []}], "responses": {"200": {"description": "Saved"}}},
                    "patch": {"summary": "Update switch", "security": [{"ApiKeyHeader": []}, {"BearerAuth": []}], "responses": {"200": {"description": "Updated"}}},
                    "delete": {"summary": "Delete switch", "security": [{"ApiKeyHeader": []}, {"BearerAuth": []}], "responses": {"200": {"description": "Deleted"}}},
                },
                "/api/v1/settings": {"get": {"summary": "Get all settings", "security": [{"ApiKeyHeader": []}, {"BearerAuth": []}], "responses": {"200": {"description": "Settings"}}}},
                "/api/v1/settings/{name}": {"put": {"summary": "Update settings section", "security": [{"ApiKeyHeader": []}, {"BearerAuth": []}], "responses": {"200": {"description": "Saved"}}}},
                "/api/v1/resellers": {"get": {"summary": "List resellers", "security": [{"ApiKeyHeader": []}, {"BearerAuth": []}], "responses": {"200": {"description": "Resellers"}}}},
                "/api/v1/resellers/{reseller_id}/credits": {"post": {"summary": "Adjust reseller credits", "security": [{"ApiKeyHeader": []}, {"BearerAuth": []}], "responses": {"200": {"description": "Updated balance"}}}},
            },
        }
        return jsonify(spec)

    @bp.post("/api/v1/public/verify-key")
    def v1_public_verify_key():
        p = request.get_json(silent=True) or {}
        key = str(p.get("key", "")).strip().upper()
        device = "".join(c for c in str(p.get("device_id", "")).lower() if c.isalnum() or c in "_-")
        if not key:
            return jsonify(valid=False, status="invalid_request", message="Key is required."), 400
        with db() as con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT data FROM licenses WHERE key=?", (key,)).fetchone()
            if not row:
                return jsonify(valid=False, status="not_found", message="Invalid key."), 404
            d = decrypt_json(row["data"], f"license:{key}")
            now = _now()
            if not d.get("active", False):
                return jsonify(valid=False, status="disabled", message="Key disabled.")
            if d.get("expiresAt") and now >= int(d["expiresAt"]):
                return jsonify(valid=False, status="expired", message="Key expired.")
            if d.get("unlimited") is False:
                allowed = [x.strip().lower() for x in str(d.get("deviceId", "")).split(",") if x.strip()]
                if not device:
                    return jsonify(valid=False, status="device_mismatch", message="Device ID required.")
                if not allowed:
                    d["deviceId"] = device
                    con.execute("UPDATE licenses SET data=? WHERE key=?", (encrypt_json(d, f"license:{key}"), key))
                elif device not in allowed:
                    return jsonify(valid=False, status="device_mismatch", message="Device not authorized.")
            return jsonify(
                valid=True,
                status="active",
                tier=d.get("tier", "free"),
                expiresAt=d.get("expiresAt", 0),
                unlimited=d.get("unlimited", True),
                note=d.get("note", ""),
            )

    @bp.get("/api/v1/public/config")
    def v1_public_config():
        with db() as con:
            settings = {r["name"]: decrypt_json(r["data"], f"setting:{r['name']}") for r in con.execute("SELECT name,data FROM settings")}
            switches = {r["id"]: decrypt_json(r["data"], f"switch:{r['id']}") for r in con.execute("SELECT id,data FROM switches")}
        return jsonify({
            "ok": True,
            "NDX_CONFIG": {
                "global": settings.get("global", {}),
                "switches": switches,
                "update": settings.get("update", {}),
                "brand": settings.get("brand", {}),
                "overlay": settings.get("overlay", {}),
                "ui": settings.get("ui", {}),
                "remote": settings.get("remote", {}),
            },
        })

    # -------------------- Protected v1 Endpoints --------------------
    @bp.get("/api/v1/stats")
    @require_api_key("keys:read")
    def v1_stats():
        now = _now()
        with db() as con:
            rows = con.execute("SELECT key, data FROM licenses").fetchall()
            switches_count = con.execute("SELECT COUNT(*) FROM switches").fetchone()[0]
            resellers_count = con.execute("SELECT COUNT(*) FROM resellers").fetchone()[0]
        total = len(rows)
        active = disabled = expired = paid = free = 0
        for r in rows:
            d = decrypt_json(r["data"], f"license:{r['key']}")
            if d.get("tier") == "paid":
                paid += 1
            else:
                free += 1
            if not d.get("active", False):
                disabled += 1
            elif d.get("expiresAt") and now >= int(d["expiresAt"]):
                expired += 1
            else:
                active += 1
        return jsonify(
            ok=True,
            keys={"total": total, "active": active, "disabled": disabled, "expired": expired, "paid": paid, "free": free},
            switches=switches_count,
            resellers=resellers_count,
        )

    @bp.get("/api/v1/keys")
    @require_api_key("keys:read")
    def v1_list_keys():
        q = str(request.args.get("q", "")).strip().lower()
        tier_filter = request.args.get("tier", "").strip().lower()
        active_filter = request.args.get("active", "").strip().lower()
        try:
            limit = max(1, min(500, int(request.args.get("limit", 100))))
            offset = max(0, int(request.args.get("offset", 0)))
        except ValueError:
            return jsonify(ok=False, error="Invalid pagination parameters."), 400

        with db() as con:
            rows = con.execute("SELECT key, data, created_at FROM licenses ORDER BY created_at DESC").fetchall()

        results = []
        for r in rows:
            k = r["key"]
            d = decrypt_json(r["data"], f"license:{k}")
            if tier_filter in ("free", "paid") and d.get("tier") != tier_filter:
                continue
            if active_filter == "true" and not d.get("active"):
                continue
            if active_filter == "false" and d.get("active"):
                continue
            if q and q not in k.lower() and q not in str(d.get("note", "")).lower():
                continue
            results.append({"key": k, **d})

        total = len(results)
        return jsonify(ok=True, total=total, limit=limit, offset=offset, keys=results[offset:offset + limit])

    @bp.get("/api/v1/keys/<key>")
    @require_api_key("keys:read")
    def v1_get_key(key):
        norm = key.strip().upper()
        with db() as con:
            row = con.execute("SELECT data FROM licenses WHERE key=?", (norm,)).fetchone()
        if not row:
            return jsonify(ok=False, error="Key not found."), 404
        return jsonify(ok=True, key=norm, data=decrypt_json(row["data"], f"license:{norm}"))

    @bp.post("/api/v1/keys")
    @require_api_key("keys:write")
    def v1_create_keys():
        p = request.get_json(silent=True) or {}
        prefix = "".join(c for c in str(p.get("prefix", "NDX")).upper() if c.isalnum() or c in "_-")[:12] or "NDX"
        try:
            count = max(1, min(100, int(p.get("count", 1))))
            days = max(0, float(p.get("days", 30)))
        except (TypeError, ValueError):
            return jsonify(ok=False, error="Invalid count or days."), 400
        custom = "".join(c for c in str(p.get("custom", "")).upper() if c.isalnum() or c in "_-")
        if custom and count != 1:
            return jsonify(ok=False, error="Custom key needs count = 1."), 400
        unlimited = bool(p.get("unlimited", True))
        device = ",".join(
            x for x in ("".join(c for c in d.strip().lower() if c.isalnum() or c in "_-") for d in str(p.get("deviceId", "")).split(",")) if x
        )
        if not unlimited and not device:
            return jsonify(ok=False, error="Device ID required for a locked key."), 400
        now = _now()
        expires = now + int(days * 86400000) if days > 0 else 0
        made = []
        with db() as con:
            for _ in range(count):
                for _attempt in range(100):
                    key = custom if custom else (
                        f"{prefix}-{''.join(secrets.choice(KEY_ALPHABET) for _ in range(4))}-"
                        f"{''.join(secrets.choice(KEY_ALPHABET) for _ in range(4))}"
                    )
                    if not con.execute("SELECT 1 FROM licenses WHERE key=?", (key,)).fetchone():
                        break
                    if custom:
                        return jsonify(ok=False, error="Key already exists."), 409
                else:
                    return jsonify(ok=False, error="Could not generate a unique key; retry."), 500
                data = {
                    "active": True,
                    "tier": "paid" if p.get("tier") == "paid" else "free",
                    "createdAt": now,
                    "expiresAt": expires,
                    "deviceId": "" if unlimited else device,
                    "unlimited": unlimited,
                    "note": str(p.get("note", ""))[:120],
                }
                con.execute(
                    "INSERT INTO licenses(key, data, created_at) VALUES(?,?,?)",
                    (key, encrypt_json(data, f"license:{key}"), now),
                )
                made.append(key)
        return jsonify(ok=True, keys=made, count=len(made)), 201

    @bp.patch("/api/v1/keys/<key>")
    @require_api_key("keys:write")
    def v1_update_key(key):
        norm = key.strip().upper()
        p = request.get_json(silent=True) or {}
        with db() as con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT data FROM licenses WHERE key=?", (norm,)).fetchone()
            if not row:
                return jsonify(ok=False, error="Key not found."), 404
            d = decrypt_json(row["data"], f"license:{norm}")
            for field in ("active", "tier", "note", "deviceId", "unlimited"):
                if field in p:
                    d[field] = p[field]
            if "days" in p:
                days = max(0, float(p["days"]))
                d["expiresAt"] = int(_now() + days * 86400000) if days > 0 else 0
            if "expiresAt" in p:
                d["expiresAt"] = int(p["expiresAt"] or 0)
            if p.get("resetDevice") is True:
                if d.get("unlimited") is not False:
                    return jsonify(ok=False, error="This key is not device-locked."), 400
                d["deviceId"] = ""
            if "active" in p and d.get("resellerId"):
                d["adminLock"] = not p["active"]
            if d.get("tier") not in ("free", "paid"):
                d["tier"] = "free"
            con.execute("UPDATE licenses SET data=? WHERE key=?", (encrypt_json(d, f"license:{norm}"), norm))
        return jsonify(ok=True, key=norm, data=d)

    @bp.post("/api/v1/keys/<key>/reset-device")
    @require_api_key("keys:write")
    def v1_reset_device(key):
        norm = key.strip().upper()
        with db() as con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT data FROM licenses WHERE key=?", (norm,)).fetchone()
            if not row:
                return jsonify(ok=False, error="Key not found."), 404
            d = decrypt_json(row["data"], f"license:{norm}")
            if d.get("unlimited") is not False:
                return jsonify(ok=False, error="This key is not device-locked."), 400
            d["deviceId"] = ""
            con.execute("UPDATE licenses SET data=? WHERE key=?", (encrypt_json(d, f"license:{norm}"), norm))
        return jsonify(ok=True, key=norm, message="Device binding reset.")

    @bp.delete("/api/v1/keys/<key>")
    @require_api_key("keys:write")
    def v1_delete_key(key):
        norm = key.strip().upper()
        with db() as con:
            cur = con.execute("DELETE FROM licenses WHERE key=?", (norm,))
            if cur.rowcount == 0:
                return jsonify(ok=False, error="Key not found."), 404
        return jsonify(ok=True, key=norm)

    # -------------------- Switches --------------------
    @bp.get("/api/v1/switches")
    @require_api_key("switches:read")
    def v1_list_switches():
        with db() as con:
            switches = {r["id"]: decrypt_json(r["data"], f"switch:{r['id']}") for r in con.execute("SELECT id,data FROM switches")}
        return jsonify(ok=True, switches=switches)

    @bp.put("/api/v1/switches/<switch_id>")
    @require_api_key("switches:write")
    def v1_put_switch(switch_id):
        if not switch_id or len(switch_id) > 80:
            return jsonify(ok=False, error="Invalid switch ID."), 400
        data = request.get_json(silent=True) or {}
        with db() as con:
            con.execute(
                "INSERT INTO switches(id,data) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
                (switch_id, encrypt_json(data, f"switch:{switch_id}")),
            )
        return jsonify(ok=True, id=switch_id)

    @bp.patch("/api/v1/switches/<switch_id>")
    @require_api_key("switches:write")
    def v1_patch_switch(switch_id):
        with db() as con:
            row = con.execute("SELECT data FROM switches WHERE id=?", (switch_id,)).fetchone()
            if not row:
                return jsonify(ok=False, error="Switch not found."), 404
            data = decrypt_json(row["data"], f"switch:{switch_id}")
            data.update(request.get_json(silent=True) or {})
            data["requiredTier"] = "paid" if data.get("requiredTier") == "paid" else "free"
            data["access"] = "PAID ONLY" if data["requiredTier"] == "paid" else "FREE + PAID"
            con.execute("UPDATE switches SET data=? WHERE id=?", (encrypt_json(data, f"switch:{switch_id}"), switch_id))
        return jsonify(ok=True, id=switch_id, data=data)

    @bp.delete("/api/v1/switches/<switch_id>")
    @require_api_key("switches:write")
    def v1_delete_switch(switch_id):
        with db() as con:
            cur = con.execute("DELETE FROM switches WHERE id=?", (switch_id,))
            if cur.rowcount == 0:
                return jsonify(ok=False, error="Switch not found."), 404
        return jsonify(ok=True, id=switch_id)

    # -------------------- Settings --------------------
    @bp.get("/api/v1/settings")
    @require_api_key("config:read")
    def v1_get_settings():
        with db() as con:
            settings = {r["name"]: decrypt_json(r["data"], f"setting:{r['name']}") for r in con.execute("SELECT name,data FROM settings")}
        return jsonify(ok=True, settings=settings)

    @bp.put("/api/v1/settings/<name>")
    @require_api_key("config:write")
    def v1_put_setting(name):
        if name not in {"global", "update", "brand", "overlay", "ui"}:
            return jsonify(ok=False, error="Unknown settings section."), 404
        data = request.get_json(silent=True) or {}
        if name == "ui":
            data = clean_ui_fn(data)
            if data is None:
                return jsonify(ok=False, error="UI settings are too large or invalid."), 413
        if name == "brand" and len(str(data.get("logo", ""))) > 2_000_000:
            return jsonify(ok=False, error="Logo is too large."), 413
        with db() as con:
            con.execute(
                "INSERT INTO settings(name,data) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET data=excluded.data",
                (name, encrypt_json(data, f"setting:{name}")),
            )
        return jsonify(ok=True, section=name)

    # -------------------- Resellers --------------------
    @bp.get("/api/v1/resellers")
    @require_api_key("resellers:read")
    def v1_list_resellers():
        with db() as con:
            rows = con.execute(
                "SELECT id, username, credits, active, allow_unlimited, created_at FROM resellers ORDER BY created_at DESC"
            ).fetchall()
        resellers = [
            {
                "id": r["id"],
                "username": r["username"],
                "credits": r["credits"],
                "active": bool(r["active"]),
                "allowUnlimited": bool(r["allow_unlimited"]),
                "createdAt": r["created_at"],
            }
            for r in rows
        ]
        return jsonify(ok=True, resellers=resellers)

    @bp.post("/api/v1/resellers/<reseller_id>/credits")
    @require_api_key("resellers:write")
    def v1_adjust_reseller_credits(reseller_id):
        p = request.get_json(silent=True) or {}
        try:
            delta = int(p.get("delta"))
        except (TypeError, ValueError):
            return jsonify(ok=False, error="Integer delta is required."), 400
        if delta == 0:
            return jsonify(ok=False, error="Delta must be non-zero."), 400
        reason = str(p.get("reason", "API credit adjustment")).strip()[:160] or "API credit adjustment"
        with db() as con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT credits FROM resellers WHERE id=?", (reseller_id,)).fetchone()
            if not row:
                return jsonify(ok=False, error="Reseller not found."), 404
            new_bal = row["credits"] + delta
            if new_bal < 0 or new_bal > 10_000_000:
                return jsonify(ok=False, error="Resulting credit balance is out of bounds."), 400
            con.execute("UPDATE resellers SET credits=? WHERE id=?", (new_bal, reseller_id))
            con.execute(
                "INSERT INTO reseller_ledger(reseller_id, delta, balance, reason, created_at) VALUES(?,?,?,?,?)",
                (reseller_id, delta, new_bal, reason, _now()),
            )
        return jsonify(ok=True, id=reseller_id, credits=new_bal)

    return bp
