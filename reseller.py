"""Reseller accounts: admin management APIs and the reseller panel APIs.

Resellers spend credits to create license keys. They only ever see their own keys.
"""
import re
import secrets
import sqlite3
import time
import uuid
from contextlib import contextmanager
from functools import wraps

from flask import Blueprint, g, jsonify, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from secure_store import decrypt_json, encrypt_json

KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
USERNAME_RE = re.compile(r"^[a-z0-9_.-]{3,24}$")
MIN_PASSWORD, MAX_PASSWORD = 8, 128
MAX_CREDITS = 10_000_000
LOGIN_LIMIT, LOGIN_WINDOW = 8, 600  # failed attempts per username, per seconds
DEFAULT_PLANS = [
    {"days": 1, "free": 1, "paid": 2},
    {"days": 7, "free": 5, "paid": 10},
    {"days": 30, "free": 15, "paid": 30},
    {"days": 90, "free": 40, "paid": 80},
]


def _now():
    return int(time.time() * 1000)


def _body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _int(value, low, high):
    """Strict integer parsing: returns None for anything that is not a whole number in range."""
    if isinstance(value, bool):
        return None
    try:
        number = int(str(value).strip())
    except ValueError:
        return None
    return number if low <= number <= high else None


def _clean_device(value):
    return "".join(c for c in str(value).strip().lower() if c.isalnum() or c in "_-")[:64]


def create_reseller_blueprint(db, admin_required):
    bp = Blueprint("reseller", __name__)
    dummy_hash = generate_password_hash(secrets.token_hex(16))

    @contextmanager
    def tx(write=False):
        con = db()
        try:
            if write:
                con.execute("BEGIN IMMEDIATE")  # serialise credit changes across workers
            yield con
            con.commit()
        except BaseException:
            con.rollback()
            raise
        finally:
            con.close()

    with tx() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS resellers (
          id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
          credits INTEGER NOT NULL DEFAULT 0 CHECK (credits >= 0), active INTEGER NOT NULL DEFAULT 1,
          allow_unlimited INTEGER NOT NULL DEFAULT 0, session_ver INTEGER NOT NULL DEFAULT 1,
          created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS reseller_ledger (
          id INTEGER PRIMARY KEY AUTOINCREMENT, reseller_id TEXT NOT NULL, delta INTEGER NOT NULL,
          balance INTEGER NOT NULL, reason TEXT NOT NULL, created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS login_failures (bucket TEXT NOT NULL, at INTEGER NOT NULL);
        """)

    def read_plans(con):
        row = con.execute("SELECT data FROM settings WHERE name='reseller_plans'").fetchone()
        if not row:
            return DEFAULT_PLANS
        return decrypt_json(row["data"], "setting:reseller_plans")["plans"]

    def log_credit(con, reseller_id, delta, reason):
        balance = con.execute("SELECT credits FROM resellers WHERE id=?", (reseller_id,)).fetchone()["credits"]
        con.execute("INSERT INTO reseller_ledger(reseller_id,delta,balance,reason,created_at) VALUES(?,?,?,?,?)",
                    (reseller_id, delta, balance, reason[:160], _now()))
        return balance

    def keys_of(con, reseller_id):
        found = {}
        for row in con.execute("SELECT key,data FROM licenses"):
            data = decrypt_json(row["data"], f"license:{row['key']}")
            if data.get("resellerId") == reseller_id:
                found[row["key"]] = data
        return found

    def ledger_of(con, reseller_id):
        rows = con.execute("SELECT delta,balance,reason,created_at FROM reseller_ledger "
                           "WHERE reseller_id=? ORDER BY id DESC LIMIT 100", (reseller_id,))
        return [dict(r) for r in rows]

    def public_profile(row):
        return {"id": row["id"], "username": row["username"], "credits": row["credits"],
                "active": bool(row["active"]), "allowUnlimited": bool(row["allow_unlimited"]),
                "createdAt": row["created_at"]}

    def reseller_required(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            reseller_id = session.get("reseller_id")
            row = None
            if reseller_id:
                with tx() as con:
                    row = con.execute("SELECT * FROM resellers WHERE id=?", (reseller_id,)).fetchone()
            if not row or not row["active"] or row["session_ver"] != session.get("reseller_ver"):
                return jsonify(error="Please log in again."), 401
            g.reseller = row
            return fn(*args, **kwargs)
        return wrapper

    # ---------- pages ----------
    @bp.get("/reseller")
    @bp.get("/reseller/")
    @bp.get("/reseller/login")
    def page():
        return render_template("reseller.html")

    # ---------- reseller APIs ----------
    @bp.post("/api/reseller/login")
    def login():
        p = _body()
        username = str(p.get("username", "")).strip().lower()[:24]
        password = str(p.get("password", ""))[:MAX_PASSWORD]
        cutoff = int(time.time()) - LOGIN_WINDOW
        with tx(write=True) as con:
            con.execute("DELETE FROM login_failures WHERE at<?", (cutoff,))
            failures = con.execute("SELECT COUNT(*) FROM login_failures WHERE bucket=?", (username,)).fetchone()[0]
            if failures >= LOGIN_LIMIT:
                return jsonify(error="Too many wrong attempts. Try again in 10 minutes."), 429
            # Count the attempt before checking it, so parallel guesses cannot slip past the limit.
            con.execute("INSERT INTO login_failures(bucket,at) VALUES(?,?)", (username, int(time.time())))
            row = con.execute("SELECT * FROM resellers WHERE username=?", (username,)).fetchone()
        matches = check_password_hash(row["password_hash"] if row else dummy_hash, password)
        if not row or not matches:
            time.sleep(0.35)
            return jsonify(error="Wrong username or password."), 401
        with tx() as con:
            con.execute("DELETE FROM login_failures WHERE bucket=?", (username,))
        if not row["active"]:
            return jsonify(error="This account is disabled. Contact your admin."), 403
        session.clear()
        session["reseller_id"] = row["id"]
        session["reseller_ver"] = row["session_ver"]
        session.permanent = True
        return jsonify(ok=True)

    @bp.post("/api/reseller/logout")
    def logout():
        session.clear()
        return jsonify(ok=True)

    @bp.get("/api/reseller/state")
    @reseller_required
    def state():
        with tx() as con:
            return jsonify(me=public_profile(g.reseller), plans=read_plans(con),
                           keys=keys_of(con, g.reseller["id"]), ledger=ledger_of(con, g.reseller["id"]))

    @bp.post("/api/reseller/keys")
    @reseller_required
    def generate():
        p = _body()
        reseller_id = g.reseller["id"]
        count = _int(p.get("count", 1), 1, 50)
        if count is None:
            return jsonify(error="Choose between 1 and 50 keys."), 400
        days = _int(p.get("days"), 1, 3650)
        tier = "paid" if p.get("tier") == "paid" else "free"
        unlimited = p.get("unlimited") is True
        if unlimited and not g.reseller["allow_unlimited"]:
            return jsonify(error="Your account cannot create any-device keys."), 403
        device = "" if unlimited else _clean_device(p.get("deviceId", ""))
        if not unlimited and not device:
            return jsonify(error="Enter the customer's device ID."), 400
        if not unlimited and count != 1:
            return jsonify(error="A device-locked key is created one at a time."), 400
        prefix = "".join(c for c in str(p.get("prefix", "")).upper() if c.isalnum() or c in "_-")[:12] or "NDX"
        note = str(p.get("note", ""))[:120]

        with tx(write=True) as con:
            plan = next((x for x in read_plans(con) if x["days"] == days), None)
            if not plan:
                return jsonify(error="That plan is no longer available. Refresh the page."), 400
            cost = plan[tier] * count
            # The price the reseller saw must still be the price that is charged.
            if p.get("expectedCost") is not None and p.get("expectedCost") != cost:
                return jsonify(error="Prices changed. Check the new total and try again."), 409
            paid = con.execute("UPDATE resellers SET credits=credits-? WHERE id=? AND active=1 AND credits>=?",
                               (cost, reseller_id, cost)).rowcount
            if not paid:
                return jsonify(error=f"Not enough credits. This needs {cost}."), 402
            now = _now()
            made = []
            while len(made) < count:
                key = f"{prefix}-" + "-".join("".join(secrets.choice(KEY_ALPHABET) for _ in range(4)) for _ in range(2))
                data = {"active": True, "tier": tier, "createdAt": now, "expiresAt": now + days * 86_400_000,
                        "deviceId": device, "unlimited": unlimited, "note": note, "resellerId": reseller_id}
                try:
                    con.execute("INSERT INTO licenses(key,data,created_at) VALUES(?,?,?)",
                                (key, encrypt_json(data, f"license:{key}"), now))
                except sqlite3.IntegrityError:
                    continue
                made.append(key)
            balance = log_credit(con, reseller_id, -cost, f"{count} x {days}-day {tier} key: {made[0]}")
        return jsonify(keys=made, cost=cost, credits=balance)

    @bp.patch("/api/reseller/keys/<key>")
    @reseller_required
    def edit(key):
        key = key.upper()
        p = _body()
        with tx(write=True) as con:
            row = con.execute("SELECT data FROM licenses WHERE key=?", (key,)).fetchone()
            data = decrypt_json(row["data"], f"license:{key}") if row else None
            # Same answer for "missing" and "someone else's", so keys cannot be probed.
            if not data or data.get("resellerId") != g.reseller["id"]:
                return jsonify(error="Key not found."), 404
            if "active" in p:
                if data.get("adminLock"):
                    return jsonify(error="The admin disabled this key. Only the admin can enable it."), 403
                data["active"] = p["active"] is True
            if "note" in p:
                data["note"] = str(p["note"])[:120]
            if p.get("resetDevice") is True:
                if data.get("unlimited") is not False:
                    return jsonify(error="This key is not device-locked."), 400
                data["deviceId"] = ""  # Next successful verification binds the new device.
            if "deviceId" in p:
                if data.get("unlimited") is not False:
                    return jsonify(error="This key already works on any device."), 400
                device = _clean_device(p["deviceId"])
                if not device:
                    return jsonify(error="Enter a device ID."), 400
                data["deviceId"] = device
            con.execute("UPDATE licenses SET data=? WHERE key=?", (encrypt_json(data, f"license:{key}"), key))
        return jsonify(ok=True)

    @bp.post("/api/reseller/password")
    @reseller_required
    def change_password():
        p = _body()
        new = str(p.get("new", ""))
        if not check_password_hash(g.reseller["password_hash"], str(p.get("current", ""))[:MAX_PASSWORD]):
            time.sleep(0.35)
            return jsonify(error="Current password is wrong."), 400
        if not MIN_PASSWORD <= len(new) <= MAX_PASSWORD:
            return jsonify(error=f"New password needs at least {MIN_PASSWORD} characters."), 400
        version = g.reseller["session_ver"] + 1
        with tx() as con:
            con.execute("UPDATE resellers SET password_hash=?, session_ver=? WHERE id=?",
                        (generate_password_hash(new), version, g.reseller["id"]))
        session["reseller_ver"] = version
        return jsonify(ok=True)

    # ---------- admin APIs ----------
    @bp.get("/api/admin/resellers")
    @admin_required
    def admin_list():
        with tx() as con:
            counts = {}
            for row in con.execute("SELECT key,data FROM licenses"):
                owner = decrypt_json(row["data"], f"license:{row['key']}").get("resellerId")
                if owner:
                    counts[owner] = counts.get(owner, 0) + 1
            rows = con.execute("SELECT * FROM resellers ORDER BY created_at DESC").fetchall()
            return jsonify(resellers=[{**public_profile(r), "keyCount": counts.get(r["id"], 0)} for r in rows],
                           plans=read_plans(con))

    @bp.post("/api/admin/resellers")
    @admin_required
    def admin_create():
        p = _body()
        username = str(p.get("username", "")).strip().lower()
        password = str(p.get("password", ""))
        credits = _int(p.get("credits", 0), 0, MAX_CREDITS)
        if not USERNAME_RE.match(username):
            return jsonify(error="Username: 3-24 characters, using a-z, 0-9, dot, dash or underscore."), 400
        if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
            return jsonify(error=f"Password needs at least {MIN_PASSWORD} characters."), 400
        if credits is None:
            return jsonify(error="Credits must be a whole number, 0 or more."), 400
        reseller_id = uuid.uuid4().hex
        try:
            with tx(write=True) as con:
                con.execute("INSERT INTO resellers(id,username,password_hash,credits,allow_unlimited,created_at) "
                            "VALUES(?,?,?,?,?,?)", (reseller_id, username, generate_password_hash(password), credits,
                                                    int(p.get("allowUnlimited") is True), _now()))
                if credits:
                    log_credit(con, reseller_id, credits, "Opening credits from admin")
        except sqlite3.IntegrityError:
            return jsonify(error="That username is already taken."), 409
        return jsonify(ok=True, id=reseller_id)

    @bp.patch("/api/admin/resellers/<reseller_id>")
    @admin_required
    def admin_edit(reseller_id):
        p = _body()
        with tx(write=True) as con:
            row = con.execute("SELECT * FROM resellers WHERE id=?", (reseller_id,)).fetchone()
            if not row:
                return jsonify(error="Reseller not found."), 404
            if "addCredits" in p:
                delta = _int(p["addCredits"], -MAX_CREDITS, MAX_CREDITS)
                if not delta:
                    return jsonify(error="Enter a whole number other than 0."), 400
                if not 0 <= row["credits"] + delta <= MAX_CREDITS:
                    return jsonify(error=f"Balance is {row['credits']}. It cannot go below 0."), 400
                con.execute("UPDATE resellers SET credits=credits+? WHERE id=?", (delta, reseller_id))
                log_credit(con, reseller_id, delta, "Added by admin" if delta > 0 else "Removed by admin")
            if "active" in p:
                con.execute("UPDATE resellers SET active=?, session_ver=session_ver+1 WHERE id=?",
                            (int(p["active"] is True), reseller_id))
            if "allowUnlimited" in p:
                con.execute("UPDATE resellers SET allow_unlimited=? WHERE id=?",
                            (int(p["allowUnlimited"] is True), reseller_id))
            if "password" in p:
                password = str(p["password"])
                if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
                    return jsonify(error=f"Password needs at least {MIN_PASSWORD} characters."), 400
                con.execute("UPDATE resellers SET password_hash=?, session_ver=session_ver+1 WHERE id=?",
                            (generate_password_hash(password), reseller_id))
                con.execute("DELETE FROM login_failures WHERE bucket=?", (row["username"],))
        return jsonify(ok=True)

    @bp.delete("/api/admin/resellers/<reseller_id>")
    @admin_required
    def admin_delete(reseller_id):
        disable_keys = request.args.get("disable_keys") == "1"
        with tx(write=True) as con:
            if not con.execute("DELETE FROM resellers WHERE id=?", (reseller_id,)).rowcount:
                return jsonify(error="Reseller not found."), 404
            con.execute("DELETE FROM reseller_ledger WHERE reseller_id=?", (reseller_id,))
            if disable_keys:
                for key, data in keys_of(con, reseller_id).items():
                    data.update(active=False, adminLock=True)
                    con.execute("UPDATE licenses SET data=? WHERE key=?", (encrypt_json(data, f"license:{key}"), key))
        return jsonify(ok=True)

    @bp.get("/api/admin/resellers/<reseller_id>/ledger")
    @admin_required
    def admin_ledger(reseller_id):
        with tx() as con:
            return jsonify(ledger=ledger_of(con, reseller_id))

    @bp.put("/api/admin/reseller-plans")
    @admin_required
    def admin_plans():
        raw = _body().get("plans")
        if not isinstance(raw, list) or not 1 <= len(raw) <= 12:
            return jsonify(error="Keep between 1 and 12 plans."), 400
        plans = {}
        for item in raw:
            item = item if isinstance(item, dict) else {}
            days = _int(item.get("days"), 1, 3650)
            free = _int(item.get("free"), 0, MAX_CREDITS)
            paid = _int(item.get("paid"), 0, MAX_CREDITS)
            if None in (days, free, paid):
                return jsonify(error="Each plan needs whole numbers: days (1-3650) and prices (0 or more)."), 400
            if days in plans:
                return jsonify(error=f"There are two plans for {days} days."), 400
            plans[days] = {"days": days, "free": free, "paid": paid}
        value = {"plans": [plans[d] for d in sorted(plans)]}
        with tx(write=True) as con:
            con.execute("INSERT INTO settings(name,data) VALUES('reseller_plans',?) "
                        "ON CONFLICT(name) DO UPDATE SET data=excluded.data",
                        (encrypt_json(value, "setting:reseller_plans"),))
        return jsonify(ok=True)

    return bp
