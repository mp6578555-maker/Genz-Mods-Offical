import os, re, json, time, uuid, sqlite3, secrets, hashlib
from io import BytesIO
from pathlib import Path
from functools import wraps
from flask import Flask, request, jsonify, session, render_template, send_file, abort, Response
from werkzeug.utils import secure_filename
from secure_store import encrypt_file, decrypt_file, encrypt_json, decrypt_json, is_encrypted, is_encrypted_file
from reseller import create_reseller_blueprint
from api_v1 import create_api_v1_blueprint

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", str(BASE_DIR / "data"))).resolve()
UPLOAD_DIR = DATA_DIR / "uploads"
DATA_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
REMOTE_DIR = DATA_DIR / "remote"          # admin-uploaded app code (floating.lua and main.lua), encrypted at rest
REMOTE_DIR.mkdir(parents=True, exist_ok=True)
REMOTE_FLOATING = REMOTE_DIR / "floating.lua.enc"
REMOTE_MAIN = REMOTE_DIR / "main.lua.enc"
REMOTE_MAX = 400 * 1024
REMOTE_MAIN_MAX = 1024 * 1024
_NEW_DB = DATA_DIR / "ndx_panel.sqlite3"
_OLD_DB = DATA_DIR / "project_yt.sqlite3"
DB_PATH = _OLD_DB if (_OLD_DB.exists() and not _NEW_DB.exists()) else _NEW_DB

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("FLASK_SECRET_KEY", ""),
    MAX_CONTENT_LENGTH=50 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1",
)

ADMIN_KEY = os.environ.get("ADMIN_KEY", "")
if not ADMIN_KEY:
    raise RuntimeError("Set ADMIN_KEY in Railway Variables before starting.")
if not app.secret_key:
    raise RuntimeError("Set FLASK_SECRET_KEY in Railway Variables before starting.")

def db():
    con = sqlite3.connect(DB_PATH, timeout=20)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS licenses (
          key TEXT PRIMARY KEY, data TEXT NOT NULL, created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS switches (
          id TEXT PRIMARY KEY, data TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (
          name TEXT PRIMARY KEY, data TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS uploaded_files (
          id TEXT PRIMARY KEY, original_name TEXT NOT NULL, stored_name TEXT NOT NULL,
          size INTEGER NOT NULL, created_at INTEGER NOT NULL
        );
        """)
        defaults = {
          "global": {"destPath": ""},
          "update": {"enabled": False, "versionCode": 2, "versionName": "", "title": "UPDATE AVAILABLE", "message": "", "buttonText": "UPDATE NOW", "url": "", "force": False},
          "brand": {"name": "", "logo": "", "pin": False},
          "overlay": {"enabled": True, "text": "KRISHNA MODS", "color": "#35d8ff", "size": 12, "top": 2, "bold": True},
          "ui": {"texts": {}, "style": {}, "extras": [], "updatedAt": ""},
          "remote": {}
        }
        for name, value in defaults.items():
            con.execute("INSERT OR IGNORE INTO settings(name,data) VALUES(?,?)", (name, encrypt_json(value, f"setting:{name}")))

init_db()

# Migrate existing plaintext JSON rows in place. Keep the encryption key stable;
# changing it without a planned re-encryption will make stored data unreadable.
with db() as con:
    for table, key_col, context_prefix in (("licenses", "key", "license"), ("switches", "id", "switch"), ("settings", "name", "setting")):
        rows = con.execute(f"SELECT {key_col}, data FROM {table}").fetchall()
        for row in rows:
            context = f"{context_prefix}:{row[key_col]}"
            if not is_encrypted(row["data"]):
                con.execute(f"UPDATE {table} SET data=? WHERE {key_col}=?",
                            (encrypt_json(decrypt_json(row["data"], context), context), row[key_col]))
            else:
                # Validate the configured key at startup; a wrong key must fail closed.
                decrypt_json(row["data"], context)

# Encrypt legacy uploaded files as well, using the file ID as authenticated context.
with db() as con:
    for row in con.execute("SELECT id, stored_name FROM uploaded_files").fetchall():
        path = UPLOAD_DIR / row["stored_name"]
        if path.exists():
            blob = path.read_bytes()
            # Validate already-encrypted files; only legacy files without the marker are migrated.
            if is_encrypted_file(blob):
                decrypt_file(blob, f"file:{row['id']}")
            else:
                path.write_bytes(encrypt_file(blob, f"file:{row['id']}"))

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin_ok"):
            return jsonify(error="Admin login required."), 401
        return fn(*args, **kwargs)
    return wrapper

def read_settings(con):
    return {r["name"]: decrypt_json(r["data"], f"setting:{r['name']}") for r in con.execute("SELECT name,data FROM settings")}

def all_licenses(con):
    return {r["key"]: decrypt_json(r["data"], f"license:{r['key']}") for r in con.execute("SELECT key,data FROM licenses")}

def all_switches(con):
    return {r["id"]: decrypt_json(r["data"], f"switch:{r['id']}") for r in con.execute("SELECT id,data FROM switches")}

def save_setting(name, data):
    with db() as con:
        con.execute("INSERT INTO settings(name,data) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET data=excluded.data",
                    (name, encrypt_json(data, f"setting:{name}")))

app.register_blueprint(create_reseller_blueprint(db, admin_required))
app.register_blueprint(create_api_v1_blueprint(db, admin_required, lambda d: clean_ui(d)))

@app.get("/")
def home():
    return render_template("index.html")

@app.post("/api/login")
def login():
    payload = request.get_json(silent=True) or {}
    supplied = str(payload.get("admin_key", ""))
    # Constant-time comparison avoids leaking key prefixes.
    if not secrets.compare_digest(supplied.encode(), ADMIN_KEY.encode()):
        time.sleep(0.35)
        return jsonify(error="Invalid admin key."), 401
    session.clear()
    session["admin_ok"] = True
    session.permanent = True
    return jsonify(ok=True)

@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)

@app.get("/api/admin/state")
@admin_required
def admin_state():
    with db() as con:
        files = []
        for r in con.execute("SELECT id,original_name,size,created_at FROM uploaded_files ORDER BY created_at DESC"):
            files.append({"id":r["id"], "name":r["original_name"], "size":r["size"],
                          "size_label":f'{r["size"]/1024:.1f} KB', "created_at":r["created_at"],
                          "url":f'/files/{r["id"]}'})
        return jsonify(keys=all_licenses(con), switches=all_switches(con),
                       settings=read_settings(con), files=files)

@app.post("/api/keys/generate")
@admin_required
def generate_keys():
    p=request.get_json(silent=True) or {}
    prefix="".join(c for c in str(p.get("prefix","NDX")).upper() if c.isalnum() or c in "_-")[:12] or "NDX"
    count=max(1,min(100,int(p.get("count",1))))
    days=max(0,float(p.get("days",30)))
    custom="".join(c for c in str(p.get("custom","")).upper() if c.isalnum() or c in "_-")
    if custom and count != 1: return jsonify(error="Custom key needs count = 1."),400
    unlimited=bool(p.get("unlimited",True))
    device=",".join(x for x in (''.join(c for c in d.strip().lower() if c.isalnum() or c in "_-") for d in str(p.get("deviceId","")).split(",")) if x)
    if not unlimited and not device: return jsonify(error="Device ID required for a locked key."),400
    now=int(time.time()*1000); expires=now+int(days*86400000) if days>0 else 0
    made=[]
    with db() as con:
        for _ in range(count):
            for attempt in range(100):
                key=custom if custom else f"{prefix}-{''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(4))}-{''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(4))}"
                if not con.execute("SELECT 1 FROM licenses WHERE key=?",(key,)).fetchone(): break
                if custom: return jsonify(error="Key already exists."),409
            else: return jsonify(error="Could not generate a unique key; retry."),500
            data={"active":True,"tier":"paid" if p.get("tier")=="paid" else "free",
                  "createdAt":now,"expiresAt":expires,"deviceId":"" if unlimited else device,
                  "unlimited":unlimited,"note":str(p.get("note",""))[:120]}
            con.execute("INSERT INTO licenses(key,data,created_at) VALUES(?,?,?)",(key,encrypt_json(data, f"license:{key}"),now))
            made.append(key)
    return jsonify(keys=made)

@app.patch("/api/keys/<key>")
@admin_required
def edit_key(key):
    with db() as con:
        con.execute("BEGIN IMMEDIATE")
        row=con.execute("SELECT data FROM licenses WHERE key=?",(key.upper(),)).fetchone()
        if not row:return jsonify(error="Key not found."),404
        d=decrypt_json(row["data"], f"license:{key.upper()}"); p=request.get_json(silent=True) or {}
        for field in ("active","tier","note","deviceId","unlimited"):
            if field in p: d[field]=p[field]
        if "days" in p:
            days=max(0,float(p["days"])); d["expiresAt"]=int(time.time()*1000+days*86400000) if days>0 else 0
        if "expiresAt" in p: d["expiresAt"]=int(p["expiresAt"] or 0)
        if p.get("resetDevice") is True:
            if d.get("unlimited") is not False:
                return jsonify(error="This key is not device-locked."),400
            d["deviceId"] = ""  # Next successful verification binds the new device.
        # A reseller must not be able to re-enable a key the admin switched off.
        if "active" in p and d.get("resellerId"):d["adminLock"]=not p["active"]
        if d.get("tier") not in ("free","paid"):d["tier"]="free"
        con.execute("UPDATE licenses SET data=? WHERE key=?",(encrypt_json(d, f"license:{key.upper()}"),key.upper()))
    return jsonify(ok=True)

@app.delete("/api/keys/<key>")
@admin_required
def delete_key(key):
    with db() as con: con.execute("DELETE FROM licenses WHERE key=?",(key.upper(),))
    return jsonify(ok=True)

@app.put("/api/switches/<switch_id>")
@admin_required
def put_switch(switch_id):
    if not switch_id or len(switch_id)>80:return jsonify(error="Invalid switch ID."),400
    data=request.get_json(silent=True) or {}
    with db() as con:
        con.execute("INSERT INTO switches(id,data) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
                    (switch_id,encrypt_json(data, f"switch:{switch_id}")))
    return jsonify(ok=True)

@app.patch("/api/switches/<switch_id>")
@admin_required
def patch_switch(switch_id):
    with db() as con:
        row=con.execute("SELECT data FROM switches WHERE id=?",(switch_id,)).fetchone()
        if not row:return jsonify(error="Switch not found."),404
        data=decrypt_json(row["data"], f"switch:{switch_id}"); data.update(request.get_json(silent=True) or {})
        data["requiredTier"]="paid" if data.get("requiredTier")=="paid" else "free"
        data["access"]="PAID ONLY" if data["requiredTier"]=="paid" else "FREE + PAID"
        con.execute("UPDATE switches SET data=? WHERE id=?",(encrypt_json(data, f"switch:{switch_id}"),switch_id))
    return jsonify(ok=True)

@app.delete("/api/switches/<switch_id>")
@admin_required
def delete_switch(switch_id):
    with db() as con:con.execute("DELETE FROM switches WHERE id=?",(switch_id,))
    return jsonify(ok=True)

def clean_ui(d):
    """Validate/trim the admin UI & Text settings (texts, palette, floating extras)."""
    import re, time
    if not isinstance(d,dict) or len(json.dumps(d))>150_000:return None
    hexre=re.compile(r"^#[0-9a-fA-F]{6}$")
    texts={str(k)[:60]:str(v)[:200] for k,v in (d.get("texts") or {}).items() if isinstance(v,str) and v.strip()}
    st=d.get("style") or {}
    style={k:v for k,v in st.items() if k in {"accentA","accentB","text","muted","green","red","amber","glassA","glassB","rim","rowOff"} and isinstance(v,str) and hexre.match(v)}
    for k,lo,hi in (("panelWidth",220,380),("visibleRows",1,8)):
        try:
            if st.get(k) not in (None,""):style[k]=max(lo,min(hi,int(st[k])))
        except (TypeError,ValueError):pass
    extras=[]
    for e in (d.get("extras") or [])[:30]:
        if not isinstance(e,dict):continue
        text=str(e.get("text",""))[:120].strip()
        if not text:continue
        pos=str(e.get("pos","top"))
        if pos not in {"top","bottom","all","LOCATION","FFMAX","FFI"}:pos="top"
        url=str(e.get("url",""))[:300].strip()
        if url and not re.match(r"^(https?://|tg://)",url):url=""
        color=str(e.get("color","")) if hexre.match(str(e.get("color",""))) else ""
        try:size=max(8,min(28,int(e.get("size",11))))
        except (TypeError,ValueError):size=11
        align=str(e.get("align","center"));align=align if align in {"left","center","right"} else "center"
        extras.append({"id":str(e.get("id") or len(extras))[:20],"type":"button" if (e.get("type")=="button" and url) else "text",
                       "text":text,"url":url,"color":color,"size":size,"bold":bool(e.get("bold",True)),
                       "align":align,"pos":pos,"enabled":e.get("enabled",True) is not False})
    return {"texts":texts,"style":style,"extras":extras,"updatedAt":str(int(time.time()*1000))}

@app.put("/api/settings/<name>")
@admin_required
def put_setting(name):
    if name not in {"global","update","brand","overlay","ui"}:return jsonify(error="Unknown settings section."),404
    data=request.get_json(silent=True) or {}
    if name=="ui":
        data=clean_ui(data)
        if data is None:return jsonify(error="UI settings are too large or invalid."),413
    if name=="brand" and len(str(data.get("logo","")))>2_000_000:return jsonify(error="Logo is too large."),413
    save_setting(name,data)
    return jsonify(ok=True)

@app.post("/api/files")
@admin_required
def upload_file():
    f=request.files.get("file")
    if not f:return jsonify(error="Choose a file."),400
    original=secure_filename(request.form.get("name") or f.filename or "upload.bin")[:100]
    if not original:return jsonify(error="Invalid filename."),400
    file_id=uuid.uuid4().hex
    suffix=Path(f.filename or "").suffix[:12]
    stored=f"{file_id}{suffix}"
    target=UPLOAD_DIR/stored
    raw = f.read()
    encrypted = encrypt_file(raw, f"file:{file_id}")
    target.write_bytes(encrypted)
    size = len(raw)
    with db() as con:
        con.execute("INSERT INTO uploaded_files(id,original_name,stored_name,size,created_at) VALUES(?,?,?,?,?)",
                    (file_id,original,stored,size,int(time.time()*1000)))
    return jsonify(ok=True,id=file_id,url=f"/files/{file_id}")

@app.delete("/api/files/<file_id>")
@admin_required
def delete_file(file_id):
    with db() as con:
        row=con.execute("SELECT stored_name FROM uploaded_files WHERE id=?",(file_id,)).fetchone()
        if not row:return jsonify(error="File not found."),404
        try:(UPLOAD_DIR/row["stored_name"]).unlink(missing_ok=True)
        except OSError:pass
        con.execute("DELETE FROM uploaded_files WHERE id=?",(file_id,))
    return jsonify(ok=True)

@app.get("/files/<file_id>")
def get_file(file_id):
    with db() as con:row=con.execute("SELECT original_name,stored_name FROM uploaded_files WHERE id=?",(file_id,)).fetchone()
    if not row:abort(404)
    try:
        plain = decrypt_file((UPLOAD_DIR/row["stored_name"]).read_bytes(), f"file:{file_id}")
    except Exception:
        abort(500)
    return send_file(BytesIO(plain),as_attachment=True,download_name=row["original_name"])



# ---- Live main.lua: staged by the client and activated on its next launch ----
@app.post("/api/remote/main")
@admin_required
def upload_remote_main():
    f = request.files.get("file")
    if not f: return jsonify(error="Choose your main.lua file."), 400
    raw = f.read(REMOTE_MAIN_MAX + 1)
    if not raw: return jsonify(error="The file is empty."), 400
    if len(raw) > REMOTE_MAIN_MAX: return jsonify(error="main.lua is too large (maximum 1 MB)."), 413
    if b"\x00" in raw: return jsonify(error="This looks like a compiled/binary file. Upload plain-text Lua source."), 400
    try: text = raw.decode("utf-8-sig")
    except UnicodeDecodeError: return jsonify(error="main.lua must be UTF-8 text."), 400
    if not re.search(r"\b(require|import)\b", text) or "activity" not in text:
        return jsonify(error="This does not look like the KRISHNA MODS main.lua source."), 400
    raw = text.encode("utf-8")
    sha = hashlib.sha256(raw).hexdigest()
    tmp = REMOTE_DIR / f"main.{uuid.uuid4().hex}.tmp"
    try:
        tmp.write_bytes(encrypt_file(raw, "remote:main"))
        os.replace(tmp, REMOTE_MAIN)
    finally:
        tmp.unlink(missing_ok=True)
    meta = remote_meta()
    meta["main"] = {"sha256": sha, "size": len(raw), "updatedAt": str(int(time.time() * 1000)),
                    "name": secure_filename(f.filename or "main.lua")[:80] or "main.lua"}
    save_setting("remote", meta)
    return jsonify(ok=True, **meta["main"])

@app.delete("/api/remote/main")
@admin_required
def delete_remote_main():
    meta = remote_meta()
    meta.pop("main", None)
    save_setting("remote", meta)
    REMOTE_MAIN.unlink(missing_ok=True)
    return jsonify(ok=True)

@app.get("/api/public/remote/main")
def public_remote_main():
    if not remote_meta().get("main") or not REMOTE_MAIN.exists(): abort(404)
    try: plain = decrypt_file(REMOTE_MAIN.read_bytes(), "remote:main")
    except Exception: abort(500)
    resp = Response(plain, mimetype="text/plain")
    resp.headers["Cache-Control"] = "no-store"
    return resp

# ---- Live floating.lua: admin uploads it here, the app downloads + hot-swaps it ----
def remote_meta():
    with db() as con:
        row = con.execute("SELECT data FROM settings WHERE name='remote'").fetchone()
    meta = decrypt_json(row["data"], "setting:remote") if row else {}
    return meta if isinstance(meta, dict) else {}

@app.post("/api/remote/floating")
@admin_required
def upload_remote_floating():
    f = request.files.get("file")
    if not f: return jsonify(error="Choose your floating.lua file."), 400
    raw = f.read(REMOTE_MAX + 1)
    if not raw: return jsonify(error="The file is empty."), 400
    if len(raw) > REMOTE_MAX: return jsonify(error="floating.lua is too large (maximum 400 KB)."), 413
    if b"\x00" in raw: return jsonify(error="This looks like a compiled/binary file. Upload the plain-text floating.lua source."), 400
    try: text = raw.decode("utf-8-sig")      # also drops a BOM, which Lua does not accept
    except UnicodeDecodeError: return jsonify(error="floating.lua must be UTF-8 text."), 400
    if not re.search(r"\breturn\b", text) or not re.search(r"\bnew\b", text):
        return jsonify(error="This does not look like floating.lua: it must define Floating.new and end with return Floating."), 400
    raw = text.encode("utf-8")
    sha = hashlib.sha256(raw).hexdigest()
    tmp = REMOTE_DIR / f"floating.{uuid.uuid4().hex}.tmp"
    try:
        tmp.write_bytes(encrypt_file(raw, "remote:floating"))
        os.replace(tmp, REMOTE_FLOATING)     # atomic: the app never sees a half-written file
    finally:
        tmp.unlink(missing_ok=True)
    meta = remote_meta()
    meta["floating"] = {"sha256": sha, "size": len(raw), "updatedAt": str(int(time.time() * 1000)),
                        "name": secure_filename(f.filename or "floating.lua")[:80] or "floating.lua"}
    save_setting("remote", meta)
    return jsonify(ok=True, **meta["floating"])

@app.delete("/api/remote/floating")
@admin_required
def delete_remote_floating():
    meta = remote_meta(); meta.pop("floating", None)
    save_setting("remote", meta)             # apps switch back to their built-in floating.lua
    REMOTE_FLOATING.unlink(missing_ok=True)
    return jsonify(ok=True)

@app.get("/api/public/remote/floating")
def public_remote_floating():
    # Public like the rest of /api/public: the same code is delivered to every device anyway.
    if not remote_meta().get("floating") or not REMOTE_FLOATING.exists(): abort(404)
    try: plain = decrypt_file(REMOTE_FLOATING.read_bytes(), "remote:floating")
    except Exception: abort(500)
    resp = Response(plain, mimetype="text/plain")
    resp.headers["Cache-Control"] = "no-store"
    return resp

# Public client API: this is the replacement for Firebase reads in the Android/Lua app.
@app.post("/api/public/verify-key")
def public_verify_key():
    p=request.get_json(silent=True) or {}
    key=str(p.get("key","")).strip().upper()
    device="".join(c for c in str(p.get("device_id","")).lower() if c.isalnum() or c in "_-")
    with db() as con:
        con.execute("BEGIN IMMEDIATE")
        row=con.execute("SELECT data FROM licenses WHERE key=?",(key,)).fetchone()
        if not row:return jsonify(valid=False,status="not_found",message="Invalid key."),404
        d=decrypt_json(row["data"], f"license:{key}"); now=int(time.time()*1000)
        if not d.get("active",False):return jsonify(valid=False,status="disabled",message="Key disabled.")
        if d.get("expiresAt") and now>=int(d["expiresAt"]):return jsonify(valid=False,status="expired",message="Key expired.")
        if d.get("unlimited") is False:
            allowed=[x.strip().lower() for x in str(d.get("deviceId","")).split(",") if x.strip()]
            if not device:return jsonify(valid=False,status="device_mismatch",message="Device ID required.")
            if not allowed:
                # A reset key is claimed by the first device that verifies it.
                d["deviceId"] = device
                con.execute("UPDATE licenses SET data=? WHERE key=?",(encrypt_json(d, f"license:{key}"),key))
            elif device not in allowed:
                return jsonify(valid=False,status="device_mismatch",message="Device not authorized.")
        return jsonify(valid=True,status="active",tier=d.get("tier","free"),expiresAt=d.get("expiresAt",0),
                       unlimited=d.get("unlimited",True),note=d.get("note",""))

@app.get("/api/public/config")
def public_config():
    with db() as con:
        settings=read_settings(con); switches=all_switches(con)
    return jsonify({"FIXA_CONFIG":{"global":settings.get("global",{}),"switches":switches,
                                   "update":settings.get("update",{}),"brand":settings.get("brand",{}),
                                   "overlay":settings.get("overlay",{}),"ui":settings.get("ui",{}),
                                   "remote":settings.get("remote",{})}})

@app.get("/health")
def health():return jsonify(ok=True)

@app.errorhandler(413)
def too_large(_):return jsonify(error="Upload too large (maximum 50 MB)."),413

if __name__=="__main__":
    app.run(host="0.0.0.0",port=int(os.environ.get("PORT","5000")))
