"""IoT Device Authentication & Network Security - Flask + SQLite backend.
Flow: admin registers device -> device gets secret (shown once) -> asks for one-time nonce
-> replies HMAC-SHA256(secret, nonce|device_id) -> gets short-lived signed token -> sends telemetry.
Controls: single-use nonces (anti-replay), lockout, per-IP rate limit, revocation, audit log."""
import base64, hashlib, hmac, json, os, secrets, sqlite3, time
from functools import wraps
from flask import Flask, g, jsonify, request
from flask_cors import CORS

DB = os.environ.get("IOT_DB", "iot.db")
ADMIN_KEY = os.environ.get("ADMIN_KEY", "change-me-admin-key")
SERVER_SECRET = os.environ.get("SERVER_SECRET", secrets.token_hex(32)).encode()
NONCE_TTL, TOKEN_TTL, MAX_FAILS, LOCK_SECONDS = 30, 900, 5, 300
RATE_LIMIT, RATE_WINDOW = 60, 60

app = Flask(__name__)
CORS(app)
hits = {}

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close(_):
    d = g.pop("db", None)
    if d:
        d.close()

def init():
    c = sqlite3.connect(DB)
    c.executescript("""
    CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, name TEXT, secret TEXT,
      status TEXT DEFAULT 'active', fails INTEGER DEFAULT 0, locked_until REAL DEFAULT 0,
      last_seen REAL, created REAL);
    CREATE TABLE IF NOT EXISTS nonces(nonce TEXT PRIMARY KEY, device_id TEXT, expires REAL);
    CREATE TABLE IF NOT EXISTS telemetry(id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT, payload TEXT, ts REAL);
    CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, device_id TEXT, event TEXT, level TEXT, ip TEXT);
    """)
    c.commit()
    c.close()

def log(device_id, event, level="info"):
    db().execute("INSERT INTO logs(ts,device_id,event,level,ip) VALUES(?,?,?,?,?)",
                 (time.time(), device_id, event, level, request.remote_addr))
    db().commit()

@app.before_request
def rate_limit():
    if request.method == "OPTIONS":
        return
    now, ip = time.time(), request.remote_addr
    hits[ip] = [t for t in hits.get(ip, []) if now - t < RATE_WINDOW]
    if len(hits[ip]) >= RATE_LIMIT:
        return jsonify(error="Too many requests"), 429
    hits[ip].append(now)

def make_token(did):
    body = base64.urlsafe_b64encode(json.dumps({"sub": did, "exp": time.time() + TOKEN_TTL}).encode()).decode()
    return body + "." + hmac.new(SERVER_SECRET, body.encode(), hashlib.sha256).hexdigest()

def read_token(tok):
    try:
        body, sig = tok.split(".")
        good = hmac.new(SERVER_SECRET, body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, good):
            return None
        data = json.loads(base64.urlsafe_b64decode(body))
        return data if data["exp"] > time.time() else None
    except Exception:
        return None

def admin_only(f):
    @wraps(f)
    def w(*a, **k):
        if not hmac.compare_digest(request.headers.get("X-Admin-Key", ""), ADMIN_KEY):
            return jsonify(error="Invalid admin key"), 401
        return f(*a, **k)
    return w

def device_only(f):
    @wraps(f)
    def w(*a, **k):
        tok = read_token(request.headers.get("Authorization", "").replace("Bearer ", ""))
        if not tok:
            return jsonify(error="Invalid or expired token"), 401
        d = db().execute("SELECT * FROM devices WHERE id=?", (tok["sub"],)).fetchone()
        if not d or d["status"] != "active":
            return jsonify(error="Device revoked"), 403
        g.device = d
        return f(*a, **k)
    return w

# ---------- admin ----------
@app.post("/api/devices")
@admin_only
def register():
    name = (request.json or {}).get("name", "").strip()
    if not name:
        return jsonify(error="Device name is required"), 400
    did, secret = "dev_" + secrets.token_hex(4), secrets.token_hex(32)
    db().execute("INSERT INTO devices(id,name,secret,created) VALUES(?,?,?,?)", (did, name, secret, time.time()))
    log(did, "Registered '%s'" % name)
    return jsonify(device_id=did, secret=secret), 201

@app.get("/api/devices")
@admin_only
def devices():
    rows = db().execute("SELECT id,name,status,fails,locked_until,last_seen FROM devices ORDER BY created DESC").fetchall()
    return jsonify([dict(r) for r in rows])

@app.post("/api/devices/<did>/revoke")
@admin_only
def revoke(did):
    db().execute("UPDATE devices SET status='revoked' WHERE id=?", (did,))
    log(did, "Device revoked", "warn")
    return jsonify(ok=True)

@app.post("/api/devices/<did>/unlock")
@admin_only
def unlock(did):
    db().execute("UPDATE devices SET fails=0, locked_until=0 WHERE id=?", (did,))
    log(did, "Device unlocked by admin")
    return jsonify(ok=True)

@app.get("/api/logs")
@admin_only
def logs():
    return jsonify([dict(r) for r in db().execute("SELECT * FROM logs ORDER BY id DESC LIMIT 60")])

@app.get("/api/telemetry")
@admin_only
def telemetry_list():
    return jsonify([dict(r) for r in db().execute("SELECT * FROM telemetry ORDER BY id DESC LIMIT 30")])

@app.get("/api/stats")
@admin_only
def stats():
    q = lambda s, *a: db().execute(s, a).fetchone()[0]
    return jsonify(total=q("SELECT COUNT(*) FROM devices"),
                   active=q("SELECT COUNT(*) FROM devices WHERE status='active'"),
                   revoked=q("SELECT COUNT(*) FROM devices WHERE status='revoked'"),
                   alerts=q("SELECT COUNT(*) FROM logs WHERE level IN ('warn','alert') AND ts>?", time.time() - 86400))

# ---------- device auth ----------
@app.post("/api/auth/challenge")
def challenge():
    did = (request.json or {}).get("device_id", "")
    d = db().execute("SELECT * FROM devices WHERE id=?", (did,)).fetchone()
    if not d or d["status"] != "active":
        log(did, "Challenge from unknown or revoked device", "alert")
        return jsonify(error="Device not authorized"), 403
    if d["locked_until"] > time.time():
        log(did, "Challenge refused: device locked", "warn")
        return jsonify(error="Device temporarily locked"), 423
    nonce = secrets.token_hex(16)
    db().execute("INSERT INTO nonces VALUES(?,?,?)", (nonce, did, time.time() + NONCE_TTL))
    db().execute("DELETE FROM nonces WHERE expires<?", (time.time(),))
    db().commit()
    return jsonify(nonce=nonce, expires_in=NONCE_TTL)

@app.post("/api/auth/verify")
def verify():
    j = request.json or {}
    did, nonce, resp = j.get("device_id", ""), j.get("nonce", ""), j.get("response", "")
    d = db().execute("SELECT * FROM devices WHERE id=?", (did,)).fetchone()
    n = db().execute("SELECT * FROM nonces WHERE nonce=? AND device_id=?", (nonce, did)).fetchone()
    if not d or d["status"] != "active":
        return jsonify(error="Device not authorized"), 403
    if d["locked_until"] > time.time():
        return jsonify(error="Device temporarily locked"), 423
    db().execute("DELETE FROM nonces WHERE nonce=?", (nonce,))  # single use blocks replay
    db().commit()
    if not n or n["expires"] < time.time():
        log(did, "Replay or expired nonce rejected", "alert")
        return jsonify(error="Invalid or expired challenge"), 401
    expected = hmac.new(d["secret"].encode(), ("%s|%s" % (nonce, did)).encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, resp):
        fails = d["fails"] + 1
        lock = time.time() + LOCK_SECONDS if fails >= MAX_FAILS else 0
        db().execute("UPDATE devices SET fails=?, locked_until=? WHERE id=?", (fails, lock, did))
        log(did, "Authentication failed (%d/%d)%s" % (fails, MAX_FAILS, " - locked" if lock else ""), "alert")
        return jsonify(error="Authentication failed"), 401
    db().execute("UPDATE devices SET fails=0, locked_until=0, last_seen=? WHERE id=?", (time.time(), did))
    log(did, "Authenticated")
    return jsonify(token=make_token(did), expires_in=TOKEN_TTL)

@app.post("/api/telemetry")
@device_only
def telemetry():
    db().execute("INSERT INTO telemetry(device_id,payload,ts) VALUES(?,?,?)",
                 (g.device["id"], json.dumps(request.json or {}), time.time()))
    db().execute("UPDATE devices SET last_seen=? WHERE id=?", (time.time(), g.device["id"]))
    db().commit()
    return jsonify(ok=True)

if __name__ == "__main__":
    init()
    print("Admin key:", ADMIN_KEY)
    app.run(host="0.0.0.0", port=5000)
