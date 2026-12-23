"""
CPM2 toolkit backend -- stdlib only (http.server + sqlite3), no pip packages needed.
This is the "cloud" half of the Android-app pivot:
  - account/device registration (gated by an admin allow-list -> this IS the licensing/access control)
  - stores each user's derived account key(s) + email/password + key-history (same idea as the bot's
    key_history, so a key change can be recovered from)
  - stores backup zips uploaded by the app (same shape as the bot's backup_zip)
  - runs image -> vinyl-design conversion server-side (reuses cpm_bot.convert()/Fitter exactly)

Everything that touches the phone's actual ES3 files (decrypt/edit/re-encrypt/Shizuku push) stays
IN THE APP, on-device -- this server never sees raw save files, only: creds (to derive the key),
backup blobs the app already encrypted/zipped, and plain images to convert.

Run:  python3 server.py            (defaults: 0.0.0.0:8080, ./data.sqlite3, admin key read from ADMIN_KEY env)
"""
import base64, hashlib, json, os, secrets, sqlite3, sys, threading, time, traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO

HERE = os.path.dirname(os.path.abspath(__file__))
BOT_DIR = os.environ.get("CPM_BOT_DIR", os.path.join(HERE, "..", "bot"))
sys.path.insert(0, BOT_DIR)

DB_PATH = os.environ.get("CPM_DB", os.path.join(HERE, "data.sqlite3"))
ADMIN_KEY = os.environ.get("ADMIN_KEY", "change-me-admin-key")
MAX_BODY = 40 * 1024 * 1024  # 40MB cap (image uploads / backup zips)

_lock = threading.Lock()


def parse_multipart(raw, boundary):
    """Minimal multipart/form-data parser (stdlib `cgi` was removed in newer Python).
    Returns {field_name: bytes}. Good enough for our own simple uploads (one value per field)."""
    delim = b"--" + boundary
    parts = raw.split(delim)
    out = {}
    for part in parts:
        part = part.strip(b"\r\n")
        if not part or part == b"--":
            continue
        if b"\r\n\r\n" not in part:
            continue
        head, body = part.split(b"\r\n\r\n", 1)
        body = body[:-2] if body.endswith(b"\r\n") else body  # trailing CRLF before next boundary
        name = None
        for line in head.split(b"\r\n"):
            if line.lower().startswith(b"content-disposition"):
                for piece in line.split(b";"):
                    piece = piece.strip()
                    if piece.startswith(b'name="'):
                        name = piece[6:-1].decode()
        if name:
            out[name] = body
    return out


def get_conn():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def init_db():
    c = get_conn()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS allow (
        email TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1,
        note TEXT, expires REAL, created REAL
    );
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL, created REAL
    );
    CREATE TABLE IF NOT EXISTS devices (
        token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT,
        created REAL, revoked INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS keys (
        user_id INTEGER NOT NULL, game TEXT NOT NULL, key3 TEXT, email TEXT, password TEXT,
        history TEXT NOT NULL DEFAULT '[]', updated REAL,
        PRIMARY KEY (user_id, game)
    );
    CREATE TABLE IF NOT EXISTS backups (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, tag TEXT,
        manifest TEXT, blob BLOB, created REAL
    );
    CREATE TABLE IF NOT EXISTS bot_licences (
        tg TEXT PRIMARY KEY, revoked INTEGER NOT NULL DEFAULT 0, note TEXT, updated REAL
    );
    """)
    c.commit(); c.close()


# ---------- small JSON-API helper layer ----------

class ApiError(Exception):
    def __init__(self, code, msg): super().__init__(msg); self.code = code; self.msg = msg


def require_allowed(c, email):
    row = c.execute("SELECT * FROM allow WHERE email=?", (email,)).fetchone()
    if not row or not row["enabled"]:
        raise ApiError(403, "This email is not authorized. Ask the admin to allow it first.")
    if row["expires"] and row["expires"] < time.time():
        raise ApiError(403, "Access for this email has expired.")
    return row


def get_or_create_user(c, email):
    row = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if row: return row["id"]
    cur = c.execute("INSERT INTO users(email, created) VALUES(?,?)", (email, time.time()))
    return cur.lastrowid


def device_user(c, token):
    row = c.execute("SELECT * FROM devices WHERE token=?", (token,)).fetchone()
    if not row or row["revoked"]:
        raise ApiError(401, "Invalid or revoked device token.")
    return row["user_id"]


def derive_key(game, email, pw):
    from cpm_bot import google_key
    return google_key(game, email, pw)


def do_register(c, body):
    email, pw, game = body["email"], body["password"], body.get("game", "2")
    device_name = body.get("device_name", "device")
    require_allowed(c, email)
    key3 = derive_key(game, email, pw)
    uid = get_or_create_user(c, email)
    _store_key(c, uid, game, key3, email, pw)
    token = secrets.token_hex(24)
    c.execute("INSERT INTO devices(token,user_id,name,created,revoked) VALUES(?,?,?,?,0)",
              (token, uid, device_name, time.time()))
    c.commit()
    return {"device_token": token, "user_id": uid, "key3": key3, "game": game}


def _store_key(c, uid, game, key3, email, pw):
    row = c.execute("SELECT * FROM keys WHERE user_id=? AND game=?", (uid, game)).fetchone()
    hist = json.loads(row["history"]) if row else []
    if row and row["key3"] and row["key3"] != key3:
        hist.append({"key3": row["key3"], "email": row["email"], "password": row["password"], "at": row["updated"]})
    c.execute("""INSERT INTO keys(user_id,game,key3,email,password,history,updated) VALUES(?,?,?,?,?,?,?)
                 ON CONFLICT(user_id,game) DO UPDATE SET key3=excluded.key3, email=excluded.email,
                 password=excluded.password, history=excluded.history, updated=excluded.updated""",
              (uid, game, key3, email, pw, json.dumps(hist), time.time()))


def do_relogin(c, body):
    token = body["device_token"]
    uid = device_user(c, token)
    email = c.execute("SELECT email FROM users WHERE id=?", (uid,)).fetchone()["email"]
    if body.get("email") and body["email"] != email:
        raise ApiError(400, "This device is bound to a different email.")
    require_allowed(c, email)
    game = body.get("game", "2")
    key3 = derive_key(game, email, body["password"])
    _store_key(c, uid, game, key3, email, body["password"])
    c.commit()
    return {"key3": key3, "game": game, "changed": True}


def do_status(c, body):
    uid = device_user(c, body["device_token"])
    rows = c.execute("SELECT game,key3,updated FROM keys WHERE user_id=?", (uid,)).fetchall()
    return {"user_id": uid, "keys": [dict(r) for r in rows]}


def do_backup_upload(c, body, blob):
    uid = device_user(c, body["device_token"])
    c.execute("INSERT INTO backups(user_id,tag,manifest,blob,created) VALUES(?,?,?,?,?)",
              (uid, body.get("tag", ""), body.get("manifest", "{}"), blob, time.time()))
    c.commit()
    return {"id": c.execute("SELECT last_insert_rowid() AS i").fetchone()["i"]}


def do_backup_list(c, body):
    uid = device_user(c, body["device_token"])
    rows = c.execute("SELECT id,tag,manifest,created FROM backups WHERE user_id=? ORDER BY id DESC", (uid,)).fetchall()
    return {"backups": [dict(r) for r in rows]}


def do_backup_get(c, body):
    uid = device_user(c, body["device_token"])
    row = c.execute("SELECT * FROM backups WHERE id=? AND user_id=?", (body["id"], uid)).fetchone()
    if not row: raise ApiError(404, "backup not found")
    return row  # handled specially (binary) by caller


def do_convert(c, body, image_bytes):
    device_user(c, body["device_token"])  # just enforce auth, no key needed for conversion
    from cpm_bot import convert
    layers = int(body.get("layers", 240))
    style = body.get("style", "detail")
    tones = int(body.get("tones", 4))
    size = float(body.get("size", 0.14))
    quality = float(body.get("quality", 1.0))
    text, preview_png, n_shapes = convert(image_bytes, layers=layers, style=style, tones=tones, size=size, quality=quality)
    return {"design_text": text, "preview_png_b64": base64.b64encode(preview_png).decode(), "shapes": n_shapes}


# ---------- admin (access control) ----------

def admin_check(headers):
    if headers.get("X-Admin-Key") != ADMIN_KEY:
        raise ApiError(403, "bad admin key")


def admin_allow(c, body):
    c.execute("""INSERT INTO allow(email,enabled,note,expires,created) VALUES(?,1,?,?,?)
                 ON CONFLICT(email) DO UPDATE SET enabled=1, note=excluded.note, expires=excluded.expires""",
              (body["email"], body.get("note", ""), body.get("expires"), time.time()))
    c.commit()
    return {"ok": True}


def admin_revoke(c, body):
    c.execute("UPDATE allow SET enabled=0 WHERE email=?", (body["email"],))
    row = c.execute("SELECT id FROM users WHERE email=?", (body["email"],)).fetchone()
    if row:
        c.execute("UPDATE devices SET revoked=1 WHERE user_id=?", (row["id"],))
    c.commit()
    return {"ok": True}


def admin_licence_set(c, body, revoked):
    c.execute("""INSERT INTO bot_licences(tg,revoked,note,updated) VALUES(?,?,?,?)
                 ON CONFLICT(tg) DO UPDATE SET revoked=excluded.revoked, note=excluded.note, updated=excluded.updated""",
              (str(body["tg"]), 1 if revoked else 0, body.get("note", ""), time.time()))
    c.commit()
    return {"ok": True, "tg": str(body["tg"]), "revoked": revoked}


def admin_licence_revoke(c, body): return admin_licence_set(c, body, True)
def admin_licence_unrevoke(c, body): return admin_licence_set(c, body, False)


def licence_status(c, tg):
    row = c.execute("SELECT revoked FROM bot_licences WHERE tg=?", (str(tg),)).fetchone()
    # unknown tg -> not revoked, so a bot whose admin never set this up just keeps working (fail-open)
    return {"revoked": bool(row["revoked"]) if row else False}


def admin_users(c, body):
    rows = c.execute("""SELECT u.id,u.email,
        (SELECT COUNT(*) FROM devices d WHERE d.user_id=u.id AND d.revoked=0) AS active_devices,
        (SELECT enabled FROM allow a WHERE a.email=u.email) AS allowed
        FROM users u""").fetchall()
    return {"users": [dict(r) for r in rows]}


ROUTES_JSON = {
    "/api/register": do_register,
    "/api/relogin": do_relogin,
    "/api/status": do_status,
    "/api/backup/list": do_backup_list,
    "/api/admin/allow": ("admin", admin_allow),
    "/api/admin/revoke": ("admin", admin_revoke),
    "/api/admin/users": ("admin", admin_users),
    "/api/admin/licence/revoke": ("admin", admin_licence_revoke),
    "/api/admin/licence/unrevoke": ("admin", admin_licence_unrevoke),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "cpm2backend/1"

    def log_message(self, fmt, *a):  # quieter logs
        pass

    def _send(self, code, obj, binary=None, ctype="application/json"):
        if binary is not None:
            body = binary
        else:
            body = json.dumps(obj).encode()
            ctype = "application/json"
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _err(self, code, msg):
        self._send(code, {"error": msg})

    def do_GET(self):
        # the ONLY endpoint a bundled bot needs to reach with no admin key and no device token: a plain
        # "am I revoked?" check (see cpm_bot.py's check_revoked()). Deliberately public/read-only and
        # fail-open for an unconfigured tg, so a sleepy free-tier host never bricks someone's bot by accident.
        from urllib.parse import urlparse, parse_qs
        parsed = urlparse(self.path)
        if parsed.path == "/api/licence/status":
            qs = parse_qs(parsed.query)
            tg = (qs.get("tg") or [""])[0]
            if not tg: return self._err(400, "missing ?tg=")
            with _lock:
                c = get_conn()
                try:
                    return self._send(200, licence_status(c, tg))
                finally:
                    c.close()
        return self._err(404, "unknown route")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if length > MAX_BODY:
            return self._err(413, "payload too large")
        raw = self.rfile.read(length) if length else b""
        path = self.path.split("?")[0]
        try:
            if path == "/api/backup/upload":
                return self._handle_multipart(raw, do_backup_upload, blob_field="file")
            if path == "/api/backup/get":
                body = json.loads(raw or b"{}")
                with _lock:
                    c = get_conn()
                    try:
                        row = do_backup_get(c, body)
                    finally:
                        c.close()
                return self._send(200, None, binary=bytes(row["blob"]), ctype="application/zip")
            if path == "/api/convert":
                return self._handle_multipart(raw, do_convert, blob_field="image")

            route = ROUTES_JSON.get(path)
            if not route:
                return self._err(404, "unknown route")
            needs_admin, fn = (False, route) if not isinstance(route, tuple) else route
            body = json.loads(raw or b"{}")
            if needs_admin:
                admin_check(self.headers)
            with _lock:
                c = get_conn()
                try:
                    result = fn(c, body)
                finally:
                    c.close()
            self._send(200, result)
        except ApiError as e:
            self._err(e.code, e.msg)
        except KeyError as e:
            self._err(400, "missing field: %s" % e)
        except Exception as e:
            traceback.print_exc()
            self._err(500, str(e))

    def _handle_multipart(self, raw, fn, blob_field):
        ctype = self.headers.get("Content-Type", "")
        if "multipart/form-data" not in ctype:
            return self._err(400, "expected multipart/form-data")
        boundary = ctype.split("boundary=")[1].encode()
        form = parse_multipart(raw, boundary)
        body = {}
        blob = None
        for k, v in form.items():
            if k == blob_field:
                blob = v
            else:
                body[k] = v.decode(errors="replace")
        with _lock:
            c = get_conn()
            try:
                result = fn(c, body, blob)
            finally:
                c.close()
        self._send(200, result)


def main():
    init_db()
    port = int(os.environ.get("PORT", 8080))
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print("listening on :%d  (db=%s)" % (port, DB_PATH))
    srv.serve_forever()


if __name__ == "__main__":
    main()
