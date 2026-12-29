# server.py — Neon Remote Server v3.2 (long-poll, rate-limit, IP display)
import os, sys, json, time, secrets, hmac, base64, hashlib, io, zipfile
import threading, datetime
from functools import wraps
from flask import (Flask, request, jsonify, session, redirect, url_for,
                   flash, get_flashed_messages, Response, send_file,
                   render_template_string)

ADMIN_USER = os.environ.get("ADMIN_USER", "pro")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "tt12")
SECRET_KEY = os.environ.get("FLASK_SECRET") or secrets.token_hex(32)
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", 10000))
DATA_DIR = os.environ.get("DATA_DIR",
                          os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"))
UPDATES_DIR = os.path.join(DATA_DIR, "updates")
CLIENT_EXE = os.path.join(UPDATES_DIR, "client_update.exe")
VERSION_FILE = os.path.join(UPDATES_DIR, "version.txt")
CLIENTS_FILE = os.path.join(DATA_DIR, "clients.json")
USERS_FILE = os.path.join(DATA_DIR, "users.json")
NOTIFS_FILE = os.path.join(DATA_DIR, "notifications.json")
MESSAGES_FILE = os.path.join(DATA_DIR, "messages.json")
CHAT_FILE = os.path.join(DATA_DIR, "chat.json")

for _d in (DATA_DIR, UPDATES_DIR):
    os.makedirs(_d, exist_ok=True)

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS", "0") == "1",
    MAX_CONTENT_LENGTH=200 * 1024 * 1024,
)

LOCK = threading.RLock()
CLIENTS, COMMANDS, RESULTS = {}, {}, {}
SCREEN_FRAMES, CAMERA_FRAMES = {}, {}
SCREEN_ON, CAMERA_ON = {}, {}
SCREEN_LAST, CAMERA_LAST = {}, {}
WAIT_EVENTS = {}
MAX_WAIT = 25


def _load_clients():
    if os.path.exists(CLIENTS_FILE):
        try:
            with open(CLIENTS_FILE) as f:
                for cid, info in json.load(f).items():
                    CLIENTS[cid] = info
                    COMMANDS.setdefault(cid, {"pending": [], "inflight": []})
                    RESULTS.setdefault(cid, {})
        except Exception as e:
            print(f"load_clients: {e}")


def _save_clients():
    try:
        with open(CLIENTS_FILE, "w") as f:
            json.dump(CLIENTS, f, indent=2)
    except Exception as e:
        print(f"save_clients: {e}")


_load_clients()


def _version():
    if os.path.exists(VERSION_FILE):
        try:
            return open(VERSION_FILE).read().strip()
        except Exception:
            pass
    return "1.0.0"


VERSION = _version()


def ts():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def is_admin():
    a = request.authorization
    if a and a.username == ADMIN_USER and a.password == ADMIN_PASS:
        return True
    return session.get("logged_in") is True


def admin_required(f):
    @wraps(f)
    def d(*a, **k):
        if is_admin():
            return f(*a, **k)
        return jsonify({"ok": False, "error": "auth_required"}), 401, \
            {"WWW-Authenticate": 'Basic realm="RemoteNeon", charset="UTF-8"'}
    return d


def login_required(f):
    @wraps(f)
    def d(*a, **k):
        if is_admin():
            return f(*a, **k)
        return redirect(url_for("login"))
    return d


def client_required(f):
    @wraps(f)
    def d(*a, **k):
        data = request.get_json(silent=True) if request.is_json else None
        cid = (data or {}).get("client_id") if data else \
            (request.form.get("client_id") or request.args.get("client_id"))
        token = request.headers.get("X-Client-Token", "")
        if not cid or not token:
            return jsonify({"ok": False, "error": "token_required"}), 401
        with LOCK:
            expected = str(CLIENTS.get(cid, {}).get("token", ""))
        if not expected or not hmac.compare_digest(expected, str(token)):
            return jsonify({"ok": False, "error": "invalid_token"}), 401
        return f(*a, **k)
    return d


def wake(cid):
    ev = WAIT_EVENTS.get(cid)
    if ev:
        ev.set()


def _load_json(p, d):
    if os.path.exists(p):
        try:
            with open(p, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return d


def _save_json(p, d):
    try:
        with open(p, "w", encoding="utf-8") as f:
            json.dump(d, f, indent=2, ensure_ascii=False)
    except Exception:
        pass


def load_users():
    u = _load_json(USERS_FILE, {})
    if ADMIN_USER not in u:
        u[ADMIN_USER] = {
            "password": ADMIN_PASS,
            "permissions": ["admin", "screen", "files", "commands", "processes",
                            "camera", "network", "remote", "power", "trolls"],
            "2fa_enabled": False, "2fa_secret": "", "notify_on": [],
        }
        _save_json(USERS_FILE, u)
    else:
        u[ADMIN_USER]["password"] = ADMIN_PASS
    return u


def add_notification(targets, title, message):
    if isinstance(targets, str):
        targets = [targets]
    n = _load_json(NOTIFS_FILE, {})
    t = ts()
    for x in targets:
        n.setdefault(x, []).insert(0, {"ts": t, "title": title, "message": message})
        n[x] = n[x][:200]
    _save_json(NOTIFS_FILE, n)


def generate_totp(secret_b32):
    if not secret_b32:
        return "000000"
    try:
        pad = (8 - len(secret_b32) % 8) % 8
        secret = base64.b32decode(secret_b32.upper() + "=" * pad)
    except Exception:
        secret = secret_b32.encode()
    t = int(time.time() // 30)
    h = hmac.new(secret, t.to_bytes(8, "big"), hashlib.sha1).digest()
    o = h[19] & 15
    code = (int.from_bytes(h[o:o + 4], "big") & 0x7fffffff) % 1000000
    return str(code).zfill(6)


load_users()

# ============ RATE LIMIT ============
LOGIN_ATTEMPTS = {}
LOGIN_WINDOW = 300
LOGIN_MAX = 10


def _login_rate_ok():
    ip = request.remote_addr or "unknown"
    now = time.time()
    attempts = LOGIN_ATTEMPTS.setdefault(ip, [])
    attempts[:] = [t for t in attempts if now - t < LOGIN_WINDOW]
    return len(attempts) < LOGIN_MAX


def _login_record_attempt():
    ip = request.remote_addr or "unknown"
    LOGIN_ATTEMPTS.setdefault(ip, []).append(time.time())


def _login_clear():
    LOGIN_ATTEMPTS.pop(request.remote_addr or "unknown", None)

# ============ LOGIN ============
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if not _login_rate_ok():
            flash("Забагато спроб. Зачекай 5 хвилин.")
            return render_template_string(LOGIN_HTML), 429
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        users = load_users()
        user = users.get(u)
        if not user or user.get("password") != p:
            _login_record_attempt()
            add_notification([ADMIN_USER], "Failed login",
                             f"Wrong pass for '{u}'")
            flash("Невірні облікові дані")
            return render_template_string(LOGIN_HTML)
        _login_clear()
        if user.get("2fa_enabled") and u != ADMIN_USER:
            code = generate_totp(user.get("2fa_secret", ""))
            session["pending_user"] = u
            add_notification([ADMIN_USER] + user.get("notify_on", []),
                             "2FA code", f"{u}: {code}")
            flash("2FA код надіслано адміну")
            return render_template_string(LOGIN_HTML)
        session["logged_in"] = True
        session["username"] = u
        add_notification([ADMIN_USER] + user.get("notify_on", []), "Login",
                         f"{u} logged in")
        return redirect(url_for("index"))
    return render_template_string(LOGIN_HTML)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ============ CLIENT ENDPOINTS ============
@app.route("/client/register", methods=["POST"])
def client_register():
    if not (request.authorization and
            request.authorization.username == ADMIN_USER and
            request.authorization.password == ADMIN_PASS):
        return jsonify({"ok": False, "error": "auth_required"}), 401, \
            {"WWW-Authenticate": 'Basic realm="RemoteNeon"'}
    d = request.get_json(silent=True) or {}
    cid = d.get("client_id")
    if not cid or not isinstance(cid, str) or not (4 <= len(cid) <= 64):
        return jsonify({"ok": False, "error": "invalid_client_id"}), 400
    tok = secrets.token_hex(32)
    stats = d.get("stats") or {}
    with LOCK:
        old = CLIENTS.get(cid, {})
        CLIENTS[cid] = {
            "client_id": cid,
            "name": d.get("name") or cid,
            "mode": d.get("mode", "limited"),
            "os": d.get("os", "unknown"),
            "os_version": d.get("os_version", ""),
            "hostname": d.get("hostname", ""),
            "client_version": d.get("client_version", ""),
            "capabilities": d.get("capabilities", []),
            "token": tok,
            "last_seen": time.time(),
            "registered_at": old.get("registered_at", time.time()),
            "stats": stats,
            "active_window": d.get("active_window", ""),
            "local_ip": stats.get("local_ip", ""),
            "remote_ip": request.remote_addr or "",
        }
        COMMANDS.setdefault(cid, {"pending": [], "inflight": []})
        RESULTS.setdefault(cid, {})
        WAIT_EVENTS.setdefault(cid, threading.Event())
    _save_clients()
    return jsonify({"ok": True, "client_id": cid, "token": tok,
                    "server_version": VERSION,
                    "has_update": os.path.exists(CLIENT_EXE)})


@app.route("/client/wait", methods=["POST"])
@client_required
def client_wait():
    d = request.get_json(silent=True) or {}
    cid = d["client_id"]
    with LOCK:
        CLIENTS[cid]["last_seen"] = time.time()
        if "stats" in d:
            CLIENTS[cid]["stats"] = d["stats"]
            CLIENTS[cid]["local_ip"] = (d["stats"] or {}).get("local_ip", "")
        if "active_window" in d:
            CLIENTS[cid]["active_window"] = d["active_window"]
        CLIENTS[cid]["remote_ip"] = request.remote_addr or ""
        q = COMMANDS[cid]
        t = time.time()
        for c in list(q["inflight"]):
            if t - c.get("sent_at", 0) > 120:
                q["inflight"].remove(c)
                q["pending"].append(c)
        has_pending = bool(q["pending"])
        ev = WAIT_EVENTS.setdefault(cid, threading.Event())
        if not has_pending:
            ev.clear()
    if not has_pending:
        ev.wait(timeout=MAX_WAIT)
    with LOCK:
        q = COMMANDS[cid]
        t = time.time()
        to_send = q["pending"][:]
        q["pending"] = []
        for c in to_send:
            c["sent_at"] = t
        q["inflight"].extend(to_send)
        sr = SCREEN_ON.get(cid, False) and (t - SCREEN_LAST.get(cid, 0)) < 15
        cr = CAMERA_ON.get(cid, False) and (t - CAMERA_LAST.get(cid, 0)) < 15
    return jsonify({"ok": True, "commands": to_send,
                    "screen_requested": sr,
                    "camera_requested": cr,
                    "has_update": os.path.exists(CLIENT_EXE),
                    "server_version": VERSION})


@app.route("/client/result", methods=["POST"])
@client_required
def client_result():
    d = request.get_json(silent=True) or {}
    cid = d["client_id"]
    cid_id = d.get("cmd_id")
    if not cid_id:
        return jsonify({"ok": False, "error": "cmd_id_required"}), 400
    with LOCK:
        RESULTS.setdefault(cid, {})[cid_id] = {
            "result": d.get("result", {}), "ts": time.time()}
        COMMANDS[cid]["inflight"] = [
            c for c in COMMANDS[cid]["inflight"] if c["id"] != cid_id]
        CLIENTS[cid]["last_seen"] = time.time()
    return jsonify({"ok": True})


@app.route("/client/screen/push", methods=["POST"])
@client_required
def client_screen_push():
    cid = request.form["client_id"]
    f = request.files.get("frame")
    if not f:
        return jsonify({"ok": False, "error": "no_file"}), 400
    jpeg = f.read()
    if len(jpeg) > 2 * 1024 * 1024:
        return jsonify({"ok": False, "error": "too_large"}), 400
    with LOCK:
        SCREEN_FRAMES[cid] = {"jpeg": jpeg, "ts": time.time()}
        CLIENTS[cid]["last_seen"] = time.time()
    return jsonify({"ok": True})


@app.route("/client/camera/push", methods=["POST"])
@client_required
def client_camera_push():
    cid = request.form["client_id"]
    f = request.files.get("frame")
    if not f:
        return jsonify({"ok": False, "error": "no_file"}), 400
    jpeg = f.read()
    if len(jpeg) > 2 * 1024 * 1024:
        return jsonify({"ok": False, "error": "too_large"}), 400
    with LOCK:
        CAMERA_FRAMES[cid] = {"jpeg": jpeg, "ts": time.time()}
        CLIENTS[cid]["last_seen"] = time.time()
    return jsonify({"ok": True})


@app.route("/client/update/download")
@client_required
def client_update_download():
    if not os.path.exists(CLIENT_EXE):
        return jsonify({"ok": False, "error": "no_update"}), 404
    return send_file(CLIENT_EXE, as_attachment=True, download_name="client.exe")

# ============ ADMIN API ============
@app.route("/api/clients")
@admin_required
def api_clients():
    with LOCK:
        now = time.time()
        out = []
        for cid, info in CLIENTS.items():
            d = {k: v for k, v in info.items() if k != "token"}
            d["online"] = (now - info.get("last_seen", 0)) < 40
            d["screen_on"] = SCREEN_ON.get(cid, False)
            d["camera_on"] = CAMERA_ON.get(cid, False)
            out.append(d)
    return jsonify({"ok": True, "clients": sorted(out, key=lambda x: x["name"])})


@app.route("/api/client/<cid>")
@admin_required
def api_client(cid):
    with LOCK:
        info = CLIENTS.get(cid)
        if not info:
            return jsonify({"ok": False, "error": "unknown_client"}), 404
        d = {k: v for k, v in info.items() if k != "token"}
        d["online"] = (time.time() - info.get("last_seen", 0)) < 40
        d["screen_on"] = SCREEN_ON.get(cid, False)
        d["camera_on"] = CAMERA_ON.get(cid, False)
    return jsonify({"ok": True, "client": d})


@app.route("/api/client/<cid>/command", methods=["POST"])
@admin_required
def api_client_command(cid):
    d = request.get_json(silent=True) or {}
    ctype = d.get("type")
    args = d.get("args", {})
    if not ctype:
        return jsonify({"ok": False, "error": "type_required"}), 400
    with LOCK:
        if cid not in CLIENTS:
            return jsonify({"ok": False, "error": "unknown_client"}), 404
        cid_id = secrets.token_hex(8)
        COMMANDS[cid]["pending"].append(
            {"id": cid_id, "type": ctype, "args": args, "created": time.time()})
        wake(cid)
    return jsonify({"ok": True, "cmd_id": cid_id})


@app.route("/api/client/<cid>/result/<cmd_id>")
@admin_required
def api_client_result(cid, cmd_id):
    with LOCK:
        r = RESULTS.get(cid, {}).get(cmd_id)
    if not r:
        return jsonify({"ok": False, "error": "pending"}), 404
    return jsonify({"ok": True, **r})


@app.route("/api/client/<cid>/screen/start", methods=["POST"])
@admin_required
def api_screen_start(cid):
    with LOCK:
        if cid not in CLIENTS:
            return jsonify({"ok": False, "error": "unknown_client"}), 404
        SCREEN_ON[cid] = True
        SCREEN_LAST[cid] = time.time()
        wake(cid)
    return jsonify({"ok": True})


@app.route("/api/client/<cid>/screen/stop", methods=["POST"])
@admin_required
def api_screen_stop(cid):
    with LOCK:
        SCREEN_ON[cid] = False
        SCREEN_FRAMES.pop(cid, None)
        wake(cid)
    return jsonify({"ok": True})


@app.route("/api/client/<cid>/screen/latest")
@admin_required
def api_screen_latest(cid):
    with LOCK:
        SCREEN_LAST[cid] = time.time()
        f = SCREEN_FRAMES.get(cid)
    if not f:
        return "", 404
    return Response(f["jpeg"], mimetype="image/jpeg",
                    headers={"Cache-Control": "no-store"})


@app.route("/api/client/<cid>/camera/start", methods=["POST"])
@admin_required
def api_camera_start(cid):
    with LOCK:
        if cid not in CLIENTS:
            return jsonify({"ok": False, "error": "unknown_client"}), 404
        CAMERA_ON[cid] = True
        CAMERA_LAST[cid] = time.time()
        wake(cid)
    return jsonify({"ok": True})


@app.route("/api/client/<cid>/camera/stop", methods=["POST"])
@admin_required
def api_camera_stop(cid):
    with LOCK:
        CAMERA_ON[cid] = False
        CAMERA_FRAMES.pop(cid, None)
        wake(cid)
    return jsonify({"ok": True})


@app.route("/api/client/<cid>/camera/latest")
@admin_required
def api_camera_latest(cid):
    with LOCK:
        CAMERA_LAST[cid] = time.time()
        f = CAMERA_FRAMES.get(cid)
    if not f:
        return "", 404
    return Response(f["jpeg"], mimetype="image/jpeg",
                    headers={"Cache-Control": "no-store"})


@app.route("/api/client/<cid>", methods=["DELETE"])
@admin_required
def api_client_delete(cid):
    with LOCK:
        for d in (CLIENTS, COMMANDS, RESULTS, SCREEN_FRAMES, CAMERA_FRAMES,
                  SCREEN_ON, CAMERA_ON, SCREEN_LAST, CAMERA_LAST, WAIT_EVENTS):
            d.pop(cid, None)
    _save_clients()
    return jsonify({"ok": True})


@app.route("/api/update/upload", methods=["POST"])
@admin_required
def api_update_upload():
    global VERSION
    f = request.files.get("file")
    if not f:
        return jsonify({"ok": False, "error": "no_file"}), 400
    f.save(CLIENT_EXE)
    VERSION = datetime.datetime.now().strftime("%Y%m%d%H%M%S")
    try:
        open(VERSION_FILE, "w").write(VERSION)
    except Exception:
        pass
    return jsonify({"ok": True, "version": VERSION})


@app.route("/api/update/version")
@admin_required
def api_update_version():
    return jsonify({"ok": True, "version": VERSION,
                    "has_file": os.path.exists(CLIENT_EXE)})


@app.route("/api/help")
def api_help():
    return jsonify({
        "name": "RemoteNeon Server",
        "auth": "HTTP Basic (ADMIN_USER/ADMIN_PASS) or web session",
        "client_flow": "POST /client/register (Basic) -> token -> POST /client/wait (X-Client-Token, long-poll 25s)",
        "endpoints": [
            "GET  /api/clients",
            "GET  /api/client/<cid>",
            "POST /api/client/<cid>/command {type, args}",
            "GET  /api/client/<cid>/result/<cmd_id>",
            "POST /api/client/<cid>/screen/start",
            "POST /api/client/<cid>/screen/stop",
            "GET  /api/client/<cid>/screen/latest",
            "POST /api/client/<cid>/camera/start",
            "POST /api/client/<cid>/camera/stop",
            "GET  /api/client/<cid>/camera/latest",
            "DELETE /api/client/<cid>",
            "POST /api/update/upload",
            "GET  /api/update/version",
        ],
    })

# ============ WEB ============
THEMES = {
    "green": ("#00ffd0", "#4fbdb1"), "blue": ("#00c8ff", "#4fa6bd"),
    "red": ("#ff4d4d", "#bd4f4f"), "purple": ("#b84dff", "#9b4fbd"),
    "yellow": ("#ffe44d", "#bdb44f"), "pink": ("#ff4d9d", "#bd4f87"),
    "cyan": ("#00ffd6", "#4fbdb1"), "orange": ("#ff9f4d", "#bd8a4f"),
    "mint": ("#4dffb8", "#6fbda1"),
}
DEFAULT_THEME = "green"


def neon_colors():
    t = session.get("theme", DEFAULT_THEME)
    return THEMES.get(t, THEMES[DEFAULT_THEME])


def cur_pc():
    return request.args.get("pc") or session.get("current_pc") or ""


@app.route("/set_theme", methods=["POST"])
@login_required
def set_theme():
    d = request.get_json() or {}
    if d.get("theme") in THEMES:
        session["theme"] = d["theme"]
        return jsonify({"ok": True})
    return jsonify({"ok": False}), 400


@app.route("/")
@login_required
def index():
    neon, muted = neon_colors()
    return render_template_string(
        INDEX_HTML, neon=neon, muted=muted, themes=sorted(THEMES.keys()),
        current_theme=session.get("theme", DEFAULT_THEME), pc=cur_pc(),
        username=session.get("username"), admin_user=ADMIN_USER, version=VERSION)


@app.route("/files")
@login_required
def files_page():
    neon, muted = neon_colors()
    return render_template_string(FILES_HTML, neon=neon, muted=muted, pc=cur_pc())


@app.route("/camera")
@login_required
def camera_page():
    neon, muted = neon_colors()
    return render_template_string(CAMERA_HTML, neon=neon, muted=muted, pc=cur_pc())


@app.route("/processes")
@login_required
def processes_page():
    neon, muted = neon_colors()
    return render_template_string(PROC_HTML, neon=neon, muted=muted, pc=cur_pc())


@app.route("/remote")
@login_required
def remote_page():
    neon, muted = neon_colors()
    return render_template_string(REMOTE_HTML, neon=neon, muted=muted, pc=cur_pc())


@app.route("/fullscreen")
@login_required
def fullscreen_page():
    neon, muted = neon_colors()
    return render_template_string(FSCREEN_HTML, neon=neon, muted=muted, pc=cur_pc())


@app.route("/notifications")
@login_required
def notifs_page():
    neon, muted = neon_colors()
    u = session.get("username")
    n = _load_json(NOTIFS_FILE, {}).get(u, [])
    return render_template_string(NOTIFS_HTML, notifs=n, neon=neon, muted=muted,
                                  username=u)


@app.route("/messages", methods=["GET", "POST"])
@login_required
def messages_page():
    u = session.get("username")
    users = load_users()
    msgs = _load_json(MESSAGES_FILE, {})
    if request.method == "POST":
        to = request.form.get("to", "").strip()
        text = request.form.get("msg", "").strip()
        if to and text and to in users:
            msgs.setdefault(to, []).append({"from": u, "msg": text, "ts": ts()})
            _save_json(MESSAGES_FILE, msgs)
            add_notification([to, ADMIN_USER], "New message", f"{u} → {to}: {text}")
            flash(f"Надіслано для {to}")
        else:
            flash("Помилка")
        return redirect(url_for("messages_page"))
    neon, muted = neon_colors()
    return render_template_string(MESSAGES_HTML, messages=msgs.get(u, []),
                                  users=sorted(users.keys()), username=u,
                                  neon=neon, muted=muted)


@app.route("/chat", methods=["GET", "POST"])
@login_required
def chat_page():
    u = session.get("username")
    if request.method == "POST":
        text = request.form.get("msg", "").strip()
        if text:
            ch = _load_json(CHAT_FILE, [])
            ch.append({"user": u, "msg": text, "ts": ts()})
            _save_json(CHAT_FILE, ch)
            add_notification([ADMIN_USER], "Chat", f"{u}: {text}")
        return redirect(url_for("chat_page"))
    neon, muted = neon_colors()
    return render_template_string(CHAT_HTML, chat=_load_json(CHAT_FILE, []),
                                  username=u, neon=neon, muted=muted)


@app.route("/admin/users", methods=["GET", "POST"])
@login_required
def admin_users_page():
    if session.get("username") != ADMIN_USER:
        flash("Тільки адмін")
        return redirect(url_for("index"))
    users = load_users()
    if request.method == "POST":
        a = request.form.get("action")
        if a == "create":
            u = request.form.get("username", "").strip()
            p = request.form.get("password", "")
            if u and p:
                users[u] = {
                    "password": p,
                    "permissions": [x.strip() for x in
                                    request.form.get("permissions", "").split(",")
                                    if x.strip()],
                    "2fa_enabled": request.form.get("2fa") == "on",
                    "2fa_secret": request.form.get("secret", "").strip(),
                    "notify_on": [x.strip() for x in
                                  request.form.get("notify_on", "").split(",")
                                  if x.strip()],
                }
                _save_json(USERS_FILE, users)
                flash(f"Створено {u}")
        elif a == "delete":
            u = request.form.get("username_del", "").strip()
            if u in users and u != ADMIN_USER:
                users.pop(u)
                _save_json(USERS_FILE, users)
                flash(f"Видалено {u}")
        return redirect(url_for("admin_users_page"))
    neon, muted = neon_colors()
    return render_template_string(ADMIN_USERS_HTML, users=users,
                                  neon=neon, muted=muted)


@app.route("/admin/export")
@login_required
def admin_export():
    if session.get("username") != ADMIN_USER:
        return redirect(url_for("index"))
    mem = io.BytesIO()
    with zipfile.ZipFile(mem, "w", zipfile.ZIP_DEFLATED) as z:
        for f in (USERS_FILE, NOTIFS_FILE, MESSAGES_FILE, CHAT_FILE, CLIENTS_FILE):
            if os.path.exists(f):
                z.write(f, arcname=os.path.basename(f))
    mem.seek(0)
    return send_file(mem, download_name="neon_export.zip", as_attachment=True)

# ============ TEMPLATES ============
COMMON_CSS = r"""
:root{--neon:{{ neon }};--muted:{{ muted }};--bg:#05060d;
--panel:rgba(0,0,0,.35);--border:rgba(255,255,255,.08)}
*{box-sizing:border-box}
html,body{margin:0;padding:0;background:var(--bg);color:var(--neon);
font-family:Inter,Segoe UI,Arial;min-height:100vh}
a{color:var(--neon);text-decoration:none}
.btn{border:1px solid var(--neon);background:transparent;color:var(--neon);
padding:6px 12px;border-radius:8px;cursor:pointer;font-size:13px;transition:.15s}
.btn:hover{background:var(--neon);color:#000}
.btn.danger{border-color:#ff6b6b;color:#ff6b6b}
.btn.danger:hover{background:#ff6b6b;color:#000}
.btn:disabled{opacity:.3;cursor:not-allowed}
input,textarea,select{background:#0a0a15;color:var(--neon);
border:1px solid var(--border);border-radius:6px;padding:6px;
font-family:inherit;font-size:13px}
.card{background:var(--panel);border:1px solid var(--border);
border-radius:10px;padding:12px;margin-bottom:12px}
.bar{height:10px;background:#111;border-radius:6px;overflow:hidden;margin-bottom:6px}
.bar>div{height:100%;width:0%;background:var(--neon);transition:width .15s linear}
canvas{width:100%;height:60px}
.small{font-size:12px;opacity:.7}
.overlay{position:fixed;inset:0;background:rgba(0,0,0,.65);
opacity:0;pointer-events:none;transition:.2s;z-index:90}
.overlay.show{opacity:1;pointer-events:auto}
.sidebar{position:fixed;top:0;left:0;width:260px;height:100vh;
background:rgba(0,0,0,.92);transform:translateX(-100%);
transition:.25s;z-index:100;padding:16px;overflow-y:auto}
.sidebar.open{transform:translateX(0)}
.sidebar .nav a{display:block;padding:10px;margin-bottom:8px;border-radius:8px;
border:1px solid var(--border)}
.theme-btn{border:1px solid var(--border);background:transparent;
color:var(--neon);padding:6px 10px;border-radius:6px;margin:2px;
cursor:pointer;font-size:12px}
.top-panel{position:fixed;top:0;left:0;width:100%;height:90px;
background:rgba(0,0,0,.9);transform:translateY(-100%);
transition:.25s;z-index:100;display:flex;align-items:center;
justify-content:center;gap:14px}
.top-panel.open{transform:translateY(0)}
.right-panel{position:fixed;top:0;right:-260px;width:260px;height:100vh;
background:#0f172a;border-left:1px solid #334155;padding:12px;
transition:right .3s ease;z-index:9999;display:flex;flex-direction:column}
.right-panel::before{content:"";position:absolute;left:-20px;top:0;
width:20px;height:100%}
.right-panel:hover{right:0}
.right-panel-content{overflow-y:auto;flex:1;display:flex;
flex-direction:column;gap:10px}
.troll-btn{padding:10px 16px;border-radius:10px;background:#1f2937;
color:#fff;border:1px solid #374151;cursor:pointer;position:relative;
font-size:13px}
.troll-btn:hover{background:linear-gradient(135deg,#3b82f6,#2563eb)}
.troll-desc{position:absolute;top:50%;right:100%;
transform:translateY(-50%) translateX(10px);width:220px;
background:#020617;color:#e5e7eb;border:1px solid #334155;
border-radius:8px;padding:10px;font-size:13px;
opacity:0;pointer-events:none;transition:.25s;z-index:10000}
.troll-btn:hover .troll-desc{opacity:1;transform:translateY(-50%) translateX(0)}
.layout{display:grid;grid-template-columns:1fr 340px;min-height:100vh;
padding-top:52px}
.main{padding:14px;overflow:auto}
.right{padding:14px;border-left:1px solid var(--border)}
.stat-header{display:flex;justify-content:space-between;
margin-bottom:6px;font-weight:600}
img.screen{width:100%;border-radius:8px;background:#000;min-height:200px}
.shell-switch{display:flex;gap:8px;margin-top:6px}
.shell-switch button{flex:1;padding:6px;border-radius:6px;
border:1px solid var(--border);background:transparent;color:var(--neon)}
.shell-switch button.active{background:var(--neon);color:#000}
.pc-bar{position:fixed;top:0;left:0;width:100%;height:44px;
background:#0a0a15;border-bottom:1px solid var(--border);
display:flex;align-items:center;padding:0 14px;gap:12px;z-index:80}
.pc-bar select{min-width:320px;padding:6px 10px}
"""

LOGIN_HTML = r"""<!doctype html><title>Login — Neon Remote</title>
<style>body{background:#06060b;color:#0ff;font-family:Inter,Arial;margin:0;
display:flex;align-items:center;justify-content:center;height:100vh}
.box{background:#0b0b12;padding:30px;border-radius:12px;
box-shadow:0 0 40px #00ffd0;width:380px}
input{display:block;margin:10px 0;padding:10px;border-radius:6px;
border:1px solid #00ffd0;background:#071018;color:#0ff;width:100%;
box-sizing:border-box}
button{padding:10px 16px;border-radius:6px;border:1px solid #00ffd0;
background:#001a1a;color:#0ff;cursor:pointer;width:100%}
.msg{color:#f88;margin-bottom:8px}</style>
<div class="box"><div style="font-weight:700;margin-bottom:8px">Neon Remote — Login</div>
{% with msgs=get_flashed_messages() %}{% for m in msgs %}<div class="msg">{{m}}</div>{% endfor %}{% endwith %}
<form method="POST"><input name="username" placeholder="Username" autocomplete="username">
<input name="password" type="password" placeholder="Password" autocomplete="current-password">
<button type="submit">Увійти</button></form></div>"""

INDEX_HTML = r"""<!doctype html><html><head><meta charset="utf-8">
<title>Neon Remote</title><style>""" + COMMON_CSS + r"""</style></head><body>

<div class="pc-bar">
  <span>🖥 PCs:</span>
  <select id="pcSelect" onchange="switchPC(this.value)"></select>
  <span id="pcInfo" class="small"></span>
  <span id="pcState" class="small"></span>
</div>

<div class="overlay" id="overlay" onclick="closeAll()"></div>

<div class="top-panel" id="topPanel">
  <button class="btn" onclick="doPower('shutdown')">❌ Вимкнути</button>
  <button class="btn" onclick="doPower('restart')">🔄 Перезавантажити</button>
  <button class="btn" onclick="doPower('sleep')">💤 Сон</button>
  <button class="btn" onclick="doPower('logout')">🚪 Вийти</button>
  <a href="/logout" class="btn">🚪 Logout</a>
</div>

<div class="sidebar" id="sidebar">
  <div class="nav">
    <a href="/">🏠 Dashboard</a>
    <a href="/files">📁 Files</a>
    <a href="/camera">📷 Camera</a>
    <a href="/processes">⚙ Процеси</a>
    <a href="/remote">🎮 Remote</a>
    <a href="/fullscreen">🖥 Fullscreen</a>
    <a href="/notifications">🔔 Notifications</a>
    <a href="/messages">✉ Messages</a>
    <a href="/chat">💬 Chat</a>
  </div>
  <div class="card" style="margin-top:12px">
    {% for t in themes %}
    <button class="theme-btn" onclick="applyTheme('{{t}}')">{{t}}</button>
    {% endfor %}
  </div>
  {% if username == admin_user %}
  <div class="card" style="margin-top:12px">
    <b>Admin</b><br><br>
    <a class="btn" href="/admin/users">👥 Users</a><br><br>
    <a class="btn" href="/admin/export">📦 Export ZIP</a>
  </div>
  {% endif %}
</div>

<div class="right-panel">
  <h3 style="color:#e5e7eb;margin-bottom:10px">🎭 Пранки</h3>
  <div class="right-panel-content" id="trollPanel"></div>
</div>

<div class="layout">
  <div class="main">
    <div class="card">
      <img id="screenImg" class="screen" src="" alt="select PC">
    </div>
    <div class="card">
      <b>Command</b>
      <textarea id="cmdText" rows="3" style="width:100%"></textarea>
      <div class="shell-switch">
        <button type="button" id="shellCmd" class="active" onclick="setShell('cmd')">CMD</button>
        <button type="button" id="shellPs" onclick="setShell('powershell')">PowerShell</button>
      </div>
      <button class="btn" style="margin-top:8px" onclick="runCmd()">Run</button>
      <pre id="cmdOut" style="white-space:pre-wrap;font-family:monospace;font-size:12px;
background:#000;padding:8px;border-radius:6px;min-height:40px"></pre>
    </div>
    <div class="card">
      <b>🔊 Гучність</b>
      <div style="display:flex;align-items:center;gap:12px;margin-top:10px">
        <input type="range" min="0" max="100" value="50" id="volSlider" style="flex:1">
        <span id="volVal">50%</span>
        <button class="btn" onclick="volGet()">Get</button>
      </div>
    </div>
  </div>
  <div class="right">
    <div class="card">
      <div class="stat-header">CPU <span id="cpuVal">0%</span></div>
      <div class="bar"><div id="cpuBar"></div></div>
      <canvas id="cpuChart" width="320" height="60"></canvas>
      <div class="small" style="margin-top:6px">OS: <span id="osVal">—</span></div>
    </div>
    <div class="card">
      <div class="stat-header">RAM <span id="ramVal">0%</span></div>
      <div class="bar"><div id="ramBar"></div></div>
      <canvas id="ramChart" width="320" height="60"></canvas>
    </div>
    <div class="card">
      <div class="stat-header">Active window</div>
      <div id="activeWin" class="small">—</div>
    </div>
    <div class="card">
      <div class="stat-header">IP</div>
      <div id="ipVal" class="small">—</div>
    </div>
  </div>
</div>

<script>
const TROLLS = {
  block:{s:"Блок вводу",d:"Повністю блокує мишку та клавіатуру"},
  mouse:{s:"Миша хаос",d:"Міняє місцями кнопки миші"},
  disco:{s:"Диско вікон",d:"Вікна хаотично рухаються"},
  beep:{s:"Системні біпи",d:"Випадкові звукові сигнали"},
  shake:{s:"Тряска вікна",d:"Активне вікно трясеться"},
  invert:{s:"Інверсія",d:"Інвертує кольори екрана"},
  drift:{s:"Знос миші",d:"Курсор відхиляється"},
  minall:{s:"Згорнути все",d:"Згортає всі вікна"},
  altab:{s:"Alt+Tab",d:"Хаотично перемикає вікна"},
  notify:{s:"Фейк повідомлення",d:"Фальшиве системне повідомлення"},
  scroll:{s:"Реверс скролу",d:"Інвертує прокрутку"},
  type:{s:"Фейк друк",d:"Система сама вводить текст"},
  freeze:{s:"Фріз",d:"Імітує зависання"},
  blink:{s:"Блимання",d:"Екран блимає чорним"},
  volume:{s:"Гучність хаос",d:"Різко змінює гучність"},
  usb:{s:"USB звук",d:"Звук USB"},
  focus:{s:"Крадіжка фокусу",d:"Перехоплює фокус"},
  task:{s:"Панель задач",d:"Ховає/показує панель задач"},
  cursor:{s:"Курсор хаос",d:"Різко змінює позицію курсора"},
  almost:{s:"Майже нічого",d:"Створює відчуття зламу"},
};

let curPC = "{{ pc }}" || localStorage.getItem("pc") || "";
let screenOn = false, screenTimer = null, shell = "cmd", statsTimer = null;

function $(id){return document.getElementById(id)}
function esc(s){return String(s||"").replace(/[<>&"]/g,m=>({"<":"&lt;",">":"&gt;","&":"&amp;",'"':"&quot;"}[m]))}

async function api(p, opt){
  opt = opt || {};
  opt.headers = Object.assign({"Content-Type":"application/json"}, opt.headers || {});
  if (opt.body && typeof opt.body !== "string") opt.body = JSON.stringify(opt.body);
  try { const r = await fetch(p, opt); return await r.json(); }
  catch(e){ return {ok:false, error:String(e)}; }
}

async function refreshClients(){
  const d = await api("/api/clients");
  if (!d.clients) return;
  const sel = $("pcSelect");
  sel.innerHTML = '<option value="">— Select PC —</option>';
  d.clients.forEach(c => {
    const o = document.createElement("option");
    o.value = c.client_id;
    const ip = c.local_ip || c.remote_ip || "?";
    o.textContent = (c.online ? "🟢 " : "⚫ ") + c.name + " [" + ip + "] (" + c.os + ", " + c.mode + ")";
    if (c.client_id === curPC) o.selected = true;
    sel.appendChild(o);
  });
  const chosen = d.clients.find(x => x.client_id === curPC);
  const info = $("pcInfo");
  if (chosen) {
    const ip = chosen.local_ip || chosen.remote_ip || "?";
    info.textContent = chosen.name + " [" + ip + "] · " + chosen.os + " · "
      + chosen.mode + " · v" + (chosen.client_version || "?");
    $("pcState").textContent = chosen.online ? "🟢 online" : "⚫ offline";
  } else info.textContent = "";
}

function switchPC(cid){
  curPC = cid;
  localStorage.setItem("pc", cid);
  if (screenTimer) { clearInterval(screenTimer); screenTimer = null; }
  screenOn = false;
  if (!cid) return;
  renderTrolls();
  startScreen();
}

async function startScreen(){
  if (!curPC) return;
  await api("/api/client/" + curPC + "/screen/start", {method:"POST"});
  screenOn = true;
  if (screenTimer) clearInterval(screenTimer);
  screenTimer = setInterval(refreshScreen, 100);
  refreshScreen();
}

function refreshScreen(){
  if (!curPC || !screenOn) return;
  const img = $("screenImg");
  img.src = "/api/client/" + curPC + "/screen/latest?t=" + Date.now();
}

async function stopScreen(){
  if (!curPC) return;
  await api("/api/client/" + curPC + "/screen/stop", {method:"POST"});
  screenOn = false;
  if (screenTimer) { clearInterval(screenTimer); screenTimer = null; }
}

async function renderTrolls(){
  if (!curPC) return;
  const d = await api("/api/client/" + curPC);
  if (!d.ok) return;
  const caps = d.client.capabilities || [];
  const panel = $("trollPanel");
  panel.innerHTML = "";
  Object.entries(TROLLS).forEach(([k, v]) => {
    const b = document.createElement("button");
    b.className = "troll-btn";
    b.textContent = v.s;
    const desc = document.createElement("div");
    desc.className = "troll-desc";
    desc.textContent = v.d;
    b.appendChild(desc);
    if (!caps.includes("troll_" + k)) {
      b.disabled = true;
      b.style.opacity = ".3";
      b.title = "Not available in this client mode";
    } else {
      b.onclick = () => doTroll(k);
    }
    panel.appendChild(b);
  });
}

async function doTroll(k){
  if (!curPC) return;
  const sec = prompt("Скільки секунд?", "5");
  if (!sec) return;
  await api("/api/client/" + curPC + "/command", {
    method: "POST",
    body: {type: "troll_" + k, args: {seconds: parseInt(sec)}}
  });
}

function setShell(s){
  shell = s;
  $("shellCmd").classList.toggle("active", s === "cmd");
  $("shellPs").classList.toggle("active", s === "powershell");
}

async function runCmd(){
  if (!curPC) return;
  const cmd = $("cmdText").value;
  if (!cmd) return;
  const res = await api("/api/client/" + curPC + "/command", {
    method: "POST",
    body: {type: "run_cmd", args: {cmd: (shell === "powershell" ? "powershell -Command " : "") + cmd}}
  });
  if (!res.cmd_id) { $("cmdOut").textContent = "error"; return; }
  $("cmdOut").textContent = "...";
  const cmdId = res.cmd_id;
  let tries = 0;
  const iv = setInterval(async () => {
    tries++;
    const r = await api("/api/client/" + curPC + "/result/" + cmdId);
    if (r.ok) {
      clearInterval(iv);
      $("cmdOut").textContent = (r.result && r.result.output) || "(no output)";
    } else if (tries > 90) { clearInterval(iv); $("cmdOut").textContent = "(timeout)"; }
  }, 500);
}

async function doPower(action){
  if (!curPC) return;
  if (!confirm(action + " " + curPC + "?")) return;
  await api("/api/client/" + curPC + "/command", {
    method: "POST", body: {type: action, args: {}}
  });
  closeAll();
}

async function volGet(){
  if (!curPC) return;
  const r = await api("/api/client/" + curPC + "/command", {
    method: "POST", body: {type: "volume_get", args: {}}
  });
  if (!r.cmd_id) return;
  let tries = 0;
  const iv = setInterval(async () => {
    tries++;
    const res = await api("/api/client/" + curPC + "/result/" + r.cmd_id);
    if (res.ok) {
      clearInterval(iv);
      if (res.result && res.result.value !== undefined) {
        $("volSlider").value = res.result.value;
        $("volVal").textContent = res.result.value + "%";
      }
    } else if (tries > 30) clearInterval(iv);
  }, 400);
}

function applyTheme(t){
  fetch("/set_theme", {method:"POST", headers:{"Content-Type":"application/json"},
                       body: JSON.stringify({theme:t})}).then(() => location.reload());
}

async function pollStats(){
  if (!curPC) return;
  const d = await api("/api/client/" + curPC);
  if (!d.ok) return;
  const s = d.client.stats || {};
  $("cpuVal").textContent = (s.cpu || 0).toFixed(0) + "%";
  $("ramVal").textContent = (s.ram || 0).toFixed(0) + "%";
  $("cpuBar").style.width = (s.cpu || 0) + "%";
  $("ramBar").style.width = (s.ram || 0) + "%";
  $("osVal").textContent = (d.client.os || "") + " " + (d.client.os_version || "");
  $("activeWin").textContent = d.client.active_window || "—";
  const lip = d.client.local_ip || "?";
  const rip = d.client.remote_ip || "?";
  $("ipVal").textContent = "local: " + lip + " · remote: " + rip;
  cpuData.push(s.cpu || 0); cpuData.shift();
  ramData.push(s.ram || 0); ramData.shift();
  draw(cpuCtx, cpuData); draw(ramCtx, ramData);
}

const cpuData = new Array(40).fill(0);
const ramData = new Array(40).fill(0);
const cpuCtx = $("cpuChart").getContext("2d");
const ramCtx = $("ramChart").getContext("2d");

function draw(ctx, data){
  ctx.clearRect(0, 0, 320, 60);
  ctx.beginPath();
  ctx.strokeStyle = getComputedStyle(document.documentElement).getPropertyValue("--neon");
  data.forEach((v, i) => {
    const x = i * 8, y = 60 - (v * 0.6);
    i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
  });
  ctx.stroke();
}

const overlay = $("overlay"), sidebar = $("sidebar"), topPanel = $("topPanel");
document.addEventListener("mousemove", e => {
  if (e.clientX <= 4 && e.clientY > 60) { sidebar.classList.add("open"); overlay.classList.add("show"); }
  if (e.clientY <= 4) { topPanel.classList.add("open"); overlay.classList.add("show"); }
  if (sidebar.classList.contains("open") && e.clientX > sidebar.offsetWidth + 20) {
    sidebar.classList.remove("open"); overlay.classList.remove("show");
  }
  if (topPanel.classList.contains("open") && e.clientY > topPanel.offsetHeight + 20) {
    topPanel.classList.remove("open"); overlay.classList.remove("show");
  }
});

function closeAll(){
  sidebar.classList.remove("open");
  topPanel.classList.remove("open");
  overlay.classList.remove("show");
}

$("volSlider").addEventListener("input", async () => {
  const v = $("volSlider").value;
  $("volVal").textContent = v + "%";
  if (curPC) {
    await api("/api/client/" + curPC + "/command", {
      method: "POST", body: {type: "volume_set", args: {value: parseInt(v)}}
    });
  }
});

window.addEventListener("beforeunload", () => {
  if (curPC && screenOn) {
    navigator.sendBeacon("/api/client/" + curPC + "/screen/stop");
  }
});

(async () => {
  await refreshClients();
  if (curPC) { $("pcSelect").value = curPC; switchPC(curPC); }
  setInterval(refreshClients, 4000);
  statsTimer = setInterval(pollStats, 1500);
})();
</script></body></html>"""

FILES_HTML = r"""<!doctype html><html><head><meta charset="utf-8">
<title>Files</title><style>""" + COMMON_CSS + r"""
#fileList{margin-top:10px}
.filerow{display:flex;justify-content:space-between;align-items:center;
padding:5px 8px;border-bottom:1px solid var(--border);font-size:13px}
.filerow:hover{background:rgba(0,255,208,.05)}
.fname{cursor:pointer;flex:1}
</style></head><body>
<div class="pc-bar">
  <span>🖥 PC:</span>
  <select id="pcSelect" onchange="switchPC(this.value)"></select>
  <a href="/" class="btn" style="margin-left:auto">🏠 Home</a>
</div>
<div style="padding-top:60px"></div>
<div class="card" style="margin:14px">
  <div style="display:flex;gap:6px;margin-bottom:10px">
    <input id="fPath" value="." style="flex:1" placeholder="path">
    <button class="btn" onclick="listFiles()">📂 List</button>
    <button class="btn" onclick="goUp()">⬆ Up</button>
    <button class="btn" onclick="mkdir()">📁 New folder</button>
    <input type="file" id="uploadInput" multiple style="display:none" onchange="uploadFiles()">
    <button class="btn" onclick="document.getElementById('uploadInput').click()">⬆ Upload</button>
  </div>
  <div id="fileList"></div>
</div>
<script>
const curPC = "{{ pc }}" || localStorage.getItem("pc") || "";
let curPath = ".";
function $(id){return document.getElementById(id)}
async function api(p, opt){
  opt=opt||{}; opt.headers=Object.assign({"Content-Type":"application/json"},opt.headers||{});
  if (opt.body&&typeof opt.body!=="string") opt.body=JSON.stringify(opt.body);
  try { return await (await fetch(p,opt)).json(); } catch(e){ return {ok:false}; }
}
async function send(type, args){
  return api("/api/client/"+curPC+"/command",{method:"POST",body:{type,args}});
}
async function waitRes(cmdId, timeout=30){
  const start = Date.now();
  while (Date.now() - start < timeout * 1000) {
    const r = await api("/api/client/"+curPC+"/result/"+cmdId);
    if (r.ok) return r;
    await new Promise(x => setTimeout(x, 400));
  }
  return null;
}
function joinPath(base, name){
  if (!base || base === ".") return name;
  if (base.endsWith("/")) return base + name;
  return base + "/" + name;
}
function parentPath(p){
  if (!p || p === "." || p === "/") return ".";
  const parts = p.split("/").filter(x => x);
  parts.pop();
  return parts.length ? parts.join("/") : ".";
}
function switchPC(cid){
  localStorage.setItem("pc", cid);
  location.href = "/files?pc=" + encodeURIComponent(cid);
}
function goUp(){ $("fPath").value = parentPath(curPath); listFiles(); }
async function listFiles(){
  curPath = $("fPath").value || ".";
  if (!curPC) { $("fileList").innerHTML = "<div class='small'>Select PC</div>"; return; }
  const r = await send("list_files", {path: curPath});
  if (!r.cmd_id) return;
  const res = await waitRes(r.cmd_id);
  const el = $("fileList");
  if (!res || !res.result || !res.result.files) {
    el.innerHTML = "<div class='small'>Error or empty</div>";
    return;
  }
  const files = res.result.files;
  const parent = parentPath(curPath);
  let html = "";
  if (parent !== curPath) {
    html += `<div class="filerow"><div class="fname" onclick="fGoUp()">📁 ..</div></div>`;
  }
  for (const f of files) {
    const fullPath = joinPath(curPath, f.name);
    const sz = f.size !== null && f.size !== undefined ? `(${f.size} b)` : "";
    if (f.is_dir) {
      html += `<div class="filerow">
        <div class="fname" onclick="openDir('${esc(fullPath)}')">📂 ${esc(f.name)}</div>
        <button class="btn danger" onclick="delFile('${esc(fullPath)}')">🗑</button>
      </div>`;
    } else {
      html += `<div class="filerow">
        <div class="fname" onclick="viewFile('${esc(fullPath)}')">📄 ${esc(f.name)} ${sz}</div>
        <button class="btn" onclick="downloadFile('${esc(fullPath)}')">⬇</button>
        <button class="btn danger" onclick="delFile('${esc(fullPath)}')">🗑</button>
      </div>`;
    }
  }
  el.innerHTML = html || "<div class='small'>Empty</div>";
}
function esc(s){return String(s||"").replace(/'/g,"\\'").replace(/</g,"&lt;")}
function openDir(p){ $("fPath").value = p; listFiles(); }
function fGoUp(){ $("fPath").value = parentPath(curPath); listFiles(); }
async function delFile(p){
  if (!confirm("Delete " + p + "?")) return;
  await send("delete_file", {path: p});
  setTimeout(listFiles, 500);
}
async function mkdir(){
  const name = prompt("Folder name:");
  if (!name) return;
  await send("mkdir", {path: joinPath(curPath, name)});
  setTimeout(listFiles, 500);
}
async function viewFile(p){
  const r = await send("read_file", {path: p});
  if (!r.cmd_id) return;
  const res = await waitRes(r.cmd_id);
  if (!res || !res.result || !res.result.content_b64) {
    alert("Cannot read file"); return;
  }
  try {
    const bin = atob(res.result.content_b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const text = new TextDecoder("utf-8").decode(bytes);
    const w = window.open("", "_blank");
    w.document.write("<pre style='white-space:pre-wrap;background:#000;color:#0f0;padding:20px;font-family:monospace'>" +
      text.replace(/[<>&]/g, c => ({"<":"&lt;",">":"&gt;","&":"&amp;"}[c])) + "</pre>");
  } catch(e) { alert("Cannot decode"); }
}
async function downloadFile(p){
  const r = await send("read_file", {path: p});
  if (!r.cmd_id) return;
  const res = await waitRes(r.cmd_id);
  if (!res || !res.result || !res.result.content_b64) {
    alert("Cannot download"); return;
  }
  const bin = atob(res.result.content_b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  const blob = new Blob([bytes], {type: "application/octet-stream"});
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = p.split("/").pop();
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
async function uploadFiles(){
  const files = $("uploadInput").files;
  if (!files.length) return;
  for (const file of files) {
    if (file.size > 5 * 1024 * 1024) {
      alert("File " + file.name + " too big (>5MB)");
      continue;
    }
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);
    let binary = "";
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    const b64 = btoa(binary);
    await send("write_file", {path: joinPath(curPath, file.name), content_b64: b64});
  }
  $("uploadInput").value = "";
  setTimeout(listFiles, 800);
}
(async () => {
  const d = await api("/api/clients");
  const sel = $("pcSelect");
  sel.innerHTML = '<option value="">— Select PC —</option>';
  (d.clients || []).forEach(c => {
    const o = document.createElement("option");
    o.value = c.client_id;
    const ip = c.local_ip || c.remote_ip || "?";
    o.textContent = (c.online ? "🟢 " : "⚫ ") + c.name + " [" + ip + "]";
    if (c.client_id === curPC) o.selected = true;
    sel.appendChild(o);
  });
  listFiles();
})();
</script></body></html>"""

CAMERA_HTML = r"""<!doctype html><html><head><meta charset="utf-8">
<title>Camera</title><style>""" + COMMON_CSS + r"""
.cam-img{width:100%;max-width:800px;border-radius:8px;background:#000;min-height:200px}
</style></head><body>
<div class="pc-bar">
  <span>🖥 PC:</span>
  <select id="pcSelect" onchange="switchPC(this.value)"></select>
  <a href="/" class="btn" style="margin-left:auto">🏠 Home</a>
</div>
<div style="padding-top:60px"></div>
<div class="card" style="margin:14px">
  <button class="btn" id="liveBtn" onclick="toggleLive()">▶ Start live</button>
  <button class="btn" onclick="snap()">📸 Snapshot</button>
  <div style="margin-top:10px"><img id="camImg" class="cam-img" src=""></div>
  <div id="snapPrev" style="margin-top:10px"></div>
</div>
<script>
const curPC = "{{ pc }}" || localStorage.getItem("pc") || "";
let liveOn = false, liveTimer = null;
function $(id){return document.getElementById(id)}
async function api(p, opt){
  opt=opt||{}; opt.headers=Object.assign({"Content-Type":"application/json"},opt.headers||{});
  if (opt.body&&typeof opt.body!=="string") opt.body=JSON.stringify(opt.body);
  try { return await (await fetch(p,opt)).json(); } catch(e){ return {ok:false}; }
}
async function send(type, args){
  return api("/api/client/"+curPC+"/command",{method:"POST",body:{type,args}});
}
async function toggleLive(){
  if (liveOn) {
    await api("/api/client/"+curPC+"/camera/stop", {method:"POST"});
    liveOn = false;
    $("liveBtn").textContent = "▶ Start live";
    if (liveTimer) { clearInterval(liveTimer); liveTimer = null; }
  } else {
    await api("/api/client/"+curPC+"/camera/start", {method:"POST"});
    liveOn = true;
    $("liveBtn").textContent = "⏹ Stop live";
    liveTimer = setInterval(() => {
      $("camImg").src = "/api/client/"+curPC+"/camera/latest?t="+Date.now();
    }, 200);
  }
}
async function snap(){
  const r = await send("camera_snapshot", {});
  if (!r.cmd_id) return;
  const start = Date.now();
  while (Date.now() - start < 15000) {
    const res = await api("/api/client/"+curPC+"/result/"+r.cmd_id);
    if (res.ok) {
      if (res.result && res.result.image_b64) {
        $("snapPrev").innerHTML = `<img src="data:image/jpeg;base64,${res.result.image_b64}" class="cam-img">`;
      }
      return;
    }
    await new Promise(x => setTimeout(x, 400));
  }
  alert("timeout");
}
function switchPC(cid){
  localStorage.setItem("pc", cid);
  location.href = "/camera?pc=" + encodeURIComponent(cid);
}
window.addEventListener("beforeunload", () => {
  if (curPC && liveOn) {
    navigator.sendBeacon("/api/client/"+curPC+"/camera/stop");
  }
});
(async () => {
  const d = await api("/api/clients");
  const sel = $("pcSelect");
  sel.innerHTML = '<option value="">— Select PC —</option>';
  (d.clients || []).forEach(c => {
    const o = document.createElement("option");
    o.value = c.client_id;
    const ip = c.local_ip || c.remote_ip || "?";
    o.textContent = (c.online ? "🟢 " : "⚫ ") + c.name + " [" + ip + "]";
    if (c.client_id === curPC) o.selected = true;
    sel.appendChild(o);
  });
})();
</script></body></html>"""

PROC_HTML = r"""<!doctype html><html><head><meta charset="utf-8">
<title>Processes</title><style>""" + COMMON_CSS + r"""
.procrow{display:flex;justify-content:space-between;align-items:center;
padding:4px 8px;border-bottom:1px solid var(--border);font-size:13px}
.procrow:hover{background:rgba(0,255,208,.05)}
</style></head><body>
<div class="pc-bar">
  <span>🖥 PC:</span>
  <select id="pcSelect" onchange="switchPC(this.value)"></select>
  <a href="/" class="btn" style="margin-left:auto">🏠 Home</a>
</div>
<div style="padding-top:60px"></div>
<div class="card" style="margin:14px">
  <button class="btn" onclick="load()">🔄 Refresh</button>
  <input id="search" placeholder="Search name or PID" oninput="load()" style="margin-left:8px">
  <div id="plist" style="margin-top:10px"></div>
</div>
<script>
const curPC = "{{ pc }}" || localStorage.getItem("pc") || "";
let procs = [];
function $(id){return document.getElementById(id)}
async function api(p, opt){
  opt=opt||{}; opt.headers=Object.assign({"Content-Type":"application/json"},opt.headers||{});
  if (opt.body&&typeof opt.body!=="string") opt.body=JSON.stringify(opt.body);
  try { return await (await fetch(p,opt)).json(); } catch(e){ return {ok:false}; }
}
async function send(type, args){
  return api("/api/client/"+curPC+"/command",{method:"POST",body:{type,args}});
}
async function load(){
  if (!curPC) return;
  const r = await send("list_processes", {});
  if (!r.cmd_id) return;
  const start = Date.now();
  while (Date.now() - start < 30000) {
    const res = await api("/api/client/"+curPC+"/result/"+r.cmd_id);
    if (res.ok) {
      procs = (res.result && res.result.processes) || [];
      render();
      return;
    }
    await new Promise(x => setTimeout(x, 400));
  }
}
function render(){
  const q = ($("search").value || "").toLowerCase();
  const el = $("plist");
  let list = procs;
  if (q) list = list.filter(p => p.name.toLowerCase().includes(q) || String(p.pid) === q);
  el.innerHTML = list.slice(0, 300).map(p =>
    `<div class="procrow">
      <span>${p.pid} · ${escapeHtml(p.name)} · ${p.ram_mb || 0}MB</span>
      <button class="btn danger" onclick="kill(${p.pid})">❌ Kill</button>
    </div>`).join("");
}
function escapeHtml(s){return String(s).replace(/[<>&]/g, c => ({"<":"&lt;",">":"&gt;","&":"&amp;"}[c]))}
async function kill(pid){
  if (!confirm("Kill PID " + pid + "?")) return;
  await send("kill_process", {pid});
  setTimeout(load, 800);
}
function switchPC(cid){
  localStorage.setItem("pc", cid);
  location.href = "/processes?pc=" + encodeURIComponent(cid);
}
(async () => {
  const d = await api("/api/clients");
  const sel = $("pcSelect");
  sel.innerHTML = '<option value="">— Select PC —</option>';
  (d.clients || []).forEach(c => {
    const o = document.createElement("option");
    o.value = c.client_id;
    const ip = c.local_ip || c.remote_ip || "?";
    o.textContent = (c.online ? "🟢 " : "⚫ ") + c.name + " [" + ip + "]";
    if (c.client_id === curPC) o.selected = true;
    sel.appendChild(o);
  });
  load();
})();
</script></body></html>"""

REMOTE_HTML = r"""<!doctype html><html><head><meta charset="utf-8">
<title>Remote</title><style>""" + COMMON_CSS + r"""
.keyrow{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}
.keyrow .btn{min-width:80px}
</style></head><body>
<div class="pc-bar">
  <span>🖥 PC:</span>
  <select id="pcSelect" onchange="switchPC(this.value)"></select>
  <a href="/" class="btn" style="margin-left:auto">🏠 Home</a>
</div>
<div style="padding-top:60px"></div>
<div class="card" style="margin:14px">
  <h3>Keyboard</h3>
  <input id="typeText" placeholder="Text to type" style="width:70%">
  <button class="btn" onclick="typeText()">Type</button>
  <div class="keyrow">
    <button class="btn" onclick="pressKey('enter')">Enter</button>
    <button class="btn" onclick="pressKey('esc')">Esc</button>
    <button class="btn" onclick="pressKey('tab')">Tab</button>
    <button class="btn" onclick="pressKey('backspace')">Backspace</button>
    <button class="btn" onclick="pressKey('delete')">Del</button>
    <button class="btn" onclick="pressKey('up')">↑</button>
    <button class="btn" onclick="pressKey('down')">↓</button>
    <button class="btn" onclick="pressKey('left')">←</button>
    <button class="btn" onclick="pressKey('right')">→</button>
    <button class="btn" onclick="pressKey('f5')">F5</button>
    <button class="btn" onclick="pressKey('win')">Win</button>
    <button class="btn" onclick="pressKey('ctrl+c')">Ctrl+C</button>
    <button class="btn" onclick="pressKey('ctrl+v')">Ctrl+V</button>
    <button class="btn" onclick="pressKey('alt+f4')">Alt+F4</button>
  </div>
  <h3>Mouse</h3>
  <div class="keyrow">
    <button class="btn" onclick="click(0,0,'click')">Left click</button>
    <button class="btn" onclick="click(0,0,'right')">Right click</button>
    <button class="btn" onclick="click(0,0,'double')">Double click</button>
  </div>
  <div style="margin-top:10px">
    <b>Move to X,Y:</b>
    <input id="mx" placeholder="x" style="width:80px">
    <input id="my" placeholder="y" style="width:80px">
    <button class="btn" onclick="moveXY()">Move</button>
  </div>
</div>
<script>
const curPC = "{{ pc }}" || localStorage.getItem("pc") || "";
function $(id){return document.getElementById(id)}
async function api(p, opt){
  opt=opt||{}; opt.headers=Object.assign({"Content-Type":"application/json"},opt.headers||{});
  if (opt.body&&typeof opt.body!=="string") opt.body=JSON.stringify(opt.body);
  try { return await (await fetch(p,opt)).json(); } catch(e){ return {ok:false}; }
}
async function send(type, args){
  return api("/api/client/"+curPC+"/command",{method:"POST",body:{type,args}});
}
function typeText(){
  const t = $("typeText").value;
  if (t) send("type_text",{text:t});
}
function pressKey(k){ send("key_press",{key:k}); }
function click(x,y,t){ send("mouse_click",{x,y,type:t}); }
function moveXY(){
  const x = parseInt($("mx").value), y = parseInt($("my").value);
  if (!isNaN(x) && !isNaN(y)) send("mouse_move",{x,y});
}
function switchPC(cid){
  localStorage.setItem("pc", cid);
  location.href = "/remote?pc=" + encodeURIComponent(cid);
}
(async () => {
  const d = await api("/api/clients");
  const sel = $("pcSelect");
  sel.innerHTML = '<option value="">— Select PC —</option>';
  (d.clients || []).forEach(c => {
    const o = document.createElement("option");
    o.value = c.client_id;
    const ip = c.local_ip || c.remote_ip || "?";
    o.textContent = (c.online ? "🟢 " : "⚫ ") + c.name + " [" + ip + "]";
    if (c.client_id === curPC) o.selected = true;
    sel.appendChild(o);
  });
})();
</script></body></html>"""

FSCREEN_HTML = r"""<!doctype html><html><head><meta charset="utf-8">
<title>Fullscreen</title><style>""" + COMMON_CSS + r"""
#fs{position:fixed;top:52px;left:0;right:0;bottom:0;display:flex;
align-items:center;justify-content:center;background:#000;overflow:hidden}
#fs img{max-width:100%;max-height:100%;cursor:crosshair;
object-fit:contain;user-select:none;-webkit-user-drag:none}
#hint{position:fixed;top:60px;left:14px;background:rgba(0,0,0,.8);
padding:6px 12px;border-radius:6px;font-size:12px;z-index:100}
</style></head><body>
<div class="pc-bar" style="z-index:200">
  <a href="/" class="btn">← Back</a>
  <span id="pcLabel"></span>
  <span id="fsState" class="small"></span>
</div>
<div id="hint">Клік — клік мишки. Клавіші — клавіатура.</div>
<div id="fs"><img id="fsImg" src=""></div>
<script>
const curPC = "{{ pc }}" || localStorage.getItem("pc") || "";
function $(id){return document.getElementById(id)}
$("pcLabel").textContent = "PC: " + (curPC || "?");
async function api(p, opt){
  opt=opt||{}; opt.headers=Object.assign({"Content-Type":"application/json"},opt.headers||{});
  if (opt.body&&typeof opt.body!=="string") opt.body=JSON.stringify(opt.body);
  try { return await (await fetch(p,opt)).json(); } catch(e){ return {ok:false}; }
}
async function send(type, args){
  return api("/api/client/"+curPC+"/command",{method:"POST",body:{type,args}});
}
function refresh(){
  if (!curPC) return;
  $("fsImg").src = "/api/client/"+curPC+"/screen/latest?t="+Date.now();
}
function mapClick(e){
  const img = $("fsImg");
  if (!img.naturalWidth) return;
  const r = img.getBoundingClientRect();
  const sx = img.naturalWidth / r.width;
  const sy = img.naturalHeight / r.height;
  const x = Math.round((e.clientX - r.left) * sx);
  const y = Math.round((e.clientY - r.top) * sy);
  send("mouse_click", {x, y, type: e.button === 2 ? "right" : "click"});
  e.preventDefault();
}
const KEYMAP = {
  "Enter":"enter", "Escape":"esc", "Tab":"tab", "Backspace":"backspace",
  "Delete":"delete", "ArrowUp":"up", "ArrowDown":"down",
  "ArrowLeft":"left", "ArrowRight":"right", "Home":"home", "End":"end",
  "PageUp":"pageup", "PageDown":"pagedown",
  "F1":"f1","F2":"f2","F3":"f3","F4":"f4","F5":"f5","F6":"f6",
  "F7":"f7","F8":"f8","F9":"f9","F10":"f10","F11":"f11","F12":"f12",
  " ":"space"
};
document.addEventListener("keydown", e => {
  if (!curPC) return;
  if (e.target.tagName === "INPUT" || e.target.tagName === "TEXTAREA") return;
  if (e.ctrlKey || e.altKey || e.metaKey) {
    const mods = [];
    if (e.ctrlKey) mods.push("ctrl");
    if (e.altKey) mods.push("alt");
    if (e.metaKey) mods.push("win");
    const k = e.key.toLowerCase();
    send("key_press", {key: mods.join("+") + "+" + (KEYMAP[e.key] || k)});
  } else if (KEYMAP[e.key]) {
    send("key_press", {key: KEYMAP[e.key]});
  } else if (e.key.length === 1) {
    send("type_text", {text: e.key});
  }
  e.preventDefault();
});
$("fsImg").addEventListener("click", mapClick);
$("fsImg").addEventListener("contextmenu", mapClick);
window.addEventListener("beforeunload", () => {
  if (curPC) navigator.sendBeacon("/api/client/"+curPC+"/screen/stop");
});
(async () => {
  if (!curPC) { $("fsState").textContent = "no PC selected"; return; }
  await api("/api/client/"+curPC+"/screen/start", {method:"POST"});
  refresh();
  setInterval(refresh, 100);
})();
</script></body></html>"""

NOTIFS_HTML = r"""<!doctype html><html><head><meta charset="utf-8">
<title>Notifications</title><style>""" + COMMON_CSS + r"""</style></head><body>
<div style="padding-top:60px"></div>
<div class="card" style="margin:14px">
  <a href="/" class="btn">🏠 Home</a>
  <h3>Notifications for {{ username }}</h3>
  {% for n in notifs %}
  <div style="padding:6px;border-bottom:1px solid var(--border)">
    <b>{{ n.ts }}</b> — <i>{{ n.title }}</i>
    <div>{{ n.message }}</div>
  </div>
  {% else %}
  <div class="small">No notifications</div>
  {% endfor %}
</div></body></html>"""

MESSAGES_HTML = r"""<!doctype html><html><head><meta charset="utf-8">
<title>Messages</title><style>""" + COMMON_CSS + r"""</style></head><body>
<div style="padding-top:60px"></div>
<div class="card" style="margin:14px">
  <a href="/" class="btn">🏠 Home</a>
  <h3>Повідомлення для {{ username }}</h3>
  {% for m in messages %}
  <div style="padding:6px;border-bottom:1px dashed var(--border)">
    <b>{{ m.from }}</b>: {{ m.msg }} <span class="small">({{ m.ts }})</span>
  </div>
  {% else %}
  <div class="small">Немає повідомлень</div>
  {% endfor %}
</div>
<div class="card" style="margin:14px">
  <form method="POST">
    <select name="to">
      {% for u in users %}{% if u != username %}
      <option value="{{u}}">{{u}}</option>
      {% endif %}{% endfor %}
    </select>
    <textarea name="msg" placeholder="Текст"></textarea>
    <button class="btn">Надіслати</button>
  </form>
</div></body></html>"""

CHAT_HTML = r"""<!doctype html><html><head><meta charset="utf-8">
<title>Chat</title><style>""" + COMMON_CSS + r"""</style></head><body>
<div style="padding-top:60px"></div>
<div class="card" style="margin:14px">
  <a href="/" class="btn">🏠 Home</a>
  <h3>Глобальний чат</h3>
  {% for c in chat %}
  <div style="padding:6px;border-bottom:1px dashed var(--border)">
    <b>{{ c.user }}</b>: {{ c.msg }} <span class="small">({{ c.ts }})</span>
  </div>
  {% else %}
  <div class="small">Порожньо</div>
  {% endfor %}
</div>
<div class="card" style="margin:14px">
  <form method="POST">
    <textarea name="msg" placeholder="Повідомлення"></textarea>
    <button class="btn">Надіслати</button>
  </form>
</div></body></html>"""

ADMIN_USERS_HTML = r"""<!doctype html><html><head><meta charset="utf-8">
<title>Admin users</title><style>""" + COMMON_CSS + r"""</style></head><body>
<div style="padding-top:60px"></div>
<div class="card" style="margin:14px">
  <a href="/" class="btn">🏠 Home</a>
  <h3>Users</h3>
  <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
    {% for u, v in users.items() %}
    <div class="card">
      <b>{{ u }}</b><br>
      <span class="small">perms: {{ v.permissions }}</span><br>
      <span class="small">2FA: {{ v.get("2fa_enabled") }}</span>
    </div>
    {% endfor %}
  </div>
</div>
<div class="card" style="margin:14px">
  <h3>Create user</h3>
  <form method="POST">
    <input name="username" placeholder="Username"><br>
    <input name="password" placeholder="Password"><br>
    <input name="permissions" placeholder="admin,screen,files,commands,processes,camera,network,remote,power,trolls"><br>
    <label><input type="checkbox" name="2fa"> Enable 2FA</label><br>
    <input name="secret" placeholder="TOTP secret (base32)"><br>
    <input name="notify_on" placeholder="Notify users (comma-sep)"><br>
    <button class="btn" name="action" value="create">Create</button>
  </form>
</div>
<div class="card" style="margin:14px">
  <h3>Delete</h3>
  <form method="POST">
    <input name="username_del" placeholder="Username">
    <button class="btn danger" name="action" value="delete">Delete</button>
  </form>
</div>
</body></html>"""

if __name__ == "__main__":
    app.run(host=HOST, port=PORT, threaded=True)
