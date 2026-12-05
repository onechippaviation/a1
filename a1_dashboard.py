#!/usr/bin/env python3
"""A1 dashboard: runs the recorder plus a web page (live camera, print status,
AMS, controls, recordings player). Reachable only on your Tailscale address."""
import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import zipfile
import threading
import time
from datetime import datetime
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import cv2

import a1_guard as g
import a1_print as pr
import a1_recorder as r

HERE = Path(__file__).resolve().parent
NAME_RE = re.compile(r"^A1_\d{8}_\d{6}\.mp4$")
THUMB_RE = re.compile(r"^A1_\d{8}_\d{6}\.jpg$")
rec = None
guard = None
START_WAIT = float(os.environ.get("A1_START_WAIT", "20"))
DEFAULT_USER = "onechipp"
SESSION_DAYS = 30
FAILS = {}  # ip -> recent failed login times

LOGIN_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>A1 Cam - Sign in</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0a0f13;color:#e8eef2;font:15px system-ui,sans-serif}
form{width:min(340px,90vw);background:#10181e;border:1px solid #1c2830;border-radius:14px;padding:26px;display:flex;flex-direction:column;gap:12px}
h1{margin:0 0 6px;font-size:22px;text-align:center}input{background:#0b1217;color:#e8eef2;border:1px solid #1c2830;border-radius:9px;padding:12px;font:inherit}
button{background:#22c55e;color:#042;font-weight:700;border:0;border-radius:9px;padding:12px;font:inherit;font-weight:700;cursor:pointer}
.e{color:#f59e0b;min-height:18px;font-size:13px;text-align:center}</style></head><body>
<form method="post" action="/login"><h1>A1 Cam</h1>
<input name="username" placeholder="Username" autocomplete="username" autofocus required>
<input name="password" type="password" placeholder="Password" autocomplete="current-password" required>
<div class="e">{ERR}</div><button>Sign in</button></form></body></html>"""


def hash_password(pw):
    salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200000).hex()
    return f"pbkdf2$200000${salt}${h}"


def check_password(stored, pw):
    try:
        _, iters, salt, h = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(iters)).hex()
        return hmac.compare_digest(calc, h)
    except Exception:
        return False


def make_token(secret):
    exp = str(int(time.time()) + SESSION_DAYS * 86400)
    return exp + "." + hmac.new(secret.encode(), exp.encode(), "sha256").hexdigest()


def valid_token(secret, token):
    try:
        exp, sig = token.split(".")
        good = hmac.new(secret.encode(), exp.encode(), "sha256").hexdigest()
        return bool(secret) and int(exp) > time.time() and hmac.compare_digest(sig, good)
    except Exception:
        return False


def too_many_fails(ip):
    now = time.time()
    FAILS[ip] = [t for t in FAILS.get(ip, []) if now - t < 600]
    return len(FAILS[ip]) >= 5


def set_password():
    import getpass
    cfg = r.load_config()
    cur = cfg.get("web_user", DEFAULT_USER)
    user = input(f"Username [{cur}]: ").strip() or cur
    pw = getpass.getpass("New password (at least 8 characters): ")
    if len(pw) < 8 or pw != getpass.getpass("Repeat password: "):
        raise SystemExit("Too short or they did not match. Nothing was changed.")
    cfg.update(web_user=user, web_pass=hash_password(pw), web_secret=secrets.token_hex(32))
    r.save_config(cfg)
    os.chmod(r.CONFIG_FILE, 0o600)
    print(f"Saved. Now run:  sudo systemctl restart a1recorder   (sign in as '{user}')")


def tailscale_ip():
    try:
        return subprocess.check_output(["tailscale", "ip", "-4"], text=True, timeout=5).split()[0]
    except Exception:
        return None


def led(mode):
    return {"system": {"sequence_id": "0", "command": "ledctrl", "led_node": "work_light",
                       "led_mode": mode, "led_on_time": 500, "led_off_time": 500,
                       "loop_times": 0, "interval_time": 0}}


PRINTER_CMDS = {
    "pause": {"print": {"sequence_id": "0", "command": "pause"}},
    "resume": {"print": {"sequence_id": "0", "command": "resume"}},
    "stop": {"print": {"sequence_id": "0", "command": "stop"}},
    "light_on": led("on"),
    "light_off": led("off"),
}


def on_event(msg):
    reason = None
    if msg.startswith(("Print error code", "HMS alert", "AI ALERT")) or "-> FAILED" in msg:
        reason = msg
    elif msg.startswith("Camera connection lost") and rec.watcher and rec.watcher.is_printing():
        reason = "Printer went offline during a print. " + msg
    if reason:
        guard.report_incident(rec, reason)
        return
    m = re.match(r"Print state: (\w+) -> (\w+) \(job: ([^,]*)", msg)
    if m and rec.cfg.get("notify_events", True):
        old, new, job = m.groups()
        text = {"RUNNING": "Print resumed" if old == "PAUSE" else "Print started",
                "FINISH": "Print finished", "PAUSE": "Print paused"}.get(new)
        if text:
            g.notify(rec.cfg, "A1 " + text.lower(), f"{text}: {job}")


def new_recorder():
    rc = r.Recorder(r.load_config())
    rc.events.on_incident = on_event
    return rc


def banner():
    a, i = guard.alert, guard.incident
    if a:
        return {"title": "AI alert: " + a["issue"], "text": a["note"], "ai": True}
    if i and time.time() - i["time"] < 3600:
        return {"title": "Incident saved - footage is protected", "text": i["msg"], "ai": False}
    return None


def health():
    temps = []
    for f in Path("/sys/class/thermal").glob("thermal_zone*/temp"):
        try:
            temps.append(int(f.read_text()) / 1000)
        except Exception:
            pass
    mem = {}
    try:
        for ln in open("/proc/meminfo"):
            k, v = ln.split(":")
            mem[k] = int(v.split()[0])
    except Exception:
        pass
    return {"cpu_temp": max(temps) if temps else None, "load": os.getloadavg()[0],
            "mem_free": round(100 * mem["MemAvailable"] / mem["MemTotal"]) if mem.get("MemTotal") else None,
            "frame_age": time.time() - rec.last_frame if rec.last_frame else None,
            "disk_free": shutil.disk_usage(rec.cfg["folder"]).free}


def await_start(w):
    """Wait for the printer to react to a start command. Returns (accepted, detail)."""
    t0 = time.time()
    while time.time() - t0 < START_WAIT:
        st = w.info.get("gcode_state")
        if st in ("PREPARE", "RUNNING"):
            return True, st
        if w.info.get("result") == "fail":
            return False, "the printer refused it: " + str(w.info.get("reason") or "no reason given")
        pe = w.info.get("print_error")
        if pe:
            return False, f"printer error code {pe} (0x{int(pe):08X})"
        time.sleep(1)
    return False, "the printer did not react"


def mins(q, default, lo, hi):
    try:
        return min(hi, max(lo, int(q.get("minutes", [default])[0])))
    except ValueError:
        return default


def status():
    folder = Path(rec.cfg["folder"])
    used = sum(f.stat().st_size for f in folder.glob("A1_*.mp4"))
    info = rec.watcher.info if rec.watcher else {}
    trays = []
    try:
        for t in info["ams"]["ams"][0]["tray"]:
            trays.append({"type": t.get("tray_type", ""), "color": t.get("tray_color", "")[:6]})
    except Exception:
        pass
    return {
        "recording": rec.status.startswith("Recording ->"), "status": rec.status,
        "enabled": rec.enabled, "uptime": int(time.time() - rec.started),
        "used": used, "limit": float(rec.cfg["max_gb"]) * 1e9,
        "free": shutil.disk_usage(folder).free, "controls": bool(rec.cfg.get("allow_controls")),
        "has_status": bool(info), "state": info.get("gcode_state"), "job": info.get("subtask_name"),
        "percent": info.get("mc_percent"), "remaining": info.get("mc_remaining_time"),
        "layer": info.get("layer_num"), "layers": info.get("total_layer_num"),
        "bed": info.get("bed_temper"), "nozzle": info.get("nozzle_temper"), "ams": trays,
        "total": shutil.disk_usage(folder).total, "nozzle_d": info.get("nozzle_diameter"),
        "firmware": rec.watcher.firmware if rec.watcher else None,
        "configured": bool(rec.cfg["ip"] and rec.cfg["access_code"]),
        "print_start": bool(rec.cfg.get("allow_controls") and rec.cfg.get("allow_print_start")),
        "health": health(), "banner": banner(), "ai_on": bool(rec.cfg.get("ai_enabled") and rec.cfg.get("gadget_key")), "ai_err": guard.err,
        "ai": guard.last and {"status": guard.last.get("status"), "issue": guard.last.get("issue", ""),
                              "note": guard.last.get("note", ""), "quality": guard.last.get("quality"),
                              "ago": int(time.time() - guard.last["time"])},
    }


def recordings():
    out = []
    for f in sorted(Path(rec.cfg["folder"]).glob("A1_*.mp4"), reverse=True)[:300]:
        if not NAME_RE.match(f.name) or (str(f) == rec.current_file and rec.status.startswith("Recording ->")):
            continue  # skip the file still being written
        st = f.stat()
        start = datetime.strptime(f.name[3:18], "%Y%m%d_%H%M%S")
        out.append({"name": f.name, "start": start.strftime("%b %d, %I:%M %p"),
                    "secs": max(0, int(st.st_mtime - start.timestamp())), "size": st.st_size,
                    "thumb": f.with_suffix(".jpg").exists(), "ts": int(start.timestamp())})
    return out


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, body, ctype, code=200, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        hdrs = {"Cache-Control": "no-store"}
        hdrs.update(extra or {})
        for k, v in hdrs.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def authed(self):
        if not rec.cfg.get("web_pass"):
            return True  # no password set: dashboard stays Tailscale-only
        try:
            c = SimpleCookie(self.headers.get("Cookie", ""))
            return valid_token(rec.cfg.get("web_secret", ""), c["a1session"].value)
        except Exception:
            return False

    def redirect(self, loc, cookie=None):
        self.send_response(302)
        self.send_header("Location", loc)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def login_page(self, err="", code=200):
        self.reply(LOGIN_HTML.replace("{ERR}", err).encode(), "text/html; charset=utf-8", code)

    def login_post(self):
        ip = self.client_address[0]
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "ignore"))
        user, pw = form.get("username", [""])[0], form.get("password", [""])[0]
        if too_many_fails(ip):
            return self.login_page("Too many attempts. Try again in 10 minutes.", 429)
        user_ok = hmac.compare_digest(user.encode(), rec.cfg.get("web_user", DEFAULT_USER).encode())
        pass_ok = check_password(rec.cfg.get("web_pass", ""), pw)
        if user_ok and pass_ok:
            FAILS.pop(ip, None)
            rec.events.add(f"Dashboard login from {ip}")
            return self.redirect("/", f"a1session={make_token(rec.cfg['web_secret'])}; Max-Age={SESSION_DAYS * 86400}; Path=/; HttpOnly; SameSite=Lax")
        FAILS.setdefault(ip, []).append(time.time())
        rec.events.add(f"Dashboard login FAILED from {ip}")
        time.sleep(1)
        self.login_page("Wrong username or password.", 401)

    def js(self, obj, code=200):
        self.reply(json.dumps(obj).encode(), "application/json", code)

    def mjpeg(self, frames):
        self.send_response(200)
        self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        for jpg in frames:
            self.wfile.write(b"--frame\r\nContent-Type: image/jpeg\r\nContent-Length: %d\r\n\r\n" % len(jpg))
            self.wfile.write(jpg + b"\r\n")

    def live(self):
        last = None
        while True:
            j = rec.latest_jpeg
            if j is not None and j is not last:
                last = j
                yield j
            time.sleep(0.2)

    def replay(self, path, speed, start):
        cap = cv2.VideoCapture(str(path))
        fps = cap.get(cv2.CAP_PROP_FPS) or 2
        cap.set(cv2.CAP_PROP_POS_FRAMES, int(start * fps))
        per_sec = min(10.0, speed * fps)  # output frames per second
        step = max(1, round(speed * fps / per_sec))
        try:
            while True:
                ok, img = cap.read()
                if not ok:
                    return
                yield cv2.imencode(".jpg", img)[1].tobytes()
                for _ in range(step - 1):
                    cap.grab()
                time.sleep(1.0 / per_sec)
        finally:
            cap.release()

    def do_GET(self):
        u = urlparse(self.path)
        p, q = u.path, parse_qs(u.query)
        try:
            if p == "/login":
                return self.login_page()
            if p == "/logout":
                return self.redirect("/login", "a1session=; Max-Age=0; Path=/")
            if not self.authed():
                if p == "/":
                    return self.redirect("/login")
                return self.js({"error": "login required"}, 401)
            if p == "/":
                self.reply((HERE / "dashboard.html").read_bytes(), "text/html; charset=utf-8")
            elif p == "/api/status":
                self.js(status())
            elif p == "/api/recordings":
                self.js(recordings())
            elif p == "/snapshot.jpg":
                j = rec.latest_jpeg
                if j is None:
                    return self.js({"error": "no frame yet"}, 503)
                fn = f"A1_snapshot_{datetime.now():%Y%m%d_%H%M%S}.jpg"
                self.reply(j, "image/jpeg", extra={"Content-Disposition": f'attachment; filename="{fn}"'})
            elif p == "/stream.mjpg":
                self.mjpeg(self.live())
            elif p.startswith(("/video/", "/play/")):
                name = p.split("/", 2)[2]
                path = Path(rec.cfg["folder"]) / name
                if not NAME_RE.match(name) or not path.exists():
                    return self.js({"error": "not found"}, 404)
                if p.startswith("/play/"):
                    speed = min(32.0, max(0.5, float(q.get("speed", ["4"])[0])))
                    self.mjpeg(self.replay(path, speed, float(q.get("start", ["0"])[0])))
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "video/mp4")
                    self.send_header("Content-Length", str(path.stat().st_size))
                    self.send_header("Content-Disposition", f'attachment; filename="{name}"')
                    self.end_headers()
                    with open(path, "rb") as f:
                        shutil.copyfileobj(f, self.wfile)
            elif p == "/api/settings":
                c = rec.cfg
                self.js({"ip": c["ip"], "serial": c["serial"], "has_code": bool(c["access_code"]),
                         "max_gb": c["max_gb"], "allow_controls": bool(c.get("allow_controls")),
                         "only_while_printing": bool(c["only_while_printing"]),
                         "has_key": bool(c.get("gadget_key")), "ai_enabled": bool(c.get("ai_enabled")),
                         "ai_interval": c.get("ai_interval", 20),
                         "ai_warning_confidence": c.get("ai_warning_confidence", 3),
                         "ai_pause_confidence": c.get("ai_pause_confidence", 3), "ntfy_topic": c.get("ntfy_topic", ""),
                         "ai_autopause": bool(c.get("ai_autopause")),
                         "heartbeat_url": c.get("heartbeat_url", ""), "notify_events": c.get("notify_events", True),
                         "allow_print_start": bool(c.get("allow_print_start"))})
            elif p == "/api/telemetry":
                self.js(g.read_telemetry(rec.cfg["folder"], mins(q, 120, 5, 1440)))
            elif p == "/api/ai_history":
                self.js(g.read_history(rec.cfg["folder"]))
            elif p.startswith("/aicheck/"):
                nm = p[9:]
                path = Path(rec.cfg["folder"]) / "ai_checks" / nm
                if not re.match(r"^\d{8}_\d{6}\.jpg$", nm) or not path.exists():
                    return self.js({"error": "not found"}, 404)
                self.reply(path.read_bytes(), "image/jpeg", extra={"Cache-Control": "max-age=3600"})
            elif p == "/api/export":
                self.export(mins(q, 60, 5, 10080))
            elif p == "/api/incidents":
                base, out = Path(rec.cfg["folder"]) / "incidents", []
                if base.exists():
                    for d in sorted((x for x in base.iterdir() if x.is_dir()), reverse=True):
                        rs = d / "reason.txt"
                        out.append({"dir": d.name, "reason": rs.read_text().strip() if rs.exists() else "",
                                    "files": [{"name": f.name, "size": f.stat().st_size}
                                              for f in sorted(d.iterdir()) if f.is_file() and f.name != "reason.txt"]})
                self.js(out)
            elif p.startswith("/incident/"):
                parts = p.split("/")
                ok = (len(parts) == 4 and re.match(r"^\d{8}_\d{6}$", parts[2])
                      and re.match(r"^(A1_\d{8}_\d{6}\.mp4|ALERT_\d{8}_\d{6}\.jpg|events\.log|telemetry\.csv)$", parts[3]))
                path = Path(rec.cfg["folder"]) / "incidents" / parts[2] / parts[3] if ok else None
                if not ok or not path.exists():
                    return self.js({"error": "not found"}, 404)
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(path.stat().st_size))
                self.send_header("Content-Disposition", f'attachment; filename="{parts[3]}"')
                self.end_headers()
                with open(path, "rb") as f:
                    shutil.copyfileobj(f, self.wfile)
            elif p == "/api/events":
                try:
                    lines = (Path(rec.cfg["folder"]) / "events.log").read_text(encoding="utf-8").splitlines()
                except OSError:
                    lines = []
                out = []
                for ln in lines[-500:][::-1]:
                    try:
                        t = datetime.strptime(ln[:19], "%Y-%m-%d %H:%M:%S").timestamp()
                    except ValueError:
                        continue
                    out.append({"t": t, "msg": ln[20:].strip()})
                self.js(out)
            elif p.startswith("/thumb/"):
                path = Path(rec.cfg["folder"]) / p[7:]
                if not THUMB_RE.match(p[7:]) or not path.exists():
                    return self.js({"error": "not found"}, 404)
                self.reply(path.read_bytes(), "image/jpeg", extra={"Cache-Control": "max-age=3600"})
            else:
                self.js({"error": "not found"}, 404)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def print_gate(self):
        c = rec.cfg
        if not (c.get("allow_controls") and c.get("allow_print_start")):
            self.js({"error": "Starting prints is switched off in Settings."}, 403)
            return False
        return True

    def print_upload(self):
        if not self.print_gate():
            return
        name = self.headers.get("X-Filename", "")
        size = int(self.headers.get("Content-Length", 0) or 0)
        if not pr.NAME_RE.match(name) or not 0 < size <= 200_000_000:
            return self.js({"error": "Choose a sliced .gcode.3mf file under 200 MB."}, 400)
        d = Path(rec.cfg["folder"]) / "prints"
        d.mkdir(parents=True, exist_ok=True)
        path, left = d / name, size
        with open(path, "wb") as f:
            while left > 0:
                chunk = self.rfile.read(min(65536, left))
                if not chunk:
                    break
                f.write(chunk)
                left -= len(chunk)
        try:
            info = pr.parse_3mf(path)
        except Exception as e:
            path.unlink()
            return self.js({"error": str(e) if isinstance(e, ValueError) else "Could not read that file."}, 400)
        for old in sorted(d.glob("*.gcode.3mf"), key=lambda p: p.stat().st_mtime)[:-5]:
            old.unlink()
        self.js(dict({"ok": True, "name": name}, **info))

    def print_start(self, b):
        if not self.print_gate():
            return
        name, w = str(b.get("name", "")), rec.watcher
        path = Path(rec.cfg["folder"]) / "prints" / name
        if not pr.NAME_RE.match(name) or not path.exists():
            return self.js({"error": "Upload the file first."}, 400)
        if b.get("checks") != 3:
            return self.js({"error": "Tick all three safety checks first."}, 400)
        if not w or w.info.get("gcode_state") not in ("IDLE", "FINISH", "FAILED"):
            return self.js({"error": "The printer must be idle or finished and reporting its status (check the serial number)."}, 409)
        try:
            info = pr.parse_3mf(path)
            use_ams = bool(b.get("use_ams", True))
            slots = {int(k): int(v) for k, v in (b.get("mapping") or {}).items()}
            ids = [f["id"] for f in info["filaments"]] or [1]
            mapping = [-1] * max(ids)
            for i in ids:
                mapping[i - 1] = slots.get(i, i - 1)
            if not use_ams:
                mapping = [-1]
            elif any(m not in (0, 1, 2, 3) for m in mapping if m != -1):
                raise ValueError("AMS slot must be 1 to 4")
            listing = pr.upload(rec.cfg["ip"], rec.cfg["access_code"], path, name)
        except Exception as e:
            rec.events.add(f"Print start FAILED while sending the file: {type(e).__name__}: {e}")
            return self.js({"error": f"Could not send the file to the printer: {type(e).__name__}: {e}"}, 502)
        bed = b.get("bed_type", "auto")
        bed = bed if bed in ("auto", "textured_plate", "cool_plate") else "auto"
        why = ""
        for style in ("file", "ftp"):  # two known ways to point the printer at the uploaded file
            payload = pr.build_payload(name, info["plate"], mapping, use_ams, bool(b.get("bed_leveling", True)),
                                       bool(b.get("flow_cali", True)), bool(b.get("timelapse")),
                                       info.get("md5", ""), style, bed)
            for k in ("result", "reason"):
                w.info.pop(k, None)
            if not w.send(payload):
                return self.js({"error": "Not connected to the printer."}, 503)
            rec.events.add(f"Print start sent ({style} URL): {name}, AMS mapping {mapping}")
            ok, why = await_start(w)
            if ok:
                rec.events.add(f"Printer accepted the print ({why}): {name}")
                g.notify(rec.cfg, "A1 print started", f"Started from the dashboard: {name}")
                return self.js({"ok": True, "state": why, "style": style})
            rec.events.add(f"Print start not accepted ({style} URL): {why}")
        self.js({"error": f"The file reached the printer, but it did not start: {why}. "
                          f"Files on the printer: {', '.join(listing) or 'could not list'}. "
                          "Send Claude this message and the last lines of the Prints log."}, 502)

    def export(self, minutes):
        folder, cut = Path(rec.cfg["folder"]), time.time() - minutes * 60
        tmp = tempfile.TemporaryFile()
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_STORED) as z:
            for f in sorted(folder.glob("A1_*.mp4")) + sorted(folder.glob("ALERT_*.jpg")):
                busy = str(f) == rec.current_file and rec.status.startswith("Recording ->")
                if f.stat().st_mtime >= cut and not busy:
                    z.write(f, f.name)
            if (folder / "events.log").exists():
                z.write(folder / "events.log", "events.log")
            rows = g.telemetry_csv(folder, minutes)
            if rows:
                z.writestr("telemetry.csv", rows)
        size = tmp.tell()
        tmp.seek(0)
        self.send_response(200)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Length", str(size))
        self.send_header("Content-Disposition", f'attachment; filename="A1_export_{datetime.now():%Y%m%d_%H%M}.zip"')
        self.end_headers()
        shutil.copyfileobj(tmp, self.wfile)
        tmp.close()

    def change_password(self, b):
        ip = self.client_address[0]
        cur, new = str(b.get("current", "")), str(b.get("new", ""))
        if not rec.cfg.get("web_pass"):
            return self.js({"error": "No password is set yet. Set the first one with the command on the Aspire."}, 400)
        if too_many_fails(ip):
            return self.js({"error": "Too many attempts. Try again in 10 minutes."}, 429)
        if not check_password(rec.cfg["web_pass"], cur):
            FAILS.setdefault(ip, []).append(time.time())
            time.sleep(1)
            return self.js({"error": "Current password is wrong."}, 403)
        if len(new) < 8:
            return self.js({"error": "New password must be at least 8 characters."}, 400)
        cfg = r.load_config()
        cfg.update(web_pass=hash_password(new), web_secret=secrets.token_hex(32))
        r.save_config(cfg)
        os.chmod(r.CONFIG_FILE, 0o600)
        rec.cfg.update(web_pass=cfg["web_pass"], web_secret=cfg["web_secret"])
        rec.events.add(f"Dashboard password changed from {ip}")
        cookie = f"a1session={make_token(cfg['web_secret'])}; Max-Age={SESSION_DAYS * 86400}; Path=/; HttpOnly; SameSite=Lax"
        self.reply(b'{"ok": true}', "application/json", extra={"Set-Cookie": cookie})

    def save_settings(self, b):
        try:
            ip = str(b.get("ip", "")).strip()
            serial = str(b.get("serial", "")).strip()
            code = str(b.get("access_code", "")).strip() or rec.cfg["access_code"]
            gb = float(b.get("max_gb", rec.cfg["max_gb"]))
            key = str(b.get("gadget_key", "")).strip() or rec.cfg.get("gadget_key", "")
            topic = str(b.get("ntfy_topic", "")).strip()
            every = int(b.get("ai_interval", 20))
            warning_confidence = int(b.get("ai_warning_confidence", 3))
            pause_confidence = int(b.get("ai_pause_confidence", 3))
            hb = str(b.get("heartbeat_url", "")).strip()
            if (not re.match(r"^[A-Za-z0-9_\-]{0,200}$", key)
                    or not re.match(r"^[A-Za-z0-9_\-]{0,64}$", topic)
                    or not 5 <= every <= 3600
                    or not 1 <= warning_confidence <= 5 or not 1 <= pause_confidence <= 5
                    or not re.match(r"^(https?://\S{4,300})?$", hb)):
                raise ValueError
            if (not re.match(r"^[A-Za-z0-9.\-]{1,64}$", ip) or not re.match(r"^[A-Za-z0-9]{0,32}$", serial)
                    or not code or len(code) > 64 or not 0 < gb < 100000):
                raise ValueError
        except (ValueError, TypeError):
            return self.js({"error": "Check the printer details, API key, confidence levels, interval (5–3600 seconds), and disk size."}, 400)
        cfg = r.load_config()
        cfg.pop("groq_key", None)
        cfg.pop("ai_model", None)
        cfg.update(ip=ip, access_code=code, serial=serial, max_gb=gb,
                   allow_controls=bool(b.get("allow_controls")),
                   only_while_printing=bool(b.get("only_while_printing")) and bool(serial),
                   gadget_key=key, ai_interval=every,
                   ai_warning_confidence=warning_confidence, ai_pause_confidence=pause_confidence,
                   ntfy_topic=topic, heartbeat_url=hb, notify_events=bool(b.get("notify_events")),
                   allow_print_start=bool(b.get("allow_print_start")),
                   ai_enabled=bool(b.get("ai_enabled")), ai_autopause=bool(b.get("ai_autopause")))
        r.save_config(cfg)
        restart_recorder()
        self.js({"ok": True})

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/login":
            return self.login_post()
        if not self.authed():
            return self.js({"error": "login required"}, 401)
        if path == "/api/print/upload":
            return self.print_upload()
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        except Exception:
            return self.js({"error": "bad request"}, 400)
        if path == "/api/settings":
            return self.save_settings(body)
        if path == "/api/password":
            return self.change_password(body)
        if path == "/api/print/start":
            return self.print_start(body)
        if path != "/api/cmd":
            return self.js({"error": "not found"}, 404)
        cmd = body.get("cmd")
        if cmd == "save_now":
            threading.Thread(target=guard.report_incident, args=(rec, "Saved manually from the dashboard"),
                             kwargs={"manual": True}, daemon=True).start()
            return self.js({"ok": True})
        if cmd == "dismiss":
            guard.alert = guard.incident = None
            guard._bad = 0
            return self.js({"ok": True})
        if cmd == "test_notify":
            ok, err = g.notify(rec.cfg, "A1 test", "Test message from your A1 dashboard")
            return self.js({"ok": True} if ok else {"error": err})
        if cmd == "test_ai":
            res, err = guard.check(rec)
            return self.js({"ok": True, "result": res} if res else {"error": err}, 200 if res else 502)
        if cmd in ("record_on", "record_off"):
            rec.enabled = cmd == "record_on"
            rec.events.add(f"Dashboard: recording {'resumed' if rec.enabled else 'paused'}")
            return self.js({"ok": True})
        if cmd in PRINTER_CMDS:
            if not rec.cfg.get("allow_controls"):
                return self.js({"error": "Printer controls are off. Set allow_controls to true in config.json."}, 403)
            if not (rec.watcher and rec.watcher.send(PRINTER_CMDS[cmd])):
                return self.js({"error": "Not connected to the printer (check the serial number)."}, 503)
            rec.events.add(f"Dashboard command sent: {cmd}")
            return self.js({"ok": True})
        self.js({"error": "unknown command"}, 400)


def restart_recorder():
    global rec
    old = rec
    old.stop()
    old.join(timeout=10)
    rec = new_recorder()
    rec.start()


def serve(bind, port):
    while True:
        ip = bind or ("0.0.0.0" if rec.cfg.get("web_pass") else tailscale_ip())
        if ip:
            try:
                ThreadingHTTPServer((ip, port), H).serve_forever()
            except OSError:
                pass
        time.sleep(5)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8090)
    ap.add_argument("--bind", default=None, help="default: all networks if a password is set, else Tailscale only")
    ap.add_argument("--set-password", action="store_true", help="set the dashboard username and password")
    args = ap.parse_args()
    if args.set_password:
        raise SystemExit(set_password())
    cfg = r.load_config()
    rec = new_recorder()
    rec.start()
    guard = g.Guard(lambda: rec)
    guard.start()
    g.Telemetry(lambda: rec).start()
    threading.Thread(target=serve, args=(args.bind, args.port), daemon=True).start()
    try:
        while rec.is_alive():
            time.sleep(1)
    except KeyboardInterrupt:
        rec.stop()
        rec.join(timeout=8)
