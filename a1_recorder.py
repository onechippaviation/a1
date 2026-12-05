#!/usr/bin/env python3
"""A1 Recorder - continuously records the Bambu Lab A1/P1 chamber camera to disk.

* Connects to the printer's camera over the LAN (TLS, port 6000).
* Saves rolling MP4 segments with a burned-in timestamp.
* Optionally records only while a print is running (needs the printer serial).
* Logs print state changes and errors (HMS / print_error) to events.log.
* Deletes the oldest video when the folder grows past your size limit.
* "Export" zips the last N minutes + events.log so you can send it to Bambu Lab.

Run:  python a1_recorder.py            (GUI)
      python a1_recorder.py --headless (no window, uses saved settings)
"""
import argparse
import json
import os
import socket
import ssl
import struct
import sys
import threading
import time
import zipfile
from datetime import datetime
from pathlib import Path

import cv2
import numpy as np

try:
    import paho.mqtt.client as mqtt
except ImportError:  # printing-detection is optional
    mqtt = None

CAMERA_PORT = 6000
MQTT_PORT = 8883
GRACE_SECONDS = 180  # keep recording this long after a print ends/fails
APP_DIR = Path(os.environ.get("APPDATA", Path.home())) / "A1Recorder"
CONFIG_FILE = APP_DIR / "config.json"
DEFAULTS = {
    "ip": "",
    "access_code": "",
    "serial": "",
    "folder": str(Path.home() / "Videos" / "A1Recorder"),
    "segment_minutes": 5,
    "max_gb": 20,
    "fps": 5,
    "only_while_printing": False,
    "autostart": False,
}


def load_config():
    cfg = dict(DEFAULTS)
    try:
        cfg.update(json.loads(CONFIG_FILE.read_text()))
    except Exception:
        pass
    return cfg


def save_config(cfg):
    APP_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_FILE.write_text(json.dumps(cfg, indent=2))


# --------------------------------------------------------------------------
# Event log (state changes, errors) - useful evidence for Bambu support
# --------------------------------------------------------------------------
class EventLog:
    on_incident = None  # optional callback(msg), set by the dashboard

    def __init__(self, folder_getter):
        self._folder = folder_getter
        self._lock = threading.Lock()

    def add(self, msg):
        line = f"{datetime.now():%Y-%m-%d %H:%M:%S}  {msg}\n"
        try:
            with self._lock:
                folder = Path(self._folder())
                folder.mkdir(parents=True, exist_ok=True)
                with open(folder / "events.log", "a", encoding="utf-8") as f:
                    f.write(line)
        except Exception:
            pass
        cb = self.on_incident
        if cb:
            threading.Thread(target=cb, args=(msg,), daemon=True).start()


# --------------------------------------------------------------------------
# Printer status over MQTT (optional)
# --------------------------------------------------------------------------
class PrinterWatcher:
    ACTIVE = {"PREPARE", "RUNNING", "PAUSE"}

    def __init__(self, cfg, events):
        self.cfg, self.events = cfg, events
        self.client = None
        self.info = {}
        self.gcode_state = None
        self.last_active = 0.0
        self._last_err = None
        self._last_hms = None
        self.firmware = None

    def start(self):
        if mqtt is None or not self.cfg["serial"]:
            return False
        try:
            try:
                c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="a1recorder")
            except AttributeError:  # paho-mqtt 1.x
                c = mqtt.Client(client_id="a1recorder")
            c.username_pw_set("bblp", self.cfg["access_code"])
            c.tls_set(cert_reqs=ssl.CERT_NONE)
            c.tls_insecure_set(True)
            c.on_connect = self._on_connect
            c.on_message = self._on_message
            c.connect_async(self.cfg["ip"], MQTT_PORT, 60)
            c.loop_start()
            self.client = c
            return True
        except Exception as e:
            self.events.add(f"MQTT start failed: {e}")
            return False

    def stop(self):
        if self.client:
            try:
                self.client.loop_stop()
                self.client.disconnect()
            except Exception:
                pass

    def _on_connect(self, c, u, flags, rc, *args):
        s = self.cfg["serial"]
        c.subscribe(f"device/{s}/report")
        c.publish(f"device/{s}/request",
                  json.dumps({"pushing": {"sequence_id": "1", "command": "pushall"}}))
        c.publish(f"device/{s}/request",
                  json.dumps({"info": {"sequence_id": "2", "command": "get_version"}}))

    def _on_message(self, c, u, msg):
        try:
            d = json.loads(msg.payload)
        except Exception:
            return
        for m in (d.get("info") or {}).get("module", []):
            if m.get("name") == "ota":
                self.firmware = m.get("sw_ver")
        p = d.get("print")
        if not p:
            return
        self.info.update(p)
        st = p.get("gcode_state")
        if st and st != self.gcode_state:
            self.events.add(
                f"Print state: {self.gcode_state} -> {st} "
                f"(job: {self.info.get('subtask_name', '?')}, "
                f"{self.info.get('mc_percent', '?')}%, layer {self.info.get('layer_num', '?')})")
            self.gcode_state = st
        err = p.get("print_error")
        if err and err != self._last_err:
            self.events.add(f"Print error code: {err} (0x{int(err):08X})")
        self._last_err = err or self._last_err
        hms = p.get("hms")
        if hms and hms != self._last_hms:
            self.events.add(f"HMS alert: {json.dumps(hms)}")
        if hms is not None:
            self._last_hms = hms
        if self.gcode_state in self.ACTIVE:
            self.last_active = time.time()

    def send(self, payload):
        if self.client is None:
            return False
        self.client.publish(f"device/{self.cfg['serial']}/request", json.dumps(payload))
        return True

    def is_printing(self):
        return self.gcode_state in self.ACTIVE or time.time() - self.last_active < GRACE_SECONDS


# --------------------------------------------------------------------------
# Camera recorder
# --------------------------------------------------------------------------
def auth_packet(access_code):
    return (struct.pack("<IIII", 0x40, 0x3000, 0, 0)
            + b"bblp".ljust(32, b"\0")
            + access_code.encode().ljust(32, b"\0"))


def read_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by printer")
        buf += chunk
    return bytes(buf)


class Recorder(threading.Thread):
    def __init__(self, cfg, events=None):
        super().__init__(daemon=True)
        self.cfg = cfg
        self.folder = Path(cfg["folder"])
        self.events = events or EventLog(lambda: self.folder)
        self.watcher = None
        self.stop_evt = threading.Event()
        self.status = "Starting..."
        self.current_file = ""
        self._sock = None
        self._writer = None
        self._size = None
        self._seg_start = 0.0
        self._next_t = None
        self.latest_jpeg = None
        self.last_frame = 0.0
        self.enabled = True
        self.started = time.time()

    # ---- public ----
    def stop(self):
        self.stop_evt.set()
        try:
            if self._sock:
                self._sock.close()
        except Exception:
            pass

    def run(self):
        self.folder.mkdir(parents=True, exist_ok=True)
        self.events.add("Recorder started")
        if self.cfg["serial"] and self.cfg["ip"]:
            self.watcher = PrinterWatcher(self.cfg, self.events)
            self.watcher.start()
        was_connected = False
        while not self.stop_evt.is_set():
            if not self.cfg["ip"] or not self.cfg["access_code"]:
                self.status = "Not set up yet - open Settings in the dashboard"
                self.stop_evt.wait(2)
                continue
            try:
                if not self._should_record():
                    self.status = "Waiting for a print to start..."
                    self.stop_evt.wait(2)
                    continue
                self.status = "Connecting to printer..."
                self._capture()
            except Exception as e:
                if not self.stop_evt.is_set():
                    self.status = (f"Can't reach camera ({type(e).__name__}: {e}) - retrying. "
                                   "Check IP, access code, and that LAN Mode Liveview is on.")
                    if was_connected:
                        self.events.add(f"Camera connection lost: {type(e).__name__}: {e}")
                        was_connected = False
            else:
                was_connected = False
            finally:
                self._close_writer()
            if self.stop_evt.wait(5):
                break
        if self.watcher:
            self.watcher.stop()
        self.events.add("Recorder stopped")
        self.status = "Stopped"

    # ---- internals ----
    def _should_record(self):
        if not self.cfg["only_while_printing"]:
            return True
        w = self.watcher
        # fail-safe: if printer status is unknown, record anyway
        return w is None or w.gcode_state is None or w.is_printing()

    def _frames(self):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection((self.cfg["ip"], CAMERA_PORT), timeout=10)
        self._sock = raw
        with ctx.wrap_socket(raw) as s:
            s.settimeout(10)
            s.sendall(auth_packet(self.cfg["access_code"]))
            while not self.stop_evt.is_set():
                size = struct.unpack("<I", read_exact(s, 16)[:4])[0]
                if not 0 < size < 8_000_000:
                    raise ValueError(f"bad frame size {size}")
                data = read_exact(s, size)
                if data[:2] != b"\xff\xd8":
                    raise ValueError("frame is not a JPEG")
                yield data

    def _capture(self):
        for jpeg in self._frames():
            self.latest_jpeg = jpeg
            self.last_frame = time.time()
            if not self.enabled:
                self._close_writer()
                self.status = "Recording paused (live view only)"
                continue
            img = cv2.imdecode(np.frombuffer(jpeg, np.uint8), cv2.IMREAD_COLOR)
            if img is None:
                continue
            if not self._should_record():
                self.events.add("Print finished - pausing recording")
                return
            self._stamp(img)
            self._write(img)
            self.status = f"Recording -> {Path(self.current_file).name}"

    @staticmethod
    def _stamp(img):
        h = img.shape[0]
        scale = max(0.5, h / 1000)
        text = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        pos = (10, h - 12)
        cv2.putText(img, text, pos, cv2.FONT_HERSHEY_SIMPLEX, scale, (0, 0, 0), 4, cv2.LINE_AA)
        cv2.putText(img, text, pos, cv2.FONT_HERSHEY_SIMPLEX, scale, (255, 255, 255), 1, cv2.LINE_AA)

    def _write(self, img):
        now = time.time()
        shape = img.shape[:2]
        if (self._writer is None or shape != self._size
                or now - self._seg_start > float(self.cfg["segment_minutes"]) * 60):
            self._close_writer()
            self._open_writer(shape)
            self._prune()
            if self.latest_jpeg:
                try:
                    Path(self.current_file[:-4] + ".jpg").write_bytes(self.latest_jpeg)
                except OSError:
                    pass
        fps = float(self.cfg["fps"])
        if self._next_t is None or now - self._next_t > 5:
            self._next_t = now
        # repeat the latest frame so video time matches wall-clock time
        while self._next_t <= now:
            self._writer.write(img)
            self._next_t += 1.0 / fps

    def _open_writer(self, shape):
        h, w = shape
        self.current_file = str(self.folder / f"A1_{datetime.now():%Y%m%d_%H%M%S}.mp4")
        self._writer = cv2.VideoWriter(self.current_file, cv2.VideoWriter_fourcc(*"mp4v"),
                                       float(self.cfg["fps"]), (w, h))
        self._size = shape
        self._seg_start = time.time()
        self._next_t = None

    def _close_writer(self):
        if self._writer is not None:
            self._writer.release()
            self._writer = None

    def _prune(self):
        limit = float(self.cfg["max_gb"]) * 1e9
        files = sorted(self.folder.glob("A1_*.mp4"))
        total = sum(f.stat().st_size for f in files)
        while total > limit and len(files) > 1:
            oldest = files.pop(0)
            total -= oldest.stat().st_size
            try:
                oldest.unlink()
                try:
                    oldest.with_suffix(".jpg").unlink()
                except OSError:
                    pass
            except OSError:
                break


# --------------------------------------------------------------------------
# Export
# --------------------------------------------------------------------------
def export_clip(folder, minutes, dest_zip):
    """Zip every segment touched in the last `minutes` minutes (+ events.log)."""
    folder = Path(folder)
    cutoff = time.time() - minutes * 60
    files = [f for f in sorted(folder.glob("A1_*.mp4")) if f.stat().st_mtime >= cutoff]
    with zipfile.ZipFile(dest_zip, "w", zipfile.ZIP_STORED) as z:
        for f in files:
            z.write(f, f.name)
        log = folder / "events.log"
        if log.exists():
            z.write(log, log.name)
    return len(files)


# --------------------------------------------------------------------------
# GUI
# --------------------------------------------------------------------------
def run_gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    cfg = load_config()
    root = tk.Tk()
    root.title("A1 Recorder")
    root.resizable(False, False)
    pad = {"padx": 6, "pady": 3}
    frm = ttk.Frame(root, padding=10)
    frm.grid()

    v = {
        "ip": tk.StringVar(value=cfg["ip"]),
        "access_code": tk.StringVar(value=cfg["access_code"]),
        "serial": tk.StringVar(value=cfg["serial"]),
        "folder": tk.StringVar(value=cfg["folder"]),
        "segment_minutes": tk.StringVar(value=str(cfg["segment_minutes"])),
        "max_gb": tk.StringVar(value=str(cfg["max_gb"])),
        "only_while_printing": tk.BooleanVar(value=cfg["only_while_printing"]),
        "autostart": tk.BooleanVar(value=cfg["autostart"]),
    }
    rows = [("Printer IP", "ip", None), ("Access code", "access_code", "*"),
            ("Serial number (optional)", "serial", None)]
    for i, (label, key, show) in enumerate(rows):
        ttk.Label(frm, text=label).grid(row=i, column=0, sticky="w", **pad)
        ttk.Entry(frm, textvariable=v[key], width=34, show=show or "").grid(
            row=i, column=1, columnspan=2, sticky="w", **pad)
    ttk.Label(frm, text="Save folder").grid(row=3, column=0, sticky="w", **pad)
    ttk.Entry(frm, textvariable=v["folder"], width=34).grid(row=3, column=1, sticky="w", **pad)
    ttk.Button(frm, text="Browse", command=lambda: v["folder"].set(
        filedialog.askdirectory() or v["folder"].get())).grid(row=3, column=2, **pad)
    ttk.Label(frm, text="Minutes per video file").grid(row=4, column=0, sticky="w", **pad)
    ttk.Entry(frm, textvariable=v["segment_minutes"], width=8).grid(row=4, column=1, sticky="w", **pad)
    ttk.Label(frm, text="Max disk space (GB)").grid(row=5, column=0, sticky="w", **pad)
    ttk.Entry(frm, textvariable=v["max_gb"], width=8).grid(row=5, column=1, sticky="w", **pad)
    ttk.Checkbutton(frm, text="Only record while printing (needs serial number)",
                    variable=v["only_while_printing"]).grid(row=6, column=0, columnspan=3, sticky="w", **pad)
    ttk.Checkbutton(frm, text="Start recording automatically when this app opens",
                    variable=v["autostart"]).grid(row=7, column=0, columnspan=3, sticky="w", **pad)

    status = tk.StringVar(value="Not recording")
    ttk.Label(frm, textvariable=status, wraplength=420, foreground="#444").grid(
        row=8, column=0, columnspan=3, sticky="w", **pad)

    state = {"rec": None}

    def collect():
        c = {k: (var.get() if isinstance(var, tk.BooleanVar) else var.get().strip())
             for k, var in v.items()}
        c["segment_minutes"] = float(c["segment_minutes"])
        c["max_gb"] = float(c["max_gb"])
        c["fps"] = cfg.get("fps", 5)
        return c

    def start():
        try:
            c = collect()
        except ValueError:
            messagebox.showerror("A1 Recorder", "Minutes and GB must be numbers.")
            return
        if not c["ip"] or not c["access_code"]:
            messagebox.showerror("A1 Recorder", "Enter the printer IP and access code.")
            return
        if c["only_while_printing"] and not c["serial"]:
            messagebox.showerror("A1 Recorder", "'Only while printing' needs the serial number.")
            return
        save_config(c)
        cfg.update(c)
        state["rec"] = Recorder(c)
        state["rec"].start()
        start_btn.config(state="disabled")
        stop_btn.config(state="normal")

    def stop():
        if state["rec"]:
            state["rec"].stop()
            state["rec"].join(timeout=5)
            state["rec"] = None
        start_btn.config(state="normal")
        stop_btn.config(state="disabled")
        status.set("Not recording")

    def open_folder():
        p = Path(v["folder"].get())
        p.mkdir(parents=True, exist_ok=True)
        if sys.platform.startswith("win"):
            os.startfile(p)  # noqa
        else:
            os.system(f'xdg-open "{p}"')

    def export():
        try:
            mins = float(export_min.get())
        except ValueError:
            messagebox.showerror("A1 Recorder", "Enter minutes as a number.")
            return
        dest = filedialog.asksaveasfilename(
            defaultextension=".zip", initialfile=f"A1_clip_{datetime.now():%Y%m%d_%H%M}.zip",
            filetypes=[("Zip file", "*.zip")])
        if not dest:
            return
        n = export_clip(v["folder"].get(), mins, dest)
        messagebox.showinfo("A1 Recorder", f"Exported {n} video file(s) + event log.\n\n{dest}")

    btns = ttk.Frame(frm)
    btns.grid(row=9, column=0, columnspan=3, sticky="w", pady=(8, 2))
    start_btn = ttk.Button(btns, text="Start recording", command=start)
    start_btn.pack(side="left", padx=4)
    stop_btn = ttk.Button(btns, text="Stop", command=stop, state="disabled")
    stop_btn.pack(side="left", padx=4)
    ttk.Button(btns, text="Open folder", command=open_folder).pack(side="left", padx=4)

    ex = ttk.Frame(frm)
    ex.grid(row=10, column=0, columnspan=3, sticky="w", pady=(6, 0))
    ttk.Label(ex, text="Export the last").pack(side="left", padx=4)
    export_min = tk.StringVar(value="60")
    ttk.Entry(ex, textvariable=export_min, width=6).pack(side="left")
    ttk.Label(ex, text="minutes as a zip").pack(side="left", padx=4)
    ttk.Button(ex, text="Export...", command=export).pack(side="left", padx=4)

    def tick():
        if state["rec"]:
            status.set(state["rec"].status)
        root.after(1000, tick)

    def on_close():
        stop()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    tick()
    if cfg["autostart"] and cfg["ip"] and cfg["access_code"]:
        root.after(500, start)
    root.mainloop()


def run_headless():
    cfg = load_config()
    if not cfg["ip"] or not cfg["access_code"]:
        sys.exit(f"Set ip and access_code in {CONFIG_FILE} first.")
    rec = Recorder(cfg)
    rec.start()
    try:
        last = ""
        while rec.is_alive():
            if rec.status != last:
                print(rec.status, flush=True)
                last = rec.status
            time.sleep(1)
    except KeyboardInterrupt:
        rec.stop()
        rec.join(timeout=5)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--headless", action="store_true")
    args = ap.parse_args()
    run_headless() if args.headless else run_gui()
