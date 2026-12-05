#!/usr/bin/env python3
"""Guard: OctoEverywhere Gadget frame checks, phone alerts and the incident vault.

* While a print runs, a reduced camera frame is sent to a Gadget vision model every
  N seconds. Two "problem" answers in a row raise an alert.
* An alert, a failed print, a printer error code/HMS alert, or the printer going
  offline mid-print: pushes a phone notification and copies the surrounding video
  into <videos>/incidents/<time>/ where the disk-limit cleanup never touches it.
"""
import csv
import json
import os
import re
import shutil
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path

import cv2
import numpy as np

NTFY_URL = os.environ.get("A1_NTFY_URL", "https://ntfy.sh/")
FAST = bool(os.environ.get("A1_GUARD_FAST"))  # testing only
VAULT_DELAY = int(os.environ.get("A1_VAULT_DELAY", "480"))
PAUSE = {"print": {"sequence_id": "0", "command": "pause"}}


def notify(cfg, title, msg, urgent=False):
    """Phone push through ntfy.sh. Returns (ok, error)."""
    topic = cfg.get("ntfy_topic", "").strip()
    if not topic:
        return False, "Add a notification topic in Settings first."
    try:
        req = urllib.request.Request(NTFY_URL + topic, data=msg.encode("utf-8"), headers={
            "Title": title, "Priority": "5" if urgent else "3", "Tags": "warning"})
        urllib.request.urlopen(req, timeout=10).read()
        return True, ""
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"


class Guard(threading.Thread):
    def __init__(self, get_rec):
        super().__init__(daemon=True)
        self.get_rec = get_rec
        self.last = None
        self.alert = None
        self.incident = None
        self.err = ""
        self._next = 0.0
        self._last_inc = 0.0
        self._beat = self._warned = self._lowdisk = 0.0
        self._n = 0
        self._context_key = None
        self._context_id = None
        self._process_url = None
        self._fallback_url = None
        self._minimum_interval = 5
        self._recommended_interval = 20
        self._warning_active = False
        self._pause_requested = False

    # ---------- AI checks ----------
    def run(self):
        while True:
            time.sleep(2)
            try:
                self._tick()
            except Exception as e:
                self.err = f"{type(e).__name__}: {e}"
            try:
                self._watchdog()
            except Exception:
                pass

    def _tick(self):
        rec = self.get_rec()
        cfg = rec.cfg
        if not (cfg.get("ai_enabled") and cfg.get("gadget_key")) or rec.latest_jpeg is None:
            return
        w = rec.watcher
        known = w is not None and w.gcode_state is not None
        state = w.gcode_state if known else None
        if known and state not in ("RUNNING", "PREPARE", "PAUSE"):
            if state in ("FINISH", "FAILED", "IDLE"):
                self._reset_context()
            return
        if state == "PAUSE" or time.time() < self._next:
            return
        every = max(5, int(cfg.get("ai_interval", 20)))
        self.check(rec)

    def _watchdog(self):
        """Heartbeat ping, frozen-camera warning and low-disk warning."""
        rec = self.get_rec()
        cfg, now, w = rec.cfg, time.time(), rec.watcher
        url = cfg.get("heartbeat_url", "").strip()
        if url and now - self._beat > 300:
            self._beat = now
            try:
                urllib.request.urlopen(url, timeout=10).read()
            except Exception:
                pass
        printing = bool(w and w.gcode_state in ("RUNNING", "PREPARE"))
        if (printing and rec.last_frame and rec.status.startswith("Recording")
                and now - rec.last_frame > 90 and now - self._warned > 1800):
            self._warned = now
            rec.events.add("WARNING: camera feed froze during a print")
            notify(cfg, "A1 warning", "The camera feed froze during a print.", True)
        try:
            low = shutil.disk_usage(cfg["folder"]).free < 2e9
        except OSError:
            low = False
        if low and now - self._lowdisk > 3600:
            self._lowdisk = now
            notify(cfg, "A1 warning", "The Aspire disk is almost full (under 2 GB free).", True)

    @staticmethod
    def small(jpeg):
        img = cv2.imdecode(np.frombuffer(jpeg, np.uint8), cv2.IMREAD_COLOR)
        h, w = img.shape[:2]
        if w > 768:
            img = cv2.resize(img, (768, int(h * 768 / w)))
        return cv2.imencode(".jpg", img, [cv2.IMWRITE_JPEG_QUALITY, 70])[1].tobytes()

    def _log_check(self, rec, res, small):
        folder = Path(rec.cfg["folder"])
        d = folder / "ai_checks"
        d.mkdir(parents=True, exist_ok=True)
        name = f"{datetime.now():%Y%m%d_%H%M%S}.jpg"
        (d / name).write_bytes(small)
        hist = folder / "ai_history.jsonl"
        with open(hist, "a") as fh:
            fh.write(json.dumps({"t": time.time(), "img": name, "status": res.get("status"),
                                 "issue": res.get("issue", ""), "note": res.get("note", ""),
                                 "conf": res.get("confidence")}) + "\n")
        for old in sorted(d.glob("*.jpg"))[:-200]:
            old.unlink()
        self._n += 1
        if self._n % 100 == 0:
            hist.write_text("\n".join(hist.read_text().splitlines()[-500:]) + "\n")

    def _reset_context(self):
        self._context_key = None
        self._context_id = None
        self._process_url = None
        self._fallback_url = None
        self._minimum_interval = 5
        self._recommended_interval = 20
        self._warning_active = False
        self._pause_requested = False
        self.alert = None
        self._next = 0.0

    def _ensure_context(self, cfg, rec):
        w = rec.watcher
        info = w.info if w else {}
        state = w.gcode_state if w else None
        print_key = str(info.get("subtask_id") or info.get("subtask_name") or "active-print")
        if state in ("FINISH", "FAILED", "IDLE"):
            self._reset_context()
        if self._context_key != print_key or not self._process_url:
            self._reset_context()
            payload = {
                "WarningConfidenceLevel": int(cfg.get("ai_warning_confidence", 3)),
                "PauseConfidenceLevel": int(cfg.get("ai_pause_confidence", 3))
            }
            req = urllib.request.Request(
                "https://gadget-pv1-oeapi.octoeverywhere.com/api/gadget/v1/createcontext",
                data=json.dumps(payload).encode("utf-8"),
                headers={"X-API-Key": cfg["gadget_key"], "Content-Type": "application/json",
                         "Accept": "application/json", "User-Agent": "A1-Camera-Dashboard/1.0"},
                method="POST"
            )
            try:
                with urllib.request.urlopen(req, timeout=30) as response:
                    data = json.load(response)
            except urllib.error.HTTPError as e:
                raw = e.read(4096).decode("utf-8", "replace")
                try:
                    obj = json.loads(raw)
                    detail = obj.get("ErrorDetails") or obj.get("ErrorType") or raw
                except ValueError:
                    detail = raw or str(e.reason)
                raise RuntimeError(f"Gadget create-context HTTP {e.code}: {str(detail)[:300]}") from e
            except urllib.error.URLError as e:
                raise RuntimeError(f"Gadget connection error creating print context: {e.reason}") from e
            primary = data.get("ProcessRequestUrl")
            fallback = data.get("FallbackProcessRequestUrl")
            if not data.get("ContextId") or not isinstance(primary, str) or not primary.startswith("https://"):
                raise RuntimeError("Gadget returned an invalid print context. Check the API key and try again.")
            self._context_key = print_key
            self._context_id = data["ContextId"]
            self._process_url = primary
            self._fallback_url = fallback if isinstance(fallback, str) and fallback.startswith("https://") else None

    def _upload_snapshot(self, url, small):
        boundary = "----A1Gadget" + os.urandom(12).hex()
        body = (b"--" + boundary.encode() + b"\r\n"
                b'Content-Disposition: form-data; name="image"; filename="a1.jpg"\r\n'
                b"Content-Type: image/jpeg\r\n\r\n" + small +
                b"\r\n--" + boundary.encode() + b"--\r\n")
        req = urllib.request.Request(url, data=body, headers={
            "Content-Type": "multipart/form-data; boundary=" + boundary,
            "Accept": "application/json", "User-Agent": "A1-Camera-Dashboard/1.0"
        }, method="POST")
        with urllib.request.urlopen(req, timeout=90) as response:
            return json.load(response)

    def ask(self, cfg, small, rec):
        inspection_started = time.time()
        self._ensure_context(cfg, rec)
        try:
            data = self._upload_snapshot(self._process_url, small)
        except urllib.error.HTTPError as e:
            if 500 <= e.code < 600 and self._fallback_url:
                try:
                    data = self._upload_snapshot(self._fallback_url, small)
                    self._process_url = self._fallback_url
                except Exception:
                    raise
            else:
                raw = e.read(4096).decode("utf-8", "replace")
                try:
                    obj = json.loads(raw)
                    detail = obj.get("ErrorDetails") or obj.get("ErrorType") or raw
                except ValueError:
                    detail = raw or str(e.reason)
                raise RuntimeError(f"Gadget HTTP {e.code}: {str(detail)[:300]}") from e
        except urllib.error.URLError as e:
            if not self._fallback_url:
                raise RuntimeError(f"Gadget connection error: {e.reason}") from e
            try:
                data = self._upload_snapshot(self._fallback_url, small)
                self._process_url = self._fallback_url
            except Exception as fallback_error:
                raise RuntimeError(f"Gadget primary and fallback connections failed: {fallback_error}") from fallback_error

        timing = data.get("NextProcessIntervalSec") or {}
        try:
            self._minimum_interval = max(5, int(timing.get("Minimum", 5)))
            self._recommended_interval = max(self._minimum_interval, int(timing.get("Recommended", 20)))
        except (TypeError, ValueError):
            self._minimum_interval, self._recommended_interval = 5, 20
        configured = max(5, int(cfg.get("ai_interval", 20)))
        delay = self._recommended_interval if data.get("FasterInspectionSuggested", False) else configured
        # Schedule from the start of this inspection, not its completion.
        # If Gadget processing itself takes longer than the interval, wait only
        # until the current request finishes; never overlap inspections.
        self._next = max(inspection_started + max(delay, self._minimum_interval), time.time())

        quality = data.get("PrintQuality")
        warning = bool(data.get("WarningSuggested", False))
        pause = bool(data.get("PauseSuggested", False))
        status = "problem" if warning or pause else "ok"
        note = ("Gadget recommends pausing this print." if pause else
                "Gadget detected a possible print issue." if warning else
                (f"Print quality {quality}/10." if isinstance(quality, int) else "No issue currently detected."))
        return {"status": status, "issue": "Likely print failure" if pause else "Possible print issue" if warning else "",
                "note": note, "confidence": 1.0 if pause else 0.8 if warning else 1.0,
                "quality": quality, "warning_suggested": warning, "pause_suggested": pause,
                "faster_inspection_suggested": bool(data.get("FasterInspectionSuggested", False)),
                "next_interval_minimum": self._minimum_interval,
                "next_interval_recommended": self._recommended_interval}

    def _raise(self, rec, res, jpeg):
        folder = Path(rec.cfg["folder"])
        folder.mkdir(parents=True, exist_ok=True)
        name = f"ALERT_{datetime.now():%Y%m%d_%H%M%S}.jpg"
        (folder / name).write_bytes(jpeg)
        self.alert = {"issue": res.get("issue", "Possible print issue"),
                      "note": res.get("note", ""), "time": time.time()}
        rec.events.add(f"AI ALERT: {self.alert['issue']} - {self.alert['note']} (photo {name})")

    def check(self, rec):
        """Run one Gadget inspection now. Returns (answer, error)."""
        if not rec.cfg.get("gadget_key"):
            return None, "Save an OctoEverywhere Gadget API key in Settings first."
        if rec.latest_jpeg is None:
            return None, "No camera frame yet."
        jpeg = rec.latest_jpeg
        try:
            small = self.small(jpeg)
            res = self.ask(rec.cfg, small, rec)
        except RuntimeError as e:
            self.err = str(e)
            if "HTTP 429" in self.err or "rate limit" in self.err.lower():
                self._next = time.time() + 60
            return None, self.err
        except urllib.error.URLError as e:
            self.err = f"Gadget connection error: {e.reason}"
            return None, self.err
        except TimeoutError:
            self.err = "Gadget request timed out after 90 seconds. Check the network and try again."
            return None, self.err
        except Exception as e:
            self.err = f"{type(e).__name__}: {e}"
            return None, self.err
        self.err = ""
        res["time"] = time.time()
        self.last = res
        try:
            self._log_check(rec, res, small)
        except OSError:
            pass

        warning = bool(res.get("warning_suggested"))
        pause = bool(res.get("pause_suggested"))
        active = warning or pause
        if active and not self._warning_active:
            self._raise(rec, res, jpeg)
        elif not active and self._warning_active:
            self.alert = None
            self._pause_requested = False
            rec.events.add("Gadget no longer detects an active print issue")
        self._warning_active = active

        if pause and not self._pause_requested and rec.cfg.get("ai_autopause") and rec.cfg.get("allow_controls"):
            if rec.watcher and rec.watcher.send(PAUSE):
                self._pause_requested = True
                rec.events.add("Auto-paused the print because Gadget recommended a pause")
        if not pause:
            self._pause_requested = False
        return res, ""

    # ---------- incident vault ----------
    def report_incident(self, rec, reason, manual=False):
        if not manual and time.time() - self._last_inc < 600:
            return  # one automatic vault per 10 minutes
        t0 = time.time()
        if not manual:
            self._last_inc = t0
        folder = Path(rec.cfg["folder"])
        vault = folder / "incidents" / f"{datetime.now():%Y%m%d_%H%M%S}"
        vault.mkdir(parents=True, exist_ok=True)
        (vault / "reason.txt").write_text(f"{datetime.now():%Y-%m-%d %H:%M:%S}  {reason}\n")
        self.incident = {"msg": reason, "time": t0, "dir": vault.name}
        if not manual:
            notify(rec.cfg, "A1 alert", reason, True)
        for i in range(2):  # now, then again after the following video files are finished
            if i:
                time.sleep(VAULT_DELAY)
            for f in sorted(folder.glob("A1_*.mp4")) + list(folder.glob("ALERT_*.jpg")):
                busy = str(f) == rec.current_file and rec.status.startswith("Recording ->")
                if f.stat().st_mtime >= t0 - 1200 and not busy and not (vault / f.name).exists():
                    shutil.copy2(f, vault / f.name)
            if (folder / "events.log").exists():
                shutil.copy2(folder / "events.log", vault / "events.log")
            rows = telemetry_csv(folder, 90)
            if rows:
                (vault / "telemetry.csv").write_text(rows)
        dirs = sorted(p for p in (folder / "incidents").iterdir() if p.is_dir())
        for old in dirs[:-10]:  # keep the 10 newest incidents
            shutil.rmtree(old, ignore_errors=True)

# ---------- temperature / speed history ----------
TCOLS = ["time", "state", "nozzle", "nozzle_target", "bed", "bed_target", "fan", "aux_fan", "speed",
         "percent", "layer", "wifi"]


class Telemetry(threading.Thread):
    """Every 30 seconds, append the printer's readings to telemetry.csv."""

    def __init__(self, get_rec):
        super().__init__(daemon=True)
        self.get_rec = get_rec
        self.n = 0

    def run(self):
        while True:
            time.sleep(30)
            try:
                self.sample(self.get_rec())
            except Exception:
                pass

    def sample(self, rec):
        info = rec.watcher.info if rec.watcher else {}
        if not info:
            return
        f = Path(rec.cfg["folder"]) / "telemetry.csv"
        new = not f.exists()
        row = [datetime.now().strftime("%Y-%m-%d %H:%M:%S"), info.get("gcode_state", ""),
               info.get("nozzle_temper", ""), info.get("nozzle_target_temper", ""), info.get("bed_temper", ""),
               info.get("bed_target_temper", ""), info.get("cooling_fan_speed", ""), info.get("big_fan1_speed", ""),
               info.get("spd_mag", ""), info.get("mc_percent", ""), info.get("layer_num", ""),
               info.get("wifi_signal", "")]
        with open(f, "a", newline="") as fh:
            wr = csv.writer(fh)
            if new:
                wr.writerow(TCOLS)
            wr.writerow(row)
        self.n += 1
        if self.n % 200 == 0:  # keep roughly the last 7 days
            lines = f.read_text().splitlines()
            f.write_text("\n".join([lines[0]] + lines[-20000:]) + "\n")


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def read_telemetry(folder, minutes):
    f, out = Path(folder) / "telemetry.csv", []
    if not f.exists():
        return out
    cut = time.time() - minutes * 60
    with open(f, newline="") as fh:
        for row in csv.DictReader(fh):
            try:
                t = datetime.strptime(row["time"], "%Y-%m-%d %H:%M:%S").timestamp()
            except Exception:
                continue
            if t >= cut:
                out.append(dict({"t": t, "state": row.get("state")}, **{k: _num(row.get(k)) for k in TCOLS[2:]}))
    return out


def telemetry_csv(folder, minutes):
    f = Path(folder) / "telemetry.csv"
    if not f.exists():
        return ""
    cut = (datetime.now() - timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")
    lines = f.read_text().splitlines()
    keep = [ln for ln in lines[1:] if ln[:19] >= cut]
    return "\n".join([lines[0]] + keep) + "\n" if keep else ""


def read_history(folder, n=100):
    f, out = Path(folder) / "ai_history.jsonl", []
    if f.exists():
        for ln in f.read_text().splitlines()[-n:][::-1]:
            try:
                out.append(json.loads(ln))
            except ValueError:
                pass
    return out
