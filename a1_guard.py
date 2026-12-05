#!/usr/bin/env python3
"""Guard: AI frame checks (Groq), phone alerts (ntfy.sh) and the incident vault.

* While a print runs, a reduced camera frame is sent to a Groq vision model every
  N seconds. Two "problem" answers in a row raise an alert.
* An alert, a failed print, a printer error code/HMS alert, or the printer going
  offline mid-print: pushes a phone notification and copies the surrounding video
  into <videos>/incidents/<time>/ where the disk-limit cleanup never touches it.
"""
import base64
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

GROQ_URL = os.environ.get("A1_GROQ_URL", "https://api.groq.com/openai/v1/chat/completions")
NTFY_URL = os.environ.get("A1_NTFY_URL", "https://ntfy.sh/")
DEFAULT_MODEL = "qwen/qwen3.8-27b"
FAST = bool(os.environ.get("A1_GUARD_FAST"))  # testing only
VAULT_DELAY = int(os.environ.get("A1_VAULT_DELAY", "480"))
PAUSE = {"print": {"sequence_id": "0", "command": "pause"}}
PROMPT = (
    "You are watching the build plate of a Bambu Lab A1 FDM 3D printer through its camera. "
    "Decide whether the print looks normal or has a problem: spaghetti or loose stringy filament, "
    "the print detached or knocked off the bed, a large blob stuck to the nozzle, layer shifting, "
    "the toolhead colliding with something, smoke, or flames. An empty bed, a finished print, or a "
    "paused printer is NOT a problem. Reply with ONLY JSON, no other text: "
    '{"status":"ok" or "problem" or "unclear","confidence":0.0-1.0,"issue":"2-4 word label","note":"one short sentence"}'
)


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
        self.last = None      # latest AI answer
        self.alert = None     # active AI alert
        self.incident = None  # latest saved incident
        self.err = ""
        self._bad = self._ok = 0
        self._next = 0.0
        self._last_inc = 0.0
        self._beat = self._warned = self._lowdisk = 0.0
        self._n = 0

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
        if not (cfg.get("ai_enabled") and cfg.get("groq_key")) or rec.latest_jpeg is None:
            return
        w = rec.watcher
        known = w is not None and w.gcode_state is not None
        if known and w.gcode_state not in ("RUNNING", "PREPARE"):
            return  # only check during prints
        if time.time() < self._next:
            return
        every = max(15, int(cfg.get("ai_interval", 60)))
        self._next = time.time() + (every if known or FAST else every * 3)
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

    def ask(self, cfg, small):
        b64 = base64.b64encode(small).decode()
        model = (cfg.get("ai_model") or DEFAULT_MODEL).strip()
        body = {
            "model": model,
            "temperature": 0,
            "max_completion_tokens": 512,
            "response_format": {"type": "json_object"},
            "messages": [{"role": "user", "content": [
                {"type": "text", "text": PROMPT},
                {"type": "image_url", "image_url": {
                    "url": "data:image/jpeg;base64," + b64
                }}
            ]}]
        }
        req = urllib.request.Request(GROQ_URL, data=json.dumps(body).encode(), headers={
            "Authorization": "Bearer " + cfg["groq_key"],
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "A1-Camera-Dashboard/1.0"
        })
        try:
            with urllib.request.urlopen(req, timeout=90) as response:
                data = json.load(response)
        except urllib.error.HTTPError as e:
            # Show Groq's actual error message, not just its HTTP status.
            raw = e.read(4096).decode("utf-8", "replace")
            try:
                payload = json.loads(raw)
                err = payload.get("error", {})
                detail = err.get("message") or payload.get("message") or raw
                code = err.get("code")
            except (ValueError, AttributeError):
                detail, code = raw or str(e.reason), None
            detail = re.sub(r"\s+", " ", str(detail)).strip()[:350]
            suffix = f" ({code})" if code else ""
            raise RuntimeError(f"Groq HTTP {e.code}{suffix}: {detail}") from e

        choices = data.get("choices") or []
        if not choices:
            raise RuntimeError("Groq returned no choices. Check that the selected model is available.")
        message = choices[0].get("message") or {}
        content = message.get("content") or ""
        if isinstance(content, list):
            content = "".join(part.get("text", "") for part in content if isinstance(part, dict))
        content = str(content).strip()
        try:
            result = json.loads(content)
        except ValueError:
            match = re.search(r"\{.*\}", content, re.S)
            if not match:
                raise RuntimeError("Groq replied, but did not return the expected JSON. Try the default vision model.")
            result = json.loads(match.group(0))
        if not isinstance(result, dict) or result.get("status") not in ("ok", "problem", "unclear"):
            raise RuntimeError("Groq returned an invalid AI-check result. Try the default vision model.")
        return result

    def check(self, rec):
        """Run one AI check now. Returns (answer, error)."""
        if not rec.cfg.get("groq_key"):
            return None, "Save a Groq API key in Settings first."
        if rec.latest_jpeg is None:
            return None, "No camera frame yet."
        jpeg = rec.latest_jpeg
        try:
            small = self.small(jpeg)
            res = self.ask(rec.cfg, small)
        except RuntimeError as e:
            self.err = str(e)
            if "HTTP 429" in self.err:
                self._next = time.time() + 180
            return None, self.err
        except urllib.error.URLError as e:
            self.err = f"Groq connection error: {e.reason}"
            return None, self.err
        except TimeoutError:
            self.err = "Groq request timed out after 90 seconds. Check the network and try again."
            return None, self.err
        except Exception as e:
            self.err = f"{type(e).__name__}: {e}"
            return None, self.err
        self.err = ""
        st, conf = res.get("status"), float(res.get("confidence") or 0)
        res["time"] = time.time()
        self.last = res
        try:
            self._log_check(rec, res, small)
        except OSError:
            pass
        if st == "problem" and conf >= 0.6:
            self._bad, self._ok = self._bad + 1, 0
        elif st == "ok":
            self._ok, self._bad = self._ok + 1, 0
        if self._bad >= 2 and not self.alert:
            self._raise(rec, res, jpeg)
        if self._ok >= 3:
            self.alert = None
        return res, ""

    def _raise(self, rec, res, jpeg):
        folder = Path(rec.cfg["folder"])
        folder.mkdir(parents=True, exist_ok=True)
        name = f"ALERT_{datetime.now():%Y%m%d_%H%M%S}.jpg"
        (folder / name).write_bytes(jpeg)
        self.alert = {"issue": res.get("issue", "problem"), "note": res.get("note", ""), "time": time.time()}
        rec.events.add(f"AI ALERT: {self.alert['issue']} - {self.alert['note']} (photo {name})")
        if (rec.cfg.get("ai_autopause") and rec.cfg.get("allow_controls")
                and rec.watcher and rec.watcher.send(PAUSE)):
            rec.events.add("Auto-paused the print because of the AI alert")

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
