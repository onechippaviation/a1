#!/usr/bin/env python3
"""Start-a-print helpers: read a sliced .gcode.3mf, upload it to the printer over
FTPS (port 990), and build the MQTT command that starts it.

UNTESTED against a real A1. Needs: LAN-only mode + Developer Mode, and an SD card
in the printer.
"""
import ftplib
import os
import re
import socket
import ssl
import xml.etree.ElementTree as ET
import zipfile

FTP_TIMEOUT = 60
NAME_RE = re.compile(r"^[A-Za-z0-9._\-]{1,80}\.gcode\.3mf$")
EXT = ".gcode.3mf"


def parse_3mf(path):
    """Return {"plate": "Metadata/plate_1.gcode", "filaments": [{"id","type","color"}]}."""
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        plates = sorted(n for n in names if re.match(r"^Metadata/plate_\d+\.gcode$", n))
        if not plates:
            raise ValueError("This file is not sliced. In Bambu Studio choose "
                             "Export plate sliced file (.gcode.3mf) and use that file.")
        filaments = []
        if "Metadata/slice_info.config" in names and z.getinfo("Metadata/slice_info.config").file_size < 2_000_000:
            root = ET.fromstring(z.read("Metadata/slice_info.config"))
            for f in root.iter("filament"):
                filaments.append({"id": int(f.get("id", len(filaments) + 1)),
                                  "type": f.get("type", ""), "color": f.get("color", "")})
        md5 = ""
        if plates[0] + ".md5" in names:
            md5 = z.read(plates[0] + ".md5").decode("utf-8", "ignore").strip()[:32]
    return {"plate": plates[0], "filaments": filaments, "md5": md5}


class ImplicitFTPS(ftplib.FTP_TLS):
    """FTP over implicit TLS, with TLS session reuse on the data channel (the printer needs both)."""

    @property
    def sock(self):
        return self._sock

    @sock.setter
    def sock(self, value):
        if value is not None and not isinstance(value, ssl.SSLSocket):
            value = self.context.wrap_socket(value)
        self._sock = value

    def storbinary(self, cmd, fp, blocksize=8192, callback=None, rest=None):
        # The stock version waits for the printer to answer the TLS close, which it never does,
        # so the upload "times out" even though the file arrived. Close the data socket instead.
        self.voidcmd("TYPE I")
        conn = self.transfercmd(cmd, rest)
        try:
            while True:
                buf = fp.read(blocksize)
                if not buf:
                    break
                conn.sendall(buf)
                if callback:
                    callback(buf)
            try:
                conn.shutdown(socket.SHUT_WR)  # signal end of data, then read the printer's reply
            except OSError:
                pass
            return self.voidresp()
        finally:
            conn.close()

    def ntransfercmd(self, cmd, rest=None):
        conn, size = ftplib.FTP.ntransfercmd(self, cmd, rest)
        if self._prot_p:
            conn = self.context.wrap_socket(conn, server_hostname=self.host, session=self.sock.session)
        return conn, size


def _connect(ip, access_code, port=990):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ftp = ImplicitFTPS(context=ctx, timeout=FTP_TIMEOUT)
    ftp.connect(ip, port)
    ftp.login("bblp", access_code)
    ftp.prot_p()
    return ftp


def upload(ip, access_code, path, remote_name, port=990):
    """Send the file; returns a list of file names seen on the printer."""
    local, err = os.path.getsize(path), None
    ftp = _connect(ip, access_code, port)
    try:
        with open(path, "rb") as fh:
            ftp.storbinary(f"STOR {remote_name}", fh)
    except OSError as e:  # the file may still have arrived: check its size on a fresh connection
        err = e
    remote, listing = None, []
    try:
        if err:
            ftp = _connect(ip, access_code, port)
        ftp.voidcmd("TYPE I")
        remote = ftp.size(remote_name)
        listing = ftp.nlst()[:25]
    except Exception:
        pass
    try:
        ftp.quit()
    except Exception:
        pass
    if err and remote != local:
        raise err
    if remote is not None and remote != local:
        raise IOError(f"upload incomplete ({remote} of {local} bytes)")
    return listing


def build_payload(name, plate, mapping, use_ams=True, bed_leveling=True, flow_cali=True, timelapse=False,
                  md5="", style="file", bed_type="auto"):
    url = f"file:///sdcard/{name}" if style == "file" else f"ftp:///{name}"
    return {"print": {
        "sequence_id": "0", "command": "project_file", "param": plate,
        "project_id": "0", "profile_id": "0", "task_id": "0", "subtask_id": "0",
        "subtask_name": name[:-len(EXT)], "url": url, "md5": md5,
        "timelapse": timelapse, "bed_type": bed_type, "bed_leveling": bed_leveling,
        "flow_cali": flow_cali, "vibration_cali": True, "layer_inspect": False,
        "use_ams": use_ams, "ams_mapping": mapping}}
