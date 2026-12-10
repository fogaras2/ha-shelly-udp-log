#!/usr/bin/env python3
"""Shelly UDP log gyűjtő Home Assistant apphoz.

- UDP-n fogadja a Shelly Gen2+ debug logot (Sys.SetConfig debug.udp.addr)
- eszközönként, naponta külön fájlba ír: /share/shelly_logs/<eszköz>/<YYYY-MM-DD>.log
- a lezárt napokat gzip-pel tömöríti, a megőrzési időn túliakat törli
- összméret-plafon: ha túllépi, a legrégebbi fájlokat törli
- ingress webes nézet: eszközlista, élő tail, szűrés, letöltés
"""
import gzip
import json
import os
import re
import shutil
import signal
import socket
import sys
import tempfile
import threading
import time
import urllib.parse
import zipfile
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from shelly_mgr import ShellyManager  # noqa: E402

OPTS_FILE = "/data/options.json"
ALIAS_FILE = "/data/aliases.json"
LOG_ROOT = "/share/shelly_logs"
INGRESS_IP = "172.30.32.2"
HTTP_PORT = 8099
INDEX_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html")

HOUSEKEEP_EVERY = 600      # s
FLUSH_EVERY = 2            # s
IDLE_CLOSE = 600           # s – ennyi csend után zárja az eszköz fájlját
TAIL_BYTES = 512 * 1024    # tail-hez ennyit olvas a fájl végéről

ID_RE = re.compile(r"^(shelly[a-z0-9]*-[0-9a-f]{6,12})\b", re.I)
SAFE_RE = re.compile(r"[^A-Za-z0-9._-]")
FILE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\.log(\.gz)?$")
DEV_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
# egy UDP csomagban több bejegyzés is lehet sortörés nélkül: "<id> <sorszám> <uptime> ..."
SPLIT_RE = re.compile(r"(?=shelly[a-z0-9]*-[0-9a-f]{6,12} \d+ \d+\.\d+ )", re.I)


def log(msg):
    print(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {msg}", flush=True)


def _env(name):
    """Környezeti változó; ha üres, az s6 által eltett példányt is megnézi."""
    val = os.environ.get(name, "")
    if not val:
        try:
            with open(f"/run/s6/container_environment/{name}", encoding="utf-8") as f:
                val = f.read().strip()
        except OSError:
            pass
    return val


def setup_timezone():
    """A HA időzónájának beállítása: TZ változó, ennek hiányában a Supervisor API."""
    tz = _env("TZ")
    src = "TZ variable"
    if not tz or tz == "UTC":
        token = _env("SUPERVISOR_TOKEN")
        if not token:
            src = "no TZ and no SUPERVISOR_TOKEN"
        else:
            try:
                import urllib.request
                for url in ("http://supervisor/info", "http://supervisor/core/api/config"):
                    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
                    try:
                        with urllib.request.urlopen(req, timeout=5) as r:
                            data = json.load(r)
                    except Exception as e:  # noqa: BLE001
                        src = f"{url}: {e}"
                        continue
                    found = data.get("data", data).get("timezone") or data.get("time_zone")
                    if found:
                        tz, src = found, url
                        break
            except Exception as e:  # noqa: BLE001
                src = f"lookup error: {e}"
    if tz and os.path.exists(f"/usr/share/zoneinfo/{tz}"):
        os.environ["TZ"] = tz
        time.tzset()
    elif tz:
        src += f" (but /usr/share/zoneinfo/{tz} does not exist)"
        tz = ""
    return tz or "UTC", src


def load_opts():
    opts = {"udp_port": 5514, "retention_days": 3, "max_total_gb": 10.0, "shelly_password": "",
            "guard": True, "guard_minutes": 30, "scan_subnets": "", "target_host": ""}
    try:
        with open(OPTS_FILE, encoding="utf-8") as f:
            opts.update(json.load(f))
    except Exception as e:  # noqa: BLE001
        log(f"cannot read options.json ({e}), using defaults")
    opts["udp_port"] = int(opts["udp_port"])
    opts["retention_days"] = int(opts["retention_days"])
    opts["max_total_gb"] = float(opts["max_total_gb"])
    opts["guard_minutes"] = max(5, int(opts.get("guard_minutes") or 30))
    for k in ("shelly_password", "scan_subnets", "target_host"):
        opts[k] = (opts.get(k) or "").strip()
    return opts


class Store:
    def __init__(self):
        self.lock = threading.Lock()
        self.files = {}     # dev -> [day, fh]
        self.devices = {}   # dev -> {ip, last, lines, day}
        self.ip2dev = {}
        self.rx_packets = 0
        self.started = time.time()

    def _dev_for(self, ip, text):
        m = ID_RE.match(text)
        if m:
            dev = m.group(1).lower()
            self.ip2dev[ip] = dev
            return dev
        return self.ip2dev.get(ip) or "ip_" + ip.replace(".", "_").replace(":", "_")

    def write(self, ip, data):
        text = data.decode("utf-8", "replace").rstrip("\r\n\x00")
        if not text:
            return
        now = datetime.now()
        day = now.strftime("%Y-%m-%d")
        ts = now.strftime("%H:%M:%S.") + f"{now.microsecond // 1000:03d}"
        lines = [p for ln in text.splitlines() for p in SPLIT_RE.split(ln) if p.strip()] or [text]
        with self.lock:
            self.rx_packets += 1
            dev = SAFE_RE.sub("_", self._dev_for(ip, text))
            cur = self.files.get(dev)
            if cur is None or cur[0] != day:
                if cur:
                    cur[1].close()
                d = os.path.join(LOG_ROOT, dev)
                os.makedirs(d, exist_ok=True)
                fh = open(os.path.join(d, day + ".log"), "a", encoding="utf-8", buffering=1 << 16)
                cur = [day, fh]
                self.files[dev] = cur
            fh = cur[1]
            for line in lines:
                fh.write(f"{ts} {line}\n")
            st = self.devices.setdefault(dev, {"ip": ip, "last": 0.0, "lines": 0, "day": day})
            if st["day"] != day:
                st["day"] = day
                st["lines"] = 0
            st["ip"] = ip
            st["last"] = time.time()
            st["lines"] += len(lines)

    def flush(self):
        now = time.time()
        with self.lock:
            for dev, (day, fh) in list(self.files.items()):
                try:
                    fh.flush()
                except Exception as e:  # noqa: BLE001
                    log(f"flush error ({dev}): {e}")
                if now - self.devices.get(dev, {}).get("last", 0) > IDLE_CLOSE:
                    fh.close()
                    del self.files[dev]

    def flush_dev(self, dev):
        with self.lock:
            cur = self.files.get(dev)
            if cur:
                cur[1].flush()

    def open_paths(self):
        with self.lock:
            return {os.path.abspath(fh.name) for _, fh in self.files.values()}

    def snapshot(self):
        with self.lock:
            return {k: dict(v) for k, v in self.devices.items()}, self.rx_packets


class Aliases:
    """Felhasználói eszköznevek (csak megjelenítés; a fájlnevek maradnak az ID-n)."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.data = {}

    def load(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                self.data = {k: str(v) for k, v in json.load(f).items()}
        except FileNotFoundError:
            self.data = {}
        except Exception as e:  # noqa: BLE001
            log(f"cannot read aliases.json ({e})")

    def get_all(self):
        with self.lock:
            return dict(self.data)

    def set(self, dev, name):
        name = " ".join(name.split())[:60]
        with self.lock:
            if name:
                self.data[dev] = name
            else:
                self.data.pop(dev, None)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.data, f, ensure_ascii=False, indent=1)
            os.replace(tmp, self.path)
        return name


STORE = Store()
ALIASES = Aliases(ALIAS_FILE)
OPTS = {}
MGR = None  # ShellyManager, main() hozza létre
STATUS = {"total_bytes": 0, "last_housekeep": 0.0, "warning": "", "udp_error": ""}


def gzip_file(path):
    tmp = path + ".gz.tmp"
    with open(path, "rb") as fi, gzip.open(tmp, "wb", compresslevel=6) as fo:
        shutil.copyfileobj(fi, fo, 1 << 20)
    os.replace(tmp, path + ".gz")
    os.remove(path)
    return path + ".gz"


def housekeeping():
    now = datetime.now()
    today = now.strftime("%Y-%m-%d")
    # ma + az előző retention_days nap marad meg (legalább retention_days*24 óra visszamenőleg)
    cutoff = (now - timedelta(days=OPTS["retention_days"])).strftime("%Y-%m-%d")
    open_now = STORE.open_paths()
    entries = []
    removed = compressed = 0
    try:
        devs = os.listdir(LOG_ROOT)
    except FileNotFoundError:
        devs = []
    for dev in devs:
        d = os.path.join(LOG_ROOT, dev)
        if not os.path.isdir(d):
            continue
        for fn in os.listdir(d):
            p = os.path.abspath(os.path.join(d, fn))
            if fn.endswith(".gz.tmp"):
                os.remove(p)
                continue
            m = FILE_RE.match(fn)
            if not m:
                continue
            date = m.group(1)
            try:
                if date < cutoff and p not in open_now:
                    os.remove(p)
                    removed += 1
                    continue
                if date < today and not m.group(2) and p not in open_now:
                    p = gzip_file(p)
                    compressed += 1
                st = os.stat(p)
                entries.append((date, st.st_mtime, st.st_size, p))
            except Exception as e:  # noqa: BLE001
                log(f"housekeeping error ({p}): {e}")
        try:
            if not os.listdir(d):
                os.rmdir(d)
        except OSError:
            pass

    total = sum(e[2] for e in entries)
    cap = int(OPTS["max_total_gb"] * 1024 ** 3)
    warning = ""
    if total > cap:
        for date, _mt, size, p in sorted(entries):
            if total <= cap:
                break
            if p in open_now:
                continue
            try:
                os.remove(p)
                total -= size
                removed += 1
            except OSError as e:
                log(f"delete error ({p}): {e}")
        if total > cap:
            warning = "size_cap_exceeded"
            log("WARNING: today's open files alone exceed the size cap")
    STATUS.update(total_bytes=total, last_housekeep=time.time(), warning=warning)
    if removed or compressed:
        log(f"housekeeping: {compressed} compressed, {removed} deleted, total {total / 1024 ** 2:.1f} MB")


def bg_loop():
    last_hk = 0.0
    while True:
        time.sleep(FLUSH_EVERY)
        STORE.flush()
        if time.time() - last_hk > HOUSEKEEP_EVERY:
            last_hk = time.time()
            try:
                housekeeping()
            except Exception as e:  # noqa: BLE001
                log(f"housekeeping failed: {e}")


def guard_loop():
    time.sleep(120)  # az induló keresés előbb fusson le
    while True:
        if OPTS.get("guard") and MGR:
            try:
                MGR.guard_once()
            except Exception as e:  # noqa: BLE001
                log(f"guard error: {e}")
        time.sleep(OPTS["guard_minutes"] * 60)


def udp_loop(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    except OSError:
        pass
    warned = False
    while True:
        try:
            s.bind(("0.0.0.0", port))
            break
        except OSError as e:
            STATUS["udp_error"] = f"port {port}: {e.strerror or e}"
            if not warned:
                log(f"ERROR: cannot listen on UDP port {port} ({e.strerror or e}) – is another add-on or "
                    f"program using it? Retrying every 10 s…")
                warned = True
            time.sleep(10)
    STATUS["udp_error"] = ""
    log(f"listening for UDP on 0.0.0.0:{port}")
    while True:
        try:
            data, addr = s.recvfrom(65535)
            STORE.write(addr[0], data)
        except Exception as e:  # noqa: BLE001
            log(f"UDP error: {e}")


# ---------------------------------------------------------------- web ---

def dev_files(dev):
    d = os.path.join(LOG_ROOT, dev)
    out = []
    try:
        for fn in os.listdir(d):
            if FILE_RE.match(fn):
                out.append({"name": fn, "size": os.path.getsize(os.path.join(d, fn))})
    except FileNotFoundError:
        pass
    out.sort(key=lambda x: x["name"], reverse=True)
    return out


def list_devices():
    STORE.flush()  # a méretek legyenek naprakészek
    live, rx = STORE.snapshot()
    aliases = ALIASES.get_all()
    auto = MGR.names() if MGR else {}
    names = set(live)
    try:
        names |= {n for n in os.listdir(LOG_ROOT) if os.path.isdir(os.path.join(LOG_ROOT, n))}
    except FileNotFoundError:
        pass
    res = []
    for n in sorted(names):
        files = dev_files(n)
        st = live.get(n, {})
        last = st.get("last") or 0.0
        if not last and files:
            last = os.path.getmtime(os.path.join(LOG_ROOT, n, files[0]["name"]))
        res.append({
            "name": n,
            "alias": aliases.get(n, ""),
            "auto_name": auto.get(n, ""),
            "ip": st.get("ip", ""),
            "last": last,
            "lines_today": st.get("lines", 0),
            "size": sum(f["size"] for f in files),
            "files": files,
        })
    return {
        "devices": res,
        "rx_packets": rx,
        "total_bytes": sum(d["size"] for d in res),
        "cap_bytes": int(OPTS["max_total_gb"] * 1024 ** 3),
        "retention_days": OPTS["retention_days"],
        "udp_port": OPTS["udp_port"],
        "warning": STATUS["warning"],
        "udp_error": STATUS["udp_error"],
        "now": time.time(),
    }


def read_tail(dev, n, query, fname=None):
    files = dev_files(dev)
    if fname:
        files = [f for f in files if f["name"] == fname]
    if not files:
        return {"file": None, "lines": []}
    fn = files[0]["name"]
    p = os.path.join(LOG_ROOT, dev, fn)
    STORE.flush_dev(dev)
    if fn.endswith(".gz"):
        with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
            buf = f.read()
        if len(buf) > TAIL_BYTES * 4:
            buf = buf[-TAIL_BYTES * 4:]
    else:
        size = os.path.getsize(p)
        with open(p, "rb") as f:
            if size > TAIL_BYTES:
                f.seek(size - TAIL_BYTES)
            buf = f.read().decode("utf-8", "replace")
    lines = buf.splitlines()
    if lines and len(buf) >= TAIL_BYTES:
        lines = lines[1:]  # az első sor csonka lehet
    if query:
        q = query.lower()
        lines = [ln for ln in lines if q in ln.lower()]
    return {"file": fn, "lines": lines[-n:]}


class Handler(BaseHTTPRequestHandler):
    server_version = "ShellyUdpLog/1.0"

    def log_message(self, fmt, *args):  # csendes
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        if self.client_address[0] != INGRESS_IP:
            self._send(403, {"error": "ingress only"})
            return
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        path = u.path.rstrip("/") or "/"
        dev = (q.get("dev") or [""])[0]
        try:
            if path == "/":
                with open(INDEX_FILE, "rb") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")
            elif path == "/api/devices":
                self._send(200, list_devices())
            elif path == "/api/shelly":
                self._send(200, MGR.snapshot())
            elif path == "/api/tail":
                if not DEV_RE.match(dev):
                    raise ValueError("invalid device name")
                n = max(10, min(int((q.get("n") or ["300"])[0]), 5000))
                fname = (q.get("file") or [""])[0] or None
                if fname and not FILE_RE.match(fname):
                    raise ValueError("invalid file name")
                self._send(200, read_tail(dev, n, (q.get("q") or [""])[0], fname))
            elif path == "/download":
                self._download(dev, (q.get("file") or [""])[0])
            elif path == "/download_all":
                self._download_all(dev)
            else:
                self._send(404, {"error": "not found"})
        except ValueError as e:
            self._send(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001
            log(f"web error: {e}")
            self._send(500, {"error": str(e)})

    def do_POST(self):  # noqa: N802
        if self.client_address[0] != INGRESS_IP:
            self._send(403, {"error": "ingress only"})
            return
        path = urllib.parse.urlparse(self.path).path.rstrip("/")
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 256 * 1024)
            body = json.loads(self.rfile.read(length) or b"{}")
            if path == "/api/shelly/scan":
                self._send(200, {"started": MGR.scan()})
            elif path == "/api/shelly/udp":
                ids = [str(i) for i in body.get("ids") or [] if DEV_RE.match(str(i))]
                if not ids:
                    raise ValueError("no device selected")
                self._send(200, {"results": MGR.set_udp(ids, bool(body.get("enable")))})
            elif path == "/api/shelly/reboot":
                did = str(body.get("id", ""))
                if not DEV_RE.match(did):
                    raise ValueError("invalid device")
                MGR.reboot(did)
                self._send(200, {"ok": True})
            elif path == "/api/alias":
                dev = str(body.get("dev", ""))
                if not DEV_RE.match(dev):
                    raise ValueError("invalid device name")
                name = ALIASES.set(dev, str(body.get("name", "")))
                log(f"name: {dev} -> {name or '(cleared)'}")
                self._send(200, {"dev": dev, "alias": name})
            else:
                self._send(404, {"error": "not found"})
        except ValueError as e:
            self._send(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001
            log(f"web error: {e}")
            self._send(500, {"error": str(e)})

    def _download(self, dev, fname):
        if not DEV_RE.match(dev) or not FILE_RE.match(fname):
            raise ValueError("invalid parameter")
        p = os.path.join(LOG_ROOT, dev, fname)
        if not os.path.isfile(p):
            self._send(404, {"error": "file not found"})
            return
        STORE.flush_dev(dev)
        with open(p, "rb") as f:
            data = f.read()
        ctype = "application/gzip" if fname.endswith(".gz") else "text/plain; charset=utf-8"
        self._send(200, data, ctype, {"Content-Disposition": f'attachment; filename="{dev}_{fname}"'})

    def _download_all(self, dev):
        if not DEV_RE.match(dev):
            raise ValueError("invalid device name")
        files = dev_files(dev)
        if not files:
            self._send(404, {"error": "no files"})
            return
        STORE.flush_dev(dev)
        with tempfile.TemporaryFile() as tmp:
            with zipfile.ZipFile(tmp, "w") as z:
                for f in sorted(files, key=lambda x: x["name"]):
                    p = os.path.join(LOG_ROOT, dev, f["name"])
                    if f["name"].endswith(".gz"):
                        # kicsomagolva tesszük a zipbe, hogy a support egy lépésben megnyithassa
                        with gzip.open(p, "rb") as gi, z.open(f"{dev}/{f['name'][:-3]}", "w", force_zip64=True) as zo:
                            shutil.copyfileobj(gi, zo, 1 << 20)
                    else:
                        z.write(p, f"{dev}/{f['name']}", compress_type=zipfile.ZIP_DEFLATED)
            size = tmp.tell()
            tmp.seek(0)
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Length", str(size))
            self.send_header("Content-Disposition", f'attachment; filename="{dev}_shelly_log.zip"')
            self.end_headers()
            shutil.copyfileobj(tmp, self.wfile, 1 << 20)


def main():
    tz, tz_src = setup_timezone()
    OPTS.update(load_opts())
    log(f"timezone: {tz} ({tz_src})")

    def _stop(signum, _frame):
        log("stopping…")
        with STORE.lock:
            for _day, fh in STORE.files.values():
                try:
                    fh.close()
                except Exception:  # noqa: BLE001
                    pass
        os._exit(0)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    os.makedirs(LOG_ROOT, exist_ok=True)
    ALIASES.load()
    global MGR
    MGR = ShellyManager(log, lambda: OPTS)
    log(f"UDP target for Shellys: {MGR.target() or 'unknown'}")
    MGR.scan()
    threading.Thread(target=guard_loop, daemon=True).start()
    log(f"starting – port {OPTS['udp_port']}, retention {OPTS['retention_days']} days, cap {OPTS['max_total_gb']} GB")
    housekeeping()
    threading.Thread(target=udp_loop, args=(OPTS["udp_port"],), daemon=True).start()
    threading.Thread(target=bg_loop, daemon=True).start()
    srv = ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), Handler)
    srv.daemon_threads = True
    log(f"web view (ingress) on port {HTTP_PORT}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
