"""Shelly eszközök felismerése a helyi hálózaton és a UDP debug cél kezelése.

- keresés: GET http://<ip>/shelly minden címre a megadott alhálózat(ok)ban
- Gen2+ eszközöknél: Sys.GetConfig -> debug.udp.addr, Sys.SetConfig a beállításhoz
- jelszavas eszközök: HTTP Digest (SHA-256 / MD5), felhasználó: admin
- őrző mód: az app által bekapcsolt eszközöknél időnként ellenőrzi és visszaállítja a célt
"""
import fcntl
import hashlib
import ipaddress
import json
import re
import secrets
import socket
import struct
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

STATE_FILE = "/data/shelly_devices.json"
PROBE_TIMEOUT = 1.5
RPC_TIMEOUT = 4
MAX_HOSTS = 1024


class AuthError(Exception):
    pass


def default_iface():
    """(ip, netmask) a default route interfészén."""
    iface = None
    try:
        with open("/proc/net/route", encoding="ascii") as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if len(p) > 3 and p[1] == "00000000" and int(p[3], 16) & 2:
                    iface = p[0]
                    break
    except OSError:
        pass
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if iface:
            packed = struct.pack("256s", iface[:15].encode())
            ip = socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x8915, packed)[20:24])     # SIOCGIFADDR
            mask = socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x891B, packed)[20:24])   # SIOCGIFNETMASK
            return ip, mask
        s.connect(("192.0.2.1", 9))  # nem küld csomagot, csak a forráscímet választja ki
        return s.getsockname()[0], "255.255.255.0"
    finally:
        s.close()


def local_ips():
    """A gép összes saját IPv4 címe (több interfész esetén is)."""
    ips = set()
    try:
        with open("/proc/net/fib_trie", encoding="ascii") as f:
            lines = f.read().splitlines()
        for i, line in enumerate(lines):
            if "/32 host LOCAL" in line and i > 0:
                ip = lines[i - 1].strip().split()[-1]
                if not ip.startswith("127."):
                    ips.add(ip)
    except OSError:
        pass
    return ips


def _digest_header(challenge, method, uri, password):
    params = {k: (v1 or v2) for k, v1, v2 in re.findall(r'(\w+)=(?:"([^"]*)"|([^,\s]*))', challenge)}
    realm, nonce = params.get("realm", ""), params.get("nonce", "")
    alg = (params.get("algorithm") or "SHA-256").upper()
    hfn = hashlib.md5 if alg.startswith("MD5") else hashlib.sha256

    def h(x):
        return hfn(x.encode()).hexdigest()

    ha1 = h(f"admin:{realm}:{password}")
    ha2 = h(f"{method}:{uri}")
    cnonce, nc = secrets.token_hex(8), "00000001"
    if "qop" in params:
        resp = h(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}")
        return (f'Digest username="admin", realm="{realm}", nonce="{nonce}", uri="{uri}", '
                f'algorithm={alg}, response="{resp}", qop=auth, nc={nc}, cnonce="{cnonce}"')
    resp = h(f"{ha1}:{nonce}:{ha2}")
    return f'Digest username="admin", realm="{realm}", nonce="{nonce}", uri="{uri}", algorithm={alg}, response="{resp}"'


def http_json(ip, path, body=None, password="", timeout=RPC_TIMEOUT):
    url = f"http://{ip}{path}"
    data = json.dumps(body).encode() if body is not None else None
    method = "POST" if data is not None else "GET"

    def call(auth=None):
        req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
        if auth:
            req.add_header("Authorization", auth)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.load(r)

    try:
        return call()
    except urllib.error.HTTPError as e:
        if e.code != 401:
            raise
        if not password:
            raise AuthError("password required") from None
        auth = _digest_header(e.headers.get("WWW-Authenticate", ""), method, path, password)
        try:
            return call(auth)
        except urllib.error.HTTPError as e2:
            if e2.code == 401:
                raise AuthError("wrong password") from None
            raise


class ShellyManager:
    def __init__(self, log, get_opts):
        self.log = log
        self.get_opts = get_opts
        self.lock = threading.Lock()
        self.devices = {}          # id -> dict
        self.scanning = False
        self.progress = [0, 0]
        self.last_scan = 0.0
        self.last_error = ""
        self._load()

    # ------------------------------------------------------------ állapot
    def _load(self):
        try:
            with open(STATE_FILE, encoding="utf-8") as f:
                self.devices = json.load(f)
        except FileNotFoundError:
            pass
        except Exception as e:  # noqa: BLE001
            self.log(f"cannot read {STATE_FILE}: {e}")

    def _save(self):
        tmp = STATE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.devices, f, ensure_ascii=False, indent=1)
        import os
        os.replace(tmp, STATE_FILE)

    # ------------------------------------------------------------ címek
    def local_ip(self):
        opts = self.get_opts()
        if opts.get("target_host"):
            return opts["target_host"]
        try:
            return default_iface()[0]
        except Exception:  # noqa: BLE001
            return ""

    def target(self):
        ip = self.local_ip()
        return f"{ip}:{self.get_opts()['udp_port']}" if ip else ""

    def subnets(self):
        raw = (self.get_opts().get("scan_subnets") or "").strip()
        nets = []
        if raw:
            for part in re.split(r"[,\s;]+", raw):
                if part:
                    nets.append(ipaddress.ip_network(part, strict=False))
        else:
            ip, mask = default_iface()
            net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
            if net.num_addresses > MAX_HOSTS:
                net = ipaddress.ip_network(f"{ip}/24", strict=False)
            nets.append(net)
        return nets

    # ------------------------------------------------------------ keresés
    def _probe(self, ip):
        try:
            info = http_json(ip, "/shelly", timeout=PROBE_TIMEOUT)
        except Exception:  # noqa: BLE001
            return None
        if not isinstance(info, dict) or not (info.get("mac") or info.get("id")):
            return None
        gen = int(info.get("gen") or 1)
        mac = (info.get("mac") or "").lower().replace(":", "")
        dev = {
            "id": (info.get("id") or f"shelly-gen1-{mac}").lower(),
            "mac": mac,
            "ip": ip,
            "gen": gen,
            "model": info.get("model") or info.get("type") or "?",
            "app": info.get("app") or "",
            "fw": info.get("ver") or info.get("fw") or "",
            "name": info.get("name") or "",
            "auth": bool(info.get("auth_en") or info.get("auth")),
            "last_seen": time.time(),
            "online": True,
            "error": "",
        }
        if gen >= 2:
            self._read_udp(dev)
        return dev

    def _read_udp(self, dev):
        try:
            cfg = http_json(dev["ip"], "/rpc/Sys.GetConfig", password=self.get_opts().get("shelly_password", ""))
            dev["udp_addr"] = ((cfg.get("debug") or {}).get("udp") or {}).get("addr") or ""
            dev["name"] = ((cfg.get("device") or {}).get("name")) or dev.get("name", "")
            dev["error"] = ""
        except AuthError as e:
            dev["error"] = str(e)
        except Exception as e:  # noqa: BLE001
            dev["error"] = f"query error: {e}"

    def scan(self):
        with self.lock:
            if self.scanning:
                return False
            self.scanning = True
            self.last_error = ""
        threading.Thread(target=self._scan_run, daemon=True).start()
        return True

    def _scan_run(self):
        try:
            hosts = []
            for net in self.subnets():
                hosts += [str(h) for h in net.hosts()]
            hosts = hosts[:MAX_HOSTS * 4]
            self.progress = [0, len(hosts)]
            found = {}

            def job(ip):
                d = self._probe(ip)
                self.progress[0] += 1
                return d

            with ThreadPoolExecutor(64) as ex:
                for d in ex.map(job, hosts):
                    if d:
                        found[d["id"]] = d
            with self.lock:
                for did, d in self.devices.items():
                    if did not in found:
                        d["online"] = False
                for did, d in found.items():
                    old = self.devices.get(did, {})
                    d["managed"] = old.get("managed", False)
                    d["restart_required"] = old.get("restart_required", False) and d["online"]
                    self.devices[did] = d
                self.last_scan = time.time()
                self._save()
            g2 = sum(1 for d in found.values() if d["gen"] >= 2)
            self.log(f"Shelly scan done: {len(found)} devices ({g2} Gen2+), {len(hosts)} addresses")
        except Exception as e:  # noqa: BLE001
            self.last_error = str(e)
            self.log(f"Shelly scan error: {e}")
        finally:
            self.scanning = False

    # ------------------------------------------------------------ műveletek
    def _set_one(self, did, enable):
        with self.lock:
            d = dict(self.devices.get(did) or {})
        if not d:
            return did, "unknown device"
        if d.get("gen", 1) < 2:
            return did, "Gen1 – not supported"
        target = self.target() if enable else None
        if enable and not target:
            return did, "cannot determine the HA IP address"
        try:
            res = http_json(d["ip"], "/rpc/Sys.SetConfig", {"config": {"debug": {"udp": {"addr": target}}}},
                            password=self.get_opts().get("shelly_password", ""))
            with self.lock:
                cur = self.devices[did]
                cur["udp_addr"] = target or ""
                cur["managed"] = bool(enable)
                cur["restart_required"] = bool(res.get("restart_required"))
                cur["error"] = ""
                cur["online"] = True
            return did, "ok"
        except AuthError as e:
            err = str(e)
        except Exception as e:  # noqa: BLE001
            err = f"error: {e}"
        with self.lock:
            self.devices[did]["error"] = err
        return did, err

    def set_udp(self, ids, enable):
        with ThreadPoolExecutor(16) as ex:
            results = dict(ex.map(lambda i: self._set_one(i, enable), ids))
        with self.lock:
            self._save()
        ok = sum(1 for v in results.values() if v == "ok")
        self.log(f"UDP target {'set' if enable else 'cleared'}: {ok}/{len(ids)} devices")
        return results

    def reboot(self, did):
        with self.lock:
            d = dict(self.devices.get(did) or {})
        if not d:
            raise ValueError("unknown device")
        http_json(d["ip"], "/rpc/Shelly.Reboot", {}, password=self.get_opts().get("shelly_password", ""))
        with self.lock:
            self.devices[did]["restart_required"] = False
            self._save()
        self.log(f"reboot: {did}")

    def guard_once(self):
        """Az app által bekapcsolt eszközöknél visszaállítja az elveszett UDP célt."""
        target = self.target()
        if not target:
            return
        with self.lock:
            managed = [dict(d) for d in self.devices.values() if d.get("managed") and d.get("gen", 1) >= 2]
        fixed = []
        for d in managed:
            # IP változhatott: ha nem válaszol, a következő keresés frissíti
            info = self._probe(d["ip"])
            if not info or info["id"] != d["id"]:
                with self.lock:
                    self.devices[d["id"]]["online"] = False
                continue
            with self.lock:
                cur = self.devices[d["id"]]
                for k in ("udp_addr", "name", "fw", "error", "last_seen", "online", "auth"):
                    if k in info:
                        cur[k] = info[k]
            if info.get("udp_addr", "") != target and not info.get("error"):
                if self._set_one(d["id"], True)[1] == "ok":
                    fixed.append(d["id"])
        with self.lock:
            self._save()
        if fixed:
            self.log(f"guard: UDP target restored on {', '.join(fixed)}")

    # ------------------------------------------------------------ lekérdezés
    def names(self):
        with self.lock:
            return {k: v.get("name", "") for k, v in self.devices.items() if v.get("name")}

    def snapshot(self):
        target = self.target()
        port = self.get_opts()["udp_port"]
        here = {target} | {f"{ip}:{port}" for ip in local_ips()}
        with self.lock:
            devs = []
            for d in self.devices.values():
                d = dict(d)
                if d.get("gen", 1) < 2:
                    d["status"] = "unsupported"
                elif not d.get("online"):
                    d["status"] = "offline"
                elif d.get("error"):
                    d["status"] = "error"
                elif d.get("udp_addr") in here:
                    d["status"] = "here"
                elif d.get("udp_addr"):
                    d["status"] = "elsewhere"
                else:
                    d["status"] = "off"
                devs.append(d)
        try:
            subnets = [str(n) for n in self.subnets()]
        except Exception as e:  # noqa: BLE001
            subnets = [f"error: {e}"]
        opts = self.get_opts()
        return {
            "devices": sorted(devs, key=lambda x: tuple(int(p) for p in x["ip"].split("."))),
            "scanning": self.scanning,
            "progress": self.progress,
            "last_scan": self.last_scan,
            "last_error": self.last_error,
            "target": target,
            "subnets": subnets,
            "guard": bool(opts.get("guard")),
            "guard_minutes": int(opts.get("guard_minutes", 30)),
            "has_password": bool(opts.get("shelly_password")),
        }
