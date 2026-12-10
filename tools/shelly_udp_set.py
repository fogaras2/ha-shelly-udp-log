#!/usr/bin/env python3
"""Shelly Gen2+ eszközök UDP debug céljának tömeges beállítása.

Használat (a saját gépedről, ugyanazon a hálózaton):
  python shelly_udp_set.py --scan 192.168.1.0/24 --target 192.168.1.10:5514
  python shelly_udp_set.py --ips ips.txt --target 192.168.1.10:5514 --password TITOK
  python shelly_udp_set.py --scan 192.168.1.0/24 --off          # kikapcsolás
  python shelly_udp_set.py --scan 192.168.1.0/24 --status       # csak lekérdezés

Gen1 eszközöket kihagyja (azokon nincs UDP debug). Jelszavas eszközhöz
--password kell (felhasználó: admin, SHA-256 digest). Függőség: requests.
"""
import argparse
import ipaddress
import sys
from concurrent.futures import ThreadPoolExecutor

try:
    import requests
    from requests.auth import HTTPDigestAuth
except ImportError:
    sys.exit("Hiányzik a requests csomag: pip install requests")

TIMEOUT = 3


def probe(ip):
    try:
        r = requests.get(f"http://{ip}/shelly", timeout=TIMEOUT)
        info = r.json()
    except Exception:  # noqa: BLE001
        return None
    gen = int(info.get("gen") or 1)  # Gen1 /shelly válaszában nincs "gen" mező
    return {"ip": ip, "id": info.get("id") or info.get("mac", "?"), "model": info.get("model") or info.get("type", "?"),
            "gen": gen, "auth": bool(info.get("auth_en") or info.get("auth"))}


def rpc(dev, method, params, password):
    auth = HTTPDigestAuth("admin", password) if dev["auth"] and password else None
    r = requests.post(f"http://{dev['ip']}/rpc/{method}", json=params, auth=auth, timeout=TIMEOUT)
    if r.status_code == 401:
        raise RuntimeError("jelszó kell vagy hibás")
    r.raise_for_status()
    return r.json()


def handle(dev, args):
    if dev["gen"] < 2:
        return f"KIHAGYVA  {dev['ip']:15} {dev['id']} (Gen1)"
    try:
        if args.status:
            cfg = rpc(dev, "Sys.GetConfig", {}, args.password)
            addr = (cfg.get("debug", {}).get("udp") or {}).get("addr")
            return f"ÁLLAPOT   {dev['ip']:15} {dev['id']:35} udp={addr}"
        addr = None if args.off else args.target
        res = rpc(dev, "Sys.SetConfig", {"config": {"debug": {"udp": {"addr": addr}}}}, args.password)
        if res.get("restart_required"):
            if args.reboot:
                rpc(dev, "Shelly.Reboot", {}, args.password)
                return f"OK+REBOOT {dev['ip']:15} {dev['id']}"
            return f"OK (újraindítás kell) {dev['ip']:15} {dev['id']}"
        return f"OK        {dev['ip']:15} {dev['id']} -> {addr}"
    except Exception as e:  # noqa: BLE001
        return f"HIBA      {dev['ip']:15} {dev['id']}: {e}"


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--scan", help="alhálózat, pl. 192.168.1.0/24")
    src.add_argument("--ips", help="szövegfájl, soronként egy IP")
    act = p.add_mutually_exclusive_group(required=True)
    act.add_argument("--target", help="gyűjtő címe, pl. 192.168.1.10:5514")
    act.add_argument("--off", action="store_true", help="UDP log kikapcsolása")
    act.add_argument("--status", action="store_true", help="csak a jelenlegi beállítás lekérdezése")
    p.add_argument("--password", help="Shelly jelszó (admin)")
    p.add_argument("--reboot", action="store_true", help="újraindítja, ha az eszköz kéri")
    p.add_argument("--yes", action="store_true", help="ne kérdezzen rá a módosításra")
    args = p.parse_args()

    if args.scan:
        ips = [str(h) for h in ipaddress.ip_network(args.scan, strict=False).hosts()]
    else:
        with open(args.ips, encoding="utf-8") as f:
            ips = [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]

    print(f"{len(ips)} cím vizsgálata…")
    with ThreadPoolExecutor(64) as ex:
        devs = [d for d in ex.map(probe, ips) if d]
    devs.sort(key=lambda d: ipaddress.ip_address(d["ip"]))
    g2 = [d for d in devs if d["gen"] >= 2]
    print(f"Talált Shelly: {len(devs)} (ebből Gen2+: {len(g2)})")
    if not devs:
        return

    if not args.status and not args.yes:
        what = "KIKAPCSOLÁS" if args.off else f"cél = {args.target}"
        if input(f"{len(g2)} eszközön: {what}. Mehet? [i/N] ").strip().lower() not in ("i", "igen", "y"):
            print("Megszakítva.")
            return

    with ThreadPoolExecutor(16) as ex:
        for line in ex.map(lambda d: handle(d, args), devs):
            print(line)


if __name__ == "__main__":
    main()
