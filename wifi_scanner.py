#!/usr/bin/env python3
'''
Home Wi-Fi Manager
------------------
Scan your own network, name your devices, mark the ones you trust,
and get alerted when a NEW unknown device shows up.
'''

import csv
import json
import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

DB_FILE = Path(__file__).with_name("wifi_devices.json")
SYSTEM = platform.system().lower()

# port -> (label, guess)
PORT_HINTS = [
    (62078, "Apple device (iPhone/iPad)"),
    (5357, "Windows PC"),
    (445, "Windows PC / NAS"),
    (8009, "Chromecast / Google TV"),
    (8008, "Chromecast / Google TV"),
    (554, "IP Camera"),
    (9100, "Printer"),
    (22, "Linux / Router / Raspberry Pi"),
    (443, "Web device (TV / Smart Home / Router)"),
    (80, "Web device (TV / Smart Home / Router)"),
]

# Small built-in vendor table (first 3 bytes of MAC). Extend as you like.
OUI = {
    "3C:5A:B4": "Google", "F4:F5:D8": "Google", "A4:77:33": "Google",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
    "00:1A:11": "Google", "FC:A1:83": "Amazon", "44:65:0D": "Amazon",
    "F0:D2:F1": "Amazon", "74:C2:46": "Amazon",
    "00:17:88": "Philips Hue", "18:B4:30": "Nest", "64:16:66": "Nest",
    "AC:BC:32": "Apple", "F0:18:98": "Apple", "A4:83:E7": "Apple",
    "3C:22:FB": "Apple", "D0:03:4B": "Apple", "BC:D0:74": "Apple",
    "00:50:56": "VMware", "08:00:27": "VirtualBox",
    "FC:F5:C4": "Espressif (IoT)", "24:6F:28": "Espressif (IoT)",
    "30:AE:A4": "Espressif (IoT)", "84:0D:8E": "Espressif (IoT)",
    "00:0C:29": "VMware", "B4:2E:99": "Giga-Byte", "00:E0:4C": "Realtek",
    "E8:48:B8": "TP-Link", "50:C7:BF": "TP-Link", "14:CC:20": "TP-Link",
    "C8:3A:35": "Tenda", "00:1D:7E": "Cisco-Linksys",
    "64:70:02": "TP-Link", "CC:2D:E0": "MikroTik",
    "8C:85:90": "Apple", "28:6A:BA": "Apple",
    "FC:64:BA": "Xiaomi", "64:09:80": "Xiaomi", "78:11:DC": "Xiaomi",
    "AC:5F:3E": "Samsung", "8C:77:12": "Samsung", "5C:0A:5B": "Samsung",
    "00:1E:C2": "Apple", "00:25:00": "Apple",
    "D8:BB:C1": "Micro-Star (MSI)", "9C:5C:8E": "ASUSTek", "2C:56:DC": "ASUSTek",
    "F8:32:E4": "ASUSTek", "70:85:C2": "ASRock", "00:1B:21": "Intel",
}


# ----------------------------------------------------------------- helpers
def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def load_db():
    if DB_FILE.exists():
        try:
            return json.loads(DB_FILE.read_text(encoding="utf-8"))
        except Exception:
            print("[!] Could not read database, starting fresh.")
    return {}


def save_db(db):
    DB_FILE.write_text(json.dumps(db, indent=2), encoding="utf-8")


def normalize_mac(mac):
    parts = re.split(r"[:-]", mac)
    return ":".join(p.zfill(2) for p in parts).upper()


def is_private_mac(mac):
    """Locally-administered bit set => randomized/private Wi-Fi address."""
    return bool(int(mac.split(":")[0], 16) & 0b10)


def vendor_of(mac):
    if is_private_mac(mac):
        return "Private/Random MAC (phone/tablet?)"
    return OUI.get(mac[:8], "Unknown vendor")


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))  # no packet is actually sent
        return s.getsockname()[0]
    except Exception:
        return "192.168.1.2"
    finally:
        s.close()


def ping(ip):
    if SYSTEM == "windows":
        cmd = ["ping", "-n", "1", "-w", "700", ip]
    elif SYSTEM == "darwin":
        cmd = ["ping", "-c", "1", "-W", "700", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
    try:
        subprocess.run(cmd, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=3)
    except Exception:
        pass


def read_arp():
    try:
        out = subprocess.check_output(["arp", "-a"], stderr=subprocess.DEVNULL
                                      ).decode("utf-8", errors="ignore")
    except Exception as e:
        print(f"[-] Could not run arp: {e}")
        return {}
    pat = re.compile(
        r"(\d{1,3}(?:\.\d{1,3}){3})\)?\s+(?:at\s+)?"
        r"([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})")
    found = {}
    for ip, mac in pat.findall(out):
        mac = normalize_mac(mac)
        if (mac == "FF:FF:FF:FF:FF:FF" or mac.startswith("01:00:5E")
                or ip.startswith(("224.", "239.", "127.")) or ip.endswith(".255")):
            continue
        found[ip] = mac
    return found


def hostname_of(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def guess_type(ip):
    for port, label in PORT_HINTS:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.4)
                if s.connect_ex((ip, port)) == 0:
                    return label
        except Exception:
            pass
    return "Unknown"


# -------------------------------------------------------------------- scan
def scan(db):
    me = local_ip()
    base = ".".join(me.split(".")[:3])
    print(f"\n[+] Your IP: {me}  |  Scanning {base}.1-254 ...")

    with ThreadPoolExecutor(max_workers=64) as ex:
        list(ex.map(ping, [f"{base}.{i}" for i in range(1, 255)]))

    arp = {ip: mac for ip, mac in read_arp().items() if ip.startswith(base + ".")}
    print(f"[+] {len(arp)} device(s) responded. Identifying them ...")

    with ThreadPoolExecutor(max_workers=32) as ex:
        names = dict(zip(arp, ex.map(hostname_of, arp)))
        types = dict(zip(arp, ex.map(guess_type, arp)))

    seen_now = set()
    results = []
    for ip, mac in sorted(arp.items(), key=lambda x: tuple(map(int, x[0].split(".")))):
        seen_now.add(mac)
        is_new = mac not in db
        rec = db.setdefault(mac, {"nickname": "", "trusted": False,
                                  "first_seen": now()})
        rec.update(ip=ip, last_seen=now(), hostname=names[ip],
                   vendor=vendor_of(mac), type=types[ip], online=True)
        results.append((ip, mac, rec, is_new, ip == me))

    gone = []
    for mac, rec in db.items():
        if mac not in seen_now:
            if rec.get("online"):
                gone.append(rec)
            rec["online"] = False

    save_db(db)
    return results, gone


# ----------------------------------------------------------------- display
def status(rec, is_new, is_me):
    if is_me:
        return "YOU"
    if is_new:
        return "NEW!"
    return "trusted" if rec["trusted"] else "unverified"


def show(results, gone):
    print("\n" + "=" * 112)
    print(f"{'#':<4}{'IP':<16}{'MAC':<19}{'Name':<22}{'Vendor / Type':<46}{'Status'}")
    print("=" * 112)
    for i, (ip, mac, rec, is_new, me) in enumerate(results, 1):
        name = rec["nickname"] or rec["hostname"] or "-"
        info = f"{rec['vendor']} | {rec['type']}"
        print(f"{i:<4}{ip:<16}{mac:<19}{name[:20]:<22}{info[:44]:<46}"
              f"{status(rec, is_new, me)}")
    print("=" * 112)

    new = [r for r in results if r[3] and not r[4]]
    unver = [r for r in results if not r[2]["trusted"] and not r[4]]
    print(f"[+] Online: {len(results)} | New: {len(new)} | "
          f"Not yet trusted: {len(unver)}")
    if new:
        print("[!] NEW device(s) joined your network - check they are yours!")
    for rec in gone:
        print(f"[i] Went offline: {rec['nickname'] or rec['hostname'] or rec['ip']}")


def pick(results, prompt):
    try:
        n = int(input(prompt).strip())
        return results[n - 1][1]
    except (ValueError, IndexError):
        print("[-] Invalid number.")
        return None


def export_csv(db):
    path = DB_FILE.with_name("wifi_devices.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["MAC", "IP", "Nickname", "Hostname", "Vendor", "Type",
                    "Trusted", "Online", "First seen", "Last seen"])
        for mac, r in db.items():
            w.writerow([mac, r.get("ip"), r["nickname"], r.get("hostname"),
                        r.get("vendor"), r.get("type"), r["trusted"],
                        r.get("online"), r["first_seen"], r.get("last_seen")])
    print(f"[+] Exported to {path}")


# -------------------------------------------------------------------- main
def main():
    db = load_db()
    results, gone = scan(db)
    show(results, gone)

    while True:
        print("\n[1] Rescan  [2] Name a device  [3] Trust / untrust  "
              "[4] Trust ALL current  [5] Export CSV  [6] Quit")
        choice = input("> ").strip()
        if choice == "1":
            results, gone = scan(db)
            show(results, gone)
        elif choice == "2":
            mac = pick(results, "Device # to name: ")
            if mac:
                db[mac]["nickname"] = input("Nickname (e.g. 'Dad's phone'): ").strip()
                save_db(db)
                print("[+] Saved.")
        elif choice == "3":
            mac = pick(results, "Device # to toggle trust: ")
            if mac:
                db[mac]["trusted"] = not db[mac]["trusted"]
                save_db(db)
                print(f"[+] Trusted = {db[mac]['trusted']}")
        elif choice == "4":
            if input("Trust every device currently listed? (y/n): ").lower() == "y":
                for _, mac, *_ in results:
                    db[mac]["trusted"] = True
                save_db(db)
                print("[+] Done.")
        elif choice == "5":
            export_csv(db)
        elif choice == "6":
            break
        else:
            print("[-] Choose 1-6.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nBye!")