#!/usr/bin/env python3
"""Pantau Jaringan - dashboard monitoring jaringan sederhana.

Cara pakai:
    pip install psutil        (opsional, untuk grafik bandwidth komputer ini)
    python pantau_jaringan.py
Lalu buka http://localhost:8000 di browser.

Ubah daftar TARGETS di bawah sesuai perangkat di jaringanmu.
Butuh Python 3.8+ dan perintah `ping` bawaan sistem.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import psutil
except ImportError:
    psutil = None

# Dijalankan tanpa jendela (pythonw atau exe --noconsole): stdout/stderr tidak ada, print() akan error.
HAS_CONSOLE = sys.stdout is not None
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w")


def popup(msg):
    """Tampilkan pesan. Tanpa jendela hitam, pesan penting keluar sebagai kotak dialog Windows."""
    print(msg)
    if not HAS_CONSOLE and os.name == "nt":
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(0, msg, "Pantau Jaringan", 0x40)
        except Exception:
            pass

# ---------------------------------------------------------------- pengaturan
DEFAULT_TARGETS = [
    ("Router utama", "192.168.1.1"),
    ("Google DNS", "8.8.8.8"),
    ("Cloudflare DNS", "1.1.1.1"),
    ("Komputer ini", "127.0.0.1"),
]
HOST = os.environ.get("HOST", "127.0.0.1")   # hanya komputer ini. Isi HOST=0.0.0.0 supaya HP di Wi-Fi yang sama bisa membuka
PORT = int(os.environ.get("PORT", "8000"))
INTERVAL = 2       # detik antar ping
HISTORY = 120      # jumlah titik yang disimpan
BW_INTERVAL = 1    # detik antar sampel bandwidth (grafik lalu lintas)
BW_HISTORY = 300   # 5 menit riwayat bandwidth
# ------------------------------------------------------------------------------

def base_dir():
    if getattr(sys, "frozen", False):          # saat dijalankan sebagai .exe
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def load_targets():
    """Baca targets.txt (satu baris: Nama,IP). Kalau tidak ada, pakai daftar bawaan."""
    path = os.path.join(base_dir(), "targets.txt")
    found = []
    if os.path.exists(path):
        with open(path, encoding="utf-8-sig") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                name, _, host = line.partition(",")
                if host.strip():
                    found.append((name.strip() or host.strip(), host.strip()))
    return found or DEFAULT_TARGETS


TARGETS = load_targets()

lock = threading.Lock()
state = {host: {"hist": deque(maxlen=HISTORY)} for _, host in TARGETS}
bw = {"ts": deque(maxlen=BW_HISTORY), "dn": deque(maxlen=BW_HISTORY), "up": deque(maxlen=BW_HISTORY)}
bw_tot = {"dn": 0, "up": 0}   # total byte sejak aplikasi dibuka

LAT_RE = re.compile(r"(?:time|waktu)\s*[=<]\s*([\d.,]+)\s*ms", re.I)


def ping_once(host, wait=2):
    """Kirim 1 ping, kembalikan latensi dalam ms, atau None kalau gagal."""
    if sys.platform.startswith("win"):
        cmd, flags = ["ping", "-n", "1", "-w", str(wait * 1000), host], 0x08000000  # tanpa jendela
    elif sys.platform == "darwin":
        cmd, flags = ["ping", "-c", "1", "-W", str(wait * 1000), host], 0
    else:
        cmd, flags = ["ping", "-c", "1", "-W", str(wait), host], 0
    start = time.perf_counter()
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                           timeout=6, creationflags=flags)
    except (OSError, subprocess.SubprocessError):
        return None
    elapsed = (time.perf_counter() - start) * 1000
    out = r.stdout or ""
    if r.returncode != 0:
        return None
    if sys.platform.startswith("win") and "TTL=" not in out.upper():
        return None  # Windows: balasan "host unreachable" tetap kode 0
    m = LAT_RE.search(out)
    if m:
        return float(m.group(1).replace(",", "."))
    return round(elapsed, 1)


def ping_loop():
    while True:
        started = time.time()
        results = {}

        def work(h):
            results[h] = ping_once(h)

        threads = [threading.Thread(target=work, args=(h,), daemon=True) for _, h in TARGETS]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        ts = time.time()
        with lock:
            for h, v in results.items():
                st = state[h]
                st["hist"].append((ts, v))
                st["n"] = st.get("n", 0) + 1
                if v is not None:
                    st["ok"] = st.get("ok", 0) + 1
                    st["sum"] = st.get("sum", 0.0) + v
                    st["max"] = max(st.get("max", 0.0), v)
                    st["min"] = min(st.get("min", 1e9), v)
        time.sleep(max(0.0, INTERVAL - (time.time() - started)))


def bw_loop():
    if psutil is None:
        return
    prev, prev_t = psutil.net_io_counters(), time.time()
    while True:
        time.sleep(BW_INTERVAL)
        cur, now = psutil.net_io_counters(), time.time()
        dt = max(now - prev_t, 0.001)
        dn = max(0.0, (cur.bytes_recv - prev.bytes_recv) * 8 / dt / 1e6)
        up = max(0.0, (cur.bytes_sent - prev.bytes_sent) * 8 / dt / 1e6)
        d_rx, d_tx = max(0, cur.bytes_recv - prev.bytes_recv), max(0, cur.bytes_sent - prev.bytes_sent)
        prev, prev_t = cur, now
        with lock:
            bw_tot["dn"] += d_rx
            bw_tot["up"] += d_tx
            bw["ts"].append(now)
            bw["dn"].append(round(dn, 3))
            bw["up"].append(round(up, 3))


def snapshot():
    with lock:
        targets = []
        for name, host in TARGETS:
            h = [v for _, v in state[host]["hist"]]
            recent = h[-20:]
            ok = [v for v in recent if v is not None]
            loss = (len(recent) - len(ok)) / len(recent) * 100 if recent else 0.0
            st = state[host]
            n, okc = st.get("n", 0), st.get("ok", 0)
            targets.append({
                "name": name, "host": host, "seen": bool(h),
                "last": h[-1] if h else None,
                "avg": sum(ok) / len(ok) if ok else None,
                "loss": round(loss, 1), "hist": h[-60:],
                "avg_all": st["sum"] / okc if okc else None,
                "min": st.get("min") if okc else None,
                "max": st.get("max") if okc else None,
                "uptime": okc * 100.0 / n if n else None,
            })
        return {
            "interval": INTERVAL, "targets": targets,
            "bw": {"ok": psutil is not None, "ts": list(bw["ts"]),
                   "dn": list(bw["dn"]), "up": list(bw["up"]),
                   "tot_dn": bw_tot["dn"], "tot_up": bw_tot["up"]},
        }


# ------------------------------------------------- pindai perangkat tersambung
NOWIN = 0x08000000 if sys.platform.startswith("win") else 0
ARP_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}).*?((?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})")
scan_state = {"scanning": False, "done": 0, "total": 0, "finished": None,
              "devices": [], "subnet": "", "error": ""}


def local_ip():
    """IP komputer ini di jaringan lokal (tidak mengirim data apa pun)."""
    for probe in ("8.8.8.8", "10.255.255.255"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((probe, 80))
            ip = s.getsockname()[0]
            if not ip.startswith("127."):
                return ip
        except OSError:
            pass
        finally:
            s.close()
    return None


def parse_ssid(text):
    m = re.search(r"^\s*SSID\s*:\s*(.+?)\s*$", text or "", re.M)
    return m.group(1) if m else ""


def wifi_name():
    """Nama Wi-Fi yang sedang dipakai (hanya Windows)."""
    if not sys.platform.startswith("win"):
        return ""
    try:
        r = subprocess.run(["netsh", "wlan", "show", "interfaces"], capture_output=True, text=True,
                           errors="replace", timeout=5, creationflags=NOWIN)
    except (OSError, subprocess.SubprocessError):
        return ""
    return parse_ssid(r.stdout)


def local_network(ip):
    """Jaringan lokal. Pakai subnet mask asli kalau psutil ada, kalau tidak /24."""
    prefix = 24
    if psutil is not None:
        try:
            for addrs in psutil.net_if_addrs().values():
                for a in addrs:
                    if a.family == socket.AF_INET and a.address == ip and a.netmask:
                        prefix = ipaddress.IPv4Network("0.0.0.0/" + a.netmask).prefixlen
        except Exception:
            pass
    if prefix < 22 or prefix > 30:   # terlalu besar atau kecil: pakai /24
        prefix = 24
    return ipaddress.ip_network("%s/%d" % (ip, prefix), strict=False)


def read_arp():
    cmds = [["arp", "-an"], ["ip", "neigh"]] if sys.platform.startswith("linux") else [["arp", "-a"]]
    out = ""
    for c in cmds:
        try:
            r = subprocess.run(c, capture_output=True, text=True, errors="replace",
                               timeout=8, creationflags=NOWIN)
            out += (r.stdout or "") + "\n"
        except (OSError, subprocess.SubprocessError):
            pass
    return out


def parse_arp(text, network):
    """Ambil pasangan IP -> MAC dari keluaran `arp -a` (Windows/Mac) atau `arp -an`/`ip neigh` (Linux)."""
    found = {}
    for line in text.splitlines():
        low = line.lower()
        if "incomplete" in low or "failed" in low:
            continue
        m = ARP_RE.search(line)
        if not m:
            continue
        ip, mac = m.group(1), m.group(2).lower().replace("-", ":")
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr not in network or addr in (network.network_address, network.broadcast_address):
            continue
        if mac == "ff:ff:ff:ff:ff:ff" or mac.startswith(("01:00:5e", "33:33")):
            continue
        found[ip] = mac
    return found


def is_private_mac(mac):
    """HP modern memakai MAC acak: bit 'locally administered' menyala."""
    return bool(mac) and mac[1] in "26ae"


NB_RE = re.compile(r"^\s*(\S+)\s+<00>\s+(\S+)", re.M)


def parse_nbtstat(text):
    """Ambil nama komputer (NetBIOS) dari keluaran `nbtstat -A`. Baris GROUP (nama workgroup) dilewati."""
    for m in NB_RE.finditer(text or ""):
        if m.group(2).upper() not in ("GROUP", "GRUP"):
            return m.group(1)
    return ""


def netbios_name(ip):
    """Hanya Windows: tanya nama komputer lewat NetBIOS. Berguna untuk PC Windows, printer, NAS."""
    if not sys.platform.startswith("win"):
        return ""
    try:
        r = subprocess.run(["nbtstat", "-A", ip], capture_output=True, text=True,
                           errors="replace", timeout=4, creationflags=NOWIN)
    except (OSError, subprocess.SubprocessError):
        return ""
    return parse_nbtstat(r.stdout)


def resolve(ip):
    try:
        full = socket.gethostbyaddr(ip)[0]
        # beberapa sistem mengembalikan IP itu sendiri sebagai "nama": jangan dipakai (hasilnya jadi "10")
        name = "" if re.fullmatch(r"[\d.]+", full) else full.split(".")[0]
        if name:
            return name
    except Exception:
        pass
    return netbios_name(ip)


def run_scan():
    err = ""
    try:
        ip = local_ip()
        if not ip:
            raise RuntimeError("Tidak ada koneksi jaringan. Sambungkan ke Wi-Fi atau kabel LAN dulu.")
        net = local_network(ip)
        hosts = [str(h) for h in net.hosts() if str(h) != ip]
        with lock:
            scan_state.update(total=len(hosts), done=0, subnet=str(net))
        lat = {}

        def probe(h):
            lat[h] = ping_once(h, wait=1)
            with lock:
                scan_state["done"] += 1

        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=48) as ex:
            list(ex.map(probe, hosts))

        macs = parse_arp(read_arp(), net)
        live = {h for h, v in lat.items() if v is not None} | set(macs)
        live.discard(ip)

        names = {}

        def rn(h):
            names[h] = resolve(h)

        ths = [threading.Thread(target=rn, args=(h,), daemon=True) for h in live]
        for t in ths:
            t.start()
        deadline = time.time() + 9
        for t in ths:
            t.join(max(0.0, deadline - time.time()))

        devices = [{"ip": ip, "name": socket.gethostname(), "mac": "", "private": False,
                    "ping": None, "me": True}]
        for h in live:
            mac = macs.get(h, "")
            devices.append({"ip": h, "name": names.get(h, ""), "mac": mac,
                            "private": is_private_mac(mac), "ping": lat.get(h), "me": False})
        # MAC yang sama untuk banyak IP biasanya berarti router menjawab ARP atas nama perangkat lain
        # (proxy ARP / isolasi klien di Wi-Fi publik), jadi MAC itu bukan milik perangkatnya.
        from collections import Counter
        cnt = Counter(d["mac"] for d in devices if d["mac"])
        for d in devices:
            d["shared"] = cnt.get(d["mac"], 1) if d["mac"] else 1
        devices.sort(key=lambda d: ipaddress.ip_address(d["ip"]))
        with lock:
            scan_state["devices"] = devices
            scan_state["finished"] = time.time()
        record_seen(devices)
    except Exception as e:
        err = str(e) or e.__class__.__name__
    finally:
        with lock:
            scan_state["error"] = err
            scan_state["scanning"] = False


def start_scan():
    with lock:
        if scan_state["scanning"]:
            return False
        scan_state["scanning"] = True
        scan_state["error"] = ""
    threading.Thread(target=run_scan, daemon=True).start()
    return True


def scan_snapshot():
    known = load_known()
    seen = seen_copy()
    with lock:
        mon = {h: n for n, h in TARGETS}
        s = dict(scan_state)
        devs = []
        here = set()
        for d in scan_state["devices"]:
            alias = match_known(d, known)
            key = _device_key(d)
            here.add(key)
            sv = seen.get(key, {})
            devs.append(dict(d, monitored=mon.get(d["ip"]), alias=alias, known=bool(alias) or d["me"],
                             first=sv.get("first"), last=sv.get("last")))
        s["devices"] = devs
        s["known_mode"] = bool(known)
    gone = []
    for key, v in seen.items():
        if key in here or time.time() - v.get("last", 0) > 30 * 86400:
            continue
        alias = match_known({"ip": v.get("ip", ""), "mac": v.get("mac", ""), "shared": 1}, known)
        gone.append({"key": key, "ip": v.get("ip", ""), "mac": v.get("mac", ""), "name": v.get("name", ""),
                     "alias": alias, "first": v.get("first"), "last": v.get("last")})
    gone.sort(key=lambda g: g.get("last") or 0, reverse=True)
    s["gone"] = gone[:24]
    return s


def add_target(name, host):
    """Tambah perangkat ke pemantauan dan simpan ke targets.txt."""
    try:
        host = str(ipaddress.ip_address(host.strip()))
    except ValueError:
        return False, "IP tidak valid"
    name = re.sub(r"[,\r\n]", " ", name or "").strip() or host
    with lock:
        if host in state:
            return True, "sudah dipantau"
        TARGETS.append((name, host))
        state[host] = {"hist": deque(maxlen=HISTORY)}
        snapshot_targets = list(TARGETS)
    path = os.path.join(base_dir(), "targets.txt")
    try:
        if os.path.exists(path):
            with open(path, "rb") as f:
                data = f.read()
            prefix = "" if (not data or data.endswith(b"\n")) else "\n"
            with open(path, "a", encoding="utf-8") as f:
                f.write("%s%s,%s\n" % (prefix, name, host))
        else:
            with open(path, "w", encoding="utf-8") as f:
                for n, h in snapshot_targets:
                    f.write("%s,%s\n" % (n, h))
    except OSError:
        pass
    return True, "ok"


# ----------------------------------------------- nama perangkat buatan sendiri
KNOWN_FILE = "perangkat.txt"
MAC_ONLY = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")
_known_cache = {"mtime": None, "data": {}}


def norm_key(k):
    k = k.strip()
    return k.lower().replace("-", ":") if MAC_ONLY.match(k) else k


def known_path():
    return os.path.join(base_dir(), KNOWN_FILE)


def load_known():
    """Baca perangkat.txt: satu baris `MAC atau IP,Nama`. Hasilnya {kunci: nama}."""
    path = known_path()
    try:
        m = os.path.getmtime(path)
    except OSError:
        _known_cache.update(mtime=None, data={})
        return {}
    if m != _known_cache["mtime"]:
        data = {}
        try:
            with open(path, encoding="utf-8-sig") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    key, _, name = line.partition(",")
                    key = norm_key(key)
                    if key:
                        data[key] = name.strip() or key
        except OSError:
            return _known_cache["data"]
        _known_cache.update(mtime=m, data=data)
    return _known_cache["data"]


def match_known(d, known):
    """Nama buatan sendiri untuk perangkat ini, atau None. IP dicek dulu; MAC hanya kalau tidak kembar."""
    if not known:
        return None
    if d["ip"] in known:
        return known[d["ip"]]
    mac = d.get("mac")
    if mac and d.get("shared", 1) < 2 and mac in known:
        return known[mac]
    return None


def save_known(key, name):
    """Simpan atau perbarui satu baris di perangkat.txt (komentar dan baris lain dibiarkan)."""
    key = norm_key(key)
    name = re.sub(r"[\r\n]", " ", name or "").strip() or key
    path = known_path()
    if os.path.exists(path):
        with open(path, encoding="utf-8-sig") as f:
            lines = f.read().splitlines()
    else:
        lines = ["# Perangkat yang kamu kenali. Satu baris satu perangkat, format: MAC atau IP,Nama",
                 "# Contoh: f0:9f:c2:aa:bb:cc,Router kantor    atau    10.5.50.23,HP Rina",
                 "# Perangkat yang tidak ada di daftar ini ditandai ASING di dasbor."]
    done = False
    for i, line in enumerate(lines):
        t = line.strip()
        if t and not t.startswith("#") and norm_key(t.partition(",")[0]) == key:
            lines[i] = "%s,%s" % (key, name)
            done = True
    if not done:
        lines.append("%s,%s" % (key, name))
    with open(path, "w", encoding="utf-8", newline="\r\n") as f:
        f.write("\n".join(lines) + "\n")
    _known_cache["mtime"] = None
    return key


# ----------------------------------------------------- tes kecepatan internet
SPEED_SERVERS = [
    {"name": "Cloudflare", "down": "https://speed.cloudflare.com/__down?bytes=%d", "up": "https://speed.cloudflare.com/__up"},
    {"name": "Tele2", "down": "http://speedtest.tele2.net/10MB.zip", "up": "http://speedtest.tele2.net/upload.php"},
]
SPEED_DOWN_SECONDS = 8
SPEED_UP_SECONDS = 6
SPEED_WORKERS = 4
SPEED_UA = "PantauJaringan/2.4"
speed_state = {"running": False, "stage": "", "result": None, "phase": "", "ld": 0.0, "lu": 0.0}


def _sampler(c, stop, key):
    """Perbarui kecepatan sesaat (Mbps, jendela sekitar 1 detik) supaya meter bisa bergerak selama tes."""
    def run():
        hist = [(time.time(), 0)]
        while time.time() < stop:
            time.sleep(0.25)
            now, n = time.time(), c.n
            hist.append((now, n))
            hist[:] = [h for h in hist if now - h[0] <= 1.0] or hist[-1:]
            dt = now - hist[0][0]
            if dt > 0:
                with lock:
                    speed_state[key] = (n - hist[0][1]) * 8 / dt / 1e6
    threading.Thread(target=run, daemon=True).start()


class _Counter:
    def __init__(self):
        self.n, self._l = 0, threading.Lock()

    def add(self, k):
        with self._l:
            self.n += k


def _down_url(sv):
    return sv["down"] % 10000000 if "%d" in sv["down"] else sv["down"]


def _tcp_latency(url, tries=3):
    from urllib.parse import urlparse
    u = urlparse(url)
    port = u.port or (443 if u.scheme == "https" else 80)
    vals = []
    for _ in range(tries):
        t = time.perf_counter()
        try:
            with socket.create_connection((u.hostname, port), timeout=4):
                pass
            vals.append((time.perf_counter() - t) * 1000)
        except OSError:
            pass
    vals.sort()
    return vals[len(vals) // 2] if vals else None


def measure_download(sv):
    """Unduh dari beberapa koneksi sekaligus. Satu detik pertama dibuang (pemanasan koneksi)."""
    import urllib.request
    url, c, errs = _down_url(sv), _Counter(), []
    stop = time.time() + SPEED_DOWN_SECONDS

    def work():
        while time.time() < stop:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": SPEED_UA, "Cache-Control": "no-cache"})
                with urllib.request.urlopen(req, timeout=8) as r:
                    while time.time() < stop:
                        b = r.read(65536)
                        if not b:
                            break
                        c.add(len(b))
            except Exception as e:
                errs.append(e)
                return

    ths = [threading.Thread(target=work, daemon=True) for _ in range(SPEED_WORKERS)]
    t0 = time.time()
    _sampler(c, stop, "ld")
    for t in ths:
        t.start()
    time.sleep(min(1.0, SPEED_DOWN_SECONDS / 4))
    t_mark, n_mark = time.time(), c.n
    for t in ths:
        t.join(SPEED_DOWN_SECONDS + 10)
    t1, n1 = time.time(), c.n
    if n1 <= 0:
        return None, (str(errs[0]) if errs else "tidak ada data")
    if t1 - t_mark >= 1.0 and n1 > n_mark:
        return (n1 - n_mark) * 8 / (t1 - t_mark) / 1e6, None
    return n1 * 8 / max(t1 - t0, 0.001) / 1e6, None


def measure_upload(sv):
    import urllib.request
    payload, c, errs = os.urandom(1000000), _Counter(), []
    stop = time.time() + SPEED_UP_SECONDS

    def work():
        while time.time() < stop:
            try:
                req = urllib.request.Request(sv["up"], data=payload, method="POST", headers={
                    "User-Agent": SPEED_UA, "Content-Type": "application/octet-stream"})
                with urllib.request.urlopen(req, timeout=15) as r:
                    r.read(1024)
                c.add(len(payload))
            except Exception as e:
                errs.append(e)
                return

    ths = [threading.Thread(target=work, daemon=True) for _ in range(SPEED_WORKERS)]
    t0 = time.time()
    _sampler(c, stop, "lu")
    for t in ths:
        t.start()
    for t in ths:
        t.join(SPEED_UP_SECONDS + 20)
    dt = max(time.time() - t0, 0.001)
    if c.n <= 0:
        return None, (str(errs[0]) if errs else "tidak ada data")
    return c.n * 8 / dt / 1e6, None


def speed_test(progress=None):
    """Ukur latensi, unduh, dan unggah. Mencoba server berikutnya kalau yang pertama gagal."""
    res = {"time": time.time(), "server": "", "down": None, "up": None, "latency": None, "error": ""}

    def say(msg):
        with lock:
            speed_state["stage"] = msg
            speed_state["phase"] = "up" if msg.startswith("unggah") else "down" if msg.startswith("unduh") else "ping"
        if progress:
            progress(msg)

    last = ""
    with lock:
        speed_state.update(ld=0.0, lu=0.0, phase="ping")
    for sv in SPEED_SERVERS:
        say("latensi ke %s" % sv["name"])
        lat = _tcp_latency(_down_url(sv))
        say("unduh (%s)" % sv["name"])
        d, err = measure_download(sv)
        if d is None:
            last = "%s: %s" % (sv["name"], err)
            continue
        with lock:
            speed_state["ld"] = d
        say("unggah (%s)" % sv["name"])
        u, _ = measure_upload(sv)
        with lock:
            speed_state["lu"] = u or 0.0
        res.update(server=sv["name"], down=d, up=u, latency=lat, error="")
        return res
    res["error"] = last or "tidak ada server yang menjawab"
    return res


def start_speed_test():
    with lock:
        if speed_state["running"]:
            return False
        speed_state["running"] = True

    def run():
        try:
            r = speed_test()
        except Exception as e:
            r = {"time": time.time(), "server": "", "down": None, "up": None, "latency": None, "error": str(e)}
        speedlog_append(r)
        with lock:
            speed_state["result"] = r
            speed_state["running"] = False
            speed_state["stage"] = ""
            speed_state["phase"] = ""
            speed_state["ended"] = time.time()

    threading.Thread(target=run, daemon=True).start()
    return True


def speed_snapshot():
    with lock:
        return dict(speed_state)


STARTED = time.time()
HIST_FILE = "riwayat_jaringan.csv"
HIST_INTERVAL = 60          # detik antar catatan riwayat
HIST_KEEP_DAYS = 30
HIST_HEAD = "epoch,waktu,unduh_mbps,unggah_mbps,unduh_maks_mbps,latensi_ms,loss_persen,target_online,target_total,perangkat"
history = []                # tiap baris: [epoch, dn, up, dn_maks, lat, loss, online, total, perangkat]
hist_lock = threading.Lock()
RANGES = {"1j": (3600, 60), "24j": (86400, 600), "7h": (7 * 86400, 3600), "30h": (30 * 86400, 6 * 3600)}


def _hist_path():
    return os.path.join(base_dir(), HIST_FILE)


def _num(v):
    try:
        return float(v) if v not in ("", None) else None
    except ValueError:
        return None


def history_load():
    """Baca riwayat dari CSV (maksimal HIST_KEEP_DAYS hari). File dirapikan kalau ada baris kedaluwarsa."""
    rows, stale = [], False
    limit = time.time() - HIST_KEEP_DAYS * 86400
    try:
        with open(_hist_path(), encoding="utf-8-sig") as f:
            for i, line in enumerate(f):
                if i == 0 and line.startswith("epoch"):
                    continue
                c = line.strip().split(",")
                if len(c) < 10:
                    continue
                ep = _num(c[0])
                if ep is None:
                    continue
                if ep < limit:
                    stale = True
                    continue
                rows.append([ep] + [_num(x) for x in c[2:10]])
    except OSError:
        pass
    with hist_lock:
        history[:] = rows
    if stale:
        _hist_rewrite()


def _hist_line(r):
    f = lambda v, n=2: "" if v is None else ("%.*f" % (n, v) if isinstance(v, float) and n else str(int(v)))
    return "%d,%s,%s,%s,%s,%s,%s,%s,%s,%s" % (r[0], time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[0])),
        f(r[1]), f(r[2]), f(r[3]), f(r[4], 1), f(r[5], 1), f(r[6], 0), f(r[7], 0), f(r[8], 0))


def _hist_rewrite():
    try:
        with hist_lock:
            rows = list(history)
        with open(_hist_path(), "w", encoding="utf-8-sig", newline="") as f:
            f.write(HIST_HEAD + "\r\n")
            for r in rows:
                f.write(_hist_line(r) + "\r\n")
    except OSError:
        pass


def history_sample(now=None):
    """Rangkum HIST_INTERVAL detik terakhir menjadi satu baris riwayat."""
    now = now or time.time()
    since = now - HIST_INTERVAL
    with lock:
        ts, dn, up = list(bw["ts"]), list(bw["dn"]), list(bw["up"])
        pairs = [(i, d, u) for i, (t, d, u) in enumerate(zip(ts, dn, up)) if t >= since]
        lat_all, fails, total_p, online, total = [], 0, 0, 0, len(TARGETS)
        for _, host in TARGETS:
            h = list(state[host]["hist"])
            recent = [v for t, v in h if t >= since]
            for v in recent:
                total_p += 1
                if v is None:
                    fails += 1
                else:
                    lat_all.append(v)
            if h and h[-1][1] is not None:
                online += 1
        devs = len(scan_state["devices"])
    avg = lambda a: sum(a) / len(a) if a else None
    return [now, avg([p[1] for p in pairs]) if psutil else None, avg([p[2] for p in pairs]) if psutil else None,
            max([p[1] for p in pairs]) if pairs and psutil else None, avg(lat_all),
            fails * 100.0 / total_p if total_p else None, float(online), float(total), float(devs)]


def history_loop():
    history_load()
    uptime_load()
    new = not os.path.exists(_hist_path())
    while True:
        time.sleep(HIST_INTERVAL)
        try:
            r = history_sample()
            with hist_lock:
                history.append(r)
            try:
                uptime_sample()
                uptime_save()
            except Exception:
                pass
            with open(_hist_path(), "a", encoding="utf-8-sig" if new else "utf-8", newline="") as f:
                if new:
                    f.write(HIST_HEAD + "\r\n")
                    new = False
                f.write(_hist_line(r) + "\r\n")
        except Exception:
            pass


def history_query(rng):
    span, bucket = RANGES.get(rng, RANGES["24j"])
    now = time.time()
    n = int(span // bucket)
    t0 = now - n * bucket
    with hist_lock:
        rows = [r for r in history if r[0] >= t0]
    cells = [[] for _ in range(n)]
    for r in rows:
        i = int((r[0] - t0) // bucket)
        if 0 <= i < n:
            cells[i].append(r)

    def agg(items, k, fn):
        v = [r[k] for r in items if r[k] is not None]
        return fn(v) if v else None
    mean = lambda v: sum(v) / len(v)
    out = {"range": rng, "bucket": bucket, "t0": t0, "n": n, "samples": len(rows),
           "dn": [], "up": [], "dn_max": [], "lat": [], "loss": [], "avail": []}
    for c in cells:
        out["dn"].append(agg(c, 1, mean)); out["up"].append(agg(c, 2, mean)); out["dn_max"].append(agg(c, 3, max))
        out["lat"].append(agg(c, 4, mean)); out["loss"].append(agg(c, 5, mean))
        on, tot = agg(c, 6, sum), agg(c, 7, sum)
        out["avail"].append(on * 100.0 / tot if on is not None and tot else None)
    ok = [r for r in rows if r[1] is not None]
    peak = max(ok, key=lambda r: r[3] or 0) if ok else None
    on_all, tot_all = sum(r[6] or 0 for r in rows), sum(r[7] or 0 for r in rows)
    out["summary"] = {
        "dn": agg(rows, 1, mean), "up": agg(rows, 2, mean), "lat": agg(rows, 4, mean),
        "peak": peak[3] if peak else None, "peak_t": peak[0] if peak else None,
        "avail": on_all * 100.0 / tot_all if tot_all else None,
        "gb": sum((r[1] or 0) + (r[2] or 0) for r in rows) * HIST_INTERVAL / 8 / 1000.0}
    # peta panas: rata-rata trafik per hari dalam seminggu x jam, dari 30 hari terakhir
    with hist_lock:
        week = list(history)
    sums = [[0.0] * 24 for _ in range(7)]
    cnt = [[0] * 24 for _ in range(7)]
    for r in week:
        if r[1] is None:
            continue
        lt = time.localtime(r[0])
        sums[lt.tm_wday][lt.tm_hour] += (r[1] or 0) + (r[2] or 0)
        cnt[lt.tm_wday][lt.tm_hour] += 1
    out["heat"] = [[(sums[d][h] / cnt[d][h]) if cnt[d][h] else None for h in range(24)] for d in range(7)]
    hours = [(sum(sums[d][h] for d in range(7)) / max(1, sum(cnt[d][h] for d in range(7))), h)
             for h in range(24) if sum(cnt[d][h] for d in range(7))]
    out["busy_hour"] = max(hours)[1] if hours else None
    out["quiet_hour"] = min(hours)[1] if hours else None
    return out

_info_cache = {"t": 0, "v": {}}
HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


def info_snapshot():
    """Info komputer ini untuk panel samping. Di-cache 30 detik karena netsh agak lambat."""
    if time.time() - _info_cache["t"] > 30:
        ip = local_ip() or ""
        _info_cache["v"] = {"host": socket.gethostname(), "ip": ip, "wifi": wifi_name()}
        _info_cache["t"] = time.time()
    v = dict(_info_cache["v"])
    v["subnet"] = scan_state.get("subnet", "")
    v["started"] = STARTED
    v["version"] = "2.6"
    return v


def ping_tool(host, count=4):
    """Ping manual dari halaman web. Hanya IP atau nama host yang valid (tanpa opsi atau karakter aneh)."""
    host = str(host or "").strip()
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        if not HOST_RE.match(host):
            return {"ok": False, "message": "Alamat tidak valid. Isi IP (8.8.8.8) atau nama (google.com)."}
    times = [ping_once(host, wait=2) for _ in range(count)]
    good = [t for t in times if t is not None]
    return {"ok": True, "host": host, "sent": count, "recv": len(good), "times": times,
            "min": min(good) if good else None, "max": max(good) if good else None,
            "avg": sum(good) / len(good) if good else None}


SEEN_FILE = "perangkat_terlihat.json"
_seen = {"data": None}
seen_lock = threading.Lock()


def _seen_path():
    return os.path.join(base_dir(), SEEN_FILE)


def _seen_load():
    if _seen["data"] is None:
        try:
            with open(_seen_path(), encoding="utf-8") as f:
                data = json.load(f)
            _seen["data"] = data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            _seen["data"] = {}
    return _seen["data"]


def seen_copy():
    with seen_lock:
        return {k: dict(v) for k, v in _seen_load().items()}


def record_seen(devices):
    """Catat kapan tiap perangkat pertama dan terakhir terlihat. Disimpan di perangkat_terlihat.json."""
    now = time.time()
    with seen_lock:
        data = _seen_load()
        for d in devices:
            if d.get("me"):
                continue
            key = _device_key(d)
            e = data.setdefault(key, {"first": now})
            e.update(last=now, ip=d["ip"], mac=d.get("mac", ""))
            if d.get("name"):
                e["name"] = d["name"]
        for k in [k for k, v in data.items() if now - v.get("last", 0) > 90 * 86400]:
            del data[k]
        try:
            tmp = _seen_path() + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
            os.replace(tmp, _seen_path())
        except OSError:
            pass


def _device_key(d):
    """MAC lebih awet daripada IP, kecuali MAC dipakai beberapa IP (proxy ARP di Wi-Fi umum)."""
    return d["mac"] if d.get("mac") and d.get("shared", 1) < 2 else d["ip"]


def name_device(ip, name):
    """Beri nama pada perangkat hasil pindai dan simpan ke perangkat.txt. Mengembalikan (ok, pesan)."""
    try:
        ip = str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:
        return False, "IP tidak valid"
    name = re.sub(r"[,\r\n]", " ", str(name or "")).strip()[:60]
    if not name:
        return False, "nama kosong"
    with lock:
        found = next((dict(d) for d in scan_state["devices"] if d["ip"] == ip), None)
    key = _device_key(found) if found else ip
    save_known(key, name)
    return True, key


def trust_all():
    """Tandai semua perangkat yang terlihat sekarang sebagai dikenal. Mengembalikan jumlahnya."""
    n = 0
    for d in scan_snapshot()["devices"]:
        if d["me"] or d.get("alias"):
            continue
        save_known(_device_key(d), d["name"] or "(beri nama) " + d["ip"])
        n += 1
    return n


# ---------------------------------------------------------------------------------
# Pengaturan, notifikasi Telegram, dan tes kecepatan otomatis
# ---------------------------------------------------------------------------------
SET_FILE = "pengaturan.json"
SPEEDLOG_FILE = "kecepatan.csv"
SPEEDLOG_HEAD = "epoch,waktu,unduh_mbps,unggah_mbps,ping_ms,server"
AUTO_SPEED_EVERY = 3600     # detik antar tes otomatis
TG_TOKEN_RE = re.compile(r"^\d{5,15}:[A-Za-z0-9_-]{20,60}$")
TG_CHAT_RE = re.compile(r"^(-?\d{3,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$")
set_lock = threading.Lock()
settings = {"tg_token": "", "tg_chat": "", "auto_speed": False, "report_auto": False, "report_hour": 22,
            "report_last": "", "phone_access": False, "pin_salt": "", "pin_hash": ""}
tg_status = {"last_ok": None, "last_error": "", "sent": 0}
_tg_times = []


def _set_path():
    return os.path.join(base_dir(), SET_FILE)


def settings_load():
    try:
        with open(_set_path(), encoding="utf-8-sig") as f:
            d = json.load(f)
        if isinstance(d, dict):
            with set_lock:
                if TG_TOKEN_RE.match(str(d.get("tg_token", ""))):
                    settings["tg_token"] = str(d["tg_token"])
                if TG_CHAT_RE.match(str(d.get("tg_chat", ""))):
                    settings["tg_chat"] = str(d["tg_chat"])
                settings["auto_speed"] = bool(d.get("auto_speed", False))
                settings["report_auto"] = bool(d.get("report_auto", False))
                h = d.get("report_hour", 22)
                settings["report_hour"] = h if isinstance(h, int) and not isinstance(h, bool) and 0 <= h <= 23 else 22
                rl = str(d.get("report_last", ""))
                settings["report_last"] = rl if DATE_RE.match(rl) else ""
                settings["phone_access"] = bool(d.get("phone_access", False))
                ps, ph = str(d.get("pin_salt", "")), str(d.get("pin_hash", ""))
                if re.fullmatch(r"[0-9a-f]{32}", ps) and re.fullmatch(r"[0-9a-f]{64}", ph):
                    settings["pin_salt"], settings["pin_hash"] = ps, ph
    except (OSError, ValueError):
        pass


def _settings_write():
    tmp = _set_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(settings, f, ensure_ascii=False, indent=1)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, _set_path())


def settings_public():
    with set_lock:
        tok = settings["tg_token"]
        return {"tg_set": bool(tok and settings["tg_chat"]), "tg_chat": settings["tg_chat"],
                "tg_hint": ("..." + tok[-4:]) if tok else "", "auto_speed": settings["auto_speed"],
                "tg_last_ok": tg_status["last_ok"], "tg_error": tg_status["last_error"], "tg_sent": tg_status["sent"],
                "report_auto": settings["report_auto"], "report_hour": settings["report_hour"],
                "phone_access": settings["phone_access"], "pin_set": bool(settings["pin_hash"]), "phone_active": BOUND_ALL,
                "phone_url": ("http://%s:%d" % (local_ip() or "IP-komputer", PORT_USED)) if BOUND_ALL else ""}


def settings_update(data):
    """Simpan pengaturan dari halaman web. Token kosong berarti 'jangan ubah'; hapus=true menghapus Telegram."""
    tok = str(data.get("tg_token", "")).strip()
    chat = str(data.get("tg_chat", "")).strip()
    if tok and not TG_TOKEN_RE.match(tok):
        return False, "Token tidak valid. Bentuknya angka:huruf, misalnya 123456789:AAH..."
    if chat and not TG_CHAT_RE.match(chat):
        return False, "Chat ID tidak valid. Isi angka (boleh diawali minus) atau @namakanal."
    pin = str(data.get("pin", "")).strip()
    if pin and not re.fullmatch(r"\d{6,12}", pin):
        return False, "PIN harus 6 sampai 12 angka."
    if data.get("phone_access") is True and not pin:
        with set_lock:
            has = bool(settings["pin_hash"])
        if not has:
            return False, "Buat PIN dulu (6 sampai 12 angka) sebelum mengaktifkan akses dari HP."
    hr = data.get("report_hour")
    if hr is not None and not (isinstance(hr, int) and not isinstance(hr, bool) and 0 <= hr <= 23):
        return False, "Jam laporan tidak valid."
    clear = False
    with set_lock:
        if pin:
            salt = os.urandom(16).hex()
            settings["pin_salt"], settings["pin_hash"] = salt, _pin_hash(pin, salt)
            clear = True
        if "phone_access" in data:
            settings["phone_access"] = bool(data["phone_access"])
            clear = clear or not settings["phone_access"]
        if "report_auto" in data:
            settings["report_auto"] = bool(data["report_auto"])
        if hr is not None:
            settings["report_hour"] = hr
        if data.get("hapus_telegram"):
            settings["tg_token"] = settings["tg_chat"] = ""
        if tok:
            settings["tg_token"] = tok
        if chat:
            settings["tg_chat"] = chat
        if "auto_speed" in data:
            settings["auto_speed"] = bool(data["auto_speed"])
        try:
            _settings_write()
        except OSError as e:
            return False, "Gagal menyimpan pengaturan: %s" % e
    if clear:
        sessions_clear()
    return True, "Tersimpan."


def tg_send(text, force=False):
    """Kirim pesan ke Telegram. Kembalikan (ok, pesan_error). Dibatasi 20 pesan per 10 menit."""
    with set_lock:
        tok, chat = settings["tg_token"], settings["tg_chat"]
    if not tok or not chat:
        return False, "Telegram belum diatur."
    now = time.time()
    if not force:
        _tg_times[:] = [t for t in _tg_times if now - t < 600]
        if len(_tg_times) >= 20:
            return False, "dibatasi (terlalu banyak pesan)"
        _tg_times.append(now)
    body = json.dumps({"chat_id": chat, "text": text[:3500], "disable_web_page_preview": True}).encode("utf-8")
    req = urllib.request.Request("https://api.telegram.org/bot%s/sendMessage" % tok, data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            ok = json.loads(r.read().decode("utf-8", "replace")).get("ok", False)
        err = "" if ok else "Telegram menolak pesan."
    except urllib.error.HTTPError as e:
        err = {401: "Token salah.", 400: "Chat ID salah, atau bot belum pernah Anda chat (kirim /start ke bot dulu).",
               403: "Bot diblokir atau belum boleh mengirim ke chat ini.", 404: "Token salah."}.get(e.code, "Telegram membalas kode %d." % e.code)
        ok = False
    except Exception as e:   # tidak ada internet, timeout, dll.
        ok, err = False, "Tidak bisa menghubungi Telegram (%s)." % type(e).__name__
    with set_lock:
        if ok:
            tg_status.update(last_ok=time.time(), last_error="")
            tg_status["sent"] += 1
        else:
            tg_status["last_error"] = err
    return ok, err


def notify_loop():
    """Pantau kejadian di latar dan kirim ke Telegram, walaupun halaman web ditutup."""
    down, asing = {}, set()
    last_scan = None
    while True:
        time.sleep(3)
        with set_lock:
            on = bool(settings["tg_token"] and settings["tg_chat"])
        if not on:
            continue
        msgs = []
        with lock:
            for name, host in TARGETS:
                h = list(state[host]["hist"])[-2:]
                dead = len(h) == 2 and h[0][1] is None and h[1][1] is None
                if dead and not down.get(host):
                    down[host] = True
                    msgs.append("\U0001F534 OFFLINE: %s (%s)\n2 kali ping berturut-turut gagal." % (name, host))
                elif down.get(host) and h and h[-1][1] is not None:
                    down[host] = False
                    msgs.append("\U0001F7E2 PULIH: %s (%s)" % (name, host))
            fin = scan_state.get("finished")
        if fin and fin != last_scan:
            last_scan = fin
            try:
                snap = scan_snapshot()
            except Exception:
                snap = {"devices": [], "known_mode": False}
            if snap.get("known_mode"):
                new = []
                for d in snap["devices"]:
                    k = _device_key(d)
                    if not d["known"] and not d.get("me") and k not in asing:
                        asing.add(k)
                        new.append("\u2022 %s  %s  %s" % (d["ip"], d.get("mac") or "-", d.get("name") or "tanpa nama"))
                if new:
                    msgs.append("\u26A0\uFE0F %d perangkat ASING terdeteksi (tidak ada di perangkat.txt):\n%s" % (len(new), "\n".join(new[:15]) + ("\n..." if len(new) > 15 else "")))
        for m in msgs:
            tg_send("Pantau Jaringan\n" + m)


def _speedlog_path():
    return os.path.join(base_dir(), SPEEDLOG_FILE)


def speedlog_append(res):
    if not res or res.get("down") is None:
        return
    try:
        new = not os.path.exists(_speedlog_path())
        with open(_speedlog_path(), "a", encoding="utf-8") as f:
            if new:
                f.write(SPEEDLOG_HEAD + "\n")
            t = res.get("time") or time.time()
            f.write("%d,%s,%.2f,%.2f,%s,%s\n" % (t, time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)), res["down"],
                    res.get("up") or 0.0, "" if res.get("latency") is None else "%.1f" % res["latency"],
                    str(res.get("server", "")).replace(",", " ")))
    except OSError:
        pass


def speedlog_query(limit=48):
    rows = []
    try:
        with open(_speedlog_path(), encoding="utf-8-sig") as f:
            for i, line in enumerate(f):
                c = line.strip().split(",")
                if i == 0 or len(c) < 5:
                    continue
                ep, dn, up, lat = _num(c[0]), _num(c[2]), _num(c[3]), _num(c[4])
                if ep is not None and dn is not None:
                    rows.append({"t": ep, "dn": dn, "up": up, "ping": lat})
    except OSError:
        pass
    rows = rows[-limit:]
    out = {"rows": rows, "n": len(rows)}
    if rows:
        dns = [r["dn"] for r in rows]
        lo = min(rows, key=lambda r: r["dn"])
        out.update(avg=sum(dns) / len(dns), low=lo["dn"], low_t=lo["t"], last=rows[-1]["dn"], last_t=rows[-1]["t"])
    return out


_auto = {"next": 0.0}


def auto_speed_loop():
    """Jalankan tes kecepatan tiap jam kalau fitur dinyalakan. Gagal pun tetap menunggu satu jam berikutnya."""
    time.sleep(20)
    try:
        last = (speedlog_query(1).get("last_t") or 0)
    except Exception:
        last = 0
    _auto["next"] = last + AUTO_SPEED_EVERY
    was_on = False
    while True:
        time.sleep(15)
        with set_lock:
            on = settings["auto_speed"]
        if on and not was_on:
            _auto["next"] = min(_auto["next"], time.time() + 5)   # baru dinyalakan: tes pertama segera
        was_on = on
        if on and time.time() >= _auto["next"]:
            _auto["next"] = time.time() + AUTO_SPEED_EVERY
            start_speed_test()


# ---------------------------------------------------------------------------------
# Laporan harian
# ---------------------------------------------------------------------------------
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
REPORT_LAT_LIMIT = 60       # ms, sama dengan batas latensi bawaan di halaman


def _fmt_clock(t):
    return time.strftime("%H:%M", time.localtime(t))


def report_data(day=None):
    """Susun laporan satu hari dari riwayat yang benar-benar terekam. Tidak ada angka karangan."""
    now = time.time()
    if not day or not DATE_RE.match(str(day)):
        day = time.strftime("%Y-%m-%d", time.localtime(now))
    try:
        start = time.mktime(time.strptime(day, "%Y-%m-%d"))
    except (ValueError, OverflowError):
        day = time.strftime("%Y-%m-%d", time.localtime(now))
        start = time.mktime(time.strptime(day, "%Y-%m-%d"))
    end = start + 86400
    with hist_lock:
        rows = [r for r in history if start <= r[0] < end]
    rep = {"day": day, "n": len(rows), "today": day == time.strftime("%Y-%m-%d", time.localtime(now)),
           "can_next": end <= now, "start": start}
    expected = max(1.0, (min(now, end) - start) / 60.0)
    rep["coverage"] = min(100.0, 100.0 * len(rows) / expected)
    if not rows:
        rep["empty"] = True
        return rep
    num = lambda i: [r[i] for r in rows if r[i] is not None]
    avg = lambda a: sum(a) / len(a) if a else None
    dn, up, lat, loss = num(1), num(2), num(4), num(5)
    rep.update(dn=avg(dn), up=avg(up), lat=avg(lat), loss=avg(loss), dn_n=len(dn))
    pk = [(r[3] if r[3] is not None else r[1], r[0]) for r in rows if (r[3] is not None or r[1] is not None)]
    if pk:
        v, t = max(pk)
        rep.update(peak=v, peak_t=t, peak_c=_fmt_clock(t))
    if lat:
        w = max((r[4], r[0]) for r in rows if r[4] is not None)
        rep.update(lat_worst=w[0], lat_worst_c=_fmt_clock(w[1]))
    av = [100.0 * r[6] / r[7] for r in rows if r[7]]
    rep["avail"] = avg(av)
    rep["gb"] = sum(((r[1] or 0) + (r[2] or 0)) * 60 / 8 / 1000 for r in rows) if dn else None
    # gangguan: menit berurutan ketika ada target offline
    eps, cur = [], None
    for r in rows:
        bad = bool(r[7]) and r[6] is not None and r[6] < r[7]
        if bad:
            if cur and r[0] - cur["end"] <= 150:
                cur["end"] = r[0]
                cur["min"] += 1
                cur["low"] = min(cur["low"], r[6])
            else:
                cur = {"t": r[0], "end": r[0], "min": 1, "low": r[6], "total": r[7]}
                eps.append(cur)
        else:
            cur = None if (cur and r[0] - cur["end"] > 150) else cur
    rep["down_n"] = len(eps)
    rep["down_min"] = sum(e["min"] for e in eps)
    rep["down"] = [{"c": _fmt_clock(e["t"]), "min": e["min"], "low": e["low"], "total": e["total"]} for e in eps[:8]]
    # jam tersibuk
    byh = {}
    for r in rows:
        if r[1] is not None:
            byh.setdefault(time.localtime(r[0]).tm_hour, []).append((r[1] or 0) + (r[2] or 0))
    if len(byh) >= 3:
        m = {h: sum(v) / len(v) for h, v in byh.items()}
        rep["busy_hour"], rep["quiet_hour"] = max(m, key=m.get), min(m, key=m.get)
    dv = [r[8] for r in rows if r[8] is not None]
    if dv:
        rep.update(dev_max=max(dv), dev_min=min(dv))
    # perangkat baru hari itu
    new = []
    with seen_lock:
        seen = _seen_load()
    for k, e in seen.items():
        if start <= e.get("first", 0) < end and e.get("first", 0) > (min(v.get("first", now) for v in seen.values()) + 300):
            new.append(e.get("name") or e.get("ip") or k)
    rep["new_n"], rep["new"] = len(new), new[:8]
    # tes kecepatan hari itu
    sp = [r for r in speedlog_query(1000)["rows"] if start <= r["t"] < end]
    if sp:
        lo = min(sp, key=lambda r: r["dn"])
        rep["speed"] = {"n": len(sp), "avg": sum(r["dn"] for r in sp) / len(sp), "low": lo["dn"], "low_c": _fmt_clock(lo["t"])}
    # kesimpulan dalam bahasa biasa
    pts = []
    if rep["avail"] is not None and rep["avail"] >= 99.5 and not eps:
        pts.append("Jaringan stabil, semua target online sepanjang waktu yang terekam.")
    elif eps:
        pts.append("Ada %d kali gangguan dengan total sekitar %d menit." % (len(eps), rep["down_min"]))
    if rep.get("lat") is not None and rep["lat"] > REPORT_LAT_LIMIT:
        pts.append("Latensi rata-rata %d ms, di atas batas %d ms." % (round(rep["lat"]), REPORT_LAT_LIMIT))
    if rep.get("loss") is not None and rep["loss"] >= 1:
        pts.append("Packet loss rata-rata %.1f%%." % rep["loss"])
    if rep.get("busy_hour") is not None:
        pts.append("Paling ramai sekitar jam %02d:00, paling sepi sekitar jam %02d:00." % (rep["busy_hour"], rep["quiet_hour"]))
    if new:
        pts.append("%d perangkat baru pertama kali terlihat." % len(new))
    if rep["coverage"] < 80:
        pts.append("Catatan: rekaman hanya mencakup %d%% dari hari itu (aplikasi tidak berjalan terus), jadi angka di atas hanya untuk waktu yang terekam." % round(rep["coverage"]))
    rep["summary"] = pts
    return rep


def report_text(rep):
    ym = time.strptime(rep["day"], "%Y-%m-%d")
    head = "Laporan Pantau Jaringan, %s" % time.strftime("%d-%m-%Y", ym)
    if rep.get("empty"):
        return head + "\nBelum ada data terekam untuk hari ini."
    f = lambda v, u="": "-" if v is None else ("%.1f%s" % (v, u)).replace(".", ",")
    L = [head, "",
         "Ketersediaan: %s" % f(rep.get("avail"), "%"),
         "Gangguan: %d kali, total %d menit" % (rep["down_n"], rep["down_min"]),
         "Unduh rata-rata: %s Mbps, puncak %s Mbps%s" % (f(rep.get("dn")), f(rep.get("peak")), " (jam %s)" % rep["peak_c"] if rep.get("peak_c") else ""),
         "Latensi rata-rata: %s ms" % ("-" if rep.get("lat") is None else round(rep["lat"]))]
    if rep.get("speed"):
        L.append("Tes kecepatan: %d kali, rata-rata %s Mbps, terendah %s Mbps (%s)" % (rep["speed"]["n"], f(rep["speed"]["avg"]), f(rep["speed"]["low"]), rep["speed"]["low_c"]))
    if rep.get("new_n"):
        L.append("Perangkat baru: %d (%s)" % (rep["new_n"], ", ".join(rep["new"][:5])))
    for e in rep["down"][:5]:
        L.append("- %s offline %d menit (online %d dari %d)" % (e["c"], e["min"], e["low"], e["total"]))
    L += [""] + rep["summary"]
    return "\n".join(L)


def report_loop():
    """Kirim laporan hari ini ke Telegram sekali sehari pada jam yang dipilih."""
    while True:
        time.sleep(30)
        with set_lock:
            on = settings["report_auto"] and settings["tg_token"] and settings["tg_chat"]
            hour, last = settings["report_hour"], settings["report_last"]
        if not on:
            continue
        lt = time.localtime()
        today = time.strftime("%Y-%m-%d", lt)
        if lt.tm_hour >= hour and last != today:
            ok, _ = tg_send(report_text(report_data(today)), force=True)
            if ok:
                with set_lock:
                    settings["report_last"] = today
                    try:
                        _settings_write()
                    except OSError:
                        pass


# ---------------------------------------------------------------------------------
# Akses dari HP: PIN, sesi, pembatasan percobaan
# ---------------------------------------------------------------------------------
BOUND_ALL = False          # True kalau server mendengarkan semua perangkat di jaringan
PORT_USED = PORT
sess_lock = threading.Lock()
sessions = {}
login_fail = {}
login_global = []
REMOTE_POST = ("/api/scan", "/api/speedtest", "/api/ping", "/api/logout")   # yang boleh dilakukan dari HP
SESSION_TTL = 12 * 3600


def _pin_hash(pin, salt):
    return hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), bytes.fromhex(salt), 200000).hex()


def remote_enabled():
    with set_lock:
        return bool(BOUND_ALL and settings["phone_access"] and settings["pin_hash"])


def sessions_clear():
    with sess_lock:
        sessions.clear()


def session_ok(tok):
    if not tok:
        return False
    now = time.time()
    with sess_lock:
        exp = sessions.get(tok)
        if exp and exp > now:
            return True
        sessions.pop(tok, None)
    return False


def login_try(ip, pin):
    """Kembalikan (ok, token_atau_pesan). Maksimal 5 salah per alamat, lalu diblokir 5 menit."""
    now = time.time()
    with sess_lock:
        f = login_fail.get(ip, [0, 0.0])
        if f[1] > now:
            return False, "Terlalu banyak percobaan. Coba lagi sekitar %d menit lagi." % (int((f[1] - now) // 60) + 1)
        login_global[:] = [t for t in login_global if now - t < 600]
        if len(login_global) >= 40:
            return False, "Terlalu banyak percobaan dari jaringan ini. Tunggu beberapa menit."
    with set_lock:
        salt, h = settings["pin_salt"], settings["pin_hash"]
    pin = str(pin or "")
    ok = bool(h) and re.fullmatch(r"\d{6,12}", pin) is not None and hmac.compare_digest(_pin_hash(pin, salt), h)
    with sess_lock:
        if ok:
            login_fail.pop(ip, None)
            tok = secrets.token_urlsafe(32)
            for k in [k for k, v in sessions.items() if v <= now]:
                del sessions[k]
            while len(sessions) >= 20:
                del sessions[min(sessions, key=sessions.get)]
            sessions[tok] = now + SESSION_TTL
            return True, tok
        f[0] += 1
        if f[0] >= 5:
            f = [0, now + 300]
        login_fail[ip] = f
        login_global.append(now)
        if len(login_fail) > 200:
            login_fail.clear()
    time.sleep(0.6)
    return False, "PIN salah."


LOGIN_PAGE = r"""<!doctype html><html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Masuk - Pantau Jaringan</title><style>
:root{color-scheme:dark;--bg:#080c11;--surface:#0f151c;--fg:#e8eef4;--muted:#8896a5;--line:#1d2834;--s1:#38bdf8;--crit:#f87171}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,"Segoe UI",sans-serif;padding:16px}
.box{width:100%;max-width:340px;background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:24px;text-align:center}
img{height:84px}h1{font-size:20px;margin:8px 0 2px}p{color:var(--muted);margin:0 0 16px;font-size:13px}
input{width:100%;font:inherit;font-size:22px;letter-spacing:.4em;text-align:center;color:var(--fg);background:#0b1118;border:1px solid #263544;border-radius:8px;padding:10px}
button{margin-top:12px;width:100%;font:inherit;font-weight:600;color:#06121a;background:var(--s1);border:0;border-radius:8px;padding:11px;cursor:pointer}
#m{min-height:20px;margin-top:10px;font-size:13px;color:var(--crit)}</style></head><body><form class="box" id="f">
<img src="data:image/png;base64,@@LOGO@@" alt="Logo"><h1>Pantau Jaringan</h1><p>Masukkan PIN untuk melihat dasbor.</p>
<input id="p" type="password" inputmode="numeric" autocomplete="current-password" maxlength="12" placeholder="PIN" aria-label="PIN" autofocus>
<button type="submit">Masuk</button><div id="m" role="alert"></div></form>
<script>document.getElementById('f').addEventListener('submit',function(e){e.preventDefault();var m=document.getElementById('m');m.textContent='';
fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({pin:document.getElementById('p').value})})
.then(function(r){return r.json()}).then(function(j){if(j.ok)location.reload();else m.textContent=j.message||'Gagal masuk.'}).catch(function(){m.textContent='Tidak bisa terhubung.'})})</script></body></html>"""


# ---------------------------------------------------------------------------------
# Uptime per target (ringkasan per jam, disimpan 30 hari)
# ---------------------------------------------------------------------------------
UPT_FILE = "uptime_target.csv"
UPT_HEAD = "jam_epoch,host,nama,ok_menit,total_menit"
UPT_KEEP_DAYS = 30
upt_lock = threading.Lock()
uptime = {}                  # (epoch awal jam, host) -> [menit_ok, menit_total, nama]
_upt_saved = [0.0]


def _upt_path():
    return os.path.join(base_dir(), UPT_FILE)


def _local_start(t, unit):
    lt = time.localtime(t)
    if unit == "day":
        return time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
    return time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, lt.tm_hour, 0, 0, 0, 0, -1))


def uptime_load():
    limit = time.time() - UPT_KEEP_DAYS * 86400
    try:
        with open(_upt_path(), encoding="utf-8-sig") as f:
            for i, line in enumerate(f):
                c = line.rstrip("\r\n").split(",")
                if i == 0 or len(c) < 5:
                    continue
                h, ok, tot = _num(c[0]), _num(c[3]), _num(c[4])
                if h is None or ok is None or tot is None or h < limit or tot <= 0:
                    continue
                with upt_lock:
                    uptime[(int(h), c[1])] = [min(ok, tot), tot, c[2]]
    except OSError:
        pass


def uptime_sample(now=None):
    """Catat status tiap target untuk menit terakhir ke ember jam sekarang."""
    now = now or time.time()
    hour = int(_local_start(now, "hour"))
    since = now - HIST_INTERVAL
    rows = []
    with lock:
        for name, host in TARGETS:
            h = list(state[host]["hist"])
            recent = [v for t, v in h if t >= since]
            if recent:
                frac = sum(1 for v in recent if v is not None) / len(recent)
            elif h:
                frac = 1.0 if h[-1][1] is not None else 0.0
            else:
                continue
            rows.append((name, host, frac))
    with upt_lock:
        for name, host, frac in rows:
            e = uptime.setdefault((hour, host), [0.0, 0.0, name])
            e[0] += frac
            e[1] += 1
            e[2] = name


def uptime_save(force=False):
    now = time.time()
    if not force and now - _upt_saved[0] < 300:
        return
    _upt_saved[0] = now
    limit = now - UPT_KEEP_DAYS * 86400
    with upt_lock:
        for k in [k for k in uptime if k[0] < limit]:
            del uptime[k]
        lines = [UPT_HEAD] + ["%d,%s,%s,%.2f,%.0f" % (k[0], k[1], v[2].replace(",", " "), v[0], v[1]) for k, v in sorted(uptime.items())]
    try:
        tmp = _upt_path() + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="") as f:
            f.write("\n".join(lines) + "\n")
        os.replace(tmp, _upt_path())
    except OSError:
        pass


def uptime_query(mode="jam"):
    now = time.time()
    if mode == "hari":
        n, step = 30, 86400
        starts = []
        lt = time.localtime(now)
        for i in range(n):
            starts.append(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday - (n - 1 - i), 0, 0, 0, 0, 0, -1)))
        keyf = lambda h: _local_start(h, "day")
    else:
        mode, n, step = "jam", 60, 3600
        cur = _local_start(now, "hour")
        starts = [cur - (n - 1 - i) * 3600 for i in range(n)]
        keyf = lambda h: h
    pos = {int(t): i for i, t in enumerate(starts)}
    with lock:
        tg = list(TARGETS)
    with upt_lock:
        items = list(uptime.items())
    out, first = [], None
    for name, host in tg:
        acc = [[0.0, 0.0] for _ in range(n)]
        for (h, hst), v in items:
            if hst != host:
                continue
            first = h if first is None or h < first else first
            i = pos.get(int(keyf(h)))
            if i is not None:
                acc[i][0] += v[0]
                acc[i][1] += v[1]
        cells = [(a[0] / a[1]) if a[1] > 0 else None for a in acc]
        tot = sum(a[1] for a in acc)
        out.append({"name": name, "host": host, "cells": cells,
                    "pct": (100.0 * sum(a[0] for a in acc) / tot) if tot > 0 else None})
    return {"mode": mode, "n": n, "step": step, "starts": starts, "targets": out, "since": first}


LOGO_B64 = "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"

PAGE = r"""<!doctype html>
<html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>Pantau Jaringan</title>
<link rel="icon" href="data:image/png;base64,@@LOGO@@">
<style>
:root{color-scheme:dark;--bg:#080c11;--surface:#0f151c;--surface2:#141c25;--fg:#e8eef4;--muted:#8896a5;--line:#1d2834;--grid:#18222c;
--s1:#38bdf8;--s2:#fb923c;--hi:#c084fc;--good:#34d399;--good-soft:#0d2a21;--warn:#fbbf24;--warn-soft:#2e2509;--crit:#f87171;--crit-soft:#341517}
*{box-sizing:border-box}
body{margin:0;background:radial-gradient(1200px 500px at 50% -150px,#0f2233 0,var(--bg) 70%) no-repeat,var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;padding:20px 16px 40px}
.wrap{min-width:0;display:flex;flex-direction:column;gap:12px}
h1{font-size:22px;margin:0;letter-spacing:.01em}h2{font-size:12px;margin:0;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-variant-numeric:tabular-nums}
.top{display:flex;flex-wrap:wrap;gap:8px;justify-content:space-between;align-items:center}
.sub{color:var(--muted);font-size:13px}
.chip{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border:1px solid var(--line);border-radius:999px;background:var(--surface);font-size:12px;color:var(--muted)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--good)}.dot.off{background:var(--crit)}
.card{background:linear-gradient(180deg,var(--surface2),var(--surface));border:1px solid var(--line);border-radius:10px;padding:16px;min-width:0;box-shadow:0 1px 0 rgba(255,255,255,.03) inset,0 8px 24px rgba(0,0,0,.35)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.kl{color:var(--muted);font-size:12px}.kv{font-size:26px;font-weight:500;margin-top:4px;color:#f4f8fb}.kv small{font-size:13px;color:var(--muted);margin-left:3px}
.kd{font-size:12px;color:var(--muted)}.good{color:var(--good)}.warn{color:var(--warn)}.bad{color:var(--crit)}
.head{display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;margin-bottom:8px}
.legend{display:flex;gap:14px;font-size:12px}.legend i{display:inline-block;width:12px;height:3px;border-radius:2px;margin-right:6px;vertical-align:middle}
#chart{position:relative}#chart svg{display:block;width:100%;height:auto;overflow:visible}
.msg{padding:48px 8px;text-align:center;color:var(--muted)}
.tip{position:absolute;pointer-events:none;background:#e8eef4;color:#080c11;padding:6px 10px;border-radius:6px;font-size:12px;white-space:nowrap;transform:translate(-50%,-115%);opacity:0}
.tw{overflow-x:auto;margin-top:8px}table{width:100%;border-collapse:collapse;min-width:600px}
th{font-size:12px;font-weight:500;color:var(--muted);text-align:left;padding:8px 10px;border-bottom:1px solid var(--line)}
td{padding:9px 10px;border-bottom:1px solid var(--grid);white-space:nowrap}tr:last-child td{border:0}
.r{text-align:right}.ip{font-size:12px;color:var(--muted)}
.pill{display:inline-flex;gap:6px;padding:2px 10px 2px 8px;border-radius:999px;font-size:12px;font-weight:500}
.pill.good{background:var(--good-soft);color:var(--good)}.pill.warn{background:var(--warn-soft);color:var(--warn)}
.pill.crit{background:var(--crit-soft);color:var(--crit)}.pill.wait{background:var(--grid);color:var(--muted)}
button{font:inherit;color:var(--fg);background:#17212b;border:1px solid #263544;border-radius:6px;padding:5px 12px;cursor:pointer}
button:hover{border-color:var(--s1);background:#1b2835}#sp-btn{background:var(--s1);border-color:var(--s1);color:#04121c;font-weight:600}#sp-btn:hover{filter:brightness(1.1)}#sp-btn:disabled{background:#1b2835;border-color:#263544;color:var(--muted)}button:disabled{opacity:.55;cursor:default}
button:focus-visible{outline:2px solid var(--s1);outline-offset:2px}
button.mini{padding:2px 10px;font-size:12px}
.foot{color:var(--muted);font-size:12px}
.shell{display:grid;grid-template-columns:minmax(0,1fr);gap:16px;max-width:1640px;margin:0 auto}
.side{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;align-content:start;min-width:0}
@media (min-width:1280px){.shell{grid-template-columns:240px minmax(0,1fr) 280px;align-items:start}
 .side{display:flex;flex-direction:column;position:sticky;top:16px;max-height:calc(100vh - 32px);overflow-y:auto;padding-right:2px;scrollbar-width:thin}}
.side .card{padding:14px}.side h2{margin-bottom:10px}
.stbig{font-size:22px;font-weight:600;margin:4px 0;letter-spacing:.04em}
.stbig.good{color:var(--good)}.stbig.warn{color:var(--warn)}.stbig.bad{color:var(--crit)}
.nav,.acts{display:flex;flex-direction:column;gap:6px}
.nav button,.acts button{text-align:left;display:flex;justify-content:space-between;align-items:center;gap:8px;width:100%}
kbd{font:11px ui-monospace,Consolas,monospace;color:var(--muted);border:1px solid #2a394a;border-radius:4px;padding:0 5px;background:#0c131a}
button.on{border-color:var(--good);color:var(--good)}button.danger:hover{border-color:var(--crit);color:var(--crit)}
dl.kv2{display:grid;grid-template-columns:auto 1fr;gap:6px 10px;margin:0;font-size:12px}
dl.kv2 dt{color:var(--muted)}dl.kv2 dd{margin:0;text-align:right;overflow-wrap:anywhere}
.clk{font-size:30px;font-weight:500;text-align:center;letter-spacing:.04em;color:#f4f8fb}
.clk+.kd{text-align:center}
ul.feed{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:2px;max-height:300px;overflow-y:auto;font-size:12px}
ul.feed li{display:grid;grid-template-columns:8px auto 1fr;gap:8px;align-items:baseline;padding:5px 0;border-bottom:1px solid var(--grid)}
ul.feed i{width:8px;height:8px;border-radius:50%;background:var(--s1);align-self:center}
ul.feed i.good{background:var(--good)}ul.feed i.bad{background:var(--crit)}ul.feed i.warn{background:var(--warn)}
ul.feed time{color:var(--muted);font:11px ui-monospace,Consolas,monospace}
.empty{color:var(--muted);font-size:12px;padding:6px 0}
input[type=text],input[type=number]{font:inherit;color:var(--fg);background:#0b1118;border:1px solid #263544;border-radius:6px;padding:5px 8px;min-width:0;width:100%}
input:focus-visible{outline:2px solid var(--s1);outline-offset:1px}
.pg{display:flex;gap:6px}.pg button{flex:none}
.row2{display:grid;grid-template-columns:1fr 70px;gap:6px 8px;align-items:center;font-size:12px;color:var(--muted)}
ul.keys{list-style:none;margin:0;padding:0;display:grid;gap:5px;font-size:12px;color:var(--muted)}
ul.keys li{display:flex;justify-content:space-between}
.gs{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;margin-top:8px}
.gauge{text-align:center}.gauge svg{width:100%;max-width:320px;height:auto}
.gauge .t{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}
.needle{transition:transform .35s ease-out;transform-origin:150px 150px}
.arc{transition:stroke-dasharray .35s ease-out,stroke .35s;filter:drop-shadow(0 0 6px currentColor)}
tr.asing td{background:var(--crit-soft)}tbody tr:hover td{background:#131c26}tr.asing:hover td{background:#3d181b}
.banner{padding:8px 12px;border-radius:6px;font-size:13px;margin:8px 0;background:var(--grid);color:var(--muted);border:1px solid var(--line)}
.banner.crit{background:var(--crit-soft);color:var(--crit);border-color:#5a2226}
.brand{display:flex;align-items:center;gap:12px}.logo{height:38px;width:auto;display:block;filter:drop-shadow(0 0 10px rgba(56,189,248,.35))}
.tabs{display:flex;gap:4px;flex-wrap:wrap}.tabs button{padding:3px 10px;font-size:12px}.tabs button.on{background:var(--s1);border-color:var(--s1);color:#04121c;font-weight:600}
.hs{display:grid;grid-template-columns:150px minmax(0,1fr) minmax(0,260px);gap:18px;align-items:center}
@media (max-width:900px){.hs{grid-template-columns:130px minmax(0,1fr)}.htip{grid-column:1/3}}
.ring{width:150px;max-width:100%}.ring svg{display:block;width:100%;height:auto}
.hbars{display:grid;gap:9px}.hb{display:grid;grid-template-columns:120px 1fr 52px;gap:10px;align-items:center;font-size:12px;color:var(--muted)}
.hb .bt{height:8px;background:#18222c;border-radius:5px;overflow:hidden}.hb .bt div{height:100%;border-radius:5px;transition:width .5s}.hb b{text-align:right;font-weight:500;color:var(--fg)}
.htip{font-size:13px;color:var(--muted);padding:10px 12px;border-radius:8px;background:var(--grid);border:1px solid var(--line)}
.tstats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px;margin-top:10px}
.tstats>div{background:var(--grid);border:1px solid var(--line);border-radius:8px;padding:8px 10px}
.tstats .l{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}.tstats .v{font-size:15px;margin-top:2px}.tstats small{color:var(--muted);font-size:11px}
.map{display:grid;grid-template-columns:minmax(0,1fr) 250px;gap:12px}
@media (max-width:900px){.map{grid-template-columns:minmax(0,1fr)}}
#tp-svg{width:100%;height:auto;display:block;border-radius:8px;background:radial-gradient(600px 300px at 50% 50%,#0f1c28,transparent 70%)}
.nd{cursor:pointer}.nd text{font-size:11px;fill:var(--fg)}.nd:hover circle.dot,.nd:focus-visible circle.dot{stroke:#fff}.nd.sel circle.dot{stroke:#fff;stroke-width:3}.nd:focus{outline:none}
.flow{stroke-dasharray:5 5;animation:flow 1.1s linear infinite}.flow.slow{animation-duration:2.6s}
@keyframes flow{to{stroke-dashoffset:-20}}
.pulse{transform-box:fill-box;transform-origin:center;animation:pulse 1.6s ease-out infinite}
@keyframes pulse{0%{transform:scale(1);opacity:.75}100%{transform:scale(2.8);opacity:0}}
@media (prefers-reduced-motion:reduce){.flow,.pulse,ul.feed li.new{animation:none}}
#tp-detail{background:var(--grid);border:1px solid var(--line);border-radius:8px;padding:12px;font-size:13px;align-self:start}
#tp-detail h3{margin:0 0 2px;font-size:15px}#tp-detail .ty{color:var(--muted);font-size:12px;margin-bottom:8px}
#tp-detail .acts{margin-top:10px;flex-direction:row;flex-wrap:wrap}
.legend2{display:flex;flex-wrap:wrap;gap:12px;font-size:12px;color:var(--muted);margin-top:8px}.legend2 i{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:5px}
#s-dev.full{position:fixed;inset:0;z-index:70;overflow:auto;border-radius:0;margin:0;max-width:none;padding:18px 2vw;background:var(--bg)}#s-dev.full .dcards{grid-template-columns:repeat(auto-fill,minmax(260px,1fr))}body.devfull{overflow:hidden}#on-btn.on,#fs-btn.on{background:var(--s1);color:#04121c;border-color:var(--s1)}
.dcards{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:10px;margin-top:8px}
.dc{background:var(--grid);border:1px solid var(--line);border-radius:10px;padding:12px;display:grid;grid-template-columns:44px minmax(0,1fr);gap:4px 10px;align-content:start}
.dc.asing{border-color:#5a2226;background:var(--crit-soft)}.dc.gone{opacity:.6}
.dc .ic{width:44px;height:44px;border-radius:10px;display:grid;place-items:center;background:#0c141b;border:1px solid #223140;grid-row:1/3}
.dc .ic svg{width:24px;height:24px;stroke:var(--s1);fill:none;stroke-width:1.6;stroke-linecap:round;stroke-linejoin:round}
.dc.asing .ic svg{stroke:var(--crit)}.dc .nm{font-weight:500;overflow-wrap:anywhere}.dc .ty{font-size:11px;color:var(--muted)}
.dc dl{grid-column:1/3;display:grid;grid-template-columns:auto 1fr;gap:3px 10px;margin:6px 0 0;font-size:12px}.dc dt{color:var(--muted)}.dc dd{margin:0;text-align:right;overflow-wrap:anywhere}
.dc .acts{grid-column:1/3;flex-direction:row;margin-top:8px}.dc .acts button{width:auto}
.sec{font-size:12px;color:var(--muted);margin:14px 0 4px;text-transform:uppercase;letter-spacing:.06em}
.hsum{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:8px;margin:10px 0}
.hsum>div{background:var(--grid);border:1px solid var(--line);border-radius:8px;padding:8px 10px}.hsum .l{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}.hsum .v{font-size:15px;margin-top:2px}.hsum small{color:var(--muted);font-size:11px}
.hchart{position:relative}.hchart svg{display:block;width:100%;height:auto;overflow:visible}
.heat{display:grid;grid-template-columns:34px repeat(24,minmax(0,1fr));gap:3px;font-size:10px;color:var(--muted);align-items:center}
.heat i{aspect-ratio:1.6;border-radius:3px;background:#101922;border:1px solid #17212b;display:block}
.heat span{text-align:center;overflow:hidden}
ul.feed li.new{animation:slidein .45s ease-out}@keyframes slidein{from{opacity:0;transform:translateY(-8px);background:#14303f}to{opacity:1;transform:none}}
.kv2{display:grid;grid-template-columns:auto 1fr;gap:4px 12px;margin:8px 0;font-size:12px}.kv2 dt{color:var(--muted)}.kv2 dd{margin:0;min-width:0;overflow-wrap:anywhere}
.msg,.empty{color:var(--muted);font-size:13px;padding:36px 12px;text-align:center}.empty{padding:14px 0;text-align:left;font-size:12px}

.logo{height:66px!important}.brand{gap:16px!important}.brand-tag{font-size:11px;letter-spacing:.22em;font-weight:600;color:var(--s1);margin-bottom:1px}
input[type=password]{font:inherit;color:var(--fg);background:#0b1118;border:1px solid #263544;border-radius:6px;padding:5px 8px;min-width:0;width:100%}
.tgf{display:grid;gap:6px;margin-top:8px}.tgf label{font-size:12px;color:var(--muted)}.tgm{font-size:12px;margin-top:6px;min-height:18px}.tgm.ok{color:var(--good)}.tgm.bad{color:var(--crit)}
details.how{font-size:12px;color:var(--muted);margin-top:8px}details.how summary{cursor:pointer}details.how ol{margin:6px 0 0;padding-left:18px}
.autos{display:flex;align-items:center;gap:8px;font-size:12px;color:var(--muted)}.autos input{width:auto;accent-color:#38bdf8}
.slog{margin-top:12px;border-top:1px solid var(--line);padding-top:10px}.slog .bars{display:flex;align-items:flex-end;gap:3px;height:80px;margin-top:8px}
.slog .bars i{flex:1;min-width:3px;background:var(--s1);border-radius:3px 3px 0 0;opacity:.85}.slog .bars i.low{background:var(--warn)}
.slog .st{display:flex;flex-wrap:wrap;gap:6px 18px;font-size:12px;color:var(--muted)}.slog .st b{color:var(--fg);font-weight:600}

.ro{display:none!important}body.remote .lo{display:none!important}body.remote .ro{display:flex!important}
@media (max-width:1279px){.shell>.wrap{order:-1}}
body.remote button.mini[data-nama],body.remote button.mini[data-ip]{display:none}
.rnav{display:flex;align-items:center;gap:8px}.rnav b{font-weight:600;min-width:150px;text-align:center}
.rp-act{display:flex;flex-wrap:wrap;gap:10px 16px;align-items:center;margin-top:12px;border-top:1px solid var(--line);padding-top:12px}
.rp-act select{font:inherit;color:var(--fg);background:#0b1118;border:1px solid #263544;border-radius:6px;padding:3px 6px}
ul.rp{margin:12px 0 0;padding-left:18px;font-size:13px}ul.rp li{margin:3px 0}
.hpurl{font-family:Consolas,monospace;font-size:13px;color:var(--s1);overflow-wrap:anywhere;user-select:all}
@media (max-width:640px){.hs{grid-template-columns:100px minmax(0,1fr);gap:12px}.hb{grid-template-columns:minmax(0,84px) minmax(0,1fr) 44px;gap:6px}.rnav b{min-width:0;font-size:12px}.top{flex-wrap:wrap;gap:8px}.logo{height:52px!important}}

.upr{display:grid;grid-template-columns:minmax(90px,150px) minmax(0,1fr) 58px;gap:12px;align-items:center;padding:7px 0;border-bottom:1px solid var(--line)}.upr:last-child{border-bottom:0}
.upr .nm{font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.upr b{text-align:right;font-size:13px;font-weight:600}.upr b.good{color:var(--good)}.upr b.warn{color:var(--warn)}.upr b.bad{color:var(--crit)}
.ubars{display:flex;gap:2px;height:26px}.ubars i{flex:1;min-width:2px;border-radius:2px;background:var(--good)}.ubars i.w{background:var(--warn)}.ubars i.b{background:var(--crit)}.ubars i.n{background:#1f2a35}
.upl{display:flex;justify-content:space-between;font-size:11px;color:var(--muted);margin:6px 70px 0 162px}
@media (max-width:640px){.upr{grid-template-columns:minmax(0,70px) minmax(0,1fr) 46px;gap:8px}.upl{margin:6px 54px 0 78px}}
#wall{position:fixed;inset:0;z-index:1000;background:var(--bg);overflow:auto;display:flex;flex-direction:column;padding:2vh 2.5vw}#wall[hidden],.w-page[hidden]{display:none!important}
.w-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:2vh}.w-brand{display:flex;align-items:center}.w-brand img{height:clamp(44px,8vh,90px);margin-right:1.2vw}
.w-tag{font-size:clamp(10px,1.1vw,16px);letter-spacing:.22em;color:var(--s1);font-weight:600}.w-head h1{font-size:clamp(20px,2.6vw,40px);margin:0}
.w-clk{font:600 clamp(28px,4.4vw,72px)/1 Consolas,monospace;letter-spacing:.05em;text-align:right}.w-clk small{display:block;font:400 clamp(11px,1.1vw,16px)/1.4 system-ui,sans-serif;letter-spacing:0;color:var(--muted)}
.w-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:1.2vw;align-content:start}
#wall .w-page{flex:1;min-height:0}#wall #w-p1{grid-template-rows:1fr 1fr}#wall #w-p2{grid-template-rows:auto 1fr}
#wall .w-c{display:flex;flex-direction:column;justify-content:space-between}#wall .w-c svg{height:clamp(50px,11vh,140px);width:100%}#wall .w-c .v{font-size:clamp(30px,min(4.6vw,10vh),100px)}#wall .w-tiles{flex:1;align-content:start}#wall .upr{padding:max(.8vh,6px) 0}#wall .ubars{height:clamp(22px,4.6vh,56px)}
.w-c{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:1.4vw;min-width:0}.w-c.span2{grid-column:span 2}.w-c.span4{grid-column:span 4}
.w-c .k{color:var(--muted);font-size:clamp(11px,1vw,15px);text-transform:uppercase;letter-spacing:.06em}.w-c .v{font:600 clamp(30px,4.6vw,80px)/1.1 Consolas,monospace}.w-c .v small{font-size:.35em;color:var(--muted);margin-left:.3em;font-weight:400}
.w-c .sb{color:var(--muted);font-size:clamp(11px,1.1vw,16px);margin-top:.4em}.w-c.good{border-color:#1f5a46;background:linear-gradient(180deg,var(--good-soft),var(--surface))}.w-c.warn{border-color:#6b5416;background:linear-gradient(180deg,var(--warn-soft),var(--surface))}.w-c.bad{border-color:#6b2a2e;background:linear-gradient(180deg,var(--crit-soft),var(--surface))}
.w-c.good .v{color:var(--good)}.w-c.warn .v{color:var(--warn)}.w-c.bad .v{color:var(--crit)}
.w-c ul{list-style:none;margin:.6vw 0 0;padding:0;font-size:clamp(13px,1.45vw,22px);line-height:1.9}.w-c li i{display:inline-block;width:.6em;height:.6em;border-radius:50%;margin-right:.6em;background:var(--muted)}.w-c li i.good{background:var(--good)}.w-c li i.warn{background:var(--warn)}.w-c li i.bad{background:var(--crit)}.w-c li time{color:var(--muted);margin-right:.7em;font-family:Consolas,monospace}
.w-tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,16vw),1fr));gap:1vw;margin-top:.8vw}.w-t{display:flex;gap:.8vw;align-items:center;background:var(--surface2);border:1px solid var(--line);border-radius:10px;padding:1vw}
.w-t b{display:block;font-size:clamp(13px,1.3vw,20px)}.w-t small{color:var(--muted);font-size:clamp(11px,1.1vw,16px)}.w-t .d{width:1.1vw;height:1.1vw;min-width:10px;min-height:10px;border-radius:50%;background:var(--good);box-shadow:0 0 10px var(--good);flex:none}
.w-t.warn .d{background:var(--warn);box-shadow:0 0 10px var(--warn)}.w-t.crit{border-color:#6b2a2e;background:var(--crit-soft)}.w-t.crit .d{background:var(--crit);box-shadow:0 0 10px var(--crit)}.w-t.wait .d{background:var(--muted);box-shadow:none}
#wall .upr{font-size:clamp(13px,1.4vw,22px);grid-template-columns:minmax(110px,14vw) minmax(0,1fr) 5vw}#wall .upr .nm,#wall .upr b{font-size:inherit}
.w-bar{position:fixed;bottom:1.5vh;right:1.5vw;display:flex;gap:8px;align-items:center;opacity:0;transition:opacity .3s;z-index:2;background:rgba(8,12,17,.85);padding:6px 8px;border-radius:10px}#wall:hover .w-bar,#wall:focus-within .w-bar{opacity:1}
.w-dots{display:flex;gap:6px}.w-dots button{width:12px;height:12px;border-radius:50%;padding:0;border:1px solid var(--muted);background:transparent;min-height:0}.w-dots button.on{background:var(--s1);border-color:var(--s1)}
@media (max-width:900px){.w-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.w-c.span4{grid-column:span 2}}

</style></head><body><div class="shell"><aside class="side" aria-label="Menu dan aksi cepat">
<div class="card"><div class="kl">Status jaringan</div><div class="stbig" id="st-big">-</div><div class="kd" id="st-sub">Menunggu data</div></div>
<div class="card"><h2>Menu</h2><nav class="nav">
<button data-go="s-ringkas">Ringkasan</button><button data-go="s-health">Kesehatan</button><button data-go="s-peta">Peta jaringan</button><button data-go="s-speed">Tes kecepatan</button><button data-go="s-traffic">Lalu lintas</button>
<button data-go="s-target">Perangkat dipantau</button><button data-go="s-dev">Perangkat tersambung</button><button data-go="s-uptime">Uptime</button><button data-go="s-riwayat">Riwayat</button><button data-go="s-laporan">Laporan harian</button></nav></div>
<div class="card"><h2>Aksi cepat</h2><div class="acts">
<button id="a-scan">Pindai jaringan <kbd>S</kbd></button>
<button id="a-speed">Tes kecepatan <kbd>T</kbd></button>
<button id="a-trust">Tandai semua dikenal</button>
<button id="a-pause">Jeda pembaruan <kbd>P</kbd></button>
<button id="a-alarm">Alarm suara: mati <kbd>M</kbd></button>
<button id="a-full">Layar penuh <kbd>F</kbd></button><button id="a-wall">Layar besar <kbd>L</kbd></button>
<button id="a-quit" class="danger">Matikan aplikasi</button><button id="a-logout" class="ro">Keluar</button></div></div>
<div class="card"><h2>Komputer ini</h2><dl class="kv2">
<dt>Nama</dt><dd id="i-host">-</dd><dt>IP</dt><dd class="mono" id="i-ip">-</dd><dt>Wi-Fi</dt><dd id="i-wifi">-</dd>
<dt>Subnet</dt><dd class="mono" id="i-net">-</dd><dt>Berjalan</dt><dd class="mono" id="i-up">-</dd><dt>Versi</dt><dd>2.6</dd></dl></div>
</aside>
<div class="wrap">
<div class="top"><div class="brand"><img class="logo" src="data:image/png;base64,@@LOGO@@" alt="Logo Pantau Jaringan"><div><div class="brand-tag">LUNIXAR &middot; NOC EDITION</div><h1>Pantau Jaringan</h1><div class="sub" id="sub">Memuat...</div></div></div>
<span class="chip"><span class="dot" id="live"></span><span id="livet">menghubungkan</span></span></div>
<section class="kpis" id="s-ringkas">
<div class="card"><div class="kl">Unduh (komputer ini)</div><div class="kv mono" id="k-dn">-</div><div class="kd" id="k-dn-d"></div></div>
<div class="card"><div class="kl">Unggah (komputer ini)</div><div class="kv mono" id="k-up">-</div><div class="kd" id="k-up-d"></div></div>
<div class="card"><div class="kl">Latensi rata-rata</div><div class="kv mono" id="k-lat">-</div><div class="kd" id="k-lat-d"></div></div>
<div class="card"><div class="kl">Packet loss</div><div class="kv mono" id="k-loss">-</div><div class="kd" id="k-loss-d"></div></div>
<div class="card"><div class="kl">Perangkat online</div><div class="kv mono" id="k-dev">-</div><div class="kd" id="k-dev-d"></div></div>
</section>
<div class="card" id="s-health"><div class="head"><h2>Skor kesehatan jaringan</h2><span class="chip" id="hs-chip">menghitung</span></div>
<div class="hs"><div class="ring"><svg viewBox="0 0 120 120" role="img" aria-label="Skor kesehatan"><circle cx="60" cy="60" r="52" fill="none" stroke="#18222c" stroke-width="10"/>
<circle id="hs-arc" cx="60" cy="60" r="52" fill="none" stroke="#34d399" stroke-width="10" stroke-linecap="round" stroke-dasharray="0 400" transform="rotate(-90 60 60)" style="transition:stroke-dasharray .6s,stroke .4s"/>
<text id="hs-n" x="60" y="66" text-anchor="middle" font-size="34" font-weight="600" fill="#e8eef4" class="mono">-</text><text x="60" y="84" text-anchor="middle" font-size="11" fill="#8896a5">dari 100</text></svg></div>
<div class="hbars" id="hs-bars"></div><div class="htip" id="hs-tip">Menghitung dari ping, packet loss, dan perangkat yang tersambung.</div></div></div>
<div class="card" id="s-speed"><div class="head"><h2>Tes kecepatan internet</h2><span style="display:flex;gap:12px;align-items:center"><label class="autos" for="auto-sp"><input type="checkbox" id="auto-sp">Otomatis tiap jam</label><button id="sp-btn">Mulai tes</button></span></div>
<div class="sub" id="sp-status">Belum dites. Satu tes memakai sekitar 30-60 MB kuota dan butuh sekitar 25 detik.</div>
<div class="gs"><div class="gauge" id="g-dn"></div><div class="gauge" id="g-up"></div></div>
<div class="slog" id="slog"></div></div>
<div class="card" id="s-traffic"><div class="head"><h2>Lalu lintas</h2>
<div class="legend"><span><i style="background:var(--s1)"></i>Unduh</span><span><i style="background:var(--s2)"></i>Unggah</span></div></div>
<div id="chart"><div class="tip" id="tip"></div></div><div class="tstats" id="tstats"></div></div>
<div class="card" id="s-peta"><div class="head"><h2>Peta jaringan</h2><span class="sub" id="tp-count"></span></div>
<div class="map"><div><svg id="tp-svg" viewBox="0 0 900 545" role="img" aria-label="Peta jaringan: router di tengah, perangkat di sekelilingnya"></svg>
<div class="legend2"><span><i style="background:var(--s1)"></i>Router / komputer ini</span><span><i style="background:var(--good)"></i>Online</span><span><i style="background:var(--warn)"></i>Lambat</span><span><i style="background:var(--muted)"></i>Tidak membalas ping</span><span><i style="background:var(--crit)"></i>ASING</span></div></div>
<div id="tp-detail"></div></div></div>
<div class="card" id="s-target"><h2>Perangkat</h2><div class="tw"><table>
<thead><tr><th>Perangkat</th><th>Status</th><th class="r">Ping</th><th class="r">Rata-rata</th><th class="r">Loss</th><th>Riwayat</th></tr></thead>
<tbody id="rows"></tbody></table></div></div>
<div class="card" id="s-dev"><div class="head"><h2>Perangkat tersambung</h2><span><span class="tabs" id="v-tabs" style="display:inline-flex;margin-right:6px"><button data-v="kartu">Kartu</button><button data-v="tabel">Tabel</button></span><button id="on-btn">Hanya online</button> <button id="fs-btn">Layar penuh</button> <button id="tr-btn">Tandai semua dikenal</button> <button id="dv-btn">Pindai jaringan</button></span></div>
<div class="sub" id="dv-status">Memuat...</div><div class="banner" id="dv-banner"></div>
<div class="dcards" id="dv-cards"></div><div id="dv-gone"></div>
<div class="tw" id="dv-tw"><table><thead><tr><th>IP</th><th>Nama</th><th>MAC</th><th class="r">Ping</th><th></th></tr></thead>
<tbody id="dv-rows"></tbody></table></div>
<div class="foot" style="margin-top:8px">Perangkat yang sedang tidur atau memblokir ping tetap muncul kalau jaringan mengenalnya (lewat tabel ARP). HP modern sering memakai MAC acak, jadi tandanya "MAC privat".</div></div>
<div class="card" id="s-uptime"><div class="head"><h2>Uptime per perangkat</h2><div class="tabs" id="u-tabs"><button data-u="jam">60 jam</button><button data-u="hari">30 hari</button></div></div><div id="u-rows"></div><div class="upl"><span id="u-l1"></span><span id="u-l2"></span></div><div class="sub" id="u-note" style="margin-top:8px"></div></div>
<div class="card" id="s-riwayat"><div class="head"><h2>Analitik riwayat</h2><div class="tabs" id="r-tabs"><button data-r="1j">1 jam</button><button data-r="24j">24 jam</button><button data-r="7h">7 hari</button><button data-r="30h">30 hari</button></div></div>
<div class="tabs" id="m-tabs"><button data-m="trafik">Lalu lintas</button><button data-m="latensi">Latensi</button><button data-m="ketersediaan">Ketersediaan</button></div>
<div class="hsum" id="h-sum"></div><div class="hchart" id="h-chart"><div class="msg">Memuat riwayat...</div></div>
<div class="sec">Kapan jaringan paling sibuk</div><div id="h-heat"></div><div class="sub" id="h-busy" style="margin-top:6px"></div></div>
<div class="card" id="s-laporan"><div class="head"><h2>Laporan harian</h2><span class="rnav"><button class="mini" id="rp-prev" aria-label="Hari sebelumnya">&lt;</button><b id="rp-day">...</b><button class="mini" id="rp-next" aria-label="Hari berikutnya">&gt;</button></span></div>
<div class="hsum" id="rp-sum"></div><div id="rp-body"></div>
<div class="rp-act lo" id="rp-act"><button id="rp-send">Kirim ke Telegram</button><label class="autos" for="rp-auto"><input type="checkbox" id="rp-auto">Kirim otomatis tiap hari jam</label><select id="rp-hour" aria-label="Jam kirim laporan"></select><span class="tgm" id="rp-msg"></span></div></div>
<div class="foot">Data diambil langsung dari ping dan penghitung jaringan komputer yang menjalankan skrip ini.
 <button class="mini" id="quit-btn" style="margin-left:8px">Matikan aplikasi</button></div>
</div>
<aside class="side" aria-label="Aktivitas dan alat">
<div class="card"><div class="clk mono" id="clk">--:--:--</div><div class="kd" id="dte"></div></div>
<div class="card"><div class="head" style="margin-bottom:6px"><h2>Aktivitas terbaru</h2><button class="mini" id="f-clear">Hapus</button></div>
<ul class="feed" id="feed"></ul></div>
<div class="card"><h2>Alat ping</h2><form class="pg" id="pg-form"><input type="text" id="pg-host" placeholder="8.8.8.8 atau google.com" autocomplete="off" spellcheck="false" aria-label="Alamat yang di-ping"><button id="pg-btn">Ping</button></form>
<div class="sub" id="pg-out" style="margin-top:8px">Kirim 4 ping ke alamat apa pun.</div></div>
<div class="card" id="s-hp"><h2>Buka dari HP</h2><div class="sub" id="hp-st">Memuat...</div>
<label class="autos" for="hp-on" style="margin-top:8px"><input type="checkbox" id="hp-on">Izinkan dari HP</label>
<div class="tgf"><label for="hp-pin">PIN (6 sampai 12 angka)</label><input type="password" id="hp-pin" inputmode="numeric" autocomplete="new-password" maxlength="12" placeholder="mis. 482915"></div>
<div class="acts" style="margin-top:8px"><button id="hp-save">Simpan</button></div><div class="tgm" id="hp-msg"></div>
<details class="how"><summary>Cara memakai</summary><ol><li>Centang "Izinkan dari HP", isi PIN, klik Simpan.</li><li>Klik "Matikan aplikasi", lalu buka lagi. Kalau Windows menanyakan Firewall, pilih Izinkan untuk jaringan pribadi.</li><li>Di HP yang tersambung ke Wi-Fi yang sama, buka alamat yang tampil di sini, lalu masukkan PIN.</li></ol>
<div style="margin-top:6px">Dari HP Anda bisa melihat semua data, memindai jaringan, tes kecepatan, dan ping. Pengaturan, Telegram, dan mematikan aplikasi hanya bisa dari komputer ini. Percobaan PIN dibatasi. PIN dikirim tanpa enkripsi lewat Wi-Fi, jadi pakai hanya di jaringan rumah atau kantor Anda sendiri, jangan di Wi-Fi umum.</div></details></div>
<div class="card" id="s-tg"><h2>Notifikasi Telegram</h2><div class="sub" id="tg-st">Memuat...</div>
<div class="tgf"><label for="tg-token">Token bot</label><input type="password" id="tg-token" autocomplete="off" placeholder="123456789:AA...">
<label for="tg-chat">Chat ID</label><input type="text" id="tg-chat" autocomplete="off" placeholder="mis. 123456789"></div>
<div class="acts" style="margin-top:8px"><button id="tg-save">Simpan</button><button id="tg-test">Kirim tes</button><button id="tg-del" class="mini">Hapus</button></div>
<div class="tgm" id="tg-msg"></div>
<details class="how"><summary>Cara mendapatkan token dan chat ID</summary><ol><li>Di Telegram, chat <b>@BotFather</b>, ketik <b>/newbot</b>, ikuti langkahnya, lalu salin token.</li><li>Buka bot baru Anda dan kirim <b>/start</b>.</li><li>Chat <b>@userinfobot</b>, salin angka di baris Id. Itu chat ID Anda.</li></ol>
<div style="margin-top:6px">Pesan dikirim saat target offline atau pulih, dan saat ada perangkat ASING. Token disimpan di pengaturan.json di folder aplikasi. Jangan bagikan file itu.</div></details></div>
<div class="card"><h2>Batas peringatan</h2><div class="row2"><label for="lim-lat">Latensi (ms)</label><input type="number" id="lim-lat" min="1" max="5000">
<label for="lim-loss">Packet loss (%)</label><input type="number" id="lim-loss" min="0" max="100" step="0.5"></div></div>
<div class="card"><h2>Alat lain</h2><div class="acts"><button id="x-csv">Ekspor perangkat (CSV)</button><button id="x-top">Ke atas halaman</button></div></div>
<div class="card"><h2>Pintasan keyboard</h2><ul class="keys"><li><span>Pindai jaringan</span><kbd>S</kbd></li><li><span>Tes kecepatan</span><kbd>T</kbd></li>
<li><span>Jeda pembaruan</span><kbd>P</kbd></li><li><span>Alarm suara</span><kbd>M</kbd></li><li><span>Layar penuh</span><kbd>F</kbd></li><li><span>Layar besar</span><kbd>L</kbd></li></ul></div>
</aside></div>
<div id="wall" hidden role="dialog" aria-label="Layar besar"><div class="w-bar"><button class="mini" id="w-prev" aria-label="Halaman sebelumnya">&lt;</button><span class="w-dots" id="w-dots"></span><button class="mini" id="w-next" aria-label="Halaman berikutnya">&gt;</button><button class="mini" id="w-exit">Keluar (Esc)</button></div>
<div class="w-head"><div class="w-brand"><img src="data:image/png;base64,@@LOGO@@" alt=""><div><div class="w-tag">LUNIXAR &middot; NOC EDITION</div><h1>Pantau Jaringan</h1></div></div><div class="w-clk"><span id="w-clk">--:--:--</span><small id="w-dte"></small></div></div>
<div class="w-page w-grid" id="w-p1"></div><div class="w-page w-grid" id="w-p2" hidden></div></div>
<script>
var $=function(i){return document.getElementById(i)};
var css=function(n){return getComputedStyle(document.documentElement).getPropertyValue(n).trim()};
var f1=function(v){return v.toFixed(1).replace('.',',')};
var esc=function(s){return String(s).replace(/[&<>"]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})};
var D=null, chart=$('chart'), tip=$('tip');
var PAUSED=false,ALARM=false,AC=null,FEED=[],LAT_LIM=60,LOSS_LIM=1,PREV={al:{},d:null,dfin:0,miss:{},seen:{},sp:0};
try{LAT_LIM=+localStorage.getItem('pj_lat')||60;var _l=localStorage.getItem('pj_loss');LOSS_LIM=_l===null||_l===''?1:+_l;FEED=JSON.parse(localStorage.getItem('pj_feed')||'[]')}catch(e){}
function lt(ts){var d=new Date(ts*1000);return String(d.getHours()).padStart(2,'0')+':'+String(d.getMinutes()).padStart(2,'0')+':'+String(d.getSeconds()).padStart(2,'0')}
function nice(v){var p=Math.pow(10,Math.floor(Math.log10(v))),n=v/p;return(n<=1?1:n<=2?2:n<=5?5:10)*p}
function status(t){if(!t.seen)return'wait';if(t.last===null)return'crit';if(t.last>=100||t.loss>=5)return'warn';return'good'}
var LAB={wait:'Menunggu',good:'Online',warn:'Lambat',crit:'Offline'},IC={wait:'…',good:'✓',warn:'!',crit:'×'};
function mono(xs,ys){
 var n=xs.length,d=[],m=[],i;if(n<2)return'';
 for(i=0;i<n-1;i++)d[i]=(ys[i+1]-ys[i])/((xs[i+1]-xs[i])||1);
 m[0]=d[0];m[n-1]=d[n-2];
 for(i=1;i<n-1;i++)m[i]=d[i-1]*d[i]<=0?0:(d[i-1]+d[i])/2;
 for(i=0;i<n-1;i++){if(d[i]===0){m[i]=0;m[i+1]=0}else{var a=m[i]/d[i],c=m[i+1]/d[i],q=a*a+c*c;if(q>9){var t=3/Math.sqrt(q);m[i]=t*a*d[i];m[i+1]=t*c*d[i]}}}
 var p='M'+xs[0].toFixed(1)+','+ys[0].toFixed(1);
 for(i=0;i<n-1;i++){var h=xs[i+1]-xs[i];
  p+='C'+(xs[i]+h/3).toFixed(1)+','+(ys[i]+m[i]*h/3).toFixed(1)+' '+(xs[i+1]-h/3).toFixed(1)+','+(ys[i+1]-m[i+1]*h/3).toFixed(1)+' '+xs[i+1].toFixed(1)+','+ys[i+1].toFixed(1)}
 return p}
function spark(a,st){var v=a.filter(function(x){return x!==null});if(v.length<2)return'';var w=110,h=26,mx=Math.max.apply(null,v),mn=Math.min.apply(null,v);
 var xs=[],ys=[];a.forEach(function(x,i){if(x!==null){xs.push(i*(w-4)/Math.max(a.length-1,1)+2);ys.push(h-3-(x-mn)/((mx-mn)||1)*(h-6))}});
 var col=st==='crit'?css('--crit'):st==='warn'?css('--warn'):css('--s1');
 return'<svg width="'+w+'" height="'+h+'" aria-hidden="true"><path d="'+mono(xs,ys)+'" fill="none" stroke="'+col+'" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>'}
function kpis(){
 var b=D.bw,T=D.targets,n=b.dn.length;
 if(b.ok&&n){var d=b.dn[n-1],u=b.up[n-1];
  $('k-dn').innerHTML=f1(d)+'<small>Mbps</small>';$('k-up').innerHTML=f1(u)+'<small>Mbps</small>';
  var ad=b.dn.reduce(function(a,c){return a+c},0)/n,au=b.up.reduce(function(a,c){return a+c},0)/n;
  $('k-dn-d').textContent='Rata-rata '+f1(ad)+' Mbps';$('k-up-d').textContent='Rata-rata '+f1(au)+' Mbps'}
 else{$('k-dn').textContent='-';$('k-up').textContent='-';var m=b.ok?'Mengumpulkan data':'Pasang psutil';$('k-dn-d').textContent=m;$('k-up-d').textContent=m}
 var lats=T.filter(function(t){return t.last!==null}).map(function(t){return t.last});
 if(lats.length){var al=lats.reduce(function(a,c){return a+c},0)/lats.length;$('k-lat').innerHTML=Math.round(al)+'<small>ms</small>';
  var e=$('k-lat-d');e.textContent=al<LAT_LIM?'Di bawah batas '+LAT_LIM+' ms':'Di atas batas '+LAT_LIM+' ms';e.className='kd '+(al<LAT_LIM?'good':'bad')}
 else{$('k-lat').textContent='-';$('k-lat-d').textContent=''}
 var seen=T.filter(function(t){return t.seen});
 if(seen.length){var l=seen.reduce(function(a,t){return a+t.loss},0)/seen.length;$('k-loss').innerHTML=f1(l)+'<small>%</small>';
  var e2=$('k-loss-d');e2.textContent=l<LOSS_LIM?'Di bawah batas '+LOSS_LIM+'%':'Di atas batas '+LOSS_LIM+'%';e2.className='kd '+(l<LOSS_LIM?'good':'bad')}
 var on=T.filter(function(t){return t.last!==null}).length,off=seen.length-on;
 $('k-dev').innerHTML=on+'<small>/ '+T.length+'</small>';
 var e3=$('k-dev-d');e3.textContent=off>0?off+' offline':'Semua normal';e3.className='kd '+(off>0?'bad':'good');
}
var VIEW={ymax:0,edge:0,sk:'',raf:0,hover:null,tprev:0},WIN=90;
function smooth3(a){return a.map(function(v,i){if(i===0||i===a.length-1)return v;return a[i-1]*.25+v*.5+a[i+1]*.25})}
function atT(ts,vs,t){var n=ts.length;if(t<=ts[0])return vs[0];if(t>=ts[n-1])return vs[n-1];
 for(var i=n-1;i>0;i--)if(ts[i-1]<=t){var k=(t-ts[i-1])/((ts[i]-ts[i-1])||1);return vs[i-1]+(vs[i]-vs[i-1])*k}return vs[n-1]}
function skel(w,h,pad){
 var pw=w-pad.l-pad.r,ph=h-pad.t-pad.b,s='<svg viewBox="0 0 '+w+' '+h+'" role="img" aria-label="Grafik unduh dan unggah dalam Mbps">'+
 '<defs><clipPath id="clp"><rect x="'+pad.l+'" y="'+pad.t+'" width="'+pw+'" height="'+(ph+2)+'"/></clipPath>'+
 '<linearGradient id="gdn" x1="0" y1="0" x2="0" y2="1"><stop offset="0" style="stop-color:var(--s1);stop-opacity:.38"/><stop offset="1" style="stop-color:var(--s1);stop-opacity:0"/></linearGradient>'+
 '<linearGradient id="gup" x1="0" y1="0" x2="0" y2="1"><stop offset="0" style="stop-color:var(--s2);stop-opacity:.30"/><stop offset="1" style="stop-color:var(--s2);stop-opacity:0"/></linearGradient></defs>';
 for(var g=0;g<=4;g++){var y=pad.t+ph*(1-g/4);
  s+='<line x1="'+pad.l+'" x2="'+(w-pad.r)+'" y1="'+y+'" y2="'+y+'" stroke="'+css('--grid')+'"/><text id="yl'+g+'" x="'+(pad.l-8)+'" y="'+(y+4)+'" text-anchor="end" font-size="11" fill="'+css('--muted')+'"></text>'}
 for(var k=0;k<3;k++)s+='<text id="xl'+k+'" x="'+(pad.l+pw*k/2)+'" y="'+(h-6)+'" text-anchor="'+(k===0?'start':k===2?'end':'middle')+'" font-size="11" fill="'+css('--muted')+'"></text>';
 s+='<g clip-path="url(#clp)"><path id="ad" fill="url(#gdn)"/><path id="au" fill="url(#gup)"/>'+
  '<path id="ld" fill="none" stroke="'+css('--s1')+'" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>'+
  '<path id="lu" fill="none" stroke="'+css('--s2')+'" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></g>'+
  '<circle id="dd" r="4" fill="'+css('--s1')+'" stroke="'+css('--surface')+'" stroke-width="2"/><circle id="du" r="4" fill="'+css('--s2')+'" stroke="'+css('--surface')+'" stroke-width="2"/>'+
  '<text id="tdd" font-size="11" fill="'+css('--fg')+'">Unduh</text><text id="tdu" font-size="11" fill="'+css('--fg')+'">Unggah</text>'+
  '<line id="xh" y1="'+pad.t+'" y2="'+(h-pad.b)+'" stroke="'+css('--muted')+'" stroke-dasharray="3 3" opacity="0"/>'+
  '<rect id="hit" x="'+pad.l+'" y="0" width="'+pw+'" height="'+h+'" fill="transparent"/></svg>';
 var old=chart.querySelector('svg,.msg');if(old)old.remove();chart.insertAdjacentHTML('afterbegin',s);
 var hit=chart.querySelector('#hit');
 function mv(ev){var r=chart.getBoundingClientRect();VIEW.hover=(ev.clientX-r.left)*(w/r.width)}
 hit.addEventListener('pointermove',mv);hit.addEventListener('pointerdown',mv);hit.addEventListener('pointerleave',function(){VIEW.hover=null})}
function paint(){
 if(!D)return;var b=D.bw,N=b.dn.length,old=chart.querySelector('svg,.msg');
 if(!b.ok||N<2){var key=!b.ok?'m1':'m2';if(VIEW.sk!==key){if(old)old.remove();
  chart.insertAdjacentHTML('afterbegin',!b.ok?'<div class="msg">Grafik bandwidth butuh psutil.<br>Jalankan: <b class="mono">pip install psutil</b>, lalu mulai ulang skrip.</div>':'<div class="msg">Mengumpulkan data...</div>');VIEW.sk=key}return}
 var w=chart.clientWidth||600,h=Math.max(220,Math.min(300,w*.4)),pad={l:56,r:60,t:10,b:24},pw=w-pad.l-pad.r,ph=h-pad.t-pad.b;
 if(VIEW.sk!=='s'+w){skel(w,h,pad);VIEW.sk='s'+w}
 var now=performance.now()/1000,dt=VIEW.tprev?Math.min(.25,now-VIEW.tprev):.016;VIEW.tprev=now;
 var last=b.ts[N-1],comp=last-1.5+(now-D.fetchedAt);
 var edge=Math.min(last,Math.max(VIEW.edge||0,comp));VIEW.edge=edge;
 var sd=D.sdn,su=D.sup,t0=edge-WIN;
 var vm=.1;for(var i=0;i<N;i++){if(b.ts[i]>=t0-2&&b.ts[i]<=edge+1){vm=Math.max(vm,sd[i],su[i])}}
 var target=nice(vm*1.15);VIEW.ymax=VIEW.ymax?VIEW.ymax+(target-VIEW.ymax)*(1-Math.exp(-dt*4)):target;
 var ym=VIEW.ymax,X=function(t){return pad.l+(t-t0)/WIN*pw},Y=function(v){return pad.t+ph*(1-v/ym)},yb=pad.t+ph;
 var xs=b.ts.map(X),yd=sd.map(Y),yu=su.map(Y),ld=mono(xs,yd),lu=mono(xs,yu),tail='L'+xs[N-1].toFixed(1)+','+yb+'L'+xs[0].toFixed(1)+','+yb+'Z';
 var q=function(id){return chart.querySelector('#'+id)};
 q('ld').setAttribute('d',ld);q('lu').setAttribute('d',lu);q('ad').setAttribute('d',ld+tail);q('au').setAttribute('d',lu+tail);
 for(var g=0;g<=4;g++)q('yl'+g).textContent=f1(ym*g/4)+(g===4?' Mbps':'');
 [t0,t0+WIN/2,edge].forEach(function(t,k){q('xl'+k).textContent=lt(t)});
 var hx=pad.l+pw,vd=atT(b.ts,sd,edge),vu=atT(b.ts,su,edge),ydd=Y(vd),yuu=Y(vu);
 q('dd').setAttribute('cx',hx);q('dd').setAttribute('cy',ydd);q('du').setAttribute('cx',hx);q('du').setAttribute('cy',yuu);
 if(Math.abs(ydd-yuu)<14){ydd-=7;yuu+=7}
 q('tdd').setAttribute('x',hx+8);q('tdd').setAttribute('y',ydd+4);q('tdu').setAttribute('x',hx+8);q('tdu').setAttribute('y',yuu+4);
 var xh=q('xh');
 if(VIEW.hover!==null){var th=t0+(VIEW.hover-pad.l)/pw*WIN,bi=0,bd=1e9;
  for(var j=0;j<N;j++){var dd=Math.abs(b.ts[j]-th);if(dd<bd){bd=dd;bi=j}}
  var hxx=X(b.ts[bi]);
  if(hxx>=pad.l&&hxx<=pad.l+pw){var r=chart.getBoundingClientRect();xh.setAttribute('x1',hxx);xh.setAttribute('x2',hxx);xh.setAttribute('opacity','1');
   tip.innerHTML=lt(b.ts[bi])+'<br>Unduh <b>'+f1(b.dn[bi])+' Mbps</b><br>Unggah <b>'+f1(b.up[bi])+' Mbps</b>';
   tip.style.left=(hxx*r.width/w)+'px';tip.style.top=(Math.min(Y(sd[bi]),Y(su[bi]))*r.width/w)+'px';tip.style.opacity='1'}
  else{xh.setAttribute('opacity','0');tip.style.opacity='0'}}
 else{xh.setAttribute('opacity','0');tip.style.opacity='0'}
}
function frame(){VIEW.raf=0;try{paint()}catch(e){}VIEW.raf=requestAnimationFrame(frame)}
function draw(){if(!VIEW.raf)VIEW.raf=requestAnimationFrame(frame)}
function rows(){
 $('rows').innerHTML=D.targets.map(function(t){var st=status(t);
  return'<tr><td><div>'+esc(t.name)+'</div><div class="ip mono">'+esc(t.host)+'</div></td>'+
  '<td><span class="pill '+st+'"><span aria-hidden="true">'+IC[st]+'</span>'+LAB[st]+'</span></td>'+
  '<td class="r mono">'+(t.last!==null?Math.round(t.last)+' ms':'-')+'</td>'+
  '<td class="r mono">'+(t.avg!==null?Math.round(t.avg)+' ms':'-')+'</td>'+
  '<td class="r mono">'+f1(t.loss)+'%</td><td>'+spark(t.hist,st)+'</td></tr>'}).join('');
}
function render(){kpis();draw();rows();diffTargets();statusCard();health();tstats();topo();wallUpd();$('sub').textContent='Diperbarui tiap '+D.interval+' detik · '+D.targets.length+' perangkat dipantau'}
function load(){fetch('/api/data').then(function(r){return r.json()}).then(function(j){j.fetchedAt=performance.now()/1000;j.sdn=smooth3(j.bw.dn);j.sup=smooth3(j.bw.up);D=j;$('live').className='dot';$('livet').textContent='langsung · '+lt(Date.now()/1000);render()})
 .catch(function(){$('live').className='dot off';$('livet').textContent='server tidak terjangkau'})}
var DV=null,ONLY=true;try{ONLY=localStorage.getItem('pj_only')!=='0'}catch(e){}
function vis(d){return!ONLY||d.me||d.ping!=null||(DV.known_mode&&!d.known)}
function devs(){
 if(!DV)return;var st=$('dv-status'),bt=$('dv-btn');
 if(DV.scanning){var p=DV.total?Math.round(DV.done/DV.total*100):0;st.textContent='Memindai '+(DV.subnet||'jaringan')+' ... '+p+'%';bt.disabled=true;bt.textContent='Memindai...'}
 else{bt.disabled=false;bt.textContent='Pindai jaringan';
  st.textContent=DV.error?DV.error:(DV.finished?(ONLY?DV.devices.filter(vis).length+' perangkat online (dari '+DV.devices.length+' yang terdata) di ':DV.devices.length+' perangkat tersambung di ')+DV.subnet+' · selesai '+lt(DV.finished):'Klik Pindai jaringan untuk melihat semua perangkat yang tersambung')}
 $('dv-rows').innerHTML=DV.devices.filter(vis).map(function(d){
  var shown=d.alias||d.name,asing=DV.known_mode&&!d.known&&!d.me;
  var nm=shown?esc(shown):'<span class="ip">tidak diketahui</span>';
  if(d.me)nm+=' <span class="pill wait">komputer ini</span>';
  if(asing)nm+=' <span class="pill crit">ASING</span>';
  var mac=d.mac?esc(d.mac)+(d.private?' <span class="ip">(MAC privat)</span>':''):'-';
  var pg=d.ping!==null&&d.ping!==undefined?Math.round(d.ping)+' ms':'-';
  var act=d.me?'':'<button class="mini" data-nama="'+esc(d.ip)+'" data-cur="'+esc(shown||'')+'">Beri nama</button> '+
   (d.monitored?'<span class="ip">dipantau</span>':'<button class="mini" data-ip="'+esc(d.ip)+'" data-name="'+esc(shown||('Perangkat '+d.ip.split('.').pop()))+'">Pantau</button>');
  return'<tr'+(asing?' class="asing"':'')+'><td class="mono">'+esc(d.ip)+'</td><td>'+nm+'</td><td class="mono">'+mac+'</td><td class="r mono">'+pg+'</td><td class="r">'+act+'</td></tr>'}).join('');
}
function banner(){
 var b=$('dv-banner'),n=DV.devices.filter(function(d){return DV.known_mode&&!d.known&&!d.me}).length;
 if(!DV.known_mode){b.className='banner';b.textContent='Belum ada daftar perangkat dikenal. Klik "Tandai semua dikenal" saat jaringan aman, supaya perangkat baru yang muncul ditandai ASING.';$('tr-btn').style.display=''}
 else{b.className='banner'+(n?' crit':'');b.textContent=n?n+' perangkat ASING (tidak ada di perangkat.txt). Periksa baris merah di bawah.':'Semua perangkat dikenal.';$('tr-btn').style.display=n?'':'none'}
}
function loadDevs(){fetch('/api/devices').then(function(r){return r.json()}).then(function(j){DV=j;devs();banner();diffDevs();statusCard();health();cards();topo();wallUpd()}).catch(function(){})}
function post(u,b){return fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})})}
$('dv-btn').addEventListener('click',function(){this.disabled=true;post('/api/scan').then(loadDevs)});
$('tr-btn').addEventListener('click',function(){
 if(!confirm('Tandai semua perangkat yang tersambung sekarang sebagai dikenal? Hanya lakukan ini kalau kamu yakin semuanya milikmu.'))return;
 post('/api/trust').then(loadDevs)});
$('dv-rows').addEventListener('click',function(e){
 var n=e.target.closest('button[data-nama]');
 if(n){var v=prompt('Nama untuk perangkat '+n.dataset.nama+':',n.dataset.cur);if(v&&v.trim())post('/api/name',{ip:n.dataset.nama,name:v.trim()}).then(loadDevs);return}
 var b=e.target.closest('button[data-ip]');if(!b)return;b.disabled=true;
 post('/api/add',{name:b.dataset.name,host:b.dataset.ip}).then(function(){loadDevs();load()})});
var SPT=[10,25,50,100,250,500,1000,2500,10000],NS='http://www.w3.org/2000/svg',G={};
function spTop(v){for(var i=0;i<SPT.length;i++)if(v<=SPT[i]*.92)return SPT[i];return 10000}
function gInit(id,title){
 var el=$(id),s='<div class="t">'+title+'</div><svg viewBox="0 0 300 205" role="img" aria-label="Speedometer '+title+'">'+
 '<path d="M40,150 A110,110 0 0 1 260,150" fill="none" stroke="'+css('--grid')+'" stroke-width="16" stroke-linecap="round"/>'+
 '<path class="arc" id="'+id+'-arc" d="M40,150 A110,110 0 0 1 260,150" fill="none" stroke="'+css('--good')+'" stroke-width="16" stroke-linecap="round" stroke-dasharray="0 400"/>';
 for(var i=0;i<=4;i++){var a=Math.PI*(1-i/4),x1=150+96*Math.cos(a),y1=150-96*Math.sin(a),x2=150+86*Math.cos(a),y2=150-86*Math.sin(a);
  s+='<line x1="'+x1.toFixed(1)+'" y1="'+y1.toFixed(1)+'" x2="'+x2.toFixed(1)+'" y2="'+y2.toFixed(1)+'" stroke="'+css('--muted')+'" stroke-width="2"/>'}
 s+='<line class="needle" id="'+id+'-nd" x1="150" y1="150" x2="150" y2="60" stroke="'+css('--fg')+'" stroke-width="4" stroke-linecap="round" style="transform:rotate(-90deg)"/>'+
 '<circle cx="150" cy="150" r="9" fill="'+css('--fg')+'"/>'+
 '<text x="40" y="172" text-anchor="middle" font-size="11" fill="'+css('--muted')+'">0</text>'+
 '<text id="'+id+'-top" x="260" y="172" text-anchor="middle" font-size="11" fill="'+css('--muted')+'">100</text>'+
 '<text id="'+id+'-v" x="150" y="198" text-anchor="middle" font-size="24" font-weight="500" fill="'+css('--fg')+'" class="mono">0,0 Mbps</text></svg>';
 el.innerHTML=s;G[id]=true}
function gSet(id,v,top){
 if(!G[id])return;var f=Math.max(0,Math.min(1,v/top)),L=Math.PI*110;
 var arc=$(id+'-arc');arc.setAttribute('stroke-dasharray',(f*L).toFixed(1)+' 400');
 var gc=css(f<.5?'--good':f<.8?'--warn':'--hi');arc.setAttribute('stroke',gc);arc.style.color=gc;arc.setAttribute('stroke-opacity',f>0?'1':'0');
 $(id+'-nd').style.transform='rotate('+(-90+180*f).toFixed(1)+'deg)';
 $(id+'-top').textContent=top;
 $(id+'-v').textContent=(v>=1000?f1(v/1000)+' Gbps':f1(v)+' Mbps')}
function speed(S){
 var r=S.result,dn=0,up=0,bt=$('sp-btn'),st=$('sp-status');
 if(r&&r.time!==PREV.sp){if(PREV.sp!==0&&!S.running){if(r.down!==null)ev('good','TES INTERNET  Unduh '+f1(r.down)+' Unggah '+f1(r.up||0)+' Mbps');else ev('bad','TES INTERNET gagal')}PREV.sp=r.time}
 if(S.running){dn=S.ld||0;up=S.lu||0;bt.disabled=true;bt.textContent='Mengukur...';st.textContent='Mengukur '+(S.stage||'')+' ...'}
 else{bt.disabled=false;bt.textContent='Mulai tes';
  if(r&&r.down!==null){dn=r.down;up=r.up||0;st.textContent='Tes jam '+lt(r.time).slice(0,5)+' · server '+r.server+(r.latency!==null?' · ping '+Math.round(r.latency)+' ms':'')}
  else if(r){st.textContent='Tes gagal ('+r.error+'). Klik Mulai tes untuk mengulang.'}}
 var top=spTop(Math.max(dn,up,1));gSet('g-dn',dn,top);gSet('g-up',up,top)}
function loadSpeed(){fetch('/api/speed').then(function(r){return r.json()}).then(speed).catch(function(){})}
gInit('g-dn','Unduh');gInit('g-up','Unggah');
$('sp-btn').addEventListener('click',function(){this.disabled=true;post('/api/speedtest').then(loadSpeed)});
$('quit-btn').addEventListener('click',function(){
 if(!confirm('Matikan Pantau Jaringan? Pemantauan berhenti sampai kamu membukanya lagi.'))return;
 post('/api/quit').then(function(){document.body.innerHTML='<div class="msg" style="padding:80px 16px">Pantau Jaringan sudah dimatikan. Tab ini boleh ditutup.</div>'})});
window.addEventListener('resize',function(){VIEW.sk='';if(D)draw()});

function ev(kind,text){FEED.unshift({t:Math.floor(Date.now()/1000),k:kind,x:text});FEED=FEED.slice(0,40);
 try{localStorage.setItem('pj_feed',JSON.stringify(FEED))}catch(e){}renderFeed();if(kind==='bad'&&ALARM)beep()}
function renderFeed(){var u=$('feed');if(!FEED.length){u.innerHTML='<li class="empty" style="display:block;border:0">Belum ada kejadian. Perangkat offline, perangkat ASING, dan hasil tes kecepatan akan muncul di sini.</li>';return}
 u.innerHTML=FEED.map(function(o){return'<li'+(Date.now()/1000-o.t<3?' class="new"':'')+'><i class="'+o.k+'"></i><time>'+lt(o.t)+'</time><span>'+esc(o.x)+'</span></li>'}).join('')}
function beep(){if(!AC)return;[0,.3].forEach(function(d){var o=AC.createOscillator(),g=AC.createGain();o.type='square';o.frequency.value=880;g.gain.value=.06;
 o.connect(g);g.connect(AC.destination);o.start(AC.currentTime+d);o.stop(AC.currentTime+d+.2)})}
function diffTargets(){D.targets.forEach(function(t){var h=t.hist||[],dead=h.length>=2&&h[h.length-1]===null&&h[h.length-2]===null,st=status(t);
 if(dead&&!PREV.al[t.host]){PREV.al[t.host]=true;ev('bad','OFFLINE  '+t.name)}
 else if(PREV.al[t.host]&&(st==='good'||st==='warn')){PREV.al[t.host]=false;ev('good','PULIH  '+t.name)}})}
function diffDevs(){
 if(!DV||!DV.finished||DV.finished===PREV.dfin)return;PREV.dfin=DV.finished;
 var cur={},first=PREV.d===null;if(first)PREV.d={};
 DV.devices.forEach(function(d){cur[d.ip]=1;var nm=d.alias||d.name||d.mac||'',asing=DV.known_mode&&!d.known&&!d.me;
  if(!PREV.d[d.ip]){if(first){if(asing)ev('bad','ASING  '+d.ip+'  '+nm)}
   else if(asing)ev('bad','ASING  '+d.ip+'  '+nm);else ev('good',(PREV.seen[d.ip]?'KEMBALI  ':'BARU  ')+d.ip+'  '+nm)}
  PREV.d[d.ip]=true;PREV.seen[d.ip]=1;PREV.miss[d.ip]=0});
 Object.keys(PREV.d).forEach(function(ip){if(PREV.d[ip]&&!cur[ip]){PREV.miss[ip]=(PREV.miss[ip]||0)+1;if(PREV.miss[ip]>=2){PREV.d[ip]=false;ev('warn','HILANG  '+ip)}}})}
function statusCard(){
 if(!D)return;var T=D.targets.filter(function(t){return t.seen}),off=T.filter(function(t){return status(t)==='crit'}).length,
 slow=T.filter(function(t){return status(t)==='warn'}).length,as=DV?DV.devices.filter(function(d){return DV.known_mode&&!d.known&&!d.me}).length:0;
 var k=off?'bad':(slow||as)?'warn':'good',b=$('st-big');b.className='stbig '+k;b.textContent=k==='good'?'SEHAT':k==='warn'?'PERHATIAN':'BERMASALAH';
 $('st-sub').textContent=(T.length-off)+'/'+T.length+' target online'+(as?' · '+as+' perangkat ASING':'')+(HS!=null?' · skor '+HS+'/100':'')}
function setBtn(id,txt,on){var b=$(id);b.firstChild.nodeValue=txt+' ';b.classList.toggle('on',!!on)}
function doScan(){$('dv-btn').click()}
function doSpeed(){if(!$('sp-btn').disabled)$('sp-btn').click()}
function togglePause(){PAUSED=!PAUSED;setBtn('a-pause',PAUSED?'Lanjutkan pembaruan':'Jeda pembaruan',PAUSED);if(PAUSED){$('livet').textContent='dijeda';$('live').className='dot off'}}
function toggleAlarm(){ALARM=!ALARM;if(ALARM){try{AC=AC||new (window.AudioContext||window.webkitAudioContext)();AC.resume();beep()}catch(e){ALARM=false}}setBtn('a-alarm','Alarm suara: '+(ALARM?'nyala':'mati'),ALARM)}
function toggleFull(){try{if(document.fullscreenElement)document.exitFullscreen();else document.documentElement.requestFullscreen()}catch(e){}}
$('a-scan').addEventListener('click',doScan);$('a-speed').addEventListener('click',doSpeed);$('a-trust').addEventListener('click',function(){$('tr-btn').click()});
$('a-pause').addEventListener('click',togglePause);$('a-alarm').addEventListener('click',toggleAlarm);$('a-full').addEventListener('click',toggleFull);$('a-quit').addEventListener('click',function(){$('quit-btn').click()});
$('f-clear').addEventListener('click',function(){FEED=[];try{localStorage.removeItem('pj_feed')}catch(e){}renderFeed()});
document.querySelectorAll('button[data-go]').forEach(function(b){b.addEventListener('click',function(){var e=$(b.dataset.go);if(e)e.scrollIntoView({behavior:'smooth',block:'start'})})});
$('x-top').addEventListener('click',function(){window.scrollTo({top:0,behavior:'smooth'})});
$('x-csv').addEventListener('click',function(){if(!DV||!DV.devices.length)return;
 var q=function(v){return'"'+String(v==null?'':v).replace(/"/g,'""')+'"'},rows=[['IP','Nama','MAC','Ping (ms)','Status']];
 DV.devices.forEach(function(d){rows.push([d.ip,d.alias||d.name||'',d.mac||'',d.ping==null?'':Math.round(d.ping),d.me?'komputer ini':(DV.known_mode&&!d.known)?'ASING':'dikenal'])});
 var blob=new Blob(['\ufeff'+rows.map(function(r){return r.map(q).join(',')}).join('\r\n')],{type:'text/csv'}),a=document.createElement('a');
 a.href=URL.createObjectURL(blob);a.download='perangkat_'+new Date().toISOString().slice(0,10)+'.csv';document.body.appendChild(a);a.click();a.remove()});
$('pg-form').addEventListener('submit',function(e){e.preventDefault();var h=$('pg-host').value.trim(),o=$('pg-out'),b=$('pg-btn');if(!h)return;
 b.disabled=true;o.textContent='Mengirim 4 ping ke '+h+' ...';
 post('/api/ping',{host:h}).then(function(r){return r.json()}).then(function(r){b.disabled=false;
  if(!r.ok){o.textContent=r.message;return}
  o.innerHTML=esc(r.host)+': '+r.recv+'/'+r.sent+' balasan ('+Math.round((r.sent-r.recv)/r.sent*100)+'% loss)'+(r.recv?'<br>min <b>'+Math.round(r.min)+'</b> · rata-rata <b>'+Math.round(r.avg)+'</b> · maks <b>'+Math.round(r.max)+'</b> ms':'<br>Tidak ada balasan.');
  ev(r.recv?'info':'warn','PING  '+r.host+(r.recv?'  '+Math.round(r.avg)+' ms':'  tidak ada balasan'))}).catch(function(){b.disabled=false;o.textContent='Gagal menghubungi server.'})});
$('lim-lat').value=LAT_LIM;$('lim-loss').value=LOSS_LIM;
$('lim-lat').addEventListener('change',function(){var v=Math.max(1,+this.value||60);LAT_LIM=v;this.value=v;try{localStorage.setItem('pj_lat',v)}catch(e){}if(D)kpis()});
$('lim-loss').addEventListener('change',function(){var v=Math.max(0,+this.value||0);LOSS_LIM=v;this.value=v;try{localStorage.setItem('pj_loss',v)}catch(e){}if(D)kpis()});
document.addEventListener('keydown',function(e){if(e.ctrlKey||e.metaKey||e.altKey)return;var t=(e.target.tagName||'').toLowerCase();if(t==='input'||t==='textarea')return;
 var k=e.key.toLowerCase();if(k==='s')doScan();else if(k==='t')doSpeed();else if(k==='p')togglePause();else if(k==='m')toggleAlarm();else if(k==='f')toggleFull();else if(k==='l')wallToggle()});
var INFO=null;
function dur(sec){sec=Math.max(0,Math.floor(sec));var h=Math.floor(sec/3600),m=Math.floor(sec%3600/60),s=sec%60;return(h?h+'j ':'')+(h||m?m+'m ':'')+s+'d'}
function tickClock(){var d=new Date();$('clk').textContent=d.toLocaleTimeString('id-ID',{hour12:false}).replace(/\./g,':');
 $('dte').textContent=d.toLocaleDateString('id-ID',{weekday:'long',day:'numeric',month:'long',year:'numeric'});
 if(INFO)$('i-up').textContent=dur(Date.now()/1000-INFO.started)}
function loadInfo(){fetch('/api/info').then(function(r){return r.json()}).then(function(j){INFO=j;$('i-host').textContent=j.host||'-';$('i-ip').textContent=j.ip||'-';$('i-wifi').textContent=j.wifi||'-';$('i-net').textContent=j.subnet||'-'}).catch(function(){})}
renderFeed();tickClock();setInterval(tickClock,1000);loadInfo();setInterval(loadInfo,30000);
load();setInterval(function(){if(!PAUSED)load()},1000);loadDevs();setInterval(function(){if(!PAUSED)loadDevs()},2000);loadSpeed();setInterval(function(){if(!PAUSED)loadSpeed()},1000);
var HS=null,VIEWMODE='kartu',HR='24j',HM='trafik',HD=null,HV={hover:null},TP={sig:'',sel:null,rt:null,others:[]};
try{VIEWMODE=localStorage.getItem('pj_view')||'kartu';HR=localStorage.getItem('pj_hr')||'24j'}catch(e){}
function pad2(n){return String(n).padStart(2,'0')}
function clamp(v,a,b){return Math.max(a,Math.min(b,v))}
var ICON={
 phone:'<rect x="7" y="2.5" width="10" height="19" rx="2.2"/><path d="M11 18.5h2"/>',
 laptop:'<rect x="4.5" y="5" width="15" height="10.5" rx="1.5"/><path d="M2.5 19h19"/>',
 router:'<rect x="3" y="13" width="18" height="6.5" rx="1.8"/><path d="M7 13V7M17 13V7M7.5 16.3h.01M11 16.3h.01"/>',
 printer:'<path d="M7 9V3.5h10V9"/><rect x="3.5" y="9" width="17" height="8" rx="1.8"/><path d="M7 14h10v6.5H7z"/>',
 tv:'<rect x="2.5" y="5" width="19" height="12.5" rx="2"/><path d="M8 21h8"/>',
 camera:'<rect x="3" y="7" width="18" height="12" rx="2.2"/><circle cx="12" cy="13" r="3.2"/>',
 pc:'<rect x="3" y="4" width="18" height="12" rx="1.8"/><path d="M8 20h8M12 16v4"/>',
 generic:'<rect x="4" y="4" width="16" height="16" rx="3.5"/><circle cx="12" cy="12" r="2.6"/>'};
var TYPE_LAB={phone:'Ponsel / tablet',laptop:'Laptop',router:'Router / access point',printer:'Printer',tv:'TV / media',camera:'Kamera',pc:'Komputer',generic:'Perangkat'};
function dname(d){return d.alias||d.name||''}
function ftype(d,isRouter){
 if(isRouter)return'router';
 var n=dname(d).toLowerCase();
 if(/router|gateway|modem|tp-?link|mikrotik|\bap\b|access ?point|ubnt|huawei/.test(n))return'router';
 if(/print|epson|canon|brother|laserjet|deskjet/.test(n))return'printer';
 if(/\btv\b|bravia|roku|chromecast|firestick|webos/.test(n))return'tv';
 if(/cam|cctv|hikvision|dahua|ezviz|imou|\bdvr\b|\bnvr\b/.test(n))return'camera';
 if(/iphone|ipad|android|galaxy|redmi|xiaomi|poco|oppo|vivo|realme|infinix|phone|\bhp\b|pixel|\btab/.test(n))return'phone';
 if(/laptop|book|notebook|thinkpad|vivobook|ideapad|zenbook|aspire|inspiron/.test(n))return'laptop';
 if(/desktop|\bpc\b|win-|windows|imac|workstation/.test(n))return'pc';
 if(d.me)return'laptop';
 if(d.private)return'phone';
 return'generic'}
function dstate(d){if(d.me)return'me';if(DV.known_mode&&!d.known)return'asing';if(d.ping==null)return'idle';return d.ping>=150?'warn':'good'}
var SC={me:'--s1',asing:'--crit',idle:'--muted',warn:'--warn',good:'--good'},SLAB={me:'Komputer ini',asing:'ASING',idle:'Tidak membalas ping',warn:'Lambat',good:'Online'},PILL={me:'wait',asing:'crit',idle:'wait',warn:'warn',good:'good'};
function dcol(st){return css(SC[st])}
function when(ts){if(!ts)return'-';if(DV&&DV.finished&&DV.finished-ts<8)return'sekarang';var dd=new Date(ts*1000),n=new Date(),hm=pad2(dd.getHours())+':'+pad2(dd.getMinutes());
 return dd.toDateString()===n.toDateString()?'Hari ini '+hm:dd.toLocaleDateString('id-ID',{day:'numeric',month:'short'})+' '+hm}
function gwIp(){if(!DV||!DV.subnet)return'';var m=DV.subnet.match(/^(\d+\.\d+\.\d+)\./);return m?m[1]+'.1':''}
function fmtB(b){return b>=1e9?(b/1e9).toFixed(2).replace('.',',')+' GB':b>=1e6?(b/1e6).toFixed(1).replace('.',',')+' MB':Math.round(b/1e3)+' KB'}

/* ---------- 5. skor kesehatan ---------- */
function health(){
 if(!D)return;var T=D.targets.filter(function(t){return t.seen});if(!T.length)return;
 var on=T.filter(function(t){return t.last!==null}),av=40*on.length/T.length,
  lats=on.map(function(t){return t.last}),al=lats.length?lats.reduce(function(a,c){return a+c},0)/lats.length:null,
  lat=al===null?0:al<=LAT_LIM*.5?25:25*clamp(1-(al-LAT_LIM*.5)/(LAT_LIM*1.5),0,1),
  ls=T.reduce(function(a,t){return a+t.loss},0)/T.length,lo=25*clamp(1-ls/Math.max(.5,LOSS_LIM*5),0,1),
  as=DV?DV.devices.filter(function(d){return DV.known_mode&&!d.known&&!d.me}).length:0,
  sec=DV&&DV.known_mode?Math.max(0,10-as*5):8;
 var parts=[['Ketersediaan',av,40],['Latensi',lat,25],['Packet loss',lo,25],['Keamanan',sec,10]],
  note=[on.length+'/'+T.length+' target online',al===null?'-':Math.round(al)+' ms',f1(ls)+'%',DV&&DV.known_mode?(as?as+' ASING':'aman'):'belum diatur'];
 var sc=Math.round(parts.reduce(function(a,p){return a+p[1]},0)),k=sc>=85?'--good':sc>=60?'--warn':'--crit',c=css(k);HS=sc;
 var arc=$('hs-arc');arc.setAttribute('stroke-dasharray',(sc/100*326.7).toFixed(1)+' 400');arc.setAttribute('stroke',c);
 $('hs-n').textContent=sc;$('hs-n').setAttribute('fill',c);
 $('hs-chip').textContent=sc>=85?'Sangat baik':sc>=60?'Perlu perhatian':'Bermasalah';
 $('hs-bars').innerHTML=parts.map(function(p,i){var f=p[1]/p[2];return'<div class="hb"><span>'+p[0]+'</span><div class="bt"><div style="width:'+Math.round(f*100)+'%;background:'+css(f>.85?'--good':f>.55?'--warn':'--crit')+'"></div></div><b title="'+esc(note[i])+'">'+Math.round(p[1])+'/'+p[2]+'</b></div>'}).join('');
 var w=parts.map(function(p,i){return[p[2]-p[1],i]}).sort(function(a,b){return b[0]-a[0]})[0],msg;
 if(w[0]<2)msg='Semua indikator sehat. Tidak ada yang perlu dilakukan.';
 else if(w[1]===0)msg='Target offline: '+T.filter(function(t){return t.last===null}).map(function(t){return t.name}).join(', ')+'.';
 else if(w[1]===1)msg='Latensi rata-rata '+Math.round(al)+' ms, di atas batas '+LAT_LIM+' ms.';
 else if(w[1]===2)msg='Packet loss rata-rata '+f1(ls)+'%, di atas batas '+LOSS_LIM+'%.';
 else msg=as?as+' perangkat ASING. Periksa di bagian Perangkat tersambung.':'Klik "Tandai semua dikenal" supaya perangkat asing bisa terdeteksi.';
 $('hs-tip').textContent=msg;statusCard()}

/* ---------- 2. statistik trafik ---------- */
function tstats(){
 var b=D.bw,N=b.dn.length,el=$('tstats');if(!b.ok||N<2){el.innerHTML='';return}
 var avg=function(a){return a.reduce(function(x,y){return x+y},0)/a.length},mx=Math.max.apply(null,b.dn),mi=b.dn.indexOf(mx),mu=Math.max.apply(null,b.up),mj=b.up.indexOf(mu),span=Math.round(b.ts[N-1]-b.ts[0]);
 el.innerHTML=[['Sekarang','\u2193 '+f1(b.dn[N-1])+'  \u2191 '+f1(b.up[N-1]),'Mbps'],
  ['Rata-rata','\u2193 '+f1(avg(b.dn))+'  \u2191 '+f1(avg(b.up)),'Mbps, '+Math.max(1,Math.round(span/60))+' menit terakhir'],
  ['Puncak unduh',f1(mx)+' Mbps','jam '+lt(b.ts[mi])],['Puncak unggah',f1(mu)+' Mbps','jam '+lt(b.ts[mj])],
  ['Total unduh',fmtB(b.tot_dn||0),'sejak aplikasi dibuka'],['Total unggah',fmtB(b.tot_up||0),'sejak aplikasi dibuka']]
  .map(function(x){return'<div><div class="l">'+x[0]+'</div><div class="v mono">'+x[1]+'</div><small>'+x[2]+'</small></div>'}).join('')}

/* ---------- 1. peta jaringan ---------- */
function pubLat(){var P=D.targets.filter(function(t){return!/^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(t.host)&&t.last!==null});return P.length?P.reduce(function(a,t){return a+t.last},0)/P.length:null}
function topo(){
 if(!DV||!D)return;
 var gw=gwIp(),all=DV.devices,rt=all.find(function(d){return!d.me&&d.ip===gw})||all.find(function(d){return!d.me&&/router|gateway|modem/i.test(dname(d))})||null,
  others=all.filter(function(d){return d!==rt}).slice(0,30),inet=pubLat(),
  sig=JSON.stringify([rt&&[rt.ip,dstate(rt)],others.map(function(d){return[d.ip,dstate(d),dname(d)]}),inet===null?0:inet<LAT_LIM?1:2,DV.known_mode]);
 TP.rt=rt;TP.others=others;
 if(sig!==TP.sig){TP.sig=sig;buildTopo(others,rt,inet)}
 var b=D.bw,N=b.dn.length,i=$('tp-inet'),s=$('tp-spd');
 if(i)i.textContent=inet===null?'tidak terjangkau':Math.round(inet)+' ms';
 if(s)s.textContent=b.ok&&N?'\u2193 '+f1(b.dn[N-1])+'  \u2191 '+f1(b.up[N-1])+' Mbps':'';
 $('tp-count').textContent=(DV.devices.length)+' perangkat'+(all.length>31?' (31 pertama ditampilkan)':'');
 detail()}
function buildTopo(others,rt,inet){
 var cx=450,cy=280,n=others.length,svg='',pos=[],ic=css(inet===null?'--crit':inet<LAT_LIM?'--good':'--warn');
 svg+='<line class="flow" x1="'+cx+'" y1="'+cy+'" x2="'+cx+'" y2="50" stroke="'+ic+'" stroke-width="2.5" stroke-opacity=".8"/>';
 others.forEach(function(d,i){var r2=i>=10,idx=r2?i-10:i,cnt=r2?n-10:Math.min(10,n),rx=r2?400:250,ry=r2?200:125,a=-Math.PI/2+(idx+.5)*2*Math.PI/cnt+(r2?.15:0),x=cx+rx*Math.cos(a),y=cy+ry*Math.sin(a);
  pos.push([x,y]);var st=dstate(d);
  svg+='<line class="flow'+(st==='idle'?' slow':'')+'" x1="'+cx+'" y1="'+cy+'" x2="'+x.toFixed(1)+'" y2="'+y.toFixed(1)+'" stroke="'+dcol(st)+'" stroke-width="'+(st==='asing'?2:1.5)+'" stroke-opacity="'+(st==='idle'?.35:.6)+'"'+(st==='asing'?' stroke-dasharray="3 5"':'')+'/>'});
 others.forEach(function(d,i){var x=pos[i][0].toFixed(1),y=pos[i][1],st=dstate(d),c=dcol(st),nm=dname(d)||d.ip,below=y>cy;
  svg+='<g class="nd" tabindex="0" role="button" data-ip="'+esc(d.ip)+'" aria-label="'+esc(nm+', '+SLAB[st])+'">'+(st==='asing'?'<circle class="pulse" cx="'+x+'" cy="'+y.toFixed(1)+'" r="11" fill="'+c+'"/>':'')+
   '<circle class="dot" cx="'+x+'" cy="'+y.toFixed(1)+'" r="11" fill="'+c+'" stroke="'+css('--surface')+'" stroke-width="2"/>'+
   '<text x="'+x+'" y="'+(y+(below?27:-17)).toFixed(1)+'" text-anchor="middle">'+esc(nm.length>16?nm.slice(0,15)+'\u2026':nm)+'</text>'+
   (st==='asing'?'<text x="'+x+'" y="'+(y+(below?40:-30)).toFixed(1)+'" text-anchor="middle" style="fill:'+c+';font-weight:700;font-size:10px">ASING</text>':'')+
   '<title>'+esc(nm+' \u00b7 '+d.ip+(d.ping!=null?' \u00b7 '+Math.round(d.ping)+' ms':''))+'</title></g>'});
 svg+='<g class="nd" tabindex="0" role="button" data-ip="'+(rt?esc(rt.ip):'__router')+'" aria-label="Router"><circle class="dot" cx="'+cx+'" cy="'+cy+'" r="20" fill="'+css('--s1')+'" stroke="'+css('--surface')+'" stroke-width="3"/>'+
  '<text x="'+cx+'" y="'+(cy+38)+'" text-anchor="middle" style="font-weight:600">'+esc(rt&&dname(rt)?dname(rt):'Router')+'</text><title>Router</title></g>';
 svg+='<circle cx="'+cx+'" cy="34" r="16" fill="'+ic+'" stroke="'+css('--surface')+'" stroke-width="3"/>'+
  '<text x="'+(cx+26)+'" y="31" style="font-size:12px;font-weight:600;fill:var(--fg)">Internet</text><text id="tp-inet" x="'+(cx+26)+'" y="46" style="font-size:11px;fill:var(--muted)"></text>'+
  '<text id="tp-spd" x="'+(cx-14)+'" y="'+Math.round((50+cy)/2)+'" text-anchor="end" style="font-size:11px;fill:var(--muted)"></text>';
 $('tp-svg').innerHTML=svg}
function detail(){
 var el=$('tp-detail');document.querySelectorAll('#tp-svg .nd').forEach(function(g){g.classList.toggle('sel',!!TP.sel&&g.dataset.ip===TP.sel)});
 if(!TP.sel){el.innerHTML='<div class="ty" style="margin:0">Klik sebuah perangkat di peta untuk melihat detailnya.</div>';return}
 var d=DV.devices.find(function(x){return x.ip===TP.sel});
 if(!d){el.innerHTML='<h3>Router</h3><div class="ty">Alamat router belum terdeteksi oleh pemindaian.</div>';return}
 var st=dstate(d),isR=!!(TP.rt&&TP.rt.ip===d.ip);
 el.innerHTML='<h3>'+esc(dname(d)||'Tanpa nama')+'</h3><div class="ty">'+TYPE_LAB[ftype(d,isR)]+' (perkiraan)</div><dl class="kv2">'+
  '<dt>Status</dt><dd><span class="pill '+PILL[st]+'">'+SLAB[st]+'</span></dd><dt>IP</dt><dd class="mono">'+esc(d.ip)+'</dd>'+
  '<dt>MAC</dt><dd class="mono">'+(d.mac?esc(d.mac):'-')+'</dd><dt>Ping</dt><dd class="mono">'+(d.ping!=null?Math.round(d.ping)+' ms':'-')+'</dd>'+
  '<dt>Pertama terlihat</dt><dd>'+when(d.first)+'</dd><dt>Terakhir terlihat</dt><dd>'+when(d.last||(d.me?DV.finished:null))+'</dd></dl>'+
  (d.me?'':'<div class="acts"><button class="mini" data-nama="'+esc(d.ip)+'" data-cur="'+esc(dname(d))+'">Beri nama</button>'+(d.monitored?'':'<button class="mini" data-ip="'+esc(d.ip)+'" data-name="'+esc(dname(d)||('Perangkat '+d.ip.split('.').pop()))+'">Pantau</button>')+'</div>')}

/* ---------- 4. kartu perangkat ---------- */
function devAction(e){
 var n=e.target.closest('button[data-nama]');
 if(n){var v=prompt('Nama untuk perangkat '+n.dataset.nama+':',n.dataset.cur||'');if(v&&v.trim())post('/api/name',{ip:n.dataset.nama,name:v.trim()}).then(loadDevs);return}
 var b=e.target.closest('button[data-ip]');if(!b)return;b.disabled=true;post('/api/add',{name:b.dataset.name,host:b.dataset.ip}).then(function(){loadDevs();load()})}
function cardHtml(o){
 return'<div class="dc'+(o.cls||'')+'"><div class="ic"><svg viewBox="0 0 24 24" aria-hidden="true">'+ICON[o.tp]+'</svg></div><div><div class="nm">'+(o.nm?esc(o.nm):'<span class="ip">tanpa nama</span>')+'</div>'+
  '<div class="ty">'+TYPE_LAB[o.tp]+' (perkiraan)'+(o.pill?' \u00b7 <span class="pill '+o.pill[0]+'">'+o.pill[1]+'</span>':'')+'</div></div>'+
  '<dl><dt>IP</dt><dd class="mono">'+esc(o.ip)+'</dd><dt>MAC</dt><dd class="mono">'+(o.mac?esc(o.mac)+(o.priv?' (privat)':''):'-')+'</dd>'+(o.ping!==undefined?'<dt>Ping</dt><dd class="mono">'+(o.ping!=null?Math.round(o.ping)+' ms':'-')+'</dd>':'')+
  '<dt>Pertama terlihat</dt><dd>'+when(o.first)+'</dd><dt>Terakhir terlihat</dt><dd>'+when(o.last)+'</dd></dl>'+o.acts+'</div>'}
function cards(){
 var c=$('dv-cards'),g=$('dv-gone'),kartu=VIEWMODE==='kartu';
 $('dv-tw').style.display=kartu?'none':'';c.style.display=kartu?'':'none';
 document.querySelectorAll('#v-tabs button').forEach(function(b){b.classList.toggle('on',b.dataset.v===VIEWMODE)});
 if(!DV)return;
 var gw=gwIp();
 $('on-btn').classList.toggle('on',ONLY);
 c.innerHTML=DV.devices.filter(vis).map(function(d){var st=dstate(d);
  return cardHtml({cls:st==='asing'?' asing':'',tp:ftype(d,d.ip===gw),nm:dname(d),pill:[PILL[st],SLAB[st]],ip:d.ip,mac:d.mac,priv:d.private,ping:d.ping,first:d.first,last:d.last||(d.me?DV.finished:null),
   acts:d.me?'':'<div class="acts"><button class="mini" data-nama="'+esc(d.ip)+'" data-cur="'+esc(dname(d))+'">Beri nama</button>'+(d.monitored?'<span class="ip">dipantau</span>':'<button class="mini" data-ip="'+esc(d.ip)+'" data-name="'+esc(dname(d)||('Perangkat '+d.ip.split('.').pop()))+'">Pantau</button>')+'</div>'})}).join('');
 var gone=DV.gone||[];
 g.innerHTML=gone.length&&!ONLY?'<div class="sec">Pernah terlihat, kini tidak ada ('+gone.length+')</div><div class="dcards">'+gone.map(function(x){
  return cardHtml({cls:' gone',tp:ftype({name:x.name,alias:x.alias,private:false},false),nm:x.alias||x.name||x.ip,pill:['wait','Tidak terlihat'],ip:x.ip,mac:x.mac,first:x.first,last:x.last,
   acts:'<div class="acts"><button class="mini" data-nama="'+esc(x.ip)+'" data-cur="'+esc(x.alias||x.name||'')+'">Beri nama</button></div>'})}).join('')+'</div>':''}

/* ---------- 6. analitik riwayat ---------- */
function loadHist(){fetch('/api/history?r='+HR).then(function(r){return r.json()}).then(function(j){HD=j;histUI()}).catch(function(){})}
function fmtT(t){var d=new Date(t*1000);return(HR==='7h'||HR==='30h'?d.toLocaleDateString('id-ID',{day:'numeric',month:'short'})+' ':'')+pad2(d.getHours())+':'+pad2(d.getMinutes())}
function histUI(){
 document.querySelectorAll('#r-tabs button').forEach(function(b){b.classList.toggle('on',b.dataset.r===HR)});
 document.querySelectorAll('#m-tabs button').forEach(function(b){b.classList.toggle('on',b.dataset.m===HM)});
 if(!HD)return;var s=HD.summary,N=function(v,f){return v==null?'-':f(v)};
 $('h-sum').innerHTML=[['Rata-rata unduh',N(s.dn,function(v){return f1(v)+' Mbps'}),'unggah '+N(s.up,function(v){return f1(v)+' Mbps'})],
  ['Puncak unduh',N(s.peak,function(v){return f1(v)+' Mbps'}),s.peak_t?fmtT(s.peak_t):''],
  ['Latensi rata-rata',N(s.lat,function(v){return Math.round(v)+' ms'}),'dari semua target'],
  ['Ketersediaan',N(s.avail,function(v){return f1(v)+'%'}),'target online'],
  ['Perkiraan data',N(s.gb,function(v){return v>=1?f1(v)+' GB':Math.round(v*1000)+' MB'}),'unduh + unggah']]
  .map(function(x){return'<div><div class="l">'+x[0]+'</div><div class="v mono">'+x[1]+'</div><small>'+x[2]+'</small></div>'}).join('');
 drawHist();drawHeat()}
function drawHist(){
 var box=$('h-chart');if(!HD)return;
 var key=HM==='trafik'?['dn','up']:HM==='latensi'?['lat']:['avail'],has=key.some(function(k){return HD[k].some(function(v){return v!==null})});
 if(!has){box.innerHTML='<div class="msg">'+(HD.samples?'Tidak ada data untuk grafik ini pada rentang yang dipilih.':'Riwayat mulai direkam sejak aplikasi dibuka, satu catatan per menit. Grafik terisi seiring waktu.')+(HM==='trafik'&&D&&!D.bw.ok?'<br>Grafik trafik butuh psutil.':'')+'</div>';return}
 var w=box.clientWidth||700,h=240,pad={l:52,r:14,t:10,b:24},pw=w-pad.l-pad.r,ph=h-pad.t-pad.b,n=HD.n,mx=0,cols=[css('--s1'),css('--s2')];
 key.forEach(function(k){HD[k].forEach(function(v){if(v!==null&&v>mx)mx=v})});
 var hi=HM==='ketersediaan'?100:nice(Math.max(.1,mx)*1.15),X=function(i){return pad.l+pw*(i+.5)/n},Y=function(v){return pad.t+ph*(1-v/hi)},unit=HM==='trafik'?' Mbps':HM==='latensi'?' ms':'%',yb=pad.t+ph;
 var s='<svg viewBox="0 0 '+w+' '+h+'" role="img" aria-label="Grafik riwayat"><defs><linearGradient id="hg1" x1="0" y1="0" x2="0" y2="1"><stop offset="0" style="stop-color:var(--s1);stop-opacity:.32"/><stop offset="1" style="stop-color:var(--s1);stop-opacity:0"/></linearGradient></defs>';
 for(var g=0;g<=4;g++){var y=Y(hi*g/4);s+='<line x1="'+pad.l+'" x2="'+(w-pad.r)+'" y1="'+y+'" y2="'+y+'" stroke="'+css('--grid')+'"/><text x="'+(pad.l-8)+'" y="'+(y+4)+'" text-anchor="end" font-size="11" fill="'+css('--muted')+'">'+(hi*g/4>=10?Math.round(hi*g/4):f1(hi*g/4))+(g===4?unit:'')+'</text>'}
 for(var k=0;k<5;k++){var i=Math.round((n-1)*k/4);s+='<text x="'+X(i)+'" y="'+(h-6)+'" text-anchor="'+(k===0?'start':k===4?'end':'middle')+'" font-size="11" fill="'+css('--muted')+'">'+fmtT(HD.t0+HD.bucket*(i+.5))+'</text>'}
 key.forEach(function(kk,si){var arr=HD[kk],run=[],runs=[];arr.forEach(function(v,i){if(v===null){if(run.length)runs.push(run);run=[]}else run.push([X(i),Y(v)])});if(run.length)runs.push(run);
  runs.forEach(function(r){if(r.length===1){s+='<circle cx="'+r[0][0]+'" cy="'+r[0][1]+'" r="2.5" fill="'+cols[si]+'"/>';return}
   var xs=r.map(function(p){return p[0]}),ys=r.map(function(p){return p[1]}),d=mono(xs,ys);
   if(si===0)s+='<path d="'+d+'L'+xs[xs.length-1].toFixed(1)+','+yb+'L'+xs[0].toFixed(1)+','+yb+'Z" fill="url(#hg1)"/>';
   s+='<path d="'+d+'" fill="none" stroke="'+cols[si]+'" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>'})});
 s+='<line id="hh-x" y1="'+pad.t+'" y2="'+yb+'" stroke="'+css('--muted')+'" stroke-dasharray="3 3" opacity="0"/><rect id="hh-hit" x="'+pad.l+'" y="0" width="'+pw+'" height="'+h+'" fill="transparent"/></svg><div class="tip" id="h-tip"></div>';
 box.innerHTML=s;
 var hit=box.querySelector('#hh-hit'),xh=box.querySelector('#hh-x'),tp=box.querySelector('#h-tip');
 hit.addEventListener('pointermove',function(ev){var r=box.getBoundingClientRect(),px=(ev.clientX-r.left)*(w/r.width),i=clamp(Math.floor((px-pad.l)/pw*n),0,n-1);
  xh.setAttribute('x1',X(i));xh.setAttribute('x2',X(i));xh.setAttribute('opacity','1');
  var lab=key.map(function(kk,si){var v=HD[kk][i];return(HM==='trafik'?(si?'Unggah ':'Unduh '):'')+'<b>'+(v===null?'-':(HM==='latensi'?Math.round(v):f1(v))+unit)+'</b>'}).join('<br>');
  tp.innerHTML=fmtT(HD.t0+HD.bucket*(i+.5))+'<br>'+lab;tp.style.left=(X(i)*r.width/w)+'px';tp.style.top=(pad.t+ph*.2)*r.width/w+'px';tp.style.opacity='1'});
 hit.addEventListener('pointerleave',function(){xh.setAttribute('opacity','0');tp.style.opacity='0'})}
function drawHeat(){
 var el=$('h-heat');if(!HD)return;var mx=0;HD.heat.forEach(function(r){r.forEach(function(v){if(v!==null&&v>mx)mx=v})});
 if(!mx){el.innerHTML='<div class="empty">Belum ada data. Peta panas terisi setelah beberapa jam sampai beberapa hari riwayat terekam.</div>';$('h-busy').textContent='';return}
 var days=['Sen','Sel','Rab','Kam','Jum','Sab','Min'],s='<div class="heat"><span></span>';for(var h=0;h<24;h++)s+='<span>'+(h%3===0?pad2(h):'')+'</span>';
 HD.heat.forEach(function(r,d){s+='<span style="text-align:right;padding-right:4px">'+days[d]+'</span>';
  r.forEach(function(v,h){s+=v===null?'<i></i>':'<i title="'+days[d]+' '+pad2(h)+':00, rata-rata '+f1(v)+' Mbps" style="background:rgba(56,189,248,'+(.12+.88*v/mx).toFixed(2)+');border-color:transparent"></i>'})});
 el.innerHTML=s+'</div>';
 $('h-busy').textContent=HD.busy_hour===null?'':'Paling sibuk sekitar jam '+pad2(HD.busy_hour)+':00, paling sepi sekitar jam '+pad2(HD.quiet_hour)+':00 (rata-rata dari seluruh riwayat yang terekam).'}
document.querySelectorAll('#r-tabs button').forEach(function(b){b.addEventListener('click',function(){HR=b.dataset.r;try{localStorage.setItem('pj_hr',HR)}catch(e){}loadHist()})});
document.querySelectorAll('#m-tabs button').forEach(function(b){b.addEventListener('click',function(){HM=b.dataset.m;histUI()})});
$('on-btn').addEventListener('click',function(){ONLY=!ONLY;try{localStorage.setItem('pj_only',ONLY?'1':'0')}catch(e){}devs();cards()});
function devFull(on){var c=$('s-dev');c.classList.toggle('full',on);document.body.classList.toggle('devfull',on);$('fs-btn').classList.toggle('on',on);$('fs-btn').textContent=on?'Tutup (Esc)':'Layar penuh';if(on&&c.requestFullscreen){try{c.requestFullscreen().catch(function(){})}catch(e){}}if(!on&&document.fullscreenElement&&document.exitFullscreen){try{document.exitFullscreen()}catch(e){}}}
$('fs-btn').addEventListener('click',function(){devFull(!$('s-dev').classList.contains('full'))});
document.addEventListener('keydown',function(e){if(e.key==='Escape'&&$('s-dev').classList.contains('full'))devFull(false)});
document.addEventListener('fullscreenchange',function(){if(!document.fullscreenElement&&$('s-dev').classList.contains('full'))devFull(false)});
document.querySelectorAll('#v-tabs button').forEach(function(b){b.addEventListener('click',function(){VIEWMODE=b.dataset.v;try{localStorage.setItem('pj_view',VIEWMODE)}catch(e){}cards()})});
$('dv-cards').addEventListener('click',devAction);$('dv-gone').addEventListener('click',devAction);$('tp-detail').addEventListener('click',devAction);
$('tp-svg').addEventListener('click',function(e){var g=e.target.closest('.nd');if(!g)return;TP.sel=g.dataset.ip==='__router'?'__router':g.dataset.ip;detail()});
$('tp-svg').addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){var g=e.target.closest('.nd');if(g){e.preventDefault();TP.sel=g.dataset.ip;detail()}}});
window.addEventListener('resize',function(){if(HD)drawHist()});
loadHist();setInterval(loadHist,60000);
/* ---------- v2.4: Telegram + tes otomatis ---------- */
var SETT=null;
function loadSett(){fetch('/api/settings').then(function(r){return r.json()}).then(function(j){SETT=j;settUI()}).catch(function(){})}
function settUI(){
 if(!SETT)return;var st=$('tg-st');
 st.textContent=SETT.tg_set?'Aktif. Token '+SETT.tg_hint+', chat ID '+SETT.tg_chat+(SETT.tg_error?'. Pesan terakhir gagal: '+SETT.tg_error:SETT.tg_sent?'. '+SETT.tg_sent+' pesan terkirim.':'.'):'Belum diatur. Isi token dan chat ID di bawah.';
 $('tg-del').style.display=SETT.tg_set?'':'none';$('auto-sp').checked=!!SETT.auto_speed;
 if(document.activeElement!==$('tg-chat')&&!$('tg-chat').value)$('tg-chat').value=SETT.tg_chat||''}
function tgMsg(t,ok){var m=$('tg-msg');m.textContent=t;m.className='tgm '+(ok?'ok':'bad')}
function saveSett(extra){var b={tg_token:$('tg-token').value.trim(),tg_chat:$('tg-chat').value.trim()};for(var k in extra)b[k]=extra[k];
 return post('/api/settings',b).then(function(r){return r.json()}).then(function(j){SETT=j;$('tg-token').value='';settUI();return j})}
$('tg-save').addEventListener('click',function(){saveSett({}).then(function(j){tgMsg(j.message,j.ok)}).catch(function(){tgMsg('Gagal menyimpan.',false)})});
$('tg-test').addEventListener('click',function(){var b=$('tg-test');b.disabled=true;tgMsg('Mengirim...',true);
 var go=($('tg-token').value.trim()||$('tg-chat').value.trim())?saveSett({}):Promise.resolve({ok:true});
 go.then(function(j){if(!j.ok){tgMsg(j.message,false);return}return post('/api/tg_test',{}).then(function(r){return r.json()}).then(function(r){tgMsg(r.message,r.ok);loadSett()})}).catch(function(){tgMsg('Gagal mengirim.',false)}).then(function(){b.disabled=false})});
$('tg-del').addEventListener('click',function(){saveSett({hapus_telegram:true}).then(function(){$('tg-chat').value='';tgMsg('Telegram dihapus.',true)})});
$('auto-sp').addEventListener('click',function(){var on=$('auto-sp').checked;post('/api/settings',{auto_speed:on}).then(function(r){return r.json()}).then(function(j){SETT=j;settUI();
 ev('good',on?'Tes kecepatan otomatis dinyalakan (tiap jam)':'Tes kecepatan otomatis dimatikan');if(on)setTimeout(loadSlog,8000)})});
function loadSlog(){fetch('/api/speedlog').then(function(r){return r.json()}).then(function(j){
 var el=$('slog');if(!j.n){el.innerHTML='<div class="sub">Riwayat tes kecepatan masih kosong. Setiap tes yang selesai dicatat di kecepatan.csv. Nyalakan "Otomatis tiap jam" supaya terisi sendiri.</div>';return}
 var mx=Math.max.apply(null,j.rows.map(function(r){return r.dn}))||1,fm=function(t){var d=new Date(t*1000);return d.toLocaleDateString('id-ID',{day:'numeric',month:'short'})+' '+pad2(d.getHours())+':'+pad2(d.getMinutes())};
 el.innerHTML='<h2 style="margin-bottom:2px">Riwayat tes kecepatan ('+j.n+' tes terakhir)</h2><div class="bars" role="img" aria-label="Kecepatan unduh tiap tes">'+j.rows.map(function(r){
  return'<i class="'+(r.dn<=j.avg*.5?'low':'')+'" style="height:'+Math.max(4,Math.round(r.dn/mx*100))+'%" title="'+fm(r.t)+': unduh '+f1(r.dn)+' Mbps, unggah '+f1(r.up||0)+' Mbps"></i>'}).join('')+'</div>'+
  '<div class="st" style="margin-top:8px"><span>Rata-rata unduh <b class="mono">'+f1(j.avg)+' Mbps</b></span><span>Terlambat <b class="mono">'+f1(j.low)+' Mbps</b> ('+fm(j.low_t)+')</span><span>Terakhir <b class="mono">'+f1(j.last)+' Mbps</b> ('+fm(j.last_t)+')</span></div>'}).catch(function(){})}
loadSett();loadSlog();setInterval(loadSlog,20000);setInterval(loadSett,30000);
/* ---------- v2.5: laporan harian + akses HP ---------- */
(function(){
 ['quit-btn','a-quit','tr-btn','s-tg','s-hp'].forEach(function(id){var e=$(id);if(e)e.classList.add('lo')});
 fetch('/api/info').then(function(r){return r.json()}).then(function(j){if(j.remote)document.body.classList.add('remote')}).catch(function(){});
 var hs='';for(var h=0;h<24;h++)hs+='<option value="'+h+'">'+pad2(h)+':00</option>';$('rp-hour').innerHTML=hs;$('rp-hour').value='22';
 function lo2(){post('/api/logout').then(function(){location.reload()})}
 $('a-logout').addEventListener('click',lo2);
})();
var RP={d:'',data:null};
function dstr(d){return d.getFullYear()+'-'+pad2(d.getMonth()+1)+'-'+pad2(d.getDate())}
function shiftDay(n){var b=RP.data?RP.data.day:dstr(new Date()),p=b.split('-'),d=new Date(+p[0],+p[1]-1,+p[2]+n);RP.d=dstr(d);loadRp()}
function loadRp(){fetch('/api/report?d='+encodeURIComponent(RP.d)).then(function(r){return r.json()}).then(function(j){RP.data=j;rpUI()}).catch(function(){})}
function rpUI(){
 var r=RP.data;if(!r)return;var p=r.day.split('-'),dt=new Date(+p[0],+p[1]-1,+p[2]);
 $('rp-day').textContent=dt.toLocaleDateString('id-ID',{weekday:'long',day:'numeric',month:'long',year:'numeric'});$('rp-next').disabled=!r.can_next;
 if(r.empty){$('rp-sum').innerHTML='';$('rp-body').innerHTML='<div class="msg">Belum ada data terekam untuk tanggal ini. Riwayat direkam sejak aplikasi dibuka, satu catatan per menit.</div>';return}
 var N=function(v,f){return v==null?'-':f(v)},mb=function(v){return f1(v)+' Mbps'};
 $('rp-sum').innerHTML=[['Ketersediaan',N(r.avail,function(v){return f1(v)+'%'}),'target online'],
  ['Gangguan',r.down_n+' kali',r.down_min+' menit total'],
  ['Unduh rata-rata',N(r.dn,mb),'puncak '+N(r.peak,mb)+(r.peak_c?' ('+r.peak_c+')':'')],
  ['Latensi rata-rata',N(r.lat,function(v){return Math.round(v)+' ms'}),r.lat_worst!=null?'terburuk '+Math.round(r.lat_worst)+' ms ('+r.lat_worst_c+')':''],
  ['Perangkat baru',String(r.new_n||0),(r.new||[]).slice(0,2).join(', ')||'tidak ada'],
  ['Tes kecepatan',r.speed?r.speed.n+' kali':'0 kali',r.speed?'rata-rata '+mb(r.speed.avg)+', terendah '+mb(r.speed.low):'belum ada']]
  .map(function(x){return'<div><div class="l">'+x[0]+'</div><div class="v mono">'+x[1]+'</div><small>'+esc(x[2])+'</small></div>'}).join('');
 var h='';if(r.summary.length)h+='<ul class="rp">'+r.summary.map(function(t){return'<li>'+esc(t)+'</li>'}).join('')+'</ul>';
 if(r.down.length)h+='<div class="sec">Daftar gangguan</div><ul class="rp">'+r.down.map(function(e){return'<li>Jam '+e.c+', '+e.min+' menit (online '+e.low+' dari '+e.total+' target)</li>'}).join('')+'</ul>';
 $('rp-body').innerHTML=h}
$('rp-prev').addEventListener('click',function(){shiftDay(-1)});$('rp-next').addEventListener('click',function(){shiftDay(1)});
$('rp-send').addEventListener('click',function(){var m=$('rp-msg');m.textContent='Mengirim...';m.className='tgm ok';post('/api/report_send',{d:RP.data?RP.data.day:''}).then(function(r){return r.json()}).then(function(j){m.textContent=j.message;m.className='tgm '+(j.ok?'ok':'bad')}).catch(function(){m.textContent='Gagal mengirim.';m.className='tgm bad'})});
function rpSave(){post('/api/settings',{report_auto:$('rp-auto').checked,report_hour:parseInt($('rp-hour').value,10)}).then(function(r){return r.json()}).then(function(j){SETT=j;settUI();var m=$('rp-msg');m.className='tgm '+(j.ok?'ok':'bad');m.textContent=j.ok?($('rp-auto').checked?'Laporan akan dikirim tiap hari jam '+pad2(+$('rp-hour').value)+':00 (Telegram harus sudah diatur).':'Pengiriman otomatis dimatikan.'):j.message})}
$('rp-auto').addEventListener('click',rpSave);$('rp-hour').addEventListener('change',rpSave);
function hpMsg(t,ok){var m=$('hp-msg');m.textContent=t;m.className='tgm '+(ok?'ok':'bad')}
$('hp-save').addEventListener('click',function(){
 var on=$('hp-on').checked,b={phone_access:on};if($('hp-pin').value.trim())b.pin=$('hp-pin').value.trim();
 post('/api/settings',b).then(function(r){return r.json()}).then(function(j){SETT=j;$('hp-pin').value='';settUI();
  if(!j.ok){hpMsg(j.message,false);return}
  hpMsg(on?(j.phone_active?'Tersimpan.':'Tersimpan. Klik "Matikan aplikasi" lalu buka lagi supaya HP bisa terhubung.'):'Akses dari HP dimatikan. HP langsung ditolak.',true)}).catch(function(){hpMsg('Gagal menyimpan.',false)})});
var _su=settUI;
settUI=function(){_su();if(!SETT)return;
 $('rp-auto').checked=!!SETT.report_auto;if(document.activeElement!==$('rp-hour'))$('rp-hour').value=String(SETT.report_hour);
 var st=$('hp-st');if(document.activeElement!==$('hp-on'))$('hp-on').checked=!!SETT.phone_access;
 if(SETT.phone_access&&SETT.phone_active)st.innerHTML='Aktif. Buka di HP (Wi-Fi yang sama):<br><span class="hpurl">'+esc(SETT.phone_url)+'</span>';
 else if(SETT.phone_access)st.textContent='Tersimpan, tapi belum aktif. Matikan aplikasi lalu buka lagi.';
 else st.textContent=SETT.phone_active?'Dimatikan. HP ditolak.':'Mati. Hanya komputer ini yang bisa membuka dasbor.'+(SETT.pin_set?' PIN sudah dibuat.':'')};
loadRp();setInterval(function(){if(!RP.data||RP.data.today)loadRp()},60000);
/* ---------- v2.6: uptime + layar besar ---------- */
var UM='jam',UD=null,WU=null,WP=0,WON=false,WT=null,WFS=false;
try{UM=localStorage.getItem('pj_um')==='hari'?'hari':'jam'}catch(e){}
function ucls(p){return p===null?'n':p>=.98?'':p>=.8?'w':'b'}
function upTip(j,i,p){var d=new Date(j.starts[i]*1000),s=j.step===3600?d.toLocaleDateString('id-ID',{day:'numeric',month:'short'})+' '+pad2(d.getHours())+':00':d.toLocaleDateString('id-ID',{weekday:'short',day:'numeric',month:'short'});return s+': '+(p===null?'tidak ada data':f1(p*100)+'% online')}
function upRows(j){return j.targets.length?j.targets.map(function(t){
 return'<div class="upr"><span class="nm" title="'+esc(t.host)+'">'+esc(t.name)+'</span><div class="ubars">'+t.cells.map(function(p,i){return'<i class="'+ucls(p)+'" title="'+esc(upTip(j,i,p))+'"></i>'}).join('')+'</div><b class="'+(t.pct===null?'':t.pct>=99?'good':t.pct>=95?'warn':'bad')+'">'+(t.pct===null?'-':f1(t.pct)+'%')+'</b></div>'}).join(''):'<div class="msg">Belum ada target yang dipantau.</div>'}
function loadUp(){fetch('/api/uptime?m='+UM).then(function(r){return r.json()}).then(function(j){UD=j;upUI()}).catch(function(){})}
function upUI(){
 document.querySelectorAll('#u-tabs button').forEach(function(b){b.classList.toggle('on',b.dataset.u===UM)});if(!UD)return;
 $('u-rows').innerHTML=upRows(UD);$('u-l1').textContent=UD.mode==='hari'?'30 hari lalu':'60 jam lalu';$('u-l2').textContent='sekarang';
 $('u-note').textContent=UD.since?'Data tersedia sejak '+new Date(UD.since*1000).toLocaleString('id-ID',{day:'numeric',month:'long',hour:'2-digit',minute:'2-digit'})+'. Batang abu-abu berarti aplikasi belum berjalan pada waktu itu. Hijau: online 98% atau lebih, kuning: 80% sampai 98%, merah: di bawah 80%.':'Belum ada data. Uptime direkam tiap menit sejak aplikasi dibuka, jadi batang terisi seiring waktu.'}
document.querySelectorAll('#u-tabs button').forEach(function(b){b.addEventListener('click',function(){UM=b.dataset.u;try{localStorage.setItem('pj_um',UM)}catch(e){}loadUp()})});
loadUp();setInterval(loadUp,60000);

function wsp(vals,color){var v=vals.filter(function(x){return x!=null&&isFinite(x)});if(v.length<2)return'';var mx=Math.max.apply(null,v)*1.1||1,W=300,H=56,n=v.length,
 pts=v.map(function(y,i){return(i*W/(n-1)).toFixed(1)+','+(H-y/mx*H).toFixed(1)}).join(' L');
 return'<svg viewBox="0 0 '+W+' '+H+'" width="100%" height="'+Math.round(H)+'" preserveAspectRatio="none" aria-hidden="true"><path d="M'+pts+' L'+W+','+H+' L0,'+H+'Z" fill="'+color+'" opacity=".15"/><path d="M'+pts+'" fill="none" stroke="'+color+'" stroke-width="2" stroke-linejoin="round"/></svg>'}
function wallLat(){var T=D.targets.filter(function(t){return t.hist&&t.hist.length}),L=T.length?Math.min.apply(null,T.map(function(t){return t.hist.length})):0,out=[];
 for(var i=0;i<L;i++){var a=T.map(function(t){return t.hist[t.hist.length-L+i]}).filter(function(x){return x!==null});out.push(a.length?a.reduce(function(x,y){return x+y},0)/a.length:null)}return out}
function wallUpd(){
 if(!WON||!D)return;
 var b=D.bw,n=b.dn.length,k=$('st-big').className.replace('stbig ','')||'good',lat=wallLat(),lv=lat.filter(function(x){return x!==null}),
  as=DV?DV.devices.filter(function(d){return DV.known_mode&&!d.known&&!d.me}).length:0,known=DV?DV.devices.filter(function(d){return d.known}).length:0;
 $('w-p1').innerHTML=
  '<div class="w-c '+k+'"><div class="k">Status</div><div class="v">'+esc($('st-big').textContent)+'</div><div class="sb">'+esc($('st-sub').textContent)+'</div></div>'+
  '<div class="w-c"><div class="k">Unduh sekarang</div><div class="v">'+(b.ok&&n?f1(b.dn[n-1]):'-')+'<small>Mbps</small></div>'+wsp(b.dn.slice(-60),css('--s1'))+'</div>'+
  '<div class="w-c"><div class="k">Unggah sekarang</div><div class="v" style="color:var(--s2)">'+(b.ok&&n?f1(b.up[n-1]):'-')+'<small>Mbps</small></div>'+wsp(b.up.slice(-60),css('--s2'))+'</div>'+
  '<div class="w-c"><div class="k">Latensi</div><div class="v">'+(lv.length?Math.round(lv[lv.length-1]):'-')+'<small>ms</small></div>'+wsp(lat,css('--good'))+'</div>'+
  '<div class="w-c span2"><div class="k">Aktivitas terbaru</div><ul>'+(FEED.length?FEED.slice(0,5).map(function(o){return'<li><i class="'+esc(o.k)+'"></i><time>'+lt(o.t).slice(0,5)+'</time>'+esc(o.x)+'</li>'}).join(''):'<li style="color:var(--muted)">Belum ada kejadian.</li>')+'</ul></div>'+
  '<div class="w-c span2"><div class="k">Perangkat tersambung</div><div class="v">'+(DV?DV.devices.length:'-')+'</div><div class="sb">'+(DV&&DV.known_mode?known+' dikenal'+(as?', <span style="color:var(--crit)">'+as+' ASING</span>':', tidak ada yang asing'):'daftar perangkat dikenal belum diatur')+(HS!=null?' &middot; skor kesehatan '+HS+'/100':'')+'</div></div>';
 var T=D.targets;
 $('w-p2').innerHTML='<div class="w-c span4"><div class="k">Uptime, 60 jam terakhir</div>'+(WU?upRows(WU):'<div class="sb">Memuat...</div>')+'</div>'+
  '<div class="w-c span4"><div class="k">Status perangkat yang dipantau</div><div class="w-tiles">'+T.map(function(t){var st=status(t);return'<div class="w-t '+st+'"><span class="d"></span><div><b>'+esc(t.name)+'</b><small>'+(st==='crit'?'tidak merespons':t.last!==null?Math.round(t.last)+' ms':'menunggu')+'</small></div></div>'}).join('')+'</div></div>'}
function wallClock(){var d=new Date();$('w-clk').textContent=d.toLocaleTimeString('id-ID',{hour12:false}).replace(/\./g,':');$('w-dte').textContent=d.toLocaleDateString('id-ID',{weekday:'long',day:'numeric',month:'long',year:'numeric'})}
function wallPage(i){WP=(i+2)%2;$('w-p1').hidden=WP!==0;$('w-p2').hidden=WP!==1;
 $('w-dots').innerHTML=[0,1].map(function(x){return'<button class="'+(x===WP?'on':'')+'" data-p="'+x+'" aria-label="Halaman '+(x+1)+'"></button>'}).join('')}
function loadWallUp(){fetch('/api/uptime?m=jam').then(function(r){return r.json()}).then(function(j){WU=j;wallUpd()}).catch(function(){})}
function wallOn(){if(WON)return;WON=true;$('wall').hidden=false;wallClock();wallPage(0);loadWallUp();wallUpd();
 try{var p=document.documentElement.requestFullscreen();if(p&&p.then)p.then(function(){WFS=true}).catch(function(){})}catch(e){}
 WT=setInterval(function(){wallClock();if(Date.now()%15000<1100)wallPage(WP+1)},1000);}
function wallOff(){if(!WON)return;WON=false;$('wall').hidden=true;clearInterval(WT);if(document.fullscreenElement){try{document.exitFullscreen()}catch(e){}}WFS=false}
function wallToggle(){WON?wallOff():wallOn()}
$('a-wall').addEventListener('click',wallToggle);$('w-exit').addEventListener('click',wallOff);
$('w-prev').addEventListener('click',function(){wallPage(WP-1)});$('w-next').addEventListener('click',function(){wallPage(WP+1)});
$('w-dots').addEventListener('click',function(e){var b=e.target.closest('button[data-p]');if(b)wallPage(+b.dataset.p)});
document.addEventListener('keydown',function(e){if(e.key==='Escape')wallOff();else if(WON&&e.key==='ArrowRight')wallPage(WP+1);else if(WON&&e.key==='ArrowLeft')wallPage(WP-1)});
document.addEventListener('fullscreenchange',function(){if(WON&&WFS&&!document.fullscreenElement)wallOff()});
setInterval(function(){if(WON)loadWallUp()},60000);




</script></body></html>"""


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"     # di Windows pengaturan ini membolehkan menumpang di port program lain


class Handler(BaseHTTPRequestHandler):
    def _ip(self):
        ip = self.client_address[0]
        return ip[7:] if ip.startswith("::ffff:") else ip

    def _local(self):
        return self._ip() in ("127.0.0.1", "::1")

    def _cookie(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "pj_sesi":
                return v
        return ""

    def _remote_ok(self):
        """Dari perangkat lain: hanya kalau akses HP aktif dan alamatnya jaringan lokal (bukan internet)."""
        if not remote_enabled():
            return False
        try:
            a = ipaddress.ip_address(self._ip())
            return (a.is_private or a.is_link_local) and not a.is_loopback
        except ValueError:
            return False

    def _send(self, code, body, ctype, extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        local = self._local()
        if not local:
            if not self._remote_ok():
                self.send_error(403)
                return
            if not session_ok(self._cookie()):
                if path in ("/", "/index.html"):
                    self._send(200, LOGIN_PAGE.replace("@@LOGO@@", LOGO_B64).encode("utf-8"), "text/html; charset=utf-8")
                else:
                    self.send_error(401)
                return
        if path == "/api/uptime":
            q = self.path.split("?", 1)[1] if "?" in self.path else ""
            m = dict(x.split("=", 1) for x in q.split("&") if "=" in x).get("m", "jam")
            body, ctype = json.dumps(uptime_query("hari" if m == "hari" else "jam")).encode("utf-8"), "application/json"
        elif path == "/api/report":
            q = self.path.split("?", 1)[1] if "?" in self.path else ""
            day = dict(x.split("=", 1) for x in q.split("&") if "=" in x).get("d", "")
            r = report_data(day)
            if not r.get("empty"):
                r["text"] = report_text(r)
            body, ctype = json.dumps(r).encode("utf-8"), "application/json"
        elif path == "/api/data":
            body, ctype = json.dumps(snapshot()).encode("utf-8"), "application/json"
        elif path == "/api/devices":
            body, ctype = json.dumps(scan_snapshot()).encode("utf-8"), "application/json"
        elif path == "/api/history":
            q = self.path.split("?", 1)[1] if "?" in self.path else ""
            rng = dict(x.split("=", 1) for x in q.split("&") if "=" in x).get("r", "24j")
            body, ctype = json.dumps(history_query(rng)).encode("utf-8"), "application/json"
        elif path == "/api/info":
            body, ctype = json.dumps(dict(info_snapshot(), remote=not local)).encode("utf-8"), "application/json"
        elif path == "/api/settings":
            if not local:
                self.send_error(403)
                return
            body, ctype = json.dumps(settings_public()).encode("utf-8"), "application/json"
        elif path == "/api/speedlog":
            body, ctype = json.dumps(speedlog_query()).encode("utf-8"), "application/json"
        elif path == "/api/speed":
            body, ctype = json.dumps(speed_snapshot()).encode("utf-8"), "application/json"
        elif path in ("/", "/index.html"):
            body, ctype = PAGE.replace("@@LOGO@@", LOGO_B64).encode("utf-8"), "text/html; charset=utf-8"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        path = self.path.split("?")[0]
        if "application/json" not in (self.headers.get("Content-Type") or ""):
            self.send_error(415)
            return
        local = self._local()
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
        if local and host not in ("localhost", "127.0.0.1", "::1"):
            self.send_error(403)                     # cegah serangan DNS rebinding terhadap komputer ini
            return
        if not local and not self._remote_ok():
            self.send_error(403)
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
            data = json.loads(self.rfile.read(min(n, 4096)) or b"{}")
            if not isinstance(data, dict):
                raise ValueError("bukan objek")
        except (ValueError, OSError):
            self.send_error(400)
            return
        if not local and path == "/api/login":
            ok, res = login_try(self._ip(), data.get("pin", ""))
            if ok:
                self._send(200, b'{"ok": true}', "application/json",
                           [("Set-Cookie", "pj_sesi=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d" % (res, SESSION_TTL))])
            else:
                self._send(200, json.dumps({"ok": False, "message": res}).encode("utf-8"), "application/json")
            return
        if not local:
            if not session_ok(self._cookie()):
                self.send_error(401)
                return
            if path not in REMOTE_POST:
                self._send(403, json.dumps({"ok": False, "message": "Hanya bisa dilakukan dari komputer ini."}).encode("utf-8"), "application/json")
                return
        if path == "/api/logout":
            with sess_lock:
                sessions.pop(self._cookie(), None)
            result = {"ok": True}
        elif path == "/api/report_send":
            rp = report_data(str(data.get("d", "")))
            if rp.get("empty"):
                result = {"ok": False, "message": "Belum ada data untuk tanggal itu."}
            else:
                ok, msg = tg_send(report_text(rp), force=True)
                result = {"ok": ok, "message": "Laporan terkirim ke Telegram." if ok else msg}
        elif path == "/api/scan":
            result = {"started": start_scan()}
        elif path == "/api/speedtest":
            result = {"started": start_speed_test()}
        elif path == "/api/name":
            ok, msg = name_device(data.get("ip", ""), data.get("name", ""))
            result = {"ok": ok, "message": msg}
        elif path == "/api/ping":
            result = ping_tool(data.get("host", ""))
        elif path == "/api/quit":
            result = {"ok": True}
            threading.Timer(0.4, self.server.shutdown).start()
            _t = threading.Timer(2.5, os._exit, args=(0,))   # pengaman: pastikan proses benar-benar mati supaya folder tidak terkunci
            _t.daemon = True
            _t.start()
        elif path == "/api/settings":
            ok, msg = settings_update(data)
            result = dict(settings_public(), ok=ok, message=msg)
        elif path == "/api/tg_test":
            ok, msg = tg_send("Pantau Jaringan\n\u2705 Tes notifikasi berhasil. Pesan ini dikirim dari komputer Anda.", force=True)
            result = {"ok": ok, "message": "Terkirim. Cek Telegram Anda." if ok else msg}
        elif path == "/api/trust":
            result = {"ok": True, "count": trust_all()}
        elif path == "/api/add":
            ok, msg = add_target(str(data.get("name", "")), str(data.get("host", "")))
            result = {"ok": ok, "message": msg}
        else:
            self.send_error(404)
            return
        body = json.dumps(result).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def already_running():
    """Cari salinan Pantau Jaringan yang sudah berjalan. Kembalikan port-nya, atau None."""
    for port in range(PORT, PORT + 30):
        try:
            with urllib.request.urlopen("http://127.0.0.1:%d/api/speed" % port, timeout=0.6) as r:
                if "phase" in json.loads(r.read().decode("utf-8", "replace")):
                    return port
        except (OSError, ValueError):
            continue
    return None


DIAM = "--diam" in sys.argv or os.environ.get("PJ_DIAM") == "1"   # mode latar belakang: jangan buka browser


def main():
    old = already_running()
    if old and DIAM:
        return                                   # sudah berjalan, tidak perlu pesan apa pun saat login
    if old:
        popup("Pantau Jaringan sudah berjalan. Membuka halamannya di http://localhost:%d" % old)
        webbrowser.open("http://localhost:%d" % old)
        return
    threading.Thread(target=ping_loop, daemon=True).start()
    threading.Thread(target=bw_loop, daemon=True).start()
    threading.Thread(target=history_loop, daemon=True).start()
    settings_load()
    threading.Thread(target=notify_loop, daemon=True).start()
    threading.Thread(target=auto_speed_loop, daemon=True).start()
    threading.Thread(target=report_loop, daemon=True).start()
    start_scan()   # pindai perangkat tersambung sekali saat aplikasi dibuka
    global BOUND_ALL, PORT_USED
    with set_lock:
        phone = bool(settings["phone_access"] and settings["pin_hash"])
    bind = "0.0.0.0" if phone else HOST
    BOUND_ALL = bind not in ("127.0.0.1", "localhost", "::1")
    server, port = None, PORT
    for port in range(PORT, PORT + 30):        # kalau port dipakai program lain, coba port berikutnya
        try:
            server = Server((bind, port), Handler)
            break
        except OSError:
            continue
    if server is None:
        popup("Gagal: port %d sampai %d dipakai semua. Tutup program lain lalu coba lagi." % (PORT, PORT + 29))
        return
    PORT_USED = port
    if port != PORT:
        print("Port %d sedang dipakai program lain, jadi dipakai port %d." % (PORT, port))
    if not DIAM:
        threading.Timer(1.0, lambda: webbrowser.open("http://localhost:%d" % port)).start()
    print("Pantau Jaringan berjalan di http://localhost:%d  (Ctrl+C untuk berhenti)" % port)
    if BOUND_ALL:
        print("Akses dari HP aktif: buka http://%s:%d dari perangkat di jaringan yang sama, lalu masukkan PIN." % (local_ip() or "IP-komputer", port))
    if psutil is None:
        print("Catatan: psutil belum terpasang, grafik bandwidth nonaktif. Pasang dengan: pip install psutil")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nBerhenti.")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        import traceback
        try:
            with open(os.path.join(base_dir(), "pantau_error.log"), "a", encoding="utf-8") as f:
                f.write(time.strftime("%Y-%m-%d %H:%M:%S\n") + traceback.format_exc() + "\n")
        except OSError:
            pass
        popup("Pantau Jaringan gagal berjalan. Detailnya ada di file pantau_error.log di folder aplikasi.")
        raise
