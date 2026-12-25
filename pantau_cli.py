#!/usr/bin/env python3
"""Pantau Jaringan v2.3 - dasbor langsung untuk Command Prompt.

    python pantau_cli.py                 dasbor langsung (bawaan)
    python pantau_cli.py --ascii         dasbor dengan karakter biasa, kalau garis dan blok tampil aneh
    python pantau_cli.py --senyap        mulai dengan alarm dimatikan
    python pantau_cli.py scan            cari semua perangkat yang tersambung (sekali jalan)
    python pantau_cli.py speedtest       tes kecepatan internet (unduh, unggah, ping)
    python pantau_cli.py percayai        tandai semua perangkat yang terlihat sebagai dikenal
    python pantau_cli.py namai IP NAMA   beri nama pada perangkat (disimpan di perangkat.txt)
    python pantau_cli.py dikenal         tampilkan isi perangkat.txt
    python pantau_cli.py riwayat         tampilkan 20 kejadian terakhir dari log_kejadian.csv
    python pantau_cli.py daftar          tampilkan isi targets.txt
    python pantau_cli.py tambah NAMA IP  tambah perangkat ke targets.txt

Tombol di dasbor: S pindai sekarang, M alarm, P jeda, A ganti karakter, T tes internet, V ganti model meter, Q keluar.
Butuh pantau_jaringan.py di folder yang sama.
"""
import argparse
import csv
import ipaddress
import math
import os
import re
import shutil
import sys
import threading
import time

try:
    import pantau_jaringan as p
except ImportError:
    print("ERROR: pantau_jaringan.py tidak ditemukan. Taruh di folder yang sama dengan pantau_cli.py.")
    raise SystemExit(1)

COLOR = bool(sys.stdout.isatty()) and "NO_COLOR" not in os.environ
RESET = "\033[0m"
COLORS = {"cyan": "\033[96m", "green": "\033[92m", "yellow": "\033[93m", "red": "\033[91m",
          "white": "\033[97m", "muted": "\033[90m", "magenta": "\033[95m"}
KIND = {"good": "green", "crit": "red", "wait": "muted", "warn": "yellow"}
RESCAN = 30          # detik antar pindai ulang
LOGNAME = "log_kejadian.csv"

UNI = {"tl": "\u2554", "tr": "\u2557", "bl": "\u255a", "br": "\u255d", "h": "\u2550", "v": "\u2551",
       "rule": "\u2500", "spark": " \u2581\u2582\u2583\u2584\u2585\u2586\u2587\u2588",
       "bar": "\u2588", "dim": "\u2591", "needle": "\u2593",
       "dot": "\u00b7", "tick": "o", "tip": "\u25c6", "hub": "\u25cf", "ray": "*"}
ASC = {"tl": "+", "tr": "+", "bl": "+", "br": "+", "h": "=", "v": "|", "rule": "-", "spark": " .:-=+*#@", "bar": "#", "dim": ".", "needle": ">",
       "dot": ".", "tick": "o", "tip": "+", "hub": "O", "ray": "*"}
GL = dict(UNI)

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def paint(value, color):
    s = str(value)
    return COLORS.get(color, "") + s + RESET if COLOR else s


def vlen(s):
    return len(ANSI.sub("", s))


def pad(s, w):
    return s + " " * max(0, w - vlen(s))


def clip(s, width):
    """Potong ke `width` karakter yang TERLIHAT tanpa merusak kode warna."""
    out, n, i = [], 0, 0
    while i < len(s) and n < width:
        m = ANSI.match(s, i)
        if m:
            out.append(m.group())
            i = m.end()
            continue
        out.append(s[i])
        n += 1
        i += 1
    return "".join(out) + (RESET if COLOR and i < len(s) else "")


def f2(v):
    return ("%.2f" % v).replace(".", ",")


def rate(v):
    return (f2(v / 1000) + " Gbps") if v >= 1000 else (f2(v) + " Mbps")


def dur(sec):
    sec = int(sec)
    if sec < 60:
        return "%d dtk" % sec
    if sec < 3600:
        return "%d mnt %d dtk" % (sec // 60, sec % 60)
    return "%d jam %d mnt" % (sec // 3600, sec % 3600 // 60)


def nice(v):
    for m in (0.5, 1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000):
        if v <= m:
            return m
    return v


def spark(values, width, hi):
    vals = list(values)[-width:]
    chars = GL["spark"]
    out = " " * (width - len(vals))
    for v in vals:
        out += chars[min(8, int(max(0.0, v) / hi * 8 + 0.5))]
    return out


def beep(kind):
    """Bunyi alarm di thread terpisah supaya tampilan tidak tersendat."""
    def run():
        try:
            if os.name == "nt":
                import winsound
                if kind == "crit":
                    for _ in range(3):
                        winsound.Beep(1000, 150)
                        time.sleep(0.05)
                else:
                    winsound.Beep(800, 120)
            else:
                sys.stdout.write("\a")
                sys.stdout.flush()
        except Exception:
            pass
    threading.Thread(target=run, daemon=True).start()


class Keys:
    """Baca tombol tanpa menunggu (Windows: msvcrt, Linux/Mac: termios)."""

    def __init__(self):
        self.mode = None
        try:
            if os.name == "nt":
                import msvcrt
                self.ms = msvcrt
                self.mode = "nt"
            elif sys.stdin.isatty():
                import select
                import termios
                import tty
                self.sel, self.termios = select, termios
                self.fd = sys.stdin.fileno()
                self.old = termios.tcgetattr(self.fd)
                tty.setcbreak(self.fd)
                self.mode = "posix"
        except Exception:
            self.mode = None

    def read(self):
        out = []
        try:
            if self.mode == "nt":
                while self.ms.kbhit():
                    ch = self.ms.getwch()
                    if ch in ("\x00", "\xe0"):      # tombol panah dan fungsi: abaikan
                        self.ms.getwch()
                        continue
                    out.append(ch)
            elif self.mode == "posix":
                while self.sel.select([sys.stdin], [], [], 0)[0]:
                    ch = os.read(self.fd, 1).decode("utf-8", "ignore")
                    if not ch:
                        break
                    if ch == "\x1b":                  # urutan tombol panah: buang sisanya
                        while self.sel.select([sys.stdin], [], [], 0.02)[0]:
                            os.read(self.fd, 1)
                        continue
                    out.append(ch)
        except Exception:
            pass
        return out

    def close(self):
        if self.mode == "posix":
            try:
                self.termios.tcsetattr(self.fd, self.termios.TCSADRAIN, self.old)
            except Exception:
                pass


def device_status(d, known_mode=False):
    if d.get("me"):
        return "THIS PC", "cyan"
    if known_mode and not d.get("known"):
        return "ASING", "red"
    if d.get("ping") is not None:
        return "ONLINE", "green"
    if d.get("mac"):
        return "TERDETEKSI", "yellow"
    return "UNKNOWN", "muted"


def device_name(d):
    if d.get("alias"):
        return d["alias"]
    if d.get("name"):
        return d["name"]
    if d.get("private") and d.get("shared", 1) < 2:
        return "(HP, MAC acak)"
    return "Nama tidak tersedia"


class Tracker:
    """Catat kejadian: perangkat BARU/HILANG/KEMBALI dan target OFFLINE/PULIH.
    Perangkat dianggap hilang setelah tidak terlihat di 2 pindai berturut-turut, dan target dianggap
    mati setelah 2 ping gagal berturut-turut, supaya gangguan sesaat tidak memicu alarm palsu.
    Setiap kejadian disimpan ke log_kejadian.csv."""

    def __init__(self, logging=True):
        self.known, self.miss, self.gone, self.events = {}, {}, set(), []
        self.tstate, self.down_since, self.alarms = {}, {}, []
        self.seen, self.first, self.logging = None, True, logging
        self.speed_seen = None

    def log(self, text):
        if not self.logging:
            return
        try:
            path = os.path.join(p.base_dir(), LOGNAME)
            new = not os.path.exists(path)
            with open(path, "a", newline="", encoding="utf-8-sig" if new else "utf-8") as f:
                w = csv.writer(f)
                if new:
                    w.writerow(["waktu", "kejadian"])
                w.writerow([time.strftime("%Y-%m-%d %H:%M:%S"), " ".join(text.split())])
        except OSError:
            pass                                       # file sedang dibuka di Excel: lewati saja

    def add(self, text, kind, alarm=None):
        self.events.append((time.strftime("%H:%M:%S"), text, kind))
        del self.events[:-30]
        self.log(text)
        if alarm:
            self.alarms.append(alarm)

    @staticmethod
    def label(d):
        return "%s  %s" % (d["ip"], d.get("alias") or d["name"] or d["mac"] or "")

    def update_targets(self, T):
        for t in T:
            if not t["seen"] or len(t["hist"]) < 2:
                continue
            host, prev = t["host"], self.tstate.get(t["host"])
            if all(v is None for v in t["hist"][-2:]):
                if prev != "down":
                    self.tstate[host] = "down"
                    self.down_since[host] = time.time()
                    self.add("OFFLINE %s  (%s)" % (t["name"], host), "crit", "crit")
            elif t["hist"][-1] is not None:
                if prev == "down":
                    secs = time.time() - self.down_since.pop(host, time.time())
                    self.add("PULIH   %s  (mati %s)" % (t["name"], dur(secs)), "good", "info")
                self.tstate[host] = "up"

    def update_speed(self, sp):
        r = sp.get("result")
        if not r or r["time"] == self.speed_seen:
            return
        self.speed_seen = r["time"]
        if r.get("down") is None:
            self.add("TES INTERNET gagal: %s" % r.get("error", ""), "crit")
        else:
            self.add("TES INTERNET  %s" % speed_text(r), "good")

    def update(self, s):
        if not s["finished"] or s["finished"] == self.seen:
            return
        self.seen = s["finished"]
        cur = {d["ip"]: d for d in s["devices"] if not d["me"]}
        if self.first:
            self.first = False
            self.known, self.miss = dict(cur), {ip: 0 for ip in cur}
            self.add("Pindai awal: %d perangkat terdeteksi" % len(cur), "wait")
            if s.get("known_mode"):
                for d in cur.values():
                    if not d.get("known"):
                        self.add("ASING   %s  (MAC %s)" % (self.label(d), d["mac"] or "-"), "crit", "crit")
            return
        for ip, d in cur.items():
            if ip in self.known:
                self.known[ip], self.miss[ip] = d, 0
            else:
                kind = "KEMBALI" if ip in self.gone else "BARU   "
                self.gone.discard(ip)
                self.known[ip], self.miss[ip] = d, 0
                if s.get("known_mode") and not d.get("known"):
                    self.add("ASING   %s  (MAC %s)" % (self.label(d), d["mac"] or "-"), "crit", "crit")
                else:
                    self.add("%s %s" % (kind, self.label(d)), "good", "info")
        for ip in list(self.known):
            if ip not in cur:
                self.miss[ip] = self.miss.get(ip, 0) + 1
                if self.miss[ip] == 2:
                    self.add("HILANG  %s" % self.label(self.known[ip]), "crit")
                    self.gone.add(ip)
                    del self.known[ip], self.miss[ip]


def speed_text(r):
    up = "  Unggah %s" % rate(r["up"]) if r.get("up") is not None else ""
    lat = "  Ping %d ms" % round(r["latency"]) if r.get("latency") is not None else ""
    return "Unduh %s%s%s  (server %s)" % (rate(r["down"]), up, lat, r.get("server", "-"))


def gauge_scale(v):
    for top in (10, 25, 50, 100, 250, 500, 1000, 2500, 10000):
        if v <= top * 0.92:
            return top
    return 10000


def gauge(v, top, width, active=False):
    """Meter berbentuk bar: terisi sesuai kecepatan, warna naik dari hijau ke kuning ke magenta."""
    frac = max(0.0, min(1.0, v / top)) if top else 0
    n = int(round(frac * width))
    if active and 0 < n < width:
        body = GL["bar"] * (n - 1) + GL.get("needle", ">")
    else:
        body = GL["bar"] * n
    col = "green" if frac < 0.5 else "yellow" if frac < 0.8 else "magenta"
    return "[" + paint(body, col) + paint(GL["dim"] * (width - n), "muted") + "]"


def dial(val, top, title, w=27, h=8):
    """Speedometer setengah lingkaran dengan jarum. Mengembalikan h baris dengan lebar tetap w."""
    cx, cy = w // 2, h - 2
    R = w // 2 - 2
    ry = (cy - 1) / float(R)
    g = [[" "] * w for _ in range(h)]
    c = [[None] * w for _ in range(h)]

    def put(x, y, ch, col=None):
        if 0 <= x < w and 0 <= y < h:
            g[y][x], c[y][x] = ch, col

    for i in range(0, 181, 2):
        th = math.radians(i)
        x, y = int(round(cx + R * math.cos(th))), int(round(cy - R * ry * math.sin(th)))
        if i % 45 == 0:
            put(x, y, GL["tick"], "white")
        elif g[y][x] == " ":
            put(x, y, GL["dot"], "muted")
    f = max(0.0, min(1.0, val / top)) if top else 0.0
    col = "green" if f < 0.5 else "yellow" if f < 0.8 else "magenta"
    th = math.pi * (1 - f)
    for k in range(1, R):
        x, y = int(round(cx + k * math.cos(th))), int(round(cy - k * ry * math.sin(th)))
        put(x, y, GL["tip"] if k == R - 1 else GL["ray"], col)
    put(cx, cy, GL["hub"], "white")
    for i, ch in enumerate("0"):
        put(0 + i, cy, ch, "muted")
    t = str(top)
    for i, ch in enumerate(t):
        put(w - len(t) + i, cy, ch, "muted")
    title = title[:w]
    for i, ch in enumerate(title):
        put((w - len(title)) // 2 + i, 0, ch, "cyan")
    lab = ("%s Mbps" % f2(val)) if val < 1000 else ("%s Gbps" % f2(val / 1000))
    for i, ch in enumerate(lab[:w]):
        put((w - len(lab)) // 2 + i, cy + 1, ch, col)
    return ["".join(paint(g[y][x], c[y][x]) if c[y][x] else g[y][x] for x in range(w)) for y in range(h)]


STYLES = ["jarum", "busur", "bar"]       # model meter; tombol V mengganti urutannya
SPEED_STYLE = {"i": 0}


def dial_arc(val, top, title, w=27, h=8):
    """Busur terisi: makin cepat makin panjang isinya, tanpa jarum."""
    cx, cy = w // 2, h - 2
    R = w // 2 - 2
    ry = (cy - 1) / float(R)
    g = [[" "] * w for _ in range(h)]
    c = [[None] * w for _ in range(h)]

    def put(x, y, ch, col=None):
        if 0 <= x < w and 0 <= y < h:
            g[y][x], c[y][x] = ch, col

    f = max(0.0, min(1.0, val / top)) if top else 0.0
    for r in (R, R - 1):
        for i in range(0, 181):
            th = math.radians(i)
            x, y = int(round(cx + r * math.cos(th))), int(round(cy - r * ry * math.sin(th)))
            pos = (180 - i) / 180.0
            if pos <= f:
                put(x, y, GL["bar"], "green" if pos < 0.5 else "yellow" if pos < 0.8 else "magenta")
            elif g[y][x] == " ":
                put(x, y, GL["dim"], "muted")
    lab = f2(val) if val < 1000 else f2(val / 1000)
    unit = "Mbps" if val < 1000 else "Gbps"
    col = "green" if f < 0.5 else "yellow" if f < 0.8 else "magenta"
    for i, ch in enumerate(lab):
        put((w - len(lab)) // 2 + i, cy - 2, ch, col)
    for i, ch in enumerate(unit):
        put((w - len(unit)) // 2 + i, cy - 1, ch, "muted")
    for i, ch in enumerate("0"):
        put(i, cy + 1, ch, "muted")
    t = str(top)
    for i, ch in enumerate(t):
        put(w - len(t) + i, cy + 1, ch, "muted")
    for i, ch in enumerate(title[:w]):
        put((w - len(title)) // 2 + i, 0, ch, "cyan")
    return ["".join(paint(g[y][x], c[y][x]) if c[y][x] else g[y][x] for x in range(w)) for y in range(h)]


def big_style():
    return SPEED_STYLE["i"] < 2


def dials_active(sp, now=None):
    now = now or time.time()
    if not big_style():
        return False
    if sp.get("running"):
        return True
    r = sp.get("result")
    return bool(r and r.get("down") is not None and now - sp.get("ended", 0) < 20)


def speed_dials(sp):
    """Dua speedometer (unduh dan unggah) untuk saat tes berjalan dan 20 detik sesudahnya."""
    r = sp.get("result")
    if sp.get("running"):
        dn, upv = sp.get("ld", 0.0), sp.get("lu", 0.0)
        head = paint("mengukur " + sp.get("stage", "") + " ...", "yellow")
    else:
        dn, upv = r["down"], r.get("up") or 0.0
        lat = ("   Ping " + paint("%d ms" % round(r["latency"]), "white")) if r.get("latency") is not None else ""
        head = paint("tes %s, server %s" % (time.strftime("%H:%M", time.localtime(r["time"])), r.get("server", "-")), "muted") + lat
    top = gauge_scale(max(dn, upv, 1.0))
    fn = dial if SPEED_STYLE["i"] == 0 else dial_arc
    a, b = fn(dn, top, "UNDUH"), fn(upv, top, "UNGGAH")
    return ["  " + paint("INTERNET", "cyan") + "  " + head] + ["  " + x + "   " + y for x, y in zip(a, b)]


def speed_panel(sp, wide):
    """Tiga sampai empat baris meter untuk unduh, unggah, dan ping."""
    r = sp.get("result")
    running = sp.get("running")
    phase = sp.get("phase")
    if running:
        dn, upv = sp.get("ld", 0.0), sp.get("lu", 0.0)
    elif r and r.get("down") is not None:
        dn, upv = r["down"], r.get("up") or 0.0
    else:
        return None
    top = gauge_scale(max(dn, upv, 1.0))
    w = max(16, min(44, wide))
    lines = []
    head = "  " + paint("INTERNET", "cyan") + "  "
    if running:
        lines.append(head + paint("mengukur " + sp.get("stage", "") + " ...", "yellow"))
    else:
        lat = ("   Ping " + paint("%d ms" % round(r["latency"]), "white")) if r.get("latency") is not None else ""
        lines.append(head + paint("tes %s, server %s" % (time.strftime("%H:%M", time.localtime(r["time"])), r.get("server", "-")), "muted") + lat)
    lines.append("   UNDUH   " + gauge(dn, top, w, running and phase == "down") + " " + paint(rate(dn), "cyan"))
    lines.append("   UNGGAH  " + gauge(upv, top, w, running and phase == "up") + " " + paint(rate(upv), "magenta"))
    mid = f2(top / 2).replace(",00", "")
    tick = "0" + " " * (w // 2 - len(mid) // 2 - 1) + mid
    tick += " " * max(1, w + 1 - len(tick) - len(str(top))) + str(top)
    lines.append("            " + paint(tick + " Mbps", "muted"))
    return lines


def speed_line(sp):
    if sp.get("running"):
        return "  Internet: " + paint("mengukur... " + sp.get("stage", ""), "yellow")
    r = sp.get("result")
    if not r:
        return "  Internet: " + paint("belum dites. Tekan T untuk tes (memakai sekitar 30-60 MB kuota).", "muted")
    if r.get("down") is None:
        return "  Internet: " + paint("tes gagal (%s). Tekan T untuk ulang." % r.get("error", ""), "red")
    up = ("  Unggah " + paint(rate(r["up"]), "magenta")) if r.get("up") is not None else ""
    lat = ("  Ping %d ms" % round(r["latency"])) if r.get("latency") is not None else ""
    return ("  Internet: Unduh " + paint(rate(r["down"]), "cyan") + up + lat
            + paint("   (tes %s, %s)" % (time.strftime("%H:%M", time.localtime(r["time"])), r.get("server", "-")), "muted"))


def footer(ui, spin):
    alarm = paint("AKTIF", "green") if not ui["muted"] else paint("MATI", "red")
    keys = [paint("[S]", "yellow") + " Pindai", paint("[M]", "yellow") + " Alarm: " + alarm,
            paint("[P]", "yellow") + " " + ("Lanjut" if ui["paused"] else "Jeda"),
            paint("[A]", "yellow") + " Garis", paint("[T]", "yellow") + " Tes internet",
            paint("[V]", "yellow") + " Meter: " + STYLES[SPEED_STYLE["i"]],
            paint("[Q]", "yellow") + " Keluar"]
    return "  " + paint("LIVE", "green") + " %s  " % spin + "  ".join(keys)


def build(level, ndev, ctx):
    """Susun satu tampilan. level 0 = lengkap berbingkai, 1 = tanpa garis pemisah, 2 = paling ringkas."""
    snap, scan, started, network, ip, tracker, tick, cols, ui = ctx
    T, bw = snap["targets"], snap["bw"]
    D = scan.get("devices", [])
    width = max(82, min(cols, 120))
    inner = width - 6      # sisakan 2 kolom supaya baris tidak mentok di tepi jendela (hindari baris ganda)
    lines = []

    def add(s=""):
        lines.append(clip(str(s), width - 1))

    def rule():
        if level == 0:
            add(paint("  " + GL["rule"] * inner, "muted"))

    sec = int(time.time() - started)
    hh, rem = divmod(sec, 3600)
    mm, ss = divmod(rem, 60)
    spin = "|/-\\"[tick % 4]
    pause_tag = paint("JEDA (tekan P)", "yellow")
    if level == 0:
        t1, t2 = "  PANTAU JARINGAN  v2.3", "LIVE NETWORK MONITORING SYSTEM"
        add(paint("  " + GL["tl"] + GL["h"] * inner + GL["tr"], "cyan"))
        add(paint("  " + GL["v"], "cyan") + paint(t1, "cyan") + "   " + paint(t2, "white")
            + " " * max(1, inner - len(t1) - 3 - len(t2)) + paint(GL["v"], "cyan"))
        add(paint("  " + GL["bl"] + GL["h"] * inner + GL["br"], "cyan"))
        add("  Wi-Fi / Network : " + paint(network, "green"))
        add("  IP komputer     : " + paint(ip, "white") + "    Berjalan: %02d:%02d:%02d    %s" % (
            hh, mm, ss, pause_tag if ui["paused"] else "Refresh: 1 detik"))
    else:
        add(paint("PANTAU JARINGAN v2.3", "cyan") + "  %s  %s  Wi-Fi: %s  IP: %s  Berjalan %02d:%02d:%02d" % (
            spin, time.strftime("%H:%M:%S"), network, ip, hh, mm, ss) + ("  " + pause_tag if ui["paused"] else ""))
    rule()

    online = sum(1 for t in T if t["last"] is not None)
    dn = bw["dn"][-1] if bw["dn"] else 0.0
    up = bw["up"][-1] if bw["up"] else 0.0
    if level == 0:
        add("  " + paint("RINGKASAN JARINGAN", "cyan"))
    add("  Perangkat terdeteksi: " + paint(len(D), "green") + "   Target online: "
        + paint("%d/%d" % (online, len(T)), "green" if online == len(T) else "yellow")
        + "   Download: " + paint(rate(dn), "cyan") + "   Upload: " + paint(rate(up), "magenta"))
    if bw["ok"]:
        gw = max(20, min(inner - 46, 60))
        dhi = nice(max(bw["dn"][-gw:] + [0.1]) * 1.1)
        uhi = nice(max(bw["up"][-gw:] + [0.1]) * 1.1)
        add("  DOWNLOAD  " + paint(spark(bw["dn"], gw, dhi), "cyan") + "  skala 0-%s Mbps" % f2(dhi).replace(",00", ""))
        add("  UPLOAD    " + paint(spark(bw["up"], gw, uhi), "magenta") + "  skala 0-%s Mbps" % f2(uhi).replace(",00", ""))
    else:
        add("  Grafik download/upload: pasang psutil dengan  python -m pip install psutil")
    spd = snap.get("speed") or {}
    if level <= 1 and dials_active(spd):
        panel = speed_dials(spd)
    else:
        panel = speed_panel(spd, min(44, inner - 40)) if level <= 1 else None
    if panel:
        for ln in panel:
            add(ln)
    else:
        add(speed_line(snap.get("speed") or {}))
    rule()

    # perangkat di jaringan
    hide_dev = bool(panel) and dials_active(spd) and ndev == 0 and bool(D)
    if hide_dev:
        asing = sum(1 for d in D if scan.get("known_mode") and not d.get("known"))
        add("  " + paint("PERANGKAT DI JARINGAN LOKAL  (%d)" % len(D), "cyan") + "   " + paint(
            "tabel disembunyikan sebentar selama tes internet", "muted")
            + ("   " + paint("%d ASING!" % asing, "red") if asing else ""))
    else:
        add("  " + paint("PERANGKAT DI JARINGAN LOKAL  (%d)" % len(D), "cyan"))
    if hide_dev:
        pass
    elif scan.get("scanning") and not D:
        pct = int(scan.get("done", 0) * 100 / max(1, scan.get("total", 1)))
        add("  Memindai jaringan lokal... " + paint("%d%%" % pct, "yellow"))
    elif scan.get("error") and not D:
        add("  " + paint("Pemindaian: " + scan["error"], "yellow"))
    elif not D:
        add("  Menunggu hasil pemindaian perangkat...")
    else:
        add("  " + paint("%-3s %-23s %-16s %-19s %-11s %7s" % ("NO", "NAMA PERANGKAT", "IP ADDRESS", "MAC ADDRESS", "STATUS", "PING"), "white"))
        if level == 0:
            add("  " + paint(GL["rule"] * (inner - 2), "muted"))
        for i, d in enumerate(D[:ndev], 1):
            st, col = device_status(d, scan.get("known_mode"))
            mac = (d.get("mac") or "-") + ("*" if d.get("shared", 1) >= 2 and not d["me"] else "")
            ping = "%d ms" % round(d["ping"]) if d.get("ping") is not None else "-"
            add("  %-3d %-23s %-16s %-19s %s %7s" % (i, device_name(d)[:23], d["ip"], mac, pad(paint(st, col), 11), ping))
        if len(D) > ndev:
            add("  ... dan %d perangkat lainnya (daftar lengkap: python pantau_cli.py scan)" % (len(D) - ndev))
        if any(d.get("shared", 1) >= 2 and not d["me"] for d in D):
            add("  " + paint("* MAC sama dengan perangkat lain: router menjawab ARP atas nama mereka, bukan MAC asli perangkat.", "muted"))
        if not scan.get("known_mode"):
            add("  " + paint("Tip: jalankan  python pantau_cli.py percayai  supaya perangkat baru ditandai ASING.", "muted"))
    if scan.get("scanning"):
        pct = int(scan.get("done", 0) * 100 / max(1, scan.get("total", 1)))
        add("  " + paint("Pemindaian berjalan: %d%% (%d/%d alamat)" % (pct, scan.get("done", 0), scan.get("total", 0)), "yellow"))
    else:
        stamp = time.strftime("%H:%M:%S", time.localtime(scan["finished"])) if scan.get("finished") else "belum ada"
        add("  " + paint("Subnet: %s   Scan terakhir: %s   Scan ulang: %d detik" % (scan.get("subnet") or "-", stamp, RESCAN), "muted"))
    rule()

    # target ping
    add("  " + paint("TARGET KONEKSI", "cyan") + paint("   rata-rata, maks, dan uptime dihitung sejak aplikasi dibuka", "muted"))
    wide = width >= 112
    for t in T[:4 if level == 2 else 5]:
        if not t["seen"]:
            label, col, ping = "WAIT", "muted", "-"
        elif t["last"] is None:
            label, col, ping = "OFFLINE", "red", "-"
        elif t["last"] >= 100 or t["loss"] >= 5:
            label, col, ping = "SLOW", "yellow", "%d ms" % round(t["last"])
        else:
            label, col, ping = "ONLINE", "green", "%d ms" % round(t["last"])
        avg = "%d ms" % round(t["avg_all"]) if t.get("avg_all") is not None else "-"
        mx = "%d ms" % round(t["max"]) if t.get("max") is not None else "-"
        upt = ("%.1f%%" % t["uptime"]).replace(".", ",") if t.get("uptime") is not None else "-"
        extra = "  Rata2 %7s" % avg + ("  Maks %7s" % mx if wide else "") + "  Up %6s" % upt
        add("  %-21s %-16s %s %8s%s  Loss %s%%" % (
            t["name"][:21], t["host"], pad(paint(label, col), 9), ping, extra, ("%.1f" % t["loss"]).replace(".", ",")))
    rule()

    # kejadian
    add("  " + paint("AKTIVITAS TERBARU", "cyan") + paint("   disimpan ke %s" % LOGNAME, "muted"))
    recent = tracker.events[-(2 if level == 2 else 3):]
    if recent:
        for ts, text, kind in reversed(recent):
            add("  " + paint(ts, "muted") + "  " + paint(text, KIND[kind]))
    else:
        add("  Menunggu pindai pertama selesai...")
    rule()
    add(footer(ui, spin))
    return lines


def render(snap, scan, started, network, ip, tracker, tick, ui):
    term = shutil.get_terminal_size((112, 36))
    rows = term.lines
    D = scan.get("devices", [])
    if dials_active(snap.get("speed") or {}):
        # selama tes: utamakan speedometer, tabel perangkat menyusut atau disembunyikan kalau layar kurang tinggi
        for level in (0, 1):
            ctx = (snap, scan, started, network, ip, tracker, tick, term.columns, ui)
            for nd in range(min(len(D), 12), 2, -1):
                if len(build(level, nd, ctx)) <= rows - 1:
                    return build(level, nd, ctx)
            if len(build(level, 0, ctx)) <= rows - 1:
                return build(level, 0, ctx)
    for level in (0, 1, 2):
        ctx = (snap, scan, started, network, ip, tracker, tick, term.columns, ui)
        base = len(build(level, 0, ctx))
        avail = rows - 1 - base
        want = min(len(D), 12)
        if avail >= min(want, 5) or level == 2:
            return build(level, max(min(want, 3), min(want, avail)), ctx)


_ENGINE = {"on": False}


def start_engine():
    """Jalankan ping dan pembaca bandwidth satu kali saja, walau dasbor dibuka berkali-kali
    (penting saat dipakai dari terminal Python lewat pantau.py)."""
    if _ENGINE["on"]:
        return
    _ENGINE["on"] = True
    p.INTERVAL = 1
    threading.Thread(target=p.ping_loop, daemon=True).start()
    threading.Thread(target=p.bw_loop, daemon=True).start()


def cmd_pantau(args):
    if args.ascii:
        GL.clear()
        GL.update(ASC)
    start_engine()
    started = time.time()
    network = p.wifi_name() or "Wi-Fi / LAN"
    ip = p.local_ip() or "Tidak diketahui"
    tracker = Tracker(logging=not args.tanpa_log)
    ui = {"paused": False, "muted": args.senyap}
    p.start_scan()
    last_scan = time.time()
    if args.sekali:
        deadline = time.time() + 30
        while time.time() < deadline:
            s = p.scan_snapshot()
            if all(t["seen"] for t in p.snapshot()["targets"]) and (s["finished"] or s["error"]):
                break
            time.sleep(0.5)
        time.sleep(1.5)
        s = p.scan_snapshot()
        tracker.update(s)
        snap = p.snapshot()
        snap["speed"] = p.speed_snapshot()
        tracker.update_targets(snap["targets"])
        print("\n".join(render(snap, s, started, network, ip, tracker, 0, ui)))
        return 0
    keys = Keys()
    if COLOR:
        sys.stdout.write("\033[2J\033[?25l")
    tick, force = 0, False
    try:
        while True:
            scan = p.scan_snapshot()
            if not scan.get("scanning") and time.time() - last_scan >= RESCAN:
                p.start_scan()
                last_scan = time.time()
            tracker.update(scan)
            snap = p.snapshot()
            snap["speed"] = p.speed_snapshot()
            tracker.update_speed(snap["speed"])
            tracker.update_targets(snap["targets"])
            for a in tracker.alarms:
                if not ui["muted"]:
                    beep(a)
            tracker.alarms.clear()
            if not ui["paused"] or force:
                lines = render(snap, scan, started, network, ip, tracker, tick, ui)
                if COLOR:
                    sys.stdout.write("\033[H" + "\n".join(l + "\033[K" for l in lines) + "\033[J")
                else:
                    sys.stdout.write("\n".join(lines) + "\n\n")
                sys.stdout.flush()
            tick += 1
            force = False
            end = time.time() + 1
            while time.time() < end and not force:
                for ch in keys.read():
                    c = ch.lower()
                    if c in ("q", "\x03"):
                        raise KeyboardInterrupt
                    elif c == "s":
                        if p.start_scan():
                            last_scan = time.time()
                    elif c == "m":
                        ui["muted"] = not ui["muted"]
                    elif c == "p":
                        ui["paused"] = not ui["paused"]
                    elif c == "a":
                        target = ASC if GL.get("h") == UNI["h"] else UNI    # tentukan dulu, baru ganti
                        GL.clear()
                        GL.update(target)
                    elif c == "t":
                        p.start_speed_test()
                    elif c == "v":
                        SPEED_STYLE["i"] = (SPEED_STYLE["i"] + 1) % len(STYLES)
                    else:
                        continue
                    force = True
                time.sleep(0.05)
    except KeyboardInterrupt:
        pass
    finally:
        keys.close()
        if COLOR:
            sys.stdout.write("\033[?25h" + RESET)
    print("\nDashboard dihentikan.")
    return 0


def device_notes(d, known_mode=False):
    notes = []
    if d["me"]:
        notes.append("komputer ini")
    elif known_mode and not d.get("known"):
        notes.append("ASING")
    if d.get("monitored"):
        notes.append("dipantau")
    if d.get("shared", 1) >= 2 and not d["me"]:
        notes.append("MAC sama dgn %d lain" % (d["shared"] - 1))
    elif d["private"]:
        notes.append("MAC acak, biasanya HP")
    return ", ".join(notes)


def cmd_scan(args):
    p.start_scan()
    try:
        while True:
            s = p.scan_snapshot()
            if not s["scanning"]:
                break
            pct = int(s["done"] * 100 / s["total"]) if s["total"] else 0
            sys.stdout.write("\rMemindai %s ... %d%%   " % (s["subnet"] or "jaringan", pct))
            sys.stdout.flush()
            time.sleep(0.3)
    except KeyboardInterrupt:
        print("\nDibatalkan.")
        return 1
    sys.stdout.write("\r" + " " * 60 + "\r")
    if s["error"]:
        print("Gagal: " + s["error"])
        return 1
    D = s["devices"]
    iw = max([len(d["ip"]) for d in D] + [2])
    nm = lambda d: d.get("alias") or d["name"] or "-"
    nw = min(24, max([len(nm(d)) for d in D] + [4]))
    print(paint("%-*s  %-*s  %-17s  %8s  %s" % (iw, "IP", nw, "Nama", "MAC", "Ping", "Keterangan"), "white"))
    for d in D:
        ping = "%d ms" % round(d["ping"]) if d["ping"] is not None else "-"
        print("%-*s  %-*s  %-17s  %8s  %s" % (iw, d["ip"], nw, nm(d)[:nw], d["mac"] or "-", ping, device_notes(d, s.get("known_mode"))))
    print("\n%d perangkat tersambung di %s" % (len(D), s["subnet"]))
    if any(d.get("shared", 1) >= 2 for d in D):
        print("MAC kembar: beberapa IP memakai MAC yang sama. Biasanya router atau Wi-Fi umum menjawab")
        print("atas nama perangkat lain (proxy ARP), jadi MAC itu bukan milik perangkatnya.")
    if any(nm(d) == "-" and not d["me"] for d in D):
        print("Nama kosong = perangkat itu tidak mengumumkan namanya (umum untuk HP).")
        print('Beri nama sendiri: python pantau_cli.py namai IP "Nama"   (disimpan di perangkat.txt)')
    print('Untuk memantau salah satunya: python pantau_cli.py tambah "Nama" IP')
    return 0


def cmd_speedtest(args):
    if getattr(args, "tampilan", None):
        SPEED_STYLE["i"] = STYLES.index(args.tampilan)
    print("Tes kecepatan internet. Memakai sekitar 30-60 MB kuota dan butuh sekitar 25 detik.\n")
    if not p.start_speed_test():
        print("Tes sedang berjalan.")
        return 1
    shown = 0
    try:
        while True:
            sp = p.speed_snapshot()
            if not sp["running"]:
                break
            if big_style():
                panel = speed_dials(dict(sp, result=None))
            else:
                panel = (speed_panel(dict(sp, result=None), 40) or [])
                if not panel:
                    panel = ["  INTERNET  " + paint("mengukur " + sp.get("stage", "") + " ...", "yellow")]
            if COLOR and shown:
                sys.stdout.write("\033[%dA" % shown)
            sys.stdout.write("".join(l + ("\033[K\n" if COLOR else "\n") for l in panel))
            sys.stdout.flush()
            shown = len(panel) if COLOR else 0
            time.sleep(0.25)
    except KeyboardInterrupt:
        print("\nDibatalkan.")
        return 1
    r = p.speed_snapshot()["result"]
    if COLOR and shown:
        sys.stdout.write("\033[%dA\033[J" % shown)
    if r.get("down") is None:
        print("Gagal: " + r.get("error", ""))
        print("Cek koneksi internet, atau situs penguji diblokir di jaringan ini.")
        return 1
    for ln in (speed_dials({"running": False, "result": r}) if big_style() else speed_panel({"running": False, "result": r}, 40)):
        print(ln)
    print("\n" + speed_text(r))
    Tracker(logging=True).log("TES INTERNET  " + speed_text(r))
    return 0


def _wait_scan():
    p.start_scan()
    while True:
        s = p.scan_snapshot()
        if not s["scanning"]:
            sys.stdout.write("\r" + " " * 60 + "\r")
            return s
        pct = int(s["done"] * 100 / s["total"]) if s["total"] else 0
        sys.stdout.write("\rMemindai %s ... %d%%   " % (s["subnet"] or "jaringan", pct))
        sys.stdout.flush()
        time.sleep(0.3)


def cmd_percayai(args):
    s = _wait_scan()
    if s["error"]:
        print("Gagal: " + s["error"])
        return 1
    n = 0
    for d in s["devices"]:
        if d["me"] or d.get("alias"):
            continue
        key = d["mac"] if d["mac"] and d.get("shared", 1) < 2 else d["ip"]
        p.save_known(key, d["name"] or "(beri nama) " + d["ip"])
        n += 1
    print("%d perangkat ditandai sebagai dikenal di %s." % (n, p.KNOWN_FILE))
    print("Mulai sekarang perangkat yang tidak ada di daftar ditandai ASING dan membunyikan alarm.")
    print('Beri nama yang benar dengan: python pantau_cli.py namai IP "Nama"')
    return 0


def cmd_namai(args):
    try:
        ip = str(ipaddress.ip_address(args.ip.strip()))
    except ValueError:
        print("Gagal: IP tidak valid")
        return 1
    key = ip
    local = p.local_ip()
    if local:
        p.ping_once(ip, wait=1)                  # supaya muncul di tabel ARP
        table = p.parse_arp(p.read_arp(), p.local_network(local))
        mac = table.get(ip)
        if mac and list(table.values()).count(mac) < 2:
            key = mac                            # MAC lebih awet daripada IP, kecuali kembar
    saved = p.save_known(key, args.nama)
    print("Disimpan: %s = %s" % (saved, args.nama))
    if saved == ip:
        print("MAC tidak terbaca, jadi nama disimpan berdasarkan IP. Kalau IP-nya berubah, ulangi perintah ini.")
    return 0


def cmd_dikenal(args):
    known = p.load_known()
    if not known:
        print("Belum ada perangkat yang dikenal. Jalankan: python pantau_cli.py percayai")
        return 0
    for key, name in known.items():
        print("%-18s %s" % (key, name))
    print("\n%d perangkat dikenal. File: %s" % (len(known), p.known_path()))
    return 0


def cmd_riwayat(args):
    path = os.path.join(p.base_dir(), LOGNAME)
    if not os.path.exists(path):
        print("Belum ada riwayat. File %s dibuat saat dasbor mencatat kejadian pertama." % LOGNAME)
        return 0
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.reader(f))[1:]
    for r in rows[-20:]:
        print("%s  %s" % (r[0], r[1] if len(r) > 1 else ""))
    print("\n%d kejadian tercatat. File lengkap: %s" % (len(rows), path))
    return 0


def cmd_daftar(args):
    if not p.TARGETS:
        print("targets.txt kosong.")
    for name, host in p.TARGETS:
        print("%-24s %s" % (name, host))
    return 0


def cmd_tambah(args):
    ok, msg = p.add_target(args.nama, args.ip)
    if not ok:
        print("Gagal: " + msg)
        return 1
    print("%s: %s (%s)" % ("Sudah ada" if msg == "sudah dipantau" else "Ditambahkan", args.nama, args.ip))
    return 0


def main():
    if os.name == "nt":
        os.system("")                    # aktifkan warna di Command Prompt Windows 10
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="Pantau Jaringan v2.3. Tanpa perintah = dasbor langsung.")
    ap.set_defaults(cmd="pantau", sekali=False, ascii=False, senyap=False, tanpa_log=False)
    ap.add_argument("--ascii", action="store_true", help="pakai karakter biasa untuk garis dan grafik")
    ap.add_argument("--senyap", action="store_true", help="mulai dengan alarm dimatikan")
    ap.add_argument("--tanpa-log", dest="tanpa_log", action="store_true", help="jangan simpan log_kejadian.csv")
    sub = ap.add_subparsers(dest="_sub", metavar="perintah")
    sp = sub.add_parser("pantau", help="dasbor langsung (bawaan)")
    sp.add_argument("--sekali", action="store_true", help="tampilkan satu kali lalu selesai")
    sp.add_argument("--ascii", action="store_true", help="pakai karakter biasa untuk garis dan grafik")
    sp.add_argument("--senyap", action="store_true", help="mulai dengan alarm dimatikan")
    sp.add_argument("--tanpa-log", dest="tanpa_log", action="store_true", help="jangan simpan log_kejadian.csv")
    sp.set_defaults(cmd="pantau")
    sub.add_parser("scan", help="cari semua perangkat yang tersambung").set_defaults(cmd="scan")
    sub.add_parser("riwayat", help="tampilkan 20 kejadian terakhir").set_defaults(cmd="riwayat")
    ss = sub.add_parser("speedtest", help="tes kecepatan internet")
    ss.add_argument("--tampilan", choices=STYLES, help="model meter: jarum (bawaan), busur, atau bar")
    ss.set_defaults(cmd="speedtest")
    sub.add_parser("percayai", help="tandai semua perangkat yang terlihat sebagai dikenal").set_defaults(cmd="percayai")
    sub.add_parser("dikenal", help="tampilkan isi perangkat.txt").set_defaults(cmd="dikenal")
    sn = sub.add_parser("namai", help="beri nama pada perangkat")
    sn.add_argument("ip", help="alamat IP perangkat")
    sn.add_argument("nama", help="nama, pakai tanda kutip kalau ada spasi")
    sn.set_defaults(cmd="namai")
    sub.add_parser("daftar", help="tampilkan isi targets.txt").set_defaults(cmd="daftar")
    st = sub.add_parser("tambah", help="tambah perangkat ke targets.txt")
    st.add_argument("nama", help="nama perangkat, pakai tanda kutip kalau ada spasi")
    st.add_argument("ip", help="alamat IP, contoh 10.5.50.20")
    st.set_defaults(cmd="tambah")
    args = ap.parse_args()
    code = {"pantau": cmd_pantau, "scan": cmd_scan, "riwayat": cmd_riwayat,
              "daftar": cmd_daftar, "tambah": cmd_tambah, "speedtest": cmd_speedtest,
              "percayai": cmd_percayai, "namai": cmd_namai, "dikenal": cmd_dikenal}[args.cmd](args)
    if getattr(sys, "frozen", False) and len(sys.argv) == 1:
        input("\nTekan Enter untuk menutup jendela...")        # supaya jendela tidak langsung hilang saat diklik dua kali
    sys.exit(code)


if __name__ == "__main__":
    main()
