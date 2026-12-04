#!/usr/bin/env python3
# Copyright (c) 2026 Salzstangee - MIT License, see LICENSE
"""WlanMon - a Win9x-style WLAN debugging tool for Windows, made for enterprise (802.1X) networks.

Runs without administrator rights: connection, signal, access points with 802.11k/v/r and load,
every connection attempt and 802.1X result from the Windows event log, the profile's EAP settings
and certificates. Expert Mode starts an elevated helper (one UAC prompt) that records the EAPOL
exchange with pktmon and explains it: identity, EAP method, RADIUS certificate, TLS alerts,
RADIUS round trips, 4-way handshake. tkinter only; the tray icon additionally needs pystray +
pillow (bundled into the exe).
"""

import json
import os
import queue
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
import urllib.request
import webbrowser
from datetime import datetime, timezone
from tkinter import filedialog, messagebox

import capture
import wlan

try:
    import pystray
except Exception:       # not installed, or no usable tray backend (pystray raises ValueError)
    pystray = None

APP = "WlanMon"
VERSION = "0.1.1"
IS_WINDOWS = sys.platform == "win32"
REPO = "https://github.com/Salzstangee/wlanmon"
SELF_UPDATE = IS_WINDOWS and getattr(sys, "frozen", False)    # only the exe can swap itself
SETTINGS_FILE = os.path.expanduser(f"~/.{APP.lower()}_settings.json")
INSTANCE_PORT = 47310   # loopback port that keeps the app single-instance (PingMon 47231)
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
DEFAULTS = {"autostart": False, "start_minimized": True, "close_to_tray": False,
            "check_updates": True, "on_top": False, "all_networks": True}
REFRESH_MS = 250        # UI poll rate
LOG_LINES = 1000        # event log length
GRAPH_SECONDS = 300     # signal graph width

# Win9x system palette
FACE = "#c0c0c0"
SHADOW = "#808080"
HILITE = "#ffffff"
DARK = "#000000"
NAVY = "#000080"
# "phosphor" display palette: green = fine, red = problem, amber = app messages, yellow = warning
SCREEN = "#000000"
GREEN = "#00ff00"
DIMGREEN = "#008000"
RED = "#ff2020"
AMBER = "#ffb000"
YELLOW = "#ffff00"
GREY = "#808080"
LEVEL = {"ok": GREEN, "info": GREEN, "app": AMBER, "warn": YELLOW, "bad": RED, "dim": DIMGREEN}

# 16x16 pixel art, one char per pixel: . = transparent
PALETTE = {"k": "#000000", "w": "#ffffff", "g": "#00c000", "G": "#00ff00",
           "d": "#008000", "r": "#e00000", "R": "#ff6060", "s": "#808080",
           "l": "#c0c0c0", "n": "#000080", "b": "#0000ff", "y": "#ffff00"}
ICONS = {
    "app": [
        "................",
        ".kkkkkkkkkkkkkk.",
        ".kssssssssssssk.",
        ".kskkkkkkkkkksk.",
        ".kskdGGGGGGdksk.",
        ".kskGddddddGksk.",
        ".kskddGGGGddksk.",
        ".kskdGddddGdksk.",
        ".kskdddGGdddksk.",
        ".kskdddGGdddksk.",
        ".kskkkkkkkkkksk.",
        ".kssssssssssssk.",
        ".kkkkkkkkkkkkkk.",
        ".....kssssk.....",
        "...kkkkkkkkkk...",
        "................"],
    "scan": [
        "................",
        "....kkkk........",
        "...kwwwwk.......",
        "..kwbbwwwk......",
        "..kwbwwwwk......",
        "..kwwwwwwk......",
        "..kwwwwwwk......",
        "...kwwwwk.......",
        "....kkkkkk......",
        "........kkk.....",
        ".........kkk....",
        "..........kkk...",
        "...........kk...",
        "................",
        "................",
        "................"],
    "reconnect": [
        "................",
        "......kkkk......",
        "....kkGGGGkk.k..",
        "...kGgkkkkgGkgk.",
        "..kGk......kggk.",
        "..kgk.....kgggk.",
        "..kkk.....kkkkk.",
        "................",
        ".kkkkk.....kkk..",
        ".kgggk.....kgk..",
        ".kggk......kgk..",
        ".kgkGk....kGgk..",
        "..k.kgGGGGgkk...",
        "......kkkk......",
        "................",
        "................"],
    "expert": [
        "................",
        ".......kk.......",
        ".....kkbbkk.....",
        "...kkbbbyyykk...",
        "...kbbbbyyyyk...",
        "...kbbbbyyyyk...",
        "...kbbbbyyyyk...",
        "...kyyyybbbbk...",
        "...kyyyybbbbk...",
        "....kyyybbbk....",
        "....kyyybbbk....",
        ".....kyybbk.....",
        "......kybk......",
        ".......kk.......",
        "................",
        "................"],
    "capture": [
        "................",
        "................",
        ".....kkkkkk.....",
        "....kRRRRrrk....",
        "...kRRrrrrrrk...",
        "..kRRrrrrrrrrk..",
        "..kRrrrrrrrrrk..",
        "..krrrrrrrrrrk..",
        "..krrrrrrrrrrk..",
        "..krrrrrrrrrrk..",
        "...krrrrrrrrk...",
        "....krrrrrrk....",
        ".....kkkkkk.....",
        "................",
        "................",
        "................"],
    "report": [
        "................",
        "..kkkkkkkk......",
        "..kwwwwwwkk.....",
        "..kwwwwwwkwk....",
        "..kwssssskkkk...",
        "..kwwwwwwwwwk...",
        "..kwsssssswwk...",
        "..kwwwwwwwwwk...",
        "..kwssssssswk...",
        "..kwwwwwwwwwk...",
        "..kwsssswwwwk...",
        "..kwwwwwwwwwk...",
        "..kwwwwwwwwwk...",
        "..kkkkkkkkkkk...",
        "................",
        "................"],
    "top": [
        "................",
        ".......kk.......",
        "......kbbk......",
        ".....kbbbbk.....",
        "....kbbbbbbk....",
        "...kkkkbbkkkk...",
        "......kbbk......",
        "......kbbk......",
        "......kbbk......",
        "......kkkk......",
        "................",
        "..kkkkkkkkkkkk..",
        "..knnnnnnnnnnk..",
        "..kkkkkkkkkkkk..",
        "................",
        "................"],
    "info": [
        "................",
        ".....kkkkkk.....",
        "...kkwwwwwwkk...",
        "..kwwwwbbwwwwk..",
        "..kwwwwbbwwwwk..",
        ".kwwwwwwwwwwwwk.",
        ".kwwwwbbbwwwwwk.",
        ".kwwwwwbbwwwwwk.",
        ".kwwwwwbbwwwwwk.",
        ".kwwwwwbbwwwwwk.",
        "..kwwwwbbwwwwk..",
        "..kwwwbbbbwwwk..",
        "...kkwwwwwwkk...",
        ".....kkkkkk.....",
        "................",
        "................"],
}


# ---- helpers ---------------------------------------------------------------

def make_icon(name, zoom=1):
    img = tk.PhotoImage(width=16, height=16)
    for y, row in enumerate(ICONS[name]):
        for x, ch in enumerate(row):
            if ch != ".":
                img.put(PALETTE[ch], (x, y))
    return img.zoom(zoom) if zoom > 1 else img


def pixel_image(name, size, alert=False):
    """Pillow image of a pixel icon, scaled without blur; alert turns the green screen red."""
    from PIL import Image
    pal = dict(PALETTE)
    if alert:
        pal.update(d="#800000", G="#ff4040")
    img = Image.new("RGBA", (16, 16), (0, 0, 0, 0))
    for y, row in enumerate(ICONS[name]):
        for x, ch in enumerate(row):
            if ch != ".":
                h = pal[ch]
                img.putpixel((x, y), (int(h[1:3], 16), int(h[3:5], 16), int(h[5:7], 16), 255))
    return img.resize((size, size), Image.NEAREST)


def write_ico(path):
    """The app icon as .ico for PyInstaller --icon (CI: python wlanmon.pyw --write-ico app.ico)."""
    sizes = (16, 32, 48, 64, 128, 256)
    big = pixel_image("app", 256)
    big.save(path, sizes=[(s, s) for s in sizes],
             append_images=[pixel_image("app", s) for s in sizes])     # sharp at every size


def pick_font(root, candidates, size, weight="normal"):
    families = {f.lower() for f in tkfont.families(root)}
    for fam in candidates:
        if fam.lower() in families:
            return tkfont.Font(root=root, family=fam, size=size, weight=weight)
    return tkfont.Font(root=root, family=candidates[-1], size=size, weight=weight)


def bevel(canvas, x0, y0, x1, y1, sunken=False):
    """Classic two-tone 3D border, the way Win9x draws a button face."""
    tl, br = (SHADOW, HILITE) if sunken else (HILITE, DARK)
    canvas.create_rectangle(x0, y0, x1, y1, fill=FACE, outline="")
    canvas.create_line(x0, y1 - 1, x0, y0, x1 - 1, y0, fill=tl)
    canvas.create_line(x0, y1 - 1, x1 - 1, y1 - 1, x1 - 1, y0, fill=br)
    if not sunken:
        canvas.create_line(x0 + 1, y1 - 2, x1 - 2, y1 - 2, x1 - 2, y0 + 1, fill=SHADOW)


def load_settings():
    try:
        with open(SETTINGS_FILE) as fh:
            return {**DEFAULTS, **json.load(fh)}
    except (OSError, ValueError):
        return dict(DEFAULTS)


def save_settings(settings):
    try:
        with open(SETTINGS_FILE, "w") as fh:
            json.dump(settings, fh, indent=2)
    except OSError:
        pass


def launch_command():
    """What the Run key starts: the exe itself, or pythonw + this script from source."""
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --autostart'
    pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    exe = pyw if os.path.exists(pyw) else sys.executable
    return f'"{exe}" "{os.path.abspath(sys.argv[0])}" --autostart'


def autostart_get():
    """Current HKCU Run entry for the app, or None (also None off Windows)."""
    if not IS_WINDOWS:
        return None
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            return winreg.QueryValueEx(key, APP)[0]
    except OSError:
        return None


def autostart_set(on):
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
        if on:
            winreg.SetValueEx(key, APP, 0, winreg.REG_SZ, launch_command())
        else:
            try:
                winreg.DeleteValue(key, APP)
            except FileNotFoundError:
                pass


SHOW_MSG = f"{APP.lower()}-show".encode()


def claim_instance():
    """Listen on a loopback port; if another instance holds it, ask that one to show itself.

    Returns the listening socket, None when an existing instance answered, False when the
    port belongs to something else (then we run without the single-instance guard).
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        srv.bind(("127.0.0.1", INSTANCE_PORT))
        srv.listen(2)
        return srv
    except OSError:
        srv.close()
    try:
        with socket.create_connection(("127.0.0.1", INSTANCE_PORT), timeout=2) as c:
            c.sendall(SHOW_MSG + b"\n")
            if c.recv(16).startswith(b"ok"):
                return None
    except OSError:
        pass
    return False


def version_tuple(tag):
    """'v1.10' -> (1, 10), so 1.10 sorts after 1.9; 1.6.0 equals 1.6; junk sorts lowest."""
    try:
        parts = [int(p) for p in tag.strip().lstrip("vV").split(".")]
    except ValueError:
        return (0,)
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def fetch(url, method="GET", timeout=15):
    req = urllib.request.Request(url, method=method, headers={"User-Agent": f"{APP}/{VERSION}"})
    return urllib.request.urlopen(req, timeout=timeout)


def latest_release():
    """Tag of the newest release, read from where /releases/latest redirects (no API rate limit)."""
    with fetch(f"{REPO}/releases/latest", "HEAD") as resp:
        url = resp.geturl()
    if "/releases/tag/" not in url:
        raise OSError("no release published yet")
    return url.rstrip("/").rsplit("/", 1)[1]


def _retry(action, tries=20):
    """A virus scanner may hold a fresh exe open for a moment: retry briefly before giving up."""
    for i in range(tries):
        try:
            return action()
        except PermissionError:
            if i == tries - 1:
                raise
            time.sleep(0.25)


def install_update(new_file, exe=sys.executable):
    """Put the downloaded exe in place of the running one, which Windows lets us rename but not
    overwrite: ours steps aside as <exe>.old. No helper cmd script, Defender took that for a trojan."""
    old = exe + ".old"
    try:
        os.remove(old)      # a leftover the last update could not delete
    except FileNotFoundError:
        pass
    _retry(lambda: os.replace(exe, old))
    try:
        _retry(lambda: os.replace(new_file, exe))
    except OSError:
        _retry(lambda: os.replace(old, exe))
        raise


def clean_env():
    """Our environment minus the onefile exe's own PyInstaller state (_PYI_*).

    Inherited, it makes the restarted exe (same path) take itself for our child and load
    python3xx.dll from our temp folder, which is deleted by then.
    """
    mei = getattr(sys, "_MEIPASS", "")
    return {k: v for k, v in os.environ.items()
            if not k.upper().startswith(("_PYI", "_MEIPASS"))
            and not (mei and k.upper() in ("TCL_LIBRARY", "TK_LIBRARY") and v.startswith(mei))}


def drop_old_exe(exe=sys.executable, tries=40):
    """Delete the <exe>.old an update left; it stays locked until the old process has exited."""
    old = exe + ".old"
    for _ in range(tries):
        try:
            os.remove(old)
            return True
        except FileNotFoundError:
            return True
        except OSError:
            time.sleep(0.5)
    return False


# ---- widgets -------------------------------------------------------------------

class ToolButton(tk.Label):
    """Flat toolbar button that pops up on hover and sinks on click (IE4 style)."""

    def __init__(self, parent, image, text, command):
        super().__init__(parent, image=image, text=text, compound="top",
                         bg=FACE, relief="flat", bd=1, padx=6, pady=1)
        self.command = command
        self.bind("<Enter>", lambda e: self.config(relief="raised"))
        self.bind("<Leave>", lambda e: self.config(relief="flat"))
        self.bind("<ButtonPress-1>", lambda e: self.config(relief="sunken"))
        self.bind("<ButtonRelease-1>", self._release)

    def _release(self, event):
        inside = 0 <= event.x < self.winfo_width() and 0 <= event.y < self.winfo_height()
        self.config(relief="raised" if inside else "flat")
        if inside:
            self.command()


class Dialog(tk.Toplevel):
    """Modal grey box with the parent's icon."""

    SEG_W, SEG_GAP, BAR_W = 8, 2, 300

    def __init__(self, parent, title):
        super().__init__(parent, bg=FACE)
        self.withdraw()
        self.title(title)
        self.resizable(False, False)
        self.transient(parent)
        self.protocol("WM_DELETE_WINDOW", self.close)

    def show(self):
        self.update_idletasks()
        p = self.master
        x = p.winfo_rootx() + (p.winfo_width() - self.winfo_reqwidth()) // 2
        y = p.winfo_rooty() + (p.winfo_height() - self.winfo_reqheight()) // 3
        self.geometry(f"+{max(x, 0)}+{max(y, 0)}")
        self.deiconify()
        self.grab_set()
        self.focus_set()

    def close(self):
        self.grab_release()
        self.destroy()

    def make_bar(self, parent):
        self.bar = tk.Canvas(parent, width=self.BAR_W, height=18, bg=FACE,
                             highlightthickness=0, bd=2, relief="sunken")
        return self.bar

    def draw_bar(self, frac):
        """Segmented navy progress bar, the Win9x file-copy kind."""
        self.bar.delete("all")
        step = self.SEG_W + self.SEG_GAP
        for i in range(int((self.BAR_W - 2) * frac) // step):
            x = 3 + i * step
            self.bar.create_rectangle(x, 4, x + self.SEG_W - 1, 17, fill=NAVY, outline="")


class AboutDialog(Dialog):
    def __init__(self, app):
        super().__init__(app.root, f"About {APP}")
        body = tk.Frame(self, bg=FACE, padx=14, pady=12)
        body.pack()
        tk.Label(body, image=app.big_icon, bg=FACE).grid(row=0, column=0, rowspan=4,
                                                         sticky="n", padx=(0, 14))
        rows = [(f"{APP} for Windows", app.ui_bold),
                (f"Version {VERSION}", app.ui_font),
                ("WLAN debugging for 802.1X networks", app.ui_font),
                ("Copyright (C) 2026 Salzstangee - MIT License", app.ui_font)]
        for i, (text, font) in enumerate(rows):
            tk.Label(body, text=text, bg=FACE, font=font, anchor="w").grid(row=i, column=1, sticky="w")
        tk.Frame(body, height=2, bd=1, relief="sunken").grid(
            row=4, column=0, columnspan=2, sticky="we", pady=10)
        tk.Label(body, text=f"Settings:  {SETTINGS_FILE}", bg=FACE, font=app.ui_font,
                 anchor="w").grid(row=5, column=0, columnspan=2, sticky="w")
        tk.Button(body, text="OK", width=10, font=app.ui_font, bg=FACE, activebackground=FACE,
                  default="active", command=self.close).grid(row=6, column=0, columnspan=2, pady=(12, 0))
        self.bind("<Return>", lambda e: self.close())
        self.bind("<Escape>", lambda e: self.close())
        self.show()


class UpdateDialog(Dialog):
    """Help > Check for Updates: compare with the latest release, download it, swap the exe."""

    def __init__(self, app):
        super().__init__(app.root, "Check for Updates")
        self.app = app
        self.tag = None
        self.cancel = threading.Event()
        self.results = queue.Queue()     # from the worker threads, handled in poll()

        body = tk.Frame(self, bg=FACE, padx=12, pady=10)
        body.pack()
        tk.Label(body, image=app.big_icon, bg=FACE).grid(row=0, column=0, rowspan=2,
                                                         sticky="n", padx=(0, 12))
        self.title_lbl = tk.Label(body, text="Checking for updates...", bg=FACE,
                                  font=app.ui_bold, anchor="w")
        self.title_lbl.grid(row=0, column=1, sticky="w")
        self.info_lbl = tk.Label(body, text=f"Asking GitHub for the latest release.\n"
                                            f"You are running version {VERSION}.",
                                 bg=FACE, justify="left", anchor="w", wraplength=340)
        self.info_lbl.grid(row=1, column=1, sticky="w", pady=(2, 8))
        body.grid_columnconfigure(1, minsize=340)    # fixed width: the box must not jump per step
        self.make_bar(body).grid(row=2, column=0, columnspan=2)
        self.bar.grid_remove()
        self.btns = tk.Frame(body, bg=FACE)
        self.btns.grid(row=3, column=0, columnspan=2, pady=(12, 0))
        self.buttons(("Cancel", self.close))
        self.bind("<Escape>", lambda e: self.close())
        self.show()
        threading.Thread(target=self.check, daemon=True).start()
        self.poll()

    def buttons(self, *specs):
        for w in self.btns.winfo_children():
            w.destroy()
        for i, (text, cmd) in enumerate(specs):
            tk.Button(self.btns, text=text, width=12, bg=FACE, activebackground=FACE,
                      default="active" if i == 0 else "normal", command=cmd).pack(side="left", padx=4)
        self.bind("<Return>", (lambda e: specs[0][1]()) if specs else "")

    def check(self):
        try:
            self.results.put(("latest", latest_release()))
        except Exception as e:
            self.results.put(("error", "Update check failed", f"GitHub could not be reached:\n{e}"))

    def download(self, dest):
        url = f"{REPO}/releases/download/{self.tag}/{APP}.exe"
        try:
            with fetch(url, timeout=30) as resp, open(dest, "wb") as fh:
                total = int(resp.headers.get("Content-Length") or 0)
                done = 0
                while not self.cancel.is_set():
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    fh.write(chunk)
                    done += len(chunk)
                    self.results.put(("progress", done, total))
            if self.cancel.is_set():
                raise OSError("cancelled")
            with open(dest, "rb") as fh:
                is_exe = fh.read(2) == b"MZ"
            if (total and done != total) or done < 1_000_000 or not is_exe:
                raise OSError(f"incomplete file ({done} bytes)")
        except Exception as e:
            try:
                os.remove(dest)
            except OSError:
                pass
            self.results.put(("error", "Download failed", str(e)))
            return
        self.results.put(("downloaded", dest))

    def poll(self):
        if not self.winfo_exists():
            return
        while not self.results.empty():
            kind, *args = self.results.get_nowait()
            getattr(self, "on_" + kind)(*args)
        self.after(100, self.poll)

    def on_latest(self, tag):
        self.tag = tag
        if version_tuple(tag) <= version_tuple(VERSION):
            self.title_lbl.config(text=f"{APP} is up to date")
            self.info_lbl.config(text=f"Version {VERSION} is the latest release.")
            self.buttons(("OK", self.close))
            return
        self.title_lbl.config(text=f"Version {tag.lstrip('vV')} is available")
        if SELF_UPDATE:
            self.info_lbl.config(text=f"You are running version {VERSION}.\n\n"
                                      f"Update Now downloads it, replaces\n{sys.executable}\n"
                                      f"and restarts {APP}. Your settings are kept.")
            self.buttons(("Update Now", self.start_download), ("Release Page", self.open_page),
                         ("Later", self.close))
        else:
            self.info_lbl.config(text=f"You are running version {VERSION} from source.\n"
                                      "Get the new files from the release page or git.")
            self.buttons(("Release Page", self.open_page), ("Close", self.close))

    def start_download(self):
        self.title_lbl.config(text=f"Downloading {APP} {self.tag.lstrip('vV')}")
        self.info_lbl.config(text="Connecting...")
        self.bar.grid()
        self.draw_bar(0)
        self.buttons(("Cancel", self.close))
        threading.Thread(target=self.download, args=(sys.executable + ".new",), daemon=True).start()

    def on_progress(self, done, total):
        mb = 1024 * 1024
        self.info_lbl.config(text=f"{done / mb:.1f} of {total / mb:.1f} MB received"
                             if total else f"{done / mb:.1f} MB received")
        self.draw_bar(done / total if total else 0)

    def on_downloaded(self, path):
        try:
            install_update(path)
        except OSError as e:
            self.on_error("Update failed", f"Could not install the new version:\n{e}")
            return
        self.title_lbl.config(text=f"Restarting {APP}...")
        self.info_lbl.config(text="The new version starts in a moment.")
        self.buttons()
        self.after(500, self.app.restart)

    def on_error(self, title, text):
        if self.cancel.is_set():
            return
        self.title_lbl.config(text=title)
        self.info_lbl.config(text=text[:300])
        self.bar.grid_remove()
        self.buttons(("Release Page", self.open_page), ("Close", self.close))

    def open_page(self):
        webbrowser.open(f"{REPO}/releases/tag/{self.tag}" if self.tag else f"{REPO}/releases")
        self.close()

    def close(self):
        self.cancel.set()
        super().close()


# ---- formatting ------------------------------------------------------------------

def secs(v):
    if v is None:
        return "-"
    return f"{v * 1000:.0f} ms" if v < 1 else f"{v:.1f} s"


def signal_colour(rssi):
    if rssi is None:
        return GREY
    return GREEN if rssi >= -67 else YELLOW if rssi >= -75 else RED


def rates(conn):
    return f"rx {conn['rx']} / tx {conn['tx']} Mbit/s" if conn else "-"


def mask_bits(mask):
    try:
        return sum(bin(int(x)).count("1") for x in mask.split("."))
    except ValueError:
        return "?"


# ---- screen widgets ------------------------------------------------------------------

class ScreenTable:
    """Black "screen" list with a bevelled header and a selection bar, drawn on a canvas.

    rows: [(key, (cell, ...), colour or (colour, ...))]; redrawn only when something changed.
    """

    def __init__(self, app, parent, columns, on_select=None, empty=""):
        self.app, self.columns, self.on_select, self.empty = app, columns, on_select, empty
        self.frame = tk.Frame(parent, bg=FACE, bd=2, relief="sunken")
        self.head = tk.Canvas(self.frame, bg=FACE, height=app.header_h, highlightthickness=0, bd=0)
        self.head.pack(fill="x")
        body = tk.Frame(self.frame, bg=SCREEN)
        body.pack(fill="both", expand=True)
        self.row_h = app.mono.metrics("linespace") + 4
        self.canvas = tk.Canvas(body, bg=SCREEN, highlightthickness=0, bd=0, yscrollincrement=self.row_h)
        sb = tk.Scrollbar(body, orient="vertical", command=self.scroll)
        self.canvas.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.canvas.bind("<Button-1>", self.click)
        self.canvas.bind("<MouseWheel>", lambda e: self.scroll("scroll", int(-e.delta / 40), "units"))
        self.canvas.bind("<Configure>", lambda e: self.draw())
        self.rows, self.selected, self.key = [], None, None

    def scroll(self, *args):
        self.canvas.yview(*args)
        if self.canvas.canvasy(0) < 0:
            self.canvas.yview_moveto(0)

    def set_rows(self, rows):
        self.rows = rows
        self.draw()

    def click(self, event):
        i = int(self.canvas.canvasy(event.y) // self.row_h)
        if 0 <= i < len(self.rows):
            self.selected = self.rows[i][0]
            self.draw()
            if self.on_select:
                self.on_select(self.selected)

    def draw(self):
        c, f = self.canvas, self.app.mono
        width, height = c.winfo_width(), c.winfo_height()
        key = (tuple(self.rows), self.selected, width, height, self.empty)
        if key == self.key:
            return
        self.key = key
        cw = f.measure("0")
        c.delete("all")
        for n, (rkey, cells, colours) in enumerate(self.rows):
            top = n * self.row_h
            mid = top + self.row_h // 2
            if rkey == self.selected:
                c.create_rectangle(0, top, width, top + self.row_h - 1, fill=NAVY, outline="")
                c.create_rectangle(1, top, width - 1, top + self.row_h - 2, outline=AMBER, dash=(1, 1))
            x = 4
            for i, ((_, w, anchor), val) in enumerate(zip(self.columns, cells)):
                colour = colours[i] if isinstance(colours, tuple) else colours
                px = w * cw if w else max(width - x, 40)
                text = str(val)
                if w and len(text) > w - 1:
                    text = text[:max(w - 2, 1)] + "~"
                c.create_text(x + px - cw if anchor == "e" else x, mid, text=text, anchor=anchor, font=f,
                              fill=colour)
                x += px
        if not self.rows and self.empty:
            c.create_text(20, 20, anchor="w", font=f, fill=DIMGREEN, text=self.empty)
        c.configure(scrollregion=(0, 0, width, max(len(self.rows) * self.row_h, height)))
        h = self.head
        h.delete("all")
        x, hw = 0, h.winfo_width()
        for i, (name, w, anchor) in enumerate(self.columns):
            ww = (w * cw + (4 if i == 0 else 0)) if w else max(hw - x, 40)
            bevel(h, x, 0, x + ww, self.app.header_h)
            h.create_text(x + ww - 6 if anchor == "e" else x + 6, self.app.header_h // 2, text=name,
                          anchor=anchor, font=self.app.ui_font, fill=DARK)
            x += ww


def screen_text(app, parent, height=6):
    """Black read-only text box with the phosphor colours as tags."""
    wrap = tk.Frame(parent, bd=2, relief="sunken")
    t = tk.Text(wrap, bg=SCREEN, fg=GREEN, font=app.small_mono, bd=0, highlightthickness=0, height=height,
                wrap="word", cursor="arrow", state="disabled", padx=4, pady=2, selectbackground=NAVY,
                selectforeground=AMBER)
    sb = tk.Scrollbar(wrap, orient="vertical", command=t.yview)
    t.configure(yscrollcommand=sb.set)
    sb.pack(side="right", fill="y")
    t.pack(side="left", fill="both", expand=True)
    hang = 11 * app.small_mono.measure("0")        # wrapped lines stay under the text, not the marker
    for colour in (GREEN, DIMGREEN, RED, AMBER, YELLOW, GREY, "#ffffff"):
        t.tag_configure(colour, foreground=colour, lmargin2=hang)
    t.tag_configure("head", foreground=AMBER, font=app.mono)
    t.bind("<Control-c>", lambda e: app.root.clipboard_append(t.get("sel.first", "sel.last"))
           if t.tag_ranges("sel") else None)
    return wrap, t


def put(text_widget, parts, clear=False):
    """Write [(text, colour or 'head')] into a screen_text box."""
    text_widget.configure(state="normal")
    if clear:
        text_widget.delete("1.0", "end")
    for text, colour in parts:
        text_widget.insert("end", text, colour)
    text_widget.configure(state="disabled")


class Tabs:
    """Win9x property-sheet tabs: a row of raised labels over a raised panel."""

    def __init__(self, app, parent, on_change):
        self.app, self.on_change = app, on_change
        self.frame = tk.Frame(parent, bg=FACE)
        self.bar = tk.Frame(self.frame, bg=FACE)
        self.bar.pack(fill="x", padx=2)
        self.panel = tk.Frame(self.frame, bg=FACE, bd=2, relief="raised")
        self.panel.pack(fill="both", expand=True)
        self.tabs, self.pages, self.current = {}, {}, None

    def add(self, name, page):
        lbl = tk.Label(self.bar, text=name, bg=FACE, bd=2, relief="raised", padx=10, pady=1)
        lbl.pack(side="left", anchor="s")
        lbl.bind("<Button-1>", lambda e: self.show(name))
        self.tabs[name], self.pages[name] = lbl, page

    def show(self, name):
        if self.current == name:
            return
        if self.current:
            self.pages[self.current].pack_forget()
            self.tabs[self.current].config(pady=1, font=self.app.ui_font)
        self.current = name
        self.tabs[name].config(pady=3, font=self.app.ui_bold)
        self.pages[name].pack(in_=self.panel, fill="both", expand=True, padx=4, pady=4)
        self.on_change(name)


def grey_button(parent, text, command, width=None):
    b = tk.Button(parent, text=text, command=command, bg=FACE, activebackground=FACE, padx=6, pady=0)
    if width:
        b.config(width=width)
    return b


# ---- main window -----------------------------------------------------------------

class App:
    def __init__(self, root, server=None, monitor=None):
        self.root = root
        self.settings = load_settings()
        self.events = queue.Queue()     # tray, second instance, worker results; handled in tick()
        self.tray = None
        self.tray_alert = None
        self.told_tray = False
        self.server = server
        self.expert = capture.Expert()
        self.capturing = False
        self.busy = False               # a capture or test is running
        self.analysis = None
        self.keys = {}                  # what each view showed when last drawn
        self.snap = {}
        self.roots = None               # trusted root CAs, read on first use
        self.pending = None             # action to run once expert mode is on
        self.launching = False          # waiting for the UAC prompt / the helper
        self.testing = False            # Test Authentication runs (it stops the capture itself)
        self.capture_profile = None     # profile the running capture is checked against
        self.flash_until = 0

        root.title(APP)
        root.configure(bg=FACE)
        root.option_add("*Menu.tearOff", 0)

        self.ui_font = pick_font(root, ["MS Sans Serif", "Microsoft Sans Serif", "Tahoma", "DejaVu Sans"], 8)
        self.ui_bold = pick_font(root, ["MS Sans Serif", "Microsoft Sans Serif", "Tahoma", "DejaVu Sans"],
                                 8, "bold")
        self.mono = pick_font(root, ["Fixedsys", "Terminal", "Lucida Console", "Courier New",
                                     "DejaVu Sans Mono"], 10)
        self.small_mono = pick_font(root, ["Lucida Console", "Courier New", "DejaVu Sans Mono"], 9)
        self.big_mono = pick_font(root, ["Fixedsys", "Lucida Console", "Courier New", "DejaVu Sans Mono"], 16,
                                  "bold")
        root.option_add("*Font", self.ui_font)
        self.header_h = self.ui_font.metrics("linespace") + 6
        cw, lh = self.mono.measure("0"), self.mono.metrics("linespace")
        sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
        width = min(max(1000, 120 * cw + 70), int(sw * 0.94))     # the access point table decides
        height = min(max(720, 46 * lh), int(sh * 0.88))
        root.geometry(f"{width}x{height}")
        root.minsize(min(820, width), min(560, height))

        self.icons = {n: make_icon(n) for n in ICONS}
        self.big_icon = make_icon("app", 2)
        root.iconphoto(True, self.big_icon, self.icons["app"])

        st = self.settings
        if IS_WINDOWS:   # the registry is the truth: Task Manager can remove the entry too
            st["autostart"] = autostart_get() is not None
        self.on_top = tk.BooleanVar(value=st["on_top"])
        self.v_autostart = tk.BooleanVar(value=st["autostart"])
        self.v_minimized = tk.BooleanVar(value=st["start_minimized"])
        self.v_close_tray = tk.BooleanVar(value=st["close_to_tray"])
        self.v_updates = tk.BooleanVar(value=st["check_updates"])
        self.v_all = tk.BooleanVar(value=st["all_networks"])
        root.attributes("-topmost", self.on_top.get())

        self.build_menu()
        self.build_toolbar()
        self.build_statusbar()
        self.build_body()

        self.monitor = monitor or wlan.Monitor()
        if monitor is None:
            self.monitor.start()
        admin = IS_WINDOWS and wlan.is_admin()
        self.log(f"{APP} {VERSION} started" + (" as administrator" if admin else ""), "app")
        if server:
            threading.Thread(target=self.listen, daemon=True).start()
        self.start_tray()
        if st["autostart"] and autostart_get() != launch_command():
            autostart_set(True)     # exe was moved: point the Run entry at the new path
            self.log("autostart entry updated to this program's location", "app")
        if "--autostart" in sys.argv and st["start_minimized"] and self.tray:
            root.withdraw()
        if "--updated" in sys.argv:
            self.log(f"updated to version {VERSION}", "app")
        if SELF_UPDATE:
            threading.Thread(target=drop_old_exe, daemon=True).start()
        if st["check_updates"]:
            threading.Thread(target=self.quiet_update_check, daemon=True).start()
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.tabs.show("Access Points")
        self.tick()

    # ---- layout ----------------------------------------------------------

    def build_menu(self):
        m = tk.Menu(self.root)
        f = tk.Menu(m)
        f.add_command(label="Save Capture for Wireshark...", underline=0, command=self.save_capture)
        f.add_separator()
        f.add_command(label="Exit", underline=1, accelerator="Alt+F4", command=self.quit)
        m.add_cascade(label="File", underline=0, menu=f)

        n = tk.Menu(m)
        n.add_command(label="Scan Now", underline=0, accelerator="F5", command=self.scan)
        n.add_command(label="Reconnect", underline=0, accelerator="Ctrl+R", command=self.reconnect)
        n.add_separator()
        n.add_command(label="Windows WLAN Settings", underline=8,
                      command=lambda: self.open_uri("ms-settings:network-wifi"))
        n.add_command(label="Windows Location Settings", underline=8,
                      command=lambda: self.open_uri("ms-settings:privacy-location"))
        m.add_cascade(label="Network", underline=0, menu=n)

        e = tk.Menu(m)
        e.add_command(label="Enter Expert Mode...", underline=0, command=self.toggle_expert)
        e.add_separator()
        e.add_command(label="Test Authentication", underline=0, accelerator="Ctrl+T", command=self.test_auth)
        e.add_command(label="Start Capture", underline=0, command=self.start_capture)
        e.add_command(label="Stop Capture and Analyze", underline=1, command=self.stop_capture)
        e.add_separator()
        e.add_command(label="Windows WLAN Report", underline=8, command=self.wlan_report)
        m.add_cascade(label="Expert", underline=0, menu=e)
        self.expert_menu = e

        v = tk.Menu(m)
        v.add_checkbutton(label="Always on Top", underline=0, variable=self.on_top, command=self.apply_top)
        v.add_checkbutton(label="All Networks in Access Points", underline=4, variable=self.v_all,
                          command=self.persist)
        v.add_separator()
        v.add_command(label="Clear Event Log", underline=6, command=self.clear_log)
        m.add_cascade(label="View", underline=0, menu=v)

        st = tk.Menu(m)
        tray = "normal" if pystray else "disabled"
        st.add_checkbutton(label="Start with Windows", underline=0, variable=self.v_autostart,
                           command=self.toggle_autostart, state="normal" if IS_WINDOWS else "disabled")
        st.add_checkbutton(label="Start Minimized to Tray", underline=6, variable=self.v_minimized,
                           command=self.persist, state=tray)
        st.add_checkbutton(label="Close to Tray (keep running)", underline=0, variable=self.v_close_tray,
                           command=self.persist, state=tray)
        st.add_separator()
        st.add_checkbutton(label="Check for Updates on Startup", underline=10, variable=self.v_updates,
                           command=self.persist)
        if not pystray:
            st.add_separator()
            st.add_command(label="(tray needs: pip install pystray pillow)", state="disabled")
        m.add_cascade(label="Settings", underline=0, menu=st)

        h = tk.Menu(m)
        h.add_command(label="Check for Updates...", underline=0, command=lambda: UpdateDialog(self))
        h.add_separator()
        h.add_command(label=f"About {APP}...", underline=0, command=lambda: AboutDialog(self))
        m.add_cascade(label="Help", underline=0, menu=h)
        self.root.config(menu=m)

        r = self.root
        r.bind("<F5>", lambda e: self.scan())
        r.bind("<Control-r>", lambda e: self.reconnect())
        r.bind("<Control-t>", lambda e: self.test_auth())

    def build_toolbar(self):
        bar = tk.Frame(self.root, bg=FACE, bd=1, relief="raised")
        bar.pack(fill="x")
        inner = tk.Frame(bar, bg=FACE)
        inner.pack(fill="x", padx=2, pady=2)
        tk.Frame(inner, width=3, bd=1, relief="raised", bg=FACE).pack(
            side="left", fill="y", padx=(0, 4))   # Win9x toolbar grip
        groups = ((("scan", "Scan", self.scan), ("reconnect", "Reconnect", self.reconnect)),
                  (("expert", "Expert", self.toggle_expert), ("capture", "Test Auth", self.test_auth),
                   ("report", "Report", self.wlan_report)),
                  (("top", "On Top", self.toggle_top), ("info", "About", lambda: AboutDialog(self))))
        for gi, group in enumerate(groups):
            if gi:
                tk.Frame(inner, width=2, bd=1, relief="sunken").pack(side="left", fill="y", padx=6)
            for icon, text, cmd in group:
                ToolButton(inner, self.icons[icon], text, cmd).pack(side="left")

    def build_statusbar(self):
        bar = tk.Frame(self.root, bg=FACE)
        bar.pack(side="bottom", fill="x", padx=2, pady=(0, 2))
        self.status = {}
        for key, width in (("msg", 0), ("ssid", 22), ("signal", 9), ("gw", 16), ("mode", 8), ("clock", 9)):
            lbl = tk.Label(bar, text="", bg=FACE, bd=1, relief="sunken", anchor="w", padx=3, width=width or None)
            lbl.pack(side="left", fill="x" if not width else None, expand=not width, padx=(0, 2))
            self.status[key] = lbl
        tk.Label(bar, text="", bg=FACE, width=2).pack(side="left")   # size-grip spot

    def build_body(self):
        pane = tk.PanedWindow(self.root, orient="vertical", bg=FACE, bd=0, sashwidth=6, sashrelief="raised")
        pane.pack(fill="both", expand=True, padx=4, pady=(4, 2))

        top = tk.Frame(pane, bg=FACE)
        cbox = tk.LabelFrame(top, text=" Connection ", bg=FACE, bd=2, relief="groove")
        cbox.pack(side="left", fill="both", padx=(0, 4))
        cwrap = tk.Frame(cbox, bd=2, relief="sunken")
        cwrap.pack(fill="both", expand=True, padx=6, pady=(2, 6))
        lh = self.small_mono.metrics("linespace") + 3
        self.conn_view = tk.Canvas(cwrap, bg=SCREEN, highlightthickness=0, bd=0, width=72 * self.small_mono.measure("0"),
                                   height=8 * lh + 10)
        self.conn_view.pack(fill="both", expand=True)
        gbox = tk.LabelFrame(top, text=" Signal and Gateway ", bg=FACE, bd=2, relief="groove")
        gbox.pack(side="left", fill="both", expand=True)
        gwrap = tk.Frame(gbox, bd=2, relief="sunken")
        gwrap.pack(fill="both", expand=True, padx=6, pady=(2, 6))
        self.graph = tk.Canvas(gwrap, bg=SCREEN, highlightthickness=0, bd=0, height=8 * lh + 10)
        self.graph.pack(fill="both", expand=True)
        pane.add(top, minsize=6 * lh, height=8 * lh + 56, stretch="never")

        self.tabs = Tabs(self, pane, self.on_tab)
        # Access Points
        self.ap_table = ScreenTable(self, self.tabs.panel, [
            (" ", 2, "w"), ("SSID", 16, "w"), ("BSSID", 18, "w"), ("AP Name", 15, "w"), ("Ch", 4, "e"),
            ("Band", 5, "w"), ("MHz", 4, "e"), ("Signal", 8, "e"), ("Security", 12, "w"), ("Standard", 9, "w"),
            ("k v r", 6, "w"), ("PMF", 9, "w"), ("Clients", 6, "e"), ("Load", 5, "e"), ("", 0, "w")],
            empty="No access points yet - scanning ...")
        self.tabs.add("Access Points", self.ap_table.frame)
        # Connections
        cpage = tk.PanedWindow(self.tabs.panel, orient="vertical", bg=FACE, bd=0, sashwidth=5,
                               sashrelief="raised")
        self.att_table = ScreenTable(self, cpage, [
            ("Time", 15, "w"), ("Type", 11, "w"), ("SSID", 18, "w"), ("Result", 8, "w"), ("Total", 9, "e"),
            ("Assoc", 9, "e"), ("802.1X", 9, "e"), ("Keys", 9, "e"), ("Detail", 0, "w")],
            on_select=self.show_attempt, empty="No connection attempts in the event log (last 7 days).")
        cpage.add(self.att_table.frame, minsize=80, height=210, stretch="always")
        dwrap, self.att_detail = screen_text(self, cpage)
        cpage.add(dwrap, minsize=60, stretch="always")
        self.tabs.add("Connections", cpage)
        # Profile
        ppage = tk.Frame(self.tabs.panel, bg=FACE)
        prow = tk.Frame(ppage, bg=FACE)
        prow.pack(fill="x", pady=(0, 4))
        tk.Label(prow, text="Profile:", bg=FACE).pack(side="left")
        self.v_profile = tk.StringVar(value="")
        self.profile_menu = tk.OptionMenu(prow, self.v_profile, "")
        self.profile_menu.config(bg=FACE, activebackground=FACE, highlightthickness=0, width=28, anchor="w")
        self.profile_menu.pack(side="left", padx=4)
        grey_button(prow, "Refresh", lambda: self.show_profile(self.v_profile.get() or None)).pack(side="left")
        pwrap, self.profile_text = screen_text(self, ppage)
        pwrap.pack(fill="both", expand=True)
        self.tabs.add("Profile", ppage)
        # Capture
        kpage = tk.Frame(self.tabs.panel, bg=FACE)
        krow = tk.Frame(kpage, bg=FACE)
        krow.pack(fill="x", pady=(0, 4))
        self.cap_buttons = {}
        for name, cmd in (("Test Authentication", self.test_auth), ("Start Capture", self.start_capture),
                          ("Stop and Analyze", self.stop_capture), ("Save for Wireshark...", self.save_capture),
                          ("Windows WLAN Report", self.wlan_report)):
            b = grey_button(krow, name, cmd)
            b.pack(side="left", padx=(0, 4))
            self.cap_buttons[name] = b
        self.cap_state = tk.Label(krow, text="", bg=FACE, anchor="w")
        self.cap_state.pack(side="left", padx=8)
        kwrap, self.cap_text = screen_text(self, kpage)
        kwrap.pack(fill="both", expand=True)
        self.tabs.add("Capture", kpage)
        pane.add(self.tabs.frame, minsize=160, height=330, stretch="always")

        lbox = tk.LabelFrame(pane, text=" Event Log ", bg=FACE, bd=2, relief="groove")
        lwrap, self.logbox = screen_text(self, lbox)
        self.logbox.configure(wrap="none")
        lwrap.pack(fill="both", expand=True, padx=6, pady=(2, 6))
        pane.add(lbox, minsize=80, height=150, stretch="always")
        self.capture_intro()

    # ---- network actions ------------------------------------------------------

    def run(self, work, done=None, error_title="WlanMon"):
        """work() in a thread; done(result) and errors back on the UI thread."""
        def target():
            try:
                res = work()
            except Exception as e:      # shown, never fatal
                self.events.put(("error", error_title, f"{e}"))
                return
            if done:
                self.events.put(("call", done, res))
        threading.Thread(target=target, daemon=True).start()

    def scan(self):
        self.flash("Scanning ...")
        self.run(self.monitor.scan, error_title="Scan failed")

    def reconnect(self):
        conn = self.snap.get("conn")
        if not conn:
            return self.flash("Not connected - nothing to reconnect.")
        self.log(f"reconnecting to {conn['ssid'] or conn['profile']} ...", "app")
        self.run(self.monitor.reconnect, error_title="Reconnect failed")

    def open_uri(self, uri):
        try:
            os.startfile(uri)
        except (AttributeError, OSError) as e:
            self.flash(f"Could not open {uri}: {e}")

    # ---- expert mode ---------------------------------------------------------------

    def toggle_expert(self):
        if self.launching:
            return self.flash("Waiting for the administrator prompt ...")
        if self.expert.active:
            if self.busy:
                return self.flash("A capture is running - stop it first.")
            self.expert.close()
            self.log("expert mode off", "app")
            self.update_expert()
            return
        if not IS_WINDOWS:
            return self.flash("Expert mode needs Windows.")
        if not wlan.is_admin() and not messagebox.askokcancel(
                f"{APP} Expert Mode",
                "Expert Mode records the 802.1X / EAPOL exchange with pktmon (built into Windows), "
                "which needs administrator rights.\n\n"
                f"{APP} starts a small helper for that; Windows asks for permission once. "
                "The window itself keeps running as you.", parent=self.root):
            self.pending = None
            return
        self.flash("Waiting for the administrator prompt ...")
        self.launching = True

        def done(_):
            self.launching = False
            self.log("expert mode on: captures and the WLAN report are available", "app")
            self.update_expert()
        self.run(self.expert.launch, done, "Expert Mode")

    def update_expert(self):
        on = self.expert.active
        self.expert_menu.entryconfig(0, label="Leave Expert Mode" if on else "Enter Expert Mode...")
        self.status["mode"].config(text="EXPERT" if on else "user", fg="#800000" if on else DARK)
        self.capture_intro()

    def need_expert(self, then):
        if self.expert.active:
            return True
        if messagebox.askyesno(APP, "This needs Expert Mode (administrator rights for pktmon).\n\n"
                                    "Enter Expert Mode now?", parent=self.root):
            self.pending = then
            self.toggle_expert()
        return False

    def capture_intro(self):
        if self.busy or self.analysis:
            return self.update_capture_buttons()
        parts = [("Capture\n", "head"),
                 ("Records the EAPOL frames of one (re)connection - 802.1X/EAP and the 4-way handshake - "
                  "and explains them: the identity this PC sends, the EAP method, the RADIUS server "
                  "certificate and whether Windows and the profile accept it, TLS alerts, how long the "
                  "RADIUS server takes to answer, and where it stopped.\n\n", GREEN),
                 ("Test Authentication", AMBER),
                 (" starts a capture, reconnects to the current network, stops when the connection is "
                  "back (or failed) and analyzes.\n", GREEN),
                 ("Start/Stop", AMBER),
                 (" capture while you reproduce a problem yourself (sleep, roaming, another network).\n\n",
                  GREEN)]
        if self.expert.active:
            parts.append(("Expert mode is on.\n", AMBER))
        else:
            parts.append(("Needs Expert Mode (administrator rights): toolbar Expert, or Expert > Enter "
                          "Expert Mode.\n", YELLOW))
        put(self.cap_text, parts, clear=True)
        self.update_capture_buttons()

    def update_capture_buttons(self):
        b = self.cap_buttons
        idle = not self.busy
        b["Test Authentication"].config(state="normal" if idle else "disabled")
        b["Start Capture"].config(state="normal" if idle else "disabled")
        b["Stop and Analyze"].config(state="normal" if self.capturing and not self.testing else "disabled")
        b["Save for Wireshark..."].config(state="normal" if self.analysis and self.analysis.frames else "disabled")
        self.cap_state.config(text="recording ..." if self.capturing else "working ..." if self.busy else "",
                              fg="#800000")

    def cap_log(self, text, colour=GREEN):
        self.events.put(("caplog", text, colour))

    def start_capture(self):
        if self.busy or not self.need_expert(self.start_capture):
            return
        self.busy = self.capturing = True
        self.analysis = None
        self.capture_profile = (self.snap.get("conn") or {}).get("profile")
        self.tabs.show("Capture")
        put(self.cap_text, [("Capture\n", "head")], clear=True)
        self.cap_log("starting pktmon ...", AMBER)

        def done(_):
            self.cap_log("recording EAPOL frames - reproduce the problem, then Stop and Analyze", AMBER)
            self.update_capture_buttons()
        self.run_capture(lambda: self.expert.call("start"), done)

    def run_capture(self, work, done):
        def target():
            try:
                res = work()
            except Exception as e:
                self.events.put(("capfail", str(e)))
                return
            self.events.put(("call", done, res))
        threading.Thread(target=target, daemon=True).start()
        self.update_capture_buttons()

    def stop_capture(self):
        if not self.capturing or self.testing:
            return
        self.capturing = False
        self.cap_log("stopping and converting the capture ...", AMBER)
        self.run_capture(self.finish_capture, self.show_analysis)

    def finish_capture(self):
        """Worker: stop pktmon, read and analyze -> Analysis."""
        import base64
        res = self.expert.call("stop", timeout=300)
        self.capturing = False
        data = base64.b64decode(res["pcapng"])
        packets = capture.read_pcapng(data)
        self.cap_log(f"{len(packets)} packets recorded, analyzing ...", AMBER)
        prof = None
        try:
            got = self.monitor.profile(self.capture_profile or (self.monitor.conn or {}).get("profile"))
            prof = got[0] if got else None
        except Exception:
            pass
        return capture.analyze(packets, profile=prof, verify=wlan.verify_chain if IS_WINDOWS else None)

    def test_auth(self):
        if self.busy or not self.need_expert(self.test_auth):
            return
        conn = self.snap.get("conn")
        if not conn:
            return messagebox.showinfo(APP, "Not connected. Connect to the network once (or use Start "
                                            "Capture and connect by hand).", parent=self.root)
        self.busy = self.capturing = self.testing = True
        self.analysis = None
        self.capture_profile = conn["profile"]
        self.tabs.show("Capture")
        put(self.cap_text, [("Test Authentication\n", "head")], clear=True)

        def work():
            self.cap_log("starting pktmon ...", AMBER)
            self.expert.call("start")
            time.sleep(1.0)
            self.cap_log(f"reconnecting to {conn['ssid'] or conn['profile']} (profile {conn['profile']}) ...",
                         AMBER)
            t0 = time.time()
            try:
                self.monitor.reconnect()
            except Exception:
                try:
                    self.expert.call("abort")
                except Exception:
                    pass
                raise
            seen_down, back = False, None
            while time.time() - t0 < 45:
                time.sleep(0.25)
                with self.monitor.lock:
                    state = (self.monitor.iface or {}).get("state")
                    now = self.monitor.conn
                if state != 1:
                    seen_down = True
                elif seen_down or time.time() - t0 > 3:
                    if now:
                        back = time.time() - t0
                        break
            if back is None:
                self.cap_log("no connection after 45 s - analyzing what was recorded", YELLOW)
            else:
                self.cap_log(f"connected again after {back:.1f} s", GREEN)
            time.sleep(3.0)     # let the 4-way handshake and a late EAP retry arrive
            self.cap_log("stopping and converting the capture ...", AMBER)
            return self.finish_capture()
        self.run_capture(work, self.show_analysis)

    def show_analysis(self, a):
        self.busy = self.capturing = self.testing = False
        self.analysis = a
        parts = [("\nVerdict\n", "head")]
        for level, text in a.findings:
            mark = {"ok": "  OK   ", "bad": "  !!   ", "warn": "  !    "}.get(level, "  -    ")
            parts.append((mark + text + "\n", LEVEL.get(level, GREEN)))
        if a.server_certs:
            parts.append(("\nServer certificate chain (as sent)\n", "head"))
            for i, c in enumerate(a.server_certs):
                parts.append((f"  {i + 1}. {wlan.name_str(c['subject'])}\n", GREEN))
                parts.append((f"     issuer {wlan.name_str(c['issuer'])}, valid {c['not_before']:%Y-%m-%d} .. "
                              f"{c['not_after']:%Y-%m-%d}\n", DIMGREEN))
                if c["san"]:
                    parts.append((f"     names {', '.join(c['san'])}\n", DIMGREEN))
                parts.append((f"     usage {', '.join(c['eku']) or 'any'}{', CA' if c['ca'] else ''}, "
                              f"sha1 {c['sha1']}\n", DIMGREEN))
        if a.steps:
            parts.append(("\nExchange  (PC -> = sent by this PC, <- AP = from the access point / RADIUS)\n",
                          "head"))
            for s in a.steps:
                who = "PC ->  " if s.tx else "  <- AP"
                parts.append((f"  {s.rel:9.1f} ms  {who}  {s.text}\n", LEVEL.get(s.level, GREEN)))
        parts.append((f"\n{len(a.frames)} EAPOL frames. File > Save Capture for Wireshark keeps them.\n", DIMGREEN))
        put(self.cap_text, parts)
        bad = sum(1 for lv, _ in a.findings if lv == "bad")
        self.log(f"capture analyzed: {len(a.frames)} EAPOL frames, {bad} problem(s) - Capture tab",
                 "bad" if bad else "app")
        self.update_capture_buttons()

    def save_capture(self):
        if not (self.analysis and self.analysis.frames):
            return self.flash("Nothing captured yet.")
        path = filedialog.asksaveasfilename(parent=self.root, defaultextension=".pcapng",
                                            initialfile=f"wlanmon-{datetime.now():%Y%m%d-%H%M%S}.pcapng",
                                            filetypes=[("pcapng capture", "*.pcapng"), ("All files", "*.*")])
        if not path:
            return
        frames = [(ts, kind, raw) for ts, _, _, _, kind, raw in self.analysis.frames]
        try:
            with open(path, "wb") as fh:
                fh.write(capture.write_pcapng(frames))
        except OSError as e:
            return messagebox.showerror(APP, f"Could not save:\n{e}", parent=self.root)
        self.log(f"capture saved: {path}", "app")

    def wlan_report(self):
        if self.busy or not self.need_expert(self.wlan_report):
            return
        self.flash("Creating the Windows WLAN report (takes a while) ...")
        self.log("creating the Windows WLAN report ...", "app")

        def done(res):
            self.log(f"WLAN report: {res['path']}", "app")
            self.open_uri(res["path"])
        self.run(lambda: self.expert.call("report", timeout=420), done, "WLAN Report")

    # ---- views -----------------------------------------------------------------------

    def on_tab(self, name):
        self.keys.pop(name, None)
        self.monitor.auto_scan = name == "Access Points"
        if name == "Profile":
            self.show_profile(self.v_profile.get() or None)
        self.refresh()

    def ap_rows(self):
        s = self.snap
        self.ap_table.empty = ("No access points yet - scanning ..." if s.get("location", True) else
                               "Windows hides the access points: Network > Windows Location Settings, "
                               "allow desktop apps to access your location.")
        conn = s.get("conn") or {}
        cur_ssid, cur_bssid = conn.get("ssid"), conn.get("bssid")
        bss = s.get("bss") or []
        if not self.v_all.get() and cur_ssid:
            bss = [b for b in bss if b["ssid"] == cur_ssid]
        bss = sorted(bss, key=lambda b: (b["ssid"] != cur_ssid, b["ssid"].lower(), -b["rssi"]))
        rows = []
        for b in bss:
            here = b["bssid"] == cur_bssid
            sec_col = RED if b["security"] in ("Open", "WEP", "WPA") else GREEN
            base = AMBER if here else GREEN
            kvr = " ".join(x if b[x] else "-" for x in "kvr")
            rows.append((b["bssid"], (
                ">" if here else "", b["ssid"] or "(hidden)", b["bssid"], b["ap_name"] or "-", b["channel"],
                b["band"], b["width"], f"{b['rssi']} dBm", b["security"], b["std"], kvr, b["pmf"] or "-",
                "-" if b["clients"] is None else b["clients"], "-" if b["util"] is None else f"{b['util']}%", ""),
                (base, base, DIMGREEN if not here else base, base, base, DIMGREEN, DIMGREEN,
                 signal_colour(b["rssi"]), sec_col, DIMGREEN, DIMGREEN, DIMGREEN, DIMGREEN,
                 YELLOW if (b["util"] or 0) >= 60 else DIMGREEN, DIMGREEN)))
        return rows

    def att_rows(self):
        rows = []
        for a in reversed(self.snap.get("attempts") or []):
            colour = {"OK": GREEN, "FAILED": RED}.get(a.result, YELLOW if a.kind == "Disconnect" else GREY)
            if a.kind in ("Reauth", "Roam") and a.result == "OK":
                colour = DIMGREEN
            detail = a.reason or " ".join(x for x in (a.eap, a.identity and f"as {a.identity}") if x)
            kind = a.kind
            roam = self.roam_near(a.start) if kind in ("Reauth", "Roam") else None
            if roam:
                kind = "Roam"
                detail = detail or f"to {roam[2]}"
            rows.append((a.events[0].record, (a.start.strftime("%m-%d %H:%M:%S"), kind, a.ssid or "-",
                                 a.result or "...", secs(a.total) if len(a.events) > 1 else "-", secs(a.assoc),
                                 secs(a.onex), secs(a.security), detail), colour))
        return rows

    def roam_near(self, when):
        return next((r for r in self.snap.get("roams") or [] if abs((r[0] - when).total_seconds()) < 8), None)

    def show_attempt(self, key):
        a = next((x for x in self.snap.get("attempts") or [] if x.events[0].record == key), None)
        if not a:
            return
        t0 = a.events[0].time
        roam = self.roam_near(a.start) if a.kind in ("Reauth", "Roam") else None
        kind = f"Roam {roam[1]} -> {roam[2]}," if roam else a.kind
        parts = [(f"{kind} {a.ssid}  {a.start:%Y-%m-%d %H:%M:%S}  {a.result or 'running'}\n", "head")]
        if a.reason:
            parts.append((f"{a.reason}\n", RED if a.result == "FAILED" else YELLOW))
        for e in a.events:
            text, level = wlan.describe(e)
            parts.append((f"  +{(e.time - t0).total_seconds() * 1000:8.0f} ms  [{e.id}]  {text}\n",
                          LEVEL.get(level, GREEN)))
        root = next((e.get("EAPRootCauseString") for e in a.events if e.get("EAPRootCauseString")), "")
        if root:
            parts.append(("\nWindows says: ", AMBER))
            parts.append((root + "\n", GREEN))
        if a.result == "FAILED" and any(e.id == 12013 for e in a.events):
            parts.append(("\nExpert > Test Authentication records the exchange and shows the RADIUS "
                          "certificate and where it breaks.\n", DIMGREEN))
        put(self.att_detail, parts, clear=True)

    def show_profile(self, name=None):
        try:
            names = self.monitor.profile_names()
        except Exception:
            names = []
        menu = self.profile_menu["menu"]
        menu.delete(0, "end")
        for n in names:
            menu.add_command(label=n, command=lambda n=n: (self.v_profile.set(n), self.show_profile(n)))
        conn = self.snap.get("conn") or {}
        name = name or conn.get("profile") or (names[0] if names else None)
        self.v_profile.set(name or "")
        if not name:
            return put(self.profile_text, [("No WLAN profiles", "head")], clear=True)
        try:
            p, xml, flags = self.monitor.profile(name)
        except Exception as e:
            return put(self.profile_text, [(f"Profile {name}\n", "head"), (f"cannot read it: {e}\n", RED)],
                       clear=True)
        if self.roots is None and IS_WINDOWS:
            try:
                self.roots = wlan.trusted_roots()
            except OSError:
                self.roots = {}
        roots = self.roots or {}
        origin = "group policy" if flags & 1 else "this user only" if flags & 2 else "all users"
        parts = [(f"Profile {p['name']}", "head"), (f"   ({origin}, connects {p['mode'] or '?'})\n\n", DIMGREEN)]

        def row(label, value, colour=GREEN):
            parts.append((f"  {label:<16}", DIMGREEN))
            parts.append((f"{value}\n", colour))
        row("SSID", p["ssid"] or "-")
        row("Security", f"{p['auth']} / {p['encryption']}" + (", 802.1X" if p["onex"] else ""))
        hints = []
        if p["onex"]:
            row("Sign in as", {"machineOrUser": "computer, then user", "machine": "computer only",
                               "user": "user only", "guest": "guest"}.get(p["auth_mode"], p["auth_mode"] or
                                                                         "user (default)"))
            if p["sso"]:
                row("Single sign-on", p["sso"])
            row("EAP", " -> ".join(wlan.eap_name(t) for t in p["eap"]) or "-")
            row("Server names", "; ".join(p["server_names"]) or "(none)", GREEN if p["server_names"] else YELLOW)
            if not p["server_names"]:
                hints.append(("warn", "No server names: any RADIUS server with a certificate from a trusted CA "
                                      "is accepted, and Windows may prompt users."))
            if p["trusted_cas"]:
                for i, sha in enumerate(p["trusted_cas"]):
                    cert = roots.get(sha)
                    label = "Trusted root CAs" if i == 0 else ""
                    if cert:
                        row(label, f"{wlan.common_name(cert['subject'])}  (until {cert['not_after']:%Y-%m-%d})")
                    else:
                        row(label, f"{sha}  NOT INSTALLED on this PC", RED)
                        hints.append(("bad", "A trusted root CA of the profile is missing from this PC's root "
                                             "store: the RADIUS certificate cannot be validated against it."))
            else:
                row("Trusted root CAs", "(none selected)", YELLOW)
                if p["validation"] != "false":
                    hints.append(("warn", "No trusted root CA selected: Windows decides from all roots it "
                                          "trusts, users may get a 'continue connecting?' prompt."))
            row("Unknown server", "prompt the user" if p["prompt"] else "refuse (no prompt)")
            if p["validation"] == "false":
                row("Server check", "OFF - any server is accepted", RED)
                hints.append(("bad", "Server certificate validation is off: credentials go to any server "
                                     "that answers (evil-twin risk)."))
            row("Fast reconnect", p["fast_reconnect"] or "-")
            row("PMK cache", p["pmk_cache"] or "-")
            row("Pre-auth", p["preauth"] or "-")
            if 13 in p["eap"] or 55 in p["eap"]:
                try:
                    certs = wlan.client_certs() if IS_WINDOWS else []
                except OSError:
                    certs = []
                parts.append(("\nClient certificates (EAP-TLS / TEAP)\n", "head"))
                now = datetime.now(timezone.utc).replace(tzinfo=None)     # certificate times are UTC
                if not certs:
                    parts.append(("  none with Client Authentication in the user or computer store\n", RED))
                for store, c, has_key in certs:
                    bad = c["not_after"] < now or not has_key
                    parts.append((f"  {store:<9} {wlan.name_str(c['subject'])}, from {wlan.common_name(c['issuer'])}, "
                                  f"until {c['not_after']:%Y-%m-%d}"
                                  f"{'' if has_key else ', NO private key'}\n", RED if bad else GREEN))
        else:
            parts.append(("\n  Not an 802.1X network: nothing to check beyond the passphrase.\n", DIMGREEN))
        if hints:
            parts.append(("\nHints\n", "head"))
            for level, text in hints:
                parts.append(("  " + text + "\n", LEVEL[level]))
        parts.append(("\nProfile XML\n", "head"))
        parts.append((xml.strip() + "\n", DIMGREEN))
        put(self.profile_text, parts, clear=True)

    def draw_connection(self):
        s = self.snap
        conn, ip = s.get("conn"), s.get("ip")
        rssi, channel = s.get("rssi"), s.get("channel")
        bss = {b["bssid"]: b for b in s.get("bss") or []}
        pings = s.get("pings") or []
        recent = [p[1] for p in pings[-60:] if p[1] is not False]
        lost = sum(1 for r in recent if r is None)
        last_rtt = next((r for r in reversed(recent) if r is not None), None)
        key = (repr(conn), rssi, channel, repr(ip), lost, last_rtt, s.get("location"), s.get("error"),
               repr(s.get("iface")), self.conn_view.winfo_width())
        if key == self.keys.get("conn"):
            return
        self.keys["conn"] = key
        c = self.conn_view
        c.delete("all")
        f = self.small_mono
        lh = f.metrics("linespace") + 3
        cw = f.measure("0")
        left, right = [], []
        iface = s.get("iface")
        if s.get("error") and not iface:
            left.append(("Status", s["error"], RED))
        elif not conn:
            state = wlan.STATE.get((iface or {}).get("state"), "?")
            if not s.get("location"):
                left.append(("Status", "location permission off", YELLOW))
                left.append(("", "Windows hides SSID/BSSID:", YELLOW))
                left.append(("", "Network > Windows Location", YELLOW))
                left.append(("", "Settings, allow desktop apps", YELLOW))
            else:
                left.append(("Status", f"not connected ({state})", RED if state == "disconnected" else YELLOW))
            if rssi is not None:
                left.append(("Signal", f"{rssi} dBm", signal_colour(rssi)))
            if iface:
                left.append(("Adapter", iface["desc"], DIMGREEN))
        else:
            b = bss.get(conn["bssid"], {})
            left.append(("SSID", conn["ssid"] or "-", GREEN))
            left.append(("BSSID", conn["bssid"] + (f"  {b['ap_name']}" if b.get("ap_name") else ""), GREEN))
            band = f"{b['band']} GHz" if b.get("band") else ("2.4 GHz" if channel and channel <= 14 else "")
            width = f", {b['width']} MHz" if b.get("width") else ""
            left.append(("Channel", f"{channel or '-'}  {band}{width}", GREEN))
            left.append(("Standard", f"{wlan.PHY.get(conn['phy'], '?')}  {wlan.GENERATION.get(conn['phy'], '')}",
                         GREEN))
            sig = f"{rssi} dBm" if rssi is not None else "-"
            left.append(("Signal", f"{sig}  ({conn['quality']}%)", signal_colour(rssi)))
            left.append(("Rate", rates(conn), GREEN))
            auth = wlan.AUTH.get(conn["auth"], str(conn["auth"]))
            right.append(("Security", f"{auth}, {wlan.CIPHER.get(conn['cipher'], conn['cipher'])}",
                          RED if conn["auth"] in (1, 2) else GREEN))
            right.append(("802.1X", "yes" if conn["onex"] else "no", GREEN))
            if b.get("util") is not None:
                right.append(("AP load", f"{b['clients']} clients, {b['util']}%",
                              YELLOW if b["util"] >= 60 else GREEN))
        if ip:
            addr = ", ".join(f"{a}/{mask_bits(m)}" for a, m in ip["addrs"]) or "none"
            apipa = any(a.startswith("169.254.") for a, _ in ip["addrs"])
            right.append(("IPv4", addr + ("  (DHCP)" if ip["dhcp"] else "  (static)"),
                          RED if apipa or not ip["addrs"] else GREEN))
            if apipa:
                right.append(("", "no DHCP answer (wrong VLAN?)", RED))
            gw = ip["gateways"][0] if ip["gateways"] else None
            if gw:
                rtt = f"{last_rtt} ms" if last_rtt is not None else "no reply"
                loss = f", {lost * 100 // max(len(recent), 1)}% loss" if recent else ""
                right.append(("Gateway", f"{gw}  {rtt}{loss}", RED if last_rtt is None else
                              YELLOW if lost else GREEN))
            else:
                right.append(("Gateway", "none", RED if conn else DIMGREEN))
            right.append(("DNS", ", ".join(ip["dns"][:2]) or "-", GREEN))
            if ip["dhcp"] and ip["lease_expires"]:
                until = datetime.fromtimestamp(ip["lease_expires"])
                when = f"{until:%H:%M}" if until.date() == datetime.now().date() else f"{until:%d.%m. %H:%M}"
                server = "lease" if ip["dhcp_server"] in ip["gateways"] else ip["dhcp_server"]
                right.append(("DHCP", f"{server} until {when}", DIMGREEN))
        x = 8
        for items in (left, right):
            for i, (label, value, colour) in enumerate(items):
                y = 6 + i * lh
                c.create_text(x, y, text=label, anchor="nw", font=f, fill=DIMGREEN)
                c.create_text(x + 9 * cw, y, text=value, anchor="nw", font=f, fill=colour)
            x += 9 * cw + max([f.measure(v) for _, v, _ in items] + [24 * cw]) + 2 * cw
        need = min(max(x, 60 * cw), int(self.root.winfo_width() * 0.7))
        if abs(int(c.cget("width")) - need) > cw:      # grow or shrink the box to its content
            c.config(width=need)

    def draw_graph(self):
        s = self.snap
        samples, pings = s.get("samples") or [], s.get("pings") or []
        c = self.graph
        w, h = c.winfo_width(), c.winfo_height()
        key = (len(samples), samples[-1] if samples else None, pings[-1] if pings else None, w, h)
        if key == self.keys.get("graph") or w < 50:
            return
        self.keys["graph"] = key
        c.delete("all")
        f = self.small_mono
        now = time.time()
        x0, x1, y0 = 36, w - 6, 6
        band = 22
        y1 = h - band - 8

        def X(t):
            return x1 - (now - t) / GRAPH_SECONDS * (x1 - x0)

        def Y(dbm):
            return y0 + (-25 - max(-95, min(-25, dbm))) / 70 * (y1 - y0)
        for sec in range(0, GRAPH_SECONDS + 1, 60):
            x = X(now - sec)
            c.create_line(x, y0, x, h - 4, fill="#003000")
        for dbm in (-30, -50, -70, -90):
            y = Y(dbm)
            c.create_line(x0, y, x1, y, fill="#004000")
            c.create_text(x0 - 4, y, text=str(dbm), anchor="e", font=f, fill=DIMGREEN)
        for dbm, colour in ((-67, "#808000"), (-75, "#800000")):     # enough for voice / still usable
            c.create_line(x0, Y(dbm), x1, Y(dbm), fill=colour, dash=(2, 3))
        pts = []
        for t, rssi, mark in samples:
            if now - t > GRAPH_SECONDS:
                continue
            if mark:
                x = X(t)
                c.create_line(x, y0, x, y1, fill=AMBER, dash=(1, 2))
                c.create_text(x + 2, y1 - 2, text="roam", anchor="sw", font=f, fill=AMBER)
            if rssi is None:
                if len(pts) >= 4:
                    c.create_line(*pts, fill=GREEN, width=2)
                pts = []
                continue
            pts += [X(t), Y(rssi)]
        if len(pts) >= 4:
            c.create_line(*pts, fill=GREEN, width=2)
        by = h - 4
        c.create_text(x0 - 4, by - band // 2, text="gw", anchor="e", font=f, fill=DIMGREEN)
        for t, rtt in pings:
            if now - t > GRAPH_SECONDS or rtt is False:
                continue
            x = X(t)
            if rtt is None:
                c.create_line(x, by, x, by - band, fill=RED, width=2)
            else:
                c.create_line(x, by, x, by - max(2, min(band, rtt / 100 * band)), fill=DIMGREEN, width=2)
        rssi = s.get("rssi")
        if rssi is not None:
            c.create_text(x1 - 4, y0 + 2, text=f"{rssi} dBm", anchor="ne", font=self.big_mono,
                          fill=signal_colour(rssi))
        if x1 - x0 > 260:
            c.create_text(x0 + 4, y0 + 2, text=f"last {GRAPH_SECONDS // 60} min", anchor="nw", font=f,
                          fill=DIMGREEN)

    # ---- actions -----------------------------------------------------------------

    def apply_top(self):
        self.root.attributes("-topmost", self.on_top.get())
        self.persist()

    def toggle_top(self):
        self.on_top.set(not self.on_top.get())
        self.apply_top()
        self.flash("Always on top " + ("ON." if self.on_top.get() else "OFF."))

    def persist(self):
        self.settings.update(on_top=self.on_top.get(), autostart=self.v_autostart.get(),
                             start_minimized=self.v_minimized.get(), close_to_tray=self.v_close_tray.get(),
                             check_updates=self.v_updates.get(), all_networks=self.v_all.get())
        save_settings(self.settings)
        self.keys.pop("Access Points", None)

    def toggle_autostart(self):
        on = self.v_autostart.get()
        where = sys.executable.lower()
        if on and getattr(sys, "frozen", False) and ("\\downloads\\" in where or "\\temp\\" in where):
            if not messagebox.askyesno(
                    APP, f"{APP} is running from\n{sys.executable}\n\n"
                         "Autostart will point to exactly this file. If you move or delete it "
                         "later, autostart stops working.\n\n"
                         f"Better: move {APP}.exe to a fixed folder first "
                         f"(e.g. %LOCALAPPDATA%\\{APP}).\n\nEnable autostart anyway?", parent=self.root):
                self.v_autostart.set(False)
                return
        try:
            autostart_set(on)
        except OSError as e:
            messagebox.showerror(APP, f"Could not change autostart:\n{e}", parent=self.root)
            self.v_autostart.set(autostart_get() is not None)
            return
        self.log("start with Windows " + ("enabled" if on else "disabled"), "app")
        self.persist()

    def quiet_update_check(self):
        time.sleep(10)      # after a Windows logon the network may not be up yet
        try:
            tag = latest_release()
        except Exception:
            return
        if version_tuple(tag) > version_tuple(VERSION):
            self.events.put(("update", tag))

    # ---- tray / window -------------------------------------------------------

    def start_tray(self):
        if not pystray:
            return
        menu = pystray.Menu(
            pystray.MenuItem(f"Open {APP}", lambda: self.events.put(("show",)), default=True),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Exit", lambda: self.events.put(("quit",))))
        try:
            self.tray = pystray.Icon(APP, pixel_image("app", 64), APP, menu)
            self.tray.run_detached()
        except Exception as e:      # no tray on this desktop: the window just behaves normally
            self.tray = None
            self.log(f"no system tray available ({e.__class__.__name__})", "dim")

    def listen(self):
        """Second-instance requests: answer and bring this window up."""
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            with conn:
                try:
                    conn.settimeout(2)
                    if conn.recv(32).startswith(SHOW_MSG):
                        conn.sendall(b"ok")
                        self.events.put(("show",))
                except OSError:
                    pass

    def on_close(self):
        if self.tray and self.v_close_tray.get():
            self.root.withdraw()
            if not self.told_tray and getattr(self.tray, "HAS_NOTIFICATION", False):
                self.told_tray = True
                self.tray.notify(f"{APP} keeps running in the background. "
                                 "Right-click the tray icon to exit.", APP)
        else:
            self.quit()

    def show_window(self):
        self.root.deiconify()
        self.root.state("normal")
        self.root.lift()
        self.root.attributes("-topmost", True)      # Windows won't raise a window otherwise
        self.root.after(200, lambda: self.root.attributes("-topmost", self.on_top.get()))
        self.root.focus_force()

    def quit(self):
        self.monitor.stop.set()
        try:
            self.expert.close()     # stops a running capture, lets the helper exit
        except Exception:
            pass
        self.persist()
        if self.tray:
            try:
                self.tray.stop()
            except Exception:
                pass
        if self.server:
            self.server.close()
        self.root.destroy()

    def restart(self):
        """Start the exe an update just put in place, then quit."""
        if self.server:     # free the single-instance port, or the new one would only show us
            self.server.close()
            self.server = None
        try:
            subprocess.Popen([sys.executable, "--updated"], cwd=os.path.dirname(sys.executable),
                             env=clean_env(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        except OSError as e:
            messagebox.showerror(APP, f"The update is installed, but {APP} could not restart:\n{e}\n\n"
                                      f"Start {APP} again by hand.", parent=self.root)
        self.quit()

    def log(self, text, level="info", when=None):
        colour = LEVEL.get(level, GREEN)
        self.logbox.configure(state="normal")
        self.logbox.insert("end", f"{(when or datetime.now()):%H:%M:%S}  {text}\n", colour)
        lines = int(self.logbox.index("end-1c").split(".")[0])
        if lines > LOG_LINES:
            self.logbox.delete("1.0", f"{lines - LOG_LINES}.0")
        self.logbox.see("end")
        self.logbox.configure(state="disabled")

    def clear_log(self):
        self.logbox.configure(state="normal")
        self.logbox.delete("1.0", "end")
        self.logbox.configure(state="disabled")

    def flash(self, msg):
        self.status["msg"].config(text=msg)
        self.flash_until = time.time() + 5

    # ---- periodic refresh ------------------------------------------------------

    def tick(self):
        while not self.events.empty():
            ev = self.events.get_nowait()
            kind = ev[0]
            if kind == "quit":
                return self.quit()
            if kind == "show":
                self.show_window()
            elif kind == "update":
                self.log(f"version {ev[1].lstrip('vV')} is available - Help > Check for Updates", "app")
            elif kind == "call":
                ev[1](ev[2])
            elif kind == "error":
                self.log(f"{ev[1]}: {ev[2]}", "bad")
                if ev[1] == "Expert Mode":
                    self.launching, self.pending = False, None
                    self.update_expert()
                    messagebox.showerror(ev[1], ev[2], parent=self.root)
            elif kind == "caplog":
                put(self.cap_text, [(f"{datetime.now():%H:%M:%S}  {ev[1]}\n", ev[2])])
            elif kind == "capfail":
                self.busy = self.capturing = self.testing = False
                put(self.cap_text, [(f"{datetime.now():%H:%M:%S}  FAILED: {ev[1]}\n", RED)])
                self.log(f"capture failed: {ev[1]}", "bad")
                if not self.expert.active:
                    self.update_expert()
                self.update_capture_buttons()
        while not self.monitor.notes.empty():
            when, text, level = self.monitor.notes.get_nowait()
            self.log(text, level, when)
        m = self.monitor
        with m.lock:
            self.snap = {"conn": m.conn, "rssi": m.rssi, "channel": m.channel, "ip": m.ip, "iface": m.iface,
                         "bss": m.bss, "bss_time": m.bss_time, "attempts": m.attempts, "version": m.version,
                         "samples": list(m.samples), "pings": list(m.pings), "location": m.location,
                         "error": m.error, "roams": list(m.roams)}
        pending = self.pending
        if pending and self.expert.active:
            self.pending = None
            self.root.after(100, pending)
        self.refresh()
        self.update_status()
        self.root.after(REFRESH_MS, self.tick)

    def refresh(self):
        """Redraw what is visible, and only when its data changed."""
        if self.root.state() in ("withdrawn", "iconic"):    # tray or taskbar: only the status matters
            return
        self.draw_connection()
        self.draw_graph()
        tab = self.tabs.current
        if tab == "Access Points":
            key = (self.snap.get("bss_time"), self.v_all.get(), repr(self.snap.get("conn")),
                   self.snap.get("location"))
            if key != self.keys.get(tab):
                self.keys[tab] = key
                self.ap_table.set_rows(self.ap_rows())
            else:
                self.ap_table.draw()
        elif tab == "Connections":
            key = (self.snap.get("version"), len(self.snap.get("roams") or []))
            if key != self.keys.get(tab):
                self.keys[tab] = key
                self.att_table.set_rows(self.att_rows())
                keys = [r[0] for r in self.att_table.rows]
                if self.att_table.selected not in keys:
                    self.att_table.selected = keys[0] if keys else None
                if self.att_table.selected is not None:     # new events may extend the shown attempt
                    self.show_attempt(self.att_table.selected)
            else:
                self.att_table.draw()

    def update_status(self):
        s, st = self.snap, self.status
        conn, rssi = s.get("conn"), s.get("rssi")
        if time.time() > self.flash_until:
            st["msg"].config(text="Ready" if conn else "Not connected" if s.get("location", True)
                             else "Location permission off - see Network > Windows Location Settings")
        hidden = not conn and not s.get("location", True) and (s.get("iface") or {}).get("state") == 1
        st["ssid"].config(text=(conn["ssid"] or conn["profile"]) if conn else "(hidden)" if hidden
                          else "not connected")
        st["signal"].config(text=f"{rssi} dBm" if rssi is not None else "-")
        pings = [p[1] for p in s.get("pings", [])[-10:] if p[1] is not False]
        last = pings[-1] if pings else False
        st["gw"].config(text="gw -" if last is False else f"gw {last} ms" if last is not None else "gw no reply")
        st["clock"].config(text=f"{datetime.now():%H:%M:%S}")
        title = (f"{APP} - {conn['ssid']}  {rssi} dBm" if conn and rssi is not None
                 else f"{APP} - connected, location permission off" if hidden else f"{APP} - not connected")
        if self.root.title() != title:
            self.root.title(title)
        alert = (not conn and not hidden) or last is None
        if self.tray and self.tray_alert != alert:
            self.tray_alert = alert
            self.tray.icon = pixel_image("app", 64, alert=alert)
            self.tray.title = title


def main():
    if "--write-ico" in sys.argv:       # build step, see .github/workflows/build-windows.yml
        return write_ico(sys.argv[sys.argv.index("--write-ico") + 1])
    if "--helper" in sys.argv:          # the elevated expert-mode helper, started by the window
        i = sys.argv.index("--helper")
        return capture.helper_main(sys.argv[i + 1], sys.argv[i + 2])
    if IS_WINDOWS:
        try:   # crisp fonts on high-DPI screens instead of blurry bitmap scaling
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    server = claim_instance()
    if server is None:      # an existing instance was asked to show itself
        return
    root = tk.Tk()
    App(root, server or None)
    root.mainloop()
    os._exit(0)     # never linger as an invisible process if the tray thread hangs


if __name__ == "__main__":
    main()
