#!/usr/bin/env python3
"""
transfer_ui.py - a small web app for picking files on an external drive or NAS
and sending them to a remote host with bbcp. The receiver and folder can be changed from the page.

Run it on the Linux machine where the drives / NAS shares are mounted, then open
http://<that-machine>:8080 from any browser on the network.

  ./transfer_ui.py --dest user@192.168.1.20:/mnt/nas/incoming --streams 16 --jobs 2

What it does
  * Lists drives and shares mounted under /media, /mnt and /run/media (or the
    folders you give with --roots) and lets you browse them and tick files/folders.
  * Shows how many files / how much data you selected before you press Send.
  * Queues the files, sends them with bbcp, shows progress per file and overall.
  * Each file is sent to a hidden temporary name on the remote side
    (<dest>/.incoming/<id>.part), size-checked, then renamed into place. Files
    therefore appear in their final location only when complete, and odd file
    names (spaces, accents) are handled by the remote rename, not by bbcp.
  * Optionally moves sent source files into a folder (e.g. "_Sent") at the top of the same drive: type
    its name in the send bar; empty means leave them in place. The name is remembered.
  * A file that is already at its destination on the receiver is held, not sent (checked when
    queued and again just before sending); the page asks: Skip, Replace, or Keep both ("name (2).ext").

Plugging in drives on a headless server
  The page lists plugged-in USB/removable drives that are not mounted yet and has a
  Mount button (and an Eject button on mounted ones). This uses udisksctl:
      sudo apt install udisks2
  If mounting says "not authorized", allow your service user to mount via polkit by
  creating /etc/polkit-1/rules.d/50-udisks-transfer.rules containing (replace
  "plugdev" with a group the user belongs to):
      polkit.addRule(function(action, subject) {
        if (action.id.indexOf("org.freedesktop.udisks2.") == 0 && subject.isInGroup("plugdev"))
          { return polkit.Result.YES; }
      });
  Mounted drives appear under /media/<user>/ or /run/media/<user>/ and are picked up
  automatically. NAS shares mounted under /mnt show up as well.

Network shares (NAS)
  "Add network share" mounts an SMB share at /mnt/<name> on this machine through the
  root helper /usr/local/sbin/transfer-netmount (app/transfer_netmount.py), which this
  user may run with sudo (/etc/sudoers.d/transfer-netmount, written by install.sh).
  A share whose server stops answering is shown as "not responding" (checked in a
  background thread with a 3 s limit, so the page never hangs on it) with a
  "Force unmount" button, which works for any CIFS/NFS mount under /mnt or /media.

Local folders
  "Add local folder" offers a folder on this machine's own disks as an extra source (saved in
  <state>.folders; no root needed). Folders holding the drive/share mount points are refused.

Choosing the transfer program
  --tool bbcp (default) uses many TCP streams per file. --tool rclone sends each file
  over one SFTP connection (rclone must be installed on the sender; the receiver only
  needs sshd), so use --jobs 6 to 8 to keep a fast link busy. The rclone path is
  untested at 3 Gbps. In both cases the file is size-checked on the receiver.
  If the transfer program exits with an error, the page does not trust or discard the
  file blindly: when the remote file has the full size it compares sha256 on both ends
  and accepts the copy only if they match (a note is shown on that file).

Only paths inside the detected/explicit roots can be browsed or sent.
Needs: python3 (standard library only), bbcp on both machines, passwordless ssh.
"""
import argparse
import base64
import errno
import getpass
import hashlib
import hmac
import json
import logging
import os
import re
import shlex
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import ipaddress
import urllib.error
import urllib.request
from urllib.parse import parse_qs, urlparse

SKIP_DIRS = {"@eaDir", "#recycle", "#snapshot", ".snapshots", "$RECYCLE.BIN",
             "System Volume Information", "lost+found"}
TEMP_SUFFIXES = (".part", ".tmp", ".crdownload", ".partial", ".filepart")
PSEUDO_FS = {"tmpfs", "devtmpfs", "proc", "sysfs", "cgroup", "cgroup2", "overlay", "squashfs",
             "devpts", "securityfs", "debugfs", "tracefs", "fusectl", "configfs", "pstore",
             "autofs", "mqueue", "hugetlbfs", "bpf", "binfmt_misc", "ramfs", "efivarfs"}
SSH_OPTS = ["-o", "BatchMode=yes", "-o", "ControlMaster=auto",
            "-o", "ControlPath=~/.ssh/cm-%C", "-o", "ControlPersist=60"]
PCT_RE = re.compile(rb"(\d{1,3})%")                 # bbcp progress lines
RCLONE_PCT_RE = re.compile(rb",\s*(\d{1,3})%,")      # rclone --stats-one-line lines
SORT_ACTIVE = ("sending", "verifying")

log = logging.getLogger("ui")
LOCK = threading.RLock()
STARTED = time.time()
RESTART_EXIT = 75               # nonzero on purpose: the unit has Restart=on-failure
ITEMS = []                      # queue, in order
HEALTH = {"ok": None, "free": None, "checked": 0}
MADE_DIRS = set()
MADE_LOCK = threading.Lock()


class Cfg:
    pass


CFG = Cfg()


# ----------------------------------------------------------------- roots / paths
def detect_mounts():
    out = []
    try:
        with open("/proc/mounts") as f:
            for line in f:
                p = line.split()
                if len(p) < 3:
                    continue
                mp, fst = p[1].replace("\\040", " "), p[2]
                if fst in PSEUDO_FS:
                    continue
                if mp.startswith(("/media/", "/mnt/", "/run/media/")):
                    # The kernel already gives the real path. No realpath() here: it stats the mount
                    # point, which hangs when that is a network share whose server is gone.
                    out.append((mp, fst))
    except OSError:
        pass
    return out


NET_FS = {"cifs", "smb3", "nfs", "nfs4"}
PROBES = {}                     # mount point -> {"ev", "ok", "start", "t"}
PROBE_LOCK = threading.Lock()
PROBE_WAIT, PROBE_TTL = 3.0, 15.0


def _probe(path, pr):
    try:
        os.statvfs(path)        # CIFS/NFS ask the server, so this blocks while the server is gone
        pr["ok"] = True
    except OSError:
        pr["ok"] = False
    pr["t"] = time.time()
    pr["ev"].set()


def alive(paths):
    """{mount point: answering?} for network shares. Each check runs in its own thread and counts as
    dead if the server doesn't answer within PROBE_WAIT s. While a check is still stuck no new one is
    started, so a dead share never piles up threads, and callers don't wait on it again."""
    now, pend, out = time.time(), {}, {}
    with PROBE_LOCK:
        for p in paths:
            pr = PROBES.get(p)
            if pr and not pr["ev"].is_set():
                if now - pr["start"] > PROBE_WAIT:
                    out[p] = False          # still stuck from an earlier check
                else:
                    pend[p] = pr
                continue
            if pr and now - pr["t"] < PROBE_TTL:
                out[p] = pr["ok"]
                continue
            pr = PROBES[p] = {"ev": threading.Event(), "ok": False, "start": now, "t": 0}
            threading.Thread(target=_probe, args=(p, pr), daemon=True).start()
            pend[p] = pr
    end = now + PROBE_WAIT
    for p, pr in pend.items():
        pr["ev"].wait(max(0.0, end - time.time()))
        out[p] = pr["ev"].is_set() and pr["ok"]
    return out


def dead_share(path):
    """The mount point of the unresponsive network share holding <path>, or None.
    Uses only string checks on the path, so it never touches the dead share itself."""
    p = os.path.normpath(os.path.abspath(path or "/"))
    for mp, fst in sorted(detect_mounts(), key=lambda m: len(m[0]), reverse=True):
        if fst in NET_FS and (p == mp or p.startswith(mp.rstrip("/") + "/")):
            return None if alive([mp])[mp] else mp
    return None


def check_share(path):
    d = dead_share(path)
    if d:
        raise PermissionError(f"{d} is not responding (the NAS is off or unreachable). "
                              "Force-unmount it from Drives if it stays down.")


MOUNT_PARENTS = ("/media", "/mnt", "/run/media")    # where drives and shares appear
NO_PICK = ("/proc", "/sys", "/dev", "/run")
MAX_FOLDERS = 20


def folders_file():
    return os.path.abspath(CFG.state + ".folders")


def load_folders():
    """Local folders added from the page (Choose files > Local folders) as extra sources."""
    d = read_json(folders_file(), [])
    return [p for p in d if isinstance(p, str) and p.startswith("/")][:MAX_FOLDERS] if isinstance(d, list) else []


def under(path, parent):
    return path == parent or path.startswith(parent.rstrip("/") + "/")


def clean_local_folder(path):
    """A folder on this machine's own disks the page may offer as a source. Refused: the whole system or its
    pseudo-filesystems, and folders that hold (or will hold) drives and network shares, because browsing a
    dead NAS mount hangs. Folders on a drive or share are reachable through that drive already."""
    p = str(path or "").strip()
    if not p.startswith("/") or "\0" in p:
        raise ValueError("give a full folder path, e.g. /home/ustv/test")
    real = os.path.realpath(p)
    if any(under(real, x) for x in NO_PICK):
        raise ValueError(f"{real} is a system folder")
    if any(under(m, real) for m in MOUNT_PARENTS):
        raise ValueError(f"{real} holds the drives and network shares; pick a folder inside it instead")
    if not os.path.isdir(real):
        raise ValueError(f"{real} is not a folder")
    if not os.access(real, os.R_OK | os.X_OK):
        raise ValueError(f"this page's user ({getpass.getuser()}) can't read {real}")
    for mp, _ in detect_mounts():
        if under(real, mp):
            raise ValueError(f"{real} is on {mp}, which is already listed")
        if under(mp, real):
            raise ValueError(f"{real} holds the mounted drive or share {mp}; pick a folder inside it instead")
    return real


def api_folders(action, body):
    with LOCK:
        lst = load_folders()
        if action == "add":
            real = clean_local_folder(body.get("path"))
            if real in lst:
                return {"ok": True, "message": f"{real} is already listed"}
            if len(lst) >= MAX_FOLDERS:
                raise ValueError(f"at most {MAX_FOLDERS} local folders")
            lst.append(real)
            msg = f"Added {real}"
        elif action == "remove":
            p = str(body.get("path", ""))
            if p not in lst:
                raise ValueError("not in the list")
            lst.remove(p)
            msg = f"Removed {p} from the list (its files are not touched)"
        else:
            raise ValueError("unknown action")
        write_private(folders_file(), json.dumps(lst) + "\n")
    return {"ok": True, "message": msg}


def pick_dir(path):
    """Subfolders of <path> for the Add local folder picker (folder names only, no files)."""
    p = os.path.realpath(str(path or "").strip() or os.path.expanduser("~"))
    if any(under(p, x) for x in NO_PICK) or not os.path.isdir(p):
        p = os.path.expanduser("~")
    check_share(p)
    net = {mp for mp, f in detect_mounts() if f in NET_FS}
    dirs = []
    try:
        with os.scandir(p) as it:
            for e in it:
                # No stat: is_dir uses the directory listing's own type, so a dead NAS mount point can't hang it.
                if e.name.startswith(".") or e.path in net or not e.is_dir(follow_symlinks=False):
                    continue
                if any(under(e.path, x) for x in NO_PICK):
                    continue
                dirs.append(e.name)
    except OSError as e:
        raise ValueError(f"can't open {p}: {e.strerror}")
    dirs.sort(key=str.casefold)
    try:
        clean_local_folder(p)
        why = ""
    except ValueError as e:
        why = str(e)
    return {"path": p, "parent": os.path.dirname(p) if p != "/" else "", "dirs": dirs[:2000],
            "home": os.path.expanduser("~"), "ok": not why, "why": why}


def allowed_roots():
    roots = {os.path.realpath(r) for r in CFG.roots}
    roots.update(mp for mp, _ in detect_mounts())
    roots.update(p for p in load_folders() if os.path.isdir(p))
    return sorted(roots, key=len, reverse=True)


def root_of(real, roots):
    for r in roots:
        if real == r or real.startswith(r.rstrip(os.sep) + os.sep):
            return r
    return None


def get_roots():
    kinds = dict(detect_mounts())
    ok = alive([p for p, k in kinds.items() if k in NET_FS])   # all shares checked at once
    out = []
    for path in allowed_roots():
        if ok.get(path) is False:
            out.append({"name": os.path.basename(path) or path, "path": path, "kind": kinds[path],
                        "total": 0, "free": 0, "dead": True})
            continue
        try:
            du = shutil.disk_usage(path)
        except OSError:
            continue
        out.append({"name": os.path.basename(path) or path, "path": path,
                    "kind": kinds.get(path, "local folder"), "total": du.total, "free": du.free})
    out.sort(key=lambda r: r["name"].lower())
    return out


def hidden_or_junk(name, is_dir):
    if name.startswith("."):
        return True
    if is_dir:
        return name in SKIP_DIRS
    return name.lower().endswith(TEMP_SUFFIXES)


def browse(path):
    check_share(path)
    roots = allowed_roots()
    real = os.path.realpath(path)
    root = root_of(real, roots)
    if root is None or not os.path.isdir(real):
        raise PermissionError("path not available")
    entries = []
    with os.scandir(real) as it:
        for e in it:
            try:
                is_dir = e.is_dir()
                if hidden_or_junk(e.name, is_dir):
                    continue
                if e.is_symlink() and root_of(os.path.realpath(e.path), roots) is None:
                    continue  # link pointing outside the allowed drives
                st = e.stat()
            except OSError:
                continue
            entries.append({"name": e.name, "path": os.path.join(real, e.name), "dir": is_dir,
                            "size": 0 if is_dir else st.st_size, "mtime": st.st_mtime})
    entries.sort(key=lambda x: (not x["dir"], x["name"].casefold()))
    truncated = len(entries) > 5000
    crumbs = [{"name": "Drives", "path": ""}, {"name": os.path.basename(root) or root, "path": root}]
    acc = root
    for part in [p for p in os.path.relpath(real, root).split(os.sep) if p and p != "."]:
        acc = os.path.join(acc, part)
        crumbs.append({"name": part, "path": acc})
    return {"path": real, "crumbs": crumbs, "entries": entries[:5000], "truncated": truncated}


def expand(paths, limit=None):
    """Turn selected files/folders into a flat list of files."""
    roots = allowed_roots()
    out, truncated = [], False
    for p in paths:
        check_share(p)
        real = os.path.realpath(p)
        root = root_of(real, roots)
        if root is None:
            raise PermissionError("path not allowed")
        if os.path.isdir(real):
            base = os.path.dirname(real)
            for dp, dn, fn in os.walk(real):
                dn[:] = sorted(d for d in dn if not hidden_or_junk(d, True))
                for f in sorted(fn):
                    if hidden_or_junk(f, False):
                        continue
                    full = os.path.join(dp, f)
                    freal = os.path.realpath(full)
                    if root_of(freal, roots) is None:
                        continue
                    try:
                        st = os.stat(freal)
                    except OSError:
                        continue
                    out.append({"src": freal, "root": root, "size": st.st_size, "mtime": st.st_mtime,
                                "rel": os.path.relpath(full, base).replace(os.sep, "/")})
                    if limit and len(out) >= limit:
                        return out, True
        elif os.path.isfile(real):
            if hidden_or_junk(os.path.basename(real), False):
                continue
            st = os.stat(real)
            out.append({"src": real, "root": root, "size": st.st_size, "mtime": st.st_mtime,
                        "rel": os.path.basename(real)})
    return out, truncated


def clean_sent_dir(name):
    """The folder sent source files are moved into, at the top of their drive: one plain folder name, or "" (off)."""
    name = str(name or "").strip()
    if not name:
        return ""                           # empty: don't move sent files
    if name in (".", "..") or len(name) > 64 or any(c in name for c in "/\\\0\n\r"):
        raise ValueError("move sent files to: give one folder name (no / or \\, up to 64 characters), e.g. _Sent, "
                         "or leave it empty")
    return name


def save_settings():
    try:
        with open(CFG.state + ".settings", "w") as f:
            json.dump({"streams": CFG.streams, "jobs": CFG.jobs, "sent_dir": CFG.sent_dir,
                       "net_test": CFG.net_test}, f)
    except OSError:
        log.warning("could not save settings to %s.settings", CFG.state)


def clean_subfolder(s):
    parts = [re.sub(r"[^\w .()\-]", "_", p).strip() for p in (s or "").replace("\\", "/").split("/")]
    return "/".join(p for p in parts if p and p not in (".", ".."))


# ----------------------------------------------------------------------- ssh
class _R:
    def __init__(self, rc, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


def ssh(command, timeout=60):
    try:
        return subprocess.run(["ssh", *SSH_OPTS, CFG.host, command], capture_output=True,
                              text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return _R(255, err="ssh timed out")
    except OSError as e:
        return _R(255, err=str(e))


def ensure_remote_dir(path):
    with MADE_LOCK:
        if path in MADE_DIRS:
            return None
        r = ssh("mkdir -p " + shlex.quote(path))
        if r.returncode != 0:
            return r.stderr.strip() or "mkdir failed"
        MADE_DIRS.add(path)
    return None


def remote_size(path):
    r = ssh("stat -c %s " + shlex.quote(path))
    try:
        return int(r.stdout.strip()) if r.returncode == 0 else None
    except ValueError:
        return None


def remote_free(path):
    """Free bytes on the receiver's filesystem holding <path>, from df (None if unknown)."""
    r = ssh("df -Pk " + shlex.quote(path) + " | tail -1", timeout=20)
    try:
        return int(r.stdout.split()[3]) * 1024 if r.returncode == 0 else None
    except (IndexError, ValueError):
        return None


# ------------------------------------------------------------------ speed tests
TEST_LOCK = threading.Lock()
DD_RE = re.compile(r"(\d+) bytes.*? copied, ([\d.]+) s")


def _dd_result(text):
    m = None
    for m in DD_RE.finditer(text):
        pass
    if not m:
        return None
    b, secs = int(m.group(1)), float(m.group(2))
    return b / secs / 1e6 if secs > 0 else None   # MB/s


def _res(label, mbs=None, note="", ok=True):
    out = {"label": label, "ok": ok, "note": note}
    if mbs is not None:
        out["value"] = f"{mbs * 8 / 1000:.2f} Gbps ({mbs:.0f} MB/s)"
        out["gbps"] = mbs * 8 / 1000
    return out


RING_WANT = 4096        # receive buffer for 10G ports (Ubuntu's default 512 drops packets near full speed)
PORT_SEEN = {}          # (machine, port) -> (packets, dropped) at the last link test
# Facts about the port that leads to address $1 (or, without $1, to whoever opened this ssh connection).
PORT_SH = r"""
export LC_ALL=C PATH="$PATH:/usr/sbin:/sbin"
a="$1"; [ -n "$a" ] || a="${SSH_CONNECTION%% *}"
r=$(ip -o route get "$a" 2>&1) || { echo "err=$r"; exit 0; }
d=$(echo "$r" | sed -n 's/.* dev \([^ ]*\).*/\1/p'); [ -n "$d" ] || { echo "err=no route"; exit 0; }
echo "dev=$d"; echo "src=$(echo "$r" | sed -n 's/.* src \([^ ]*\).*/\1/p')"
s=/sys/class/net/$d
echo "speed=$(cat $s/speed 2>/dev/null)"
echo "packets=$(cat $s/statistics/rx_packets 2>/dev/null)"
echo "dropped=$(cat $s/statistics/rx_missed_errors 2>/dev/null)"
echo "ring=$(ethtool -g "$d" 2>/dev/null | awk '/^RX:/{printf "%s ", $2}')"
echo "con=$(nmcli -e no -g GENERAL.CONNECTION device show "$d" 2>/dev/null)"
"""


def port_facts(text):
    kv = dict(ln.split("=", 1) for ln in text.splitlines() if "=" in ln)

    def num(v):
        return int(v) if v.isdigit() else None
    ring = [num(v) for v in kv.get("ring", "").split()]         # [maximum, current]
    f = {k: kv.get(k, "").strip() for k in ("err", "dev", "src", "con")}
    f.update({k: num(kv.get(k, "").strip()) for k in ("speed", "packets", "dropped")})
    f["ring_max"], f["ring"] = ring if len(ring) == 2 else (None, None)
    return f


def port_result(label, where, f):
    """One line of the link test: speed, receive buffer and packets the network card had to drop."""
    if not f["dev"]:
        return _res(label, note=f["err"] or "could not read the port", ok=False)
    note = [f["dev"] + (f", {f['src']}" if f["src"] else "")]
    out = {"label": label, "ok": True}
    if f["speed"]:
        out["value"] = f"{f['speed']} Mb/s"
        if f["speed"] < 10000:
            out["ok"] = False
            note.append("below 10G: wrong port, cable or switch?")
    else:
        note.append("speed unknown")
    if f["ring"]:
        note.append(f"buffer {f['ring']}")
    if f["dropped"] is not None and f["packets"] is not None:
        key = (where, f["dev"])
        old, PORT_SEEN[key] = PORT_SEEN.get(key), (f["packets"], f["dropped"])
        note.append(f"{f['dropped']:,} dropped since restart")
        got, lost = f["packets"], f["dropped"]
        if old and got >= old[0] and lost >= old[1]:            # else first test, or the machine restarted
            got, lost = got - old[0], lost - old[1]
            note[-1] += f", {lost:,} since the last test"
        want = min(RING_WANT, f["ring_max"] or 0)
        small = bool(f["ring"]) and f["ring"] < want
        if lost > 100 and lost > got / 10000 and (small or old):       # more than 0.01 %
            out["ok"] = False
            if small:
                note.append(f"the buffer is too small. On {where}, when nothing is sending (the network drops for a "
                            f"few seconds): sudo ethtool -G {f['dev']} rx {want}" +
                            (f"   and to keep it: sudo nmcli connection modify {shlex.quote(f['con'])} "
                             f"ethtool.ring-rx {want}" if f["con"] else ""))
            else:
                note.append(f"{where} cannot keep up with what arrives")
    out["note"] = " · ".join(note)
    return out


def test_link():
    r = subprocess.run(["sh", "-c", PORT_SH, "sh", CFG.ssh_host], capture_output=True, text=True, timeout=20)
    out = [port_result("This machine's port", "this machine", port_facts(r.stdout))]
    # A receiver behind a tunnel sees this ssh connection come from itself: ask about this machine's address.
    addr = pull_address().split("@", 1)[1] if receiver_site() else ""
    r = ssh(f"sh -c {shlex.quote(PORT_SH)} sh {shlex.quote(addr)}", timeout=20)
    if r.returncode != 0:
        out.append(_res("Receiver's port", note=(r.stderr or r.stdout).strip()[-200:] or "no answer", ok=False))
    else:
        out.append(port_result("Receiver's port", CFG.ssh_host, port_facts(r.stdout)))
    return out


def iperf_port():
    return load_sites()["base_port"] + 2


def _iperf(reverse):
    if receiver_site():
        return _iperf_pull(reverse)
    srv = subprocess.Popen(["ssh", *SSH_OPTS, CFG.host, f"timeout 45 iperf3 -s -1 -p {iperf_port()}"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    time.sleep(2)
    try:
        r = subprocess.run(["iperf3", "-c", CFG.ssh_host, "-p", str(iperf_port()), "-P", "8", "-t", "10", "-J"] +
                           (["-R"] if reverse else []), capture_output=True, text=True, timeout=60)
        try:
            j = json.loads(r.stdout)
        except ValueError:
            return None, (r.stderr or r.stdout or "iperf3 failed").strip()[-200:]
        if "error" in j:
            return None, j["error"]
        return j["end"]["sum_received"]["bits_per_second"] / 1e6 / 8, ""
    finally:
        try:
            srv.wait(timeout=6)
        except subprocess.TimeoutExpired:
            srv.kill()


def _iperf_pull(reverse):
    """iperf3 with a receiver that takes no incoming connections: the server runs here, the client there."""
    addr = pull_address().rpartition("@")[2]
    srv = subprocess.Popen(["timeout", "45", "iperf3", "-s", "-1", "-p", str(iperf_port())],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    try:
        # sender to receiver (reverse=False) = this server sends = client -R there
        r = subprocess.run(["ssh", *SSH_OPTS, CFG.host, f"iperf3 -c {shlex.quote(addr)} -p {iperf_port()} -P 8 "
                            f"-t 10 -J{'' if reverse else ' -R'}"], capture_output=True, text=True, timeout=60,
                           stdin=subprocess.DEVNULL)
        try:
            j = json.loads(r.stdout)
        except ValueError:
            return None, (r.stderr or r.stdout or "iperf3 failed").strip()[-200:]
        if "error" in j:
            return None, j["error"] + f" (the receiver connects to {addr} port {iperf_port()} here)"
        return j["end"]["sum_received"]["bits_per_second"] / 1e6 / 8, ""
    finally:
        try:
            srv.wait(timeout=6)
        except subprocess.TimeoutExpired:
            srv.kill()


def test_net():
    if not shutil.which("iperf3"):
        return [_res("Network", note="iperf3 is not installed here (sudo apt install iperf3)", ok=False)]
    out = []
    for rev, label in ((False, "Network, sender to receiver"), (True, "Network, receiver to sender")):
        mbs, err = _iperf(rev)
        out.append(_res(label, mbs, err or "8 streams, 10 s", ok=mbs is not None))
        if mbs is None:
            out[-1]["note"] += f"  (receiver needs iperf3 installed and TCP port {iperf_port()} reachable)"
            break
    return out


def test_read(path):
    d = dead_share(path)
    if d:
        return [_res("Read source file", note=f"{d} is not responding (NAS off or unreachable)", ok=False)]
    roots = allowed_roots()
    real = os.path.realpath(path or "")
    if not path or root_of(real, roots) is None or not os.path.isfile(real):
        return [_res("Read source file", note="pick a file under a listed drive (select one in Choose files "
                                              "or paste its full path)", ok=False)]
    size = os.path.getsize(real)
    count = max(1, min(4096, size // (1 << 20)))
    for direct in ("iflag=direct", ""):
        cmd = ["dd", f"if={real}", "of=/dev/null", "bs=1M", f"count={count}"] + ([direct] if direct else [])
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        mbs = _dd_result(r.stderr)
        if r.returncode == 0 and mbs:
            note = os.path.basename(real) + f", first {count} MB" + ("" if direct else " (cached reads possible)")
            return [_res("Read source file", mbs, note)]
    return [_res("Read source file", note=r.stderr.strip()[-200:], ok=False)]


def test_write():
    inc = f"{CFG.remote_root}/.incoming"
    err = ensure_remote_dir(inc)
    if err:
        return [_res("Write on receiver", note=err, ok=False)]
    q = shlex.quote(inc + "/.speedtest")
    cmd = (f"f={q}.$$; n=4096; a=$(df -Pk {shlex.quote(inc)} | tail -1 | awk '{{print $4}}'); "
           f"[ \"$a\" -lt 6000000 ] && n=1024; "
           f"dd if=/dev/zero of=$f bs=1M count=$n oflag=direct conv=fsync 2>&1 || "
           f"dd if=/dev/zero of=$f bs=1M count=$n conv=fsync 2>&1; rm -f $f")
    r = ssh(cmd, timeout=600)
    mbs = _dd_result(r.stdout + r.stderr)
    if not mbs:
        return [_res("Write on receiver", note=(r.stderr or r.stdout).strip()[-200:] or "failed", ok=False)]
    return [_res("Write on receiver", mbs, "folder " + CFG.remote_root)]


def api_test(body):
    kind = str(body.get("kind", ""))
    if kind in ("link", "net", "write") and not CFG.host:
        raise ValueError("set the receiver first (Receiver, at the top of the page)")
    fn = {"link": test_link, "net": test_net, "write": test_write,
          "read": lambda: test_read(str(body.get("path", "")))}.get(kind)
    if not fn:
        raise KeyError("unknown test")
    if not TEST_LOCK.acquire(blocking=False):
        raise ValueError("another test is running")
    try:
        with LOCK:
            busy = sum(1 for i in ITEMS if i["status"] in SORT_ACTIVE)
        try:
            res = fn()
        except (OSError, subprocess.SubprocessError) as e:
            res = [{"label": kind, "ok": False, "note": str(e)[-200:]}]
        if busy:
            res.append({"label": "Note", "ok": True, "note": f"{busy} transfer(s) were running; "
                                                              "numbers are lower than normal"})
        return {"results": res}
    finally:
        TEST_LOCK.release()


HOST_RE = re.compile(r"^([A-Za-z0-9._-]+@)?[A-Za-z0-9][A-Za-z0-9._-]*$")


def norm_host(host):
    host = str(host or "").strip()
    if "@" not in host and host and CFG.ssh_user:
        host = CFG.ssh_user + "@" + host
    if not HOST_RE.match(host):
        raise ValueError("receiver must look like user@192.168.1.20 (letters, digits, . _ - only)")
    return host


def _unhex(s):
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), s)


NET_TYPES_SH = "cifs|smb3|nfs|nfs4"
# Runs on the receiver. One line per mount: TARGET SOURCE FSTYPE FREE_BYTES w|r  (or "dead -" when it doesn't answer
# within 3 s). Network shares anywhere, plus other mounts under /media, /run/media and /mnt (plugged-in drives, disks).
# Free space and the write check are done per mount with a time limit: on a share whose server is gone they would
# hang (findmnt's own AVAIL column too), and with them the whole list.
REMOTE_MOUNTS_SH = r"""findmnt -rn -o TARGET,SOURCE,FSTYPE | while read -r t s f; do
 case "$f" in NETTYPES) ;; autofs|tmpfs|squashfs|proc|sysfs|fuse.gvfsd-fuse|fuse.portal) continue;;
  *) case "$t" in /media/*|/run/media/*|/mnt/*) ;; *) continue;; esac;; esac
 r=$(timeout -s KILL 3 sh -c 'a=$(stat -f -c "%a %S" "$1") || exit 1; [ -w "$1" ] && w=w || w=r; echo "$a $w"' _ "$(printf '%b' "$t")" 2>/dev/null) && set -- $r && [ $# = 3 ] && echo "$t $s $f $(($1*$2)) $3" || echo "$t $s $f dead -"
done; echo ---; ls -1d /run/user/*/gvfs/*/ 2>/dev/null; echo ===
d=$(systemctl show -P WorkingDirectory transfer-ui 2>/dev/null); [ -n "$d" ] || d=/opt/transfer
timeout -s KILL 5 python3 -c "import json,os,sys
for p in json.load(open(sys.argv[1]))[:20]:
    try:
        s=os.statvfs(p); print(json.dumps([p, s.f_bavail*s.f_frsize, os.access(p, os.W_OK)]))
    except Exception: pass" "$d/transfer_ui_state.json.folders" 2>/dev/null; true""".replace("NETTYPES", NET_TYPES_SH)
# After "===": the receiver's own Local folders (added on its page). They are plain local paths (never on a
# mount, see clean_local_folder), so statvfs there can't hang; still under a time limit.


def remote_shares(host):
    """Network shares (CIFS/NFS) and drives mounted on the receiver, offered as destination folders.
    Shares opened in the Files app (gvfs) are listed separately: bbcp cannot write to them."""
    host = remember_ssh_host(norm_host(host))
    try:
        r = subprocess.run(["ssh", *SSH_OPTS, "-o", "ConnectTimeout=8", host, REMOTE_MOUNTS_SH],
                           capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        raise ValueError("timed out connecting to " + host)
    if r.returncode != 0:
        raise ValueError((r.stderr.strip() or "cannot reach receiver")[-300:])
    mounts, _, rest = r.stdout.partition("---")
    gv, _, fl = rest.partition("===")
    folders = []
    for ln in fl.splitlines():
        try:
            p, free, w = json.loads(ln)
            folders.append({"path": str(p), "source": "local folder", "fstype": "local", "free": int(free),
                            "dead": False, "writable": bool(w)})
        except (ValueError, TypeError):
            continue
    shares, drives = [], []
    for line in mounts.splitlines():
        p = line.split()
        if len(p) < 5:
            continue
        dead = p[3] == "dead"
        try:
            free = None if dead else int(p[3])
        except ValueError:
            free = None
        m = {"path": _unhex(p[0]), "source": _unhex(p[1]), "fstype": p[2], "free": free, "dead": dead,
             "writable": p[4] == "w"}
        (shares if p[2] in NET_TYPES_SH.split("|") else drives).append(m)
    gvfs = [ln.rstrip("/") for ln in gv.splitlines() if ln.strip()]
    return {"host": host, "shares": shares, "drives": drives, "folders": folders, "gvfs": gvfs}


# --------------------------------------------- this machine's addresses, SSH key setup
PUBIP = {"ip": None, "t": 0.0}
PUBIP_LOCK = threading.Lock()


def public_ip():
    """This site's public IPv4 address, from Cloudflare's trace page; looked up at most every 10 minutes."""
    with PUBIP_LOCK:
        if time.time() - PUBIP["t"] < 600:
            return PUBIP["ip"]
        PUBIP["t"] = time.time()
    ip = None
    try:
        with urllib.request.urlopen("https://1.1.1.1/cdn-cgi/trace", timeout=4) as r:
            for ln in r.read(4096).decode("ascii", "replace").splitlines():
                if ln.startswith("ip="):
                    ip = ln[3:].strip()
    except Exception:  # noqa: BLE001  (offline, blocked: just don't show it)
        pass
    PUBIP["ip"] = ip
    return ip


def api_whoami():
    lan = []
    try:
        r = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"], capture_output=True,
                           text=True, timeout=5)
        for ln in r.stdout.splitlines():
            p = ln.split()
            if len(p) > 3:
                lan.append({"iface": p[1], "ip": p[3].split("/")[0]})
    except (OSError, subprocess.TimeoutExpired):
        pass
    return {"hostname": socket.gethostname(), "lan": lan, "public": public_ip(), "user": CFG.ssh_user or
            os.environ.get("USER", "")}


def my_pubkey():
    key = os.path.expanduser("~/.ssh/id_ed25519")
    if not os.path.exists(key):
        os.makedirs(os.path.dirname(key), mode=0o700, exist_ok=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True, timeout=30,
                       capture_output=True)
    if not os.path.exists(key + ".pub"):
        r = subprocess.run(["ssh-keygen", "-y", "-f", key], capture_output=True, text=True, timeout=10, check=True)
        with open(key + ".pub", "w") as f:
            f.write(r.stdout)
    with open(key + ".pub") as f:
        pub = f.read().strip()
    if not re.match(r"^ssh-ed25519 [A-Za-z0-9+/=]+( [^\n]*)?$", pub):
        raise ValueError("this machine's SSH key (~/.ssh/id_ed25519.pub) looks wrong")
    return pub


def api_copy_key(body):
    """Let this machine log in to the receiver with its SSH key, like ssh-copy-id.
    First tries the key alone (saving the receiver's host key if it is new). If that isn't enough, logs in once
    with the receiver's password, given to ssh through SSH_ASKPASS in the environment (never argv, never saved),
    and appends this machine's public key to the receiver's ~/.ssh/authorized_keys."""
    host = remember_ssh_host(norm_host(body.get("host", "")))
    password = str(body.get("password", ""))
    base = ["ssh", "-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=accept-new"]

    def try_key():
        return subprocess.run(base + ["-o", "BatchMode=yes", host, "true"], capture_output=True, text=True,
                              timeout=20, stdin=subprocess.DEVNULL)
    try:
        r = try_key()
    except subprocess.TimeoutExpired:
        raise ValueError("timed out connecting to " + host)
    if r.returncode == 0:
        return {"ok": True, "message": "Key login to the receiver already works"}
    err = r.stderr
    if "IDENTIFICATION HAS CHANGED" in err:
        raise ValueError(f"the receiver's host key has changed since this machine last connected (reinstalled? "
                         f"or a different machine at that address). If expected, remove the old key here with: "
                         f"ssh-keygen -R '[{host.rpartition('@')[2]}]:{load_sites()['base_port']}'")
    if "Permission denied" not in err:
        raise ValueError((err.strip() or "cannot reach " + host)[-300:])
    if "password" not in err and "keyboard-interactive" not in err:
        raise ValueError("the receiver only accepts SSH keys (password logins are off there). On the receiver, "
                         "turn on Setup > SSH password logins for a moment, or add this machine's key by hand")
    if not password:
        return {"ok": False, "need_password": True, "key": my_pubkey()}
    if len(password) > 256 or any(c in password for c in "\r\n\0"):
        raise ValueError("password: one line")
    pub = my_pubkey()
    q = shlex.quote(pub)
    # chmod: sshd ignores an authorized_keys (or ~/.ssh) that group or others can write to
    remote = ("umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && "
              "chmod go-w ~ ~/.ssh ~/.ssh/authorized_keys && "
              "if [ -s ~/.ssh/authorized_keys ] && [ -n \"$(tail -c1 ~/.ssh/authorized_keys)\" ]; then "
              "echo >> ~/.ssh/authorized_keys; fi && "
              f"{{ grep -qxF {q} ~/.ssh/authorized_keys || printf '%s\\n' {q} >> ~/.ssh/authorized_keys; }}")
    d = tempfile.mkdtemp(prefix="tui-askpass-")
    try:
        ask = os.path.join(d, "askpass")
        with open(os.open(ask, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700), "w") as f:
            f.write('#!/bin/sh\nprintf \'%s\\n\' "$TUI_SSH_PW"\n')
        env = dict(os.environ, SSH_ASKPASS=ask, SSH_ASKPASS_REQUIRE="force", TUI_SSH_PW=password)
        env.setdefault("DISPLAY", ":0")
        r = subprocess.run(base + ["-o", "BatchMode=no", "-o", "PubkeyAuthentication=no",
                                   "-o", "PreferredAuthentications=password,keyboard-interactive",
                                   "-o", "NumberOfPasswordPrompts=1", host, remote],
                           capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL, env=env)
    except subprocess.TimeoutExpired:
        raise ValueError("timed out logging in to " + host)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    if r.returncode != 0:
        if "Permission denied" in r.stderr:
            raise ValueError("wrong password (or that user may not log in with a password)")
        raise ValueError((r.stderr.strip() or "could not add the key")[-300:])
    if try_key().returncode != 0:
        raise ValueError("the key was added but key login still fails (check permissions of ~/.ssh on the receiver)")
    log.info("SSH key of this machine added on %s", host)
    return {"ok": True, "message": "SSH key copied; this machine now logs in to the receiver without a password"}


def api_dest(body):
    """Change the receiver (user@ip) and/or folder from the page, after testing it."""
    host = norm_host(body.get("host", ""))
    sites = load_sites()
    addr = host.rpartition("@")[2]
    x = next((x for x in sites["sites"] if addr and addr in (x["lan"], x["wan"])), None)
    if x and not direct(x, sites):
        raise ValueError(f"{x['alias'] or x['name']} and this machine both take no incoming connections, so files "
                         "can't go directly between them")
    host = remember_ssh_host(host)
    folder = str(body.get("folder", "")).strip().rstrip("/") or "/"
    if not folder.startswith("/") or any(c in folder for c in "\n\r\0"):
        raise ValueError("folder must be a full path starting with /")
    with LOCK:
        busy = [i for i in ITEMS if i["status"] in SORT_ACTIVE + ("queued",)]
    if busy:
        raise ValueError("transfers are queued or running; let them finish or clear them before changing "
                         "the destination")
    q = shlex.quote(folder)
    try:
        r = subprocess.run(["ssh", *SSH_OPTS, "-o", "ConnectTimeout=8", host,
                            f"mkdir -p {q} && t={q}/.write_test.$$ && : > \"$t\" && rm -f \"$t\" && "
                            f"df -Pk {q} | tail -1"],
                           capture_output=True, text=True, timeout=25)
    except subprocess.TimeoutExpired:
        raise ValueError("timed out connecting to " + host)
    if r.returncode != 0:
        err = r.stderr.strip()
        if r.returncode == 255 or "Permission denied (" in err or "Host key verification failed" in err:
            raise ValueError((err or "cannot reach receiver")[-300:])      # ssh itself failed: login / network
        raise ValueError(f"logged in, but cannot use the folder {folder} on the receiver: "
                         + (err or "write test failed")[-250:])
    with LOCK:
        CFG.host, CFG.remote_root = host, folder
        CFG.dest = f"{host}:{folder}"
        CFG.ssh_user, _, CFG.ssh_host = host.rpartition("@")
        MADE_DIRS.clear()
    try:
        with open(CFG.dest_file, "w") as f:
            json.dump({"host": host, "folder": folder}, f)
    except OSError:
        log.warning("could not save destination to %s", CFG.dest_file)
    remember_dest(host, folder)
    try:
        free = int(r.stdout.split()[3]) * 1024
    except (IndexError, ValueError):
        free = None
    HEALTH.update(ok=True, free=free, checked=time.time())
    log.info("destination changed to %s", CFG.dest)
    try:
        found = remote_shares(host)
    except ValueError:
        found = None
    threading.Thread(target=announce_to, args=(host,), daemon=True).start()
    return {"ok": True, "dest": CFG.dest, "host": host, "folder": folder, "found": found}


def recent_file():
    return os.path.abspath(CFG.state + ".recent")


def load_recent():
    d = read_json(recent_file(), [])
    return [x for x in d if isinstance(x, dict) and isinstance(x.get("host"), str)
            and isinstance(x.get("folder"), str)][:10] if isinstance(d, list) else []


def remember_dest(host, folder):
    """Receivers that worked (Connect succeeded), newest first, at most 10: the Receiver menu offers them.
    Each receiver + folder pair is its own entry, so changing the folder on a receiver adds a new one."""
    with LOCK:
        lst = [x for x in load_recent() if (x["host"], x["folder"]) != (host, folder)]
        lst.insert(0, {"host": host, "folder": folder, "t": int(time.time())})
        try:
            write_private(recent_file(), json.dumps(lst[:10]) + "\n")
        except OSError as e:
            log.warning("could not save the recent receivers: %s", e)


def recent_dests():
    sites = load_sites()["sites"]
    out = load_recent()
    if CFG.host and not any((x["host"], x["folder"]) == (CFG.host, CFG.remote_root) for x in out):
        out.insert(0, {"host": CFG.host, "folder": CFG.remote_root, "t": 0})
    for x in out:
        addr = x["host"].rpartition("@")[2]
        site = next((y for y in sites if addr in (y["lan"], y["wan"])), None)
        x["label"] = (site["alias"] or site["name"]) if site else ""
        x["current"] = (x["host"], x["folder"]) == (CFG.host, CFG.remote_root)
    return out[:10]


def health_loop():
    while True:
        if not CFG.host:
            HEALTH.update(ok=False, free=None, checked=time.time())
            time.sleep(5)
            continue
        q = shlex.quote(CFG.remote_root)
        r = ssh(f"mkdir -p {q} && df -Pk {q} | tail -1", timeout=20)
        ok, free = r.returncode == 0, None
        if ok:
            try:
                free = int(r.stdout.split()[3]) * 1024
            except (IndexError, ValueError):
                pass
        HEALTH.update(ok=ok, free=free, checked=time.time())
        time.sleep(30)


# ------------------------------------------------- plugged-in drives (headless)
BAD_FS = {"swap", "LVM2_member", "crypto_LUKS", "linux_raid_member", "zfs_member",
          "ddf_raid_member", "isw_raid_member"}


EFI_PART = {"c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "0xef"}     # GPT and MBR type of an EFI System partition


def list_devices():
    """Removable / USB partitions, mounted or not, from lsblk."""
    cols = "NAME,PATH,LABEL,SIZE,FSTYPE,MOUNTPOINTS,TRAN,HOTPLUG,TYPE,MODEL,PARTTYPE"
    data = None
    for c in (cols, cols.replace("MOUNTPOINTS", "MOUNTPOINT")):
        try:
            r = subprocess.run(["lsblk", "-J", "-b", "-o", c], capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                data = json.loads(r.stdout)
                break
        except (OSError, ValueError, subprocess.TimeoutExpired):
            continue
    if data is None:
        return []
    truthy = (True, 1, "1", "true", "True")
    out = []

    def walk(node, parent):
        par = parent or {}
        tran = node.get("tran") or par.get("tran")
        hot = node.get("hotplug") if node.get("hotplug") is not None else par.get("hotplug")
        fst = node.get("fstype")
        if (tran == "usb" or hot in truthy) and fst and fst not in BAD_FS \
                and node.get("type") in ("part", "disk"):
            mps = node.get("mountpoints") or [node.get("mountpoint")]
            mps = [m for m in mps if m]
            if (node.get("parttype") or "").lower() in EFI_PART and not mps:
                return          # the small EFI System partition macOS (and others) add in front: not for files
            out.append({"dev": node["path"], "label": node.get("label") or node.get("model") or node["name"],
                        "size": int(node.get("size") or 0), "fstype": fst,
                        "mountpoint": os.path.realpath(mps[0]) if mps else "",
                        "parent": par.get("path") or node["path"]})
        for ch in node.get("children") or []:
            walk(ch, node)

    for n in data.get("blockdevices", []):
        walk(n, None)
    return out


def udisks(args):
    try:
        r = subprocess.run(["udisksctl", *args, "--no-user-interaction"], capture_output=True,
                           text=True, timeout=60)
    except FileNotFoundError:
        raise ValueError("udisksctl not found: install the 'udisks2' package")
    except subprocess.TimeoutExpired:
        raise ValueError("timed out talking to udisks")
    if r.returncode != 0:
        msg = (r.stderr or r.stdout).strip()
        if "authoriz" in msg.lower():
            msg += " (needs the polkit rule described at the top of transfer_ui.py)"
        raise ValueError(msg or "udisksctl failed")
    return r.stdout.strip()


def api_mount(dev):
    d = next((x for x in list_devices() if x["dev"] == dev), None)
    if not d:
        raise ValueError("drive not found (unplugged?)")
    if d["mountpoint"]:
        return {"ok": True, "message": "already mounted"}
    return {"ok": True, "message": udisks(["mount", "-b", dev])}


def api_eject(dev):
    devs = list_devices()
    d = next((x for x in devs if x["dev"] == dev), None)
    if not d or not d["mountpoint"]:
        raise ValueError("drive is not mounted")
    with LOCK:
        if any(i.get("root") == d["mountpoint"] and i["status"] in SORT_ACTIVE + ("queued",) for i in ITEMS):
            raise ValueError("files from this drive are still queued or sending")
    udisks(["unmount", "-b", dev])
    try:  # power off the whole drive once none of its partitions stay mounted
        if not any(x["mountpoint"] and x["parent"] == d["parent"] and x["dev"] != dev for x in devs):
            udisks(["power-off", "-b", d["parent"]])
    except ValueError:
        pass
    return {"ok": True, "message": "Safe to unplug"}


# ------------------------------------------------- network shares (NAS, via root helper)
NETMOUNT = "/usr/local/sbin/transfer-netmount"
NETMOUNT_MARK = "# managed by transfer-ui (transfer-netmount)"
SHARE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_]{0,39}$")


def list_shares():
    """Network shares added from the page (systemd mount units written by the helper)."""
    mounted = {mp for mp, _ in detect_mounts()}
    out = []
    try:
        names = sorted(n for n in os.listdir("/etc/systemd/system") if n.startswith("mnt-") and n.endswith(".mount"))
    except OSError:
        names = []
    for n in names:
        try:
            with open(os.path.join("/etc/systemd/system", n)) as f:
                lines = f.read().splitlines()
        except OSError:
            continue
        if not lines or lines[0] != NETMOUNT_MARK:
            continue
        kv = dict(ln.split("=", 1) for ln in lines if "=" in ln and not ln.startswith("#"))
        where = kv.get("Where", "")
        is_on = where in mounted
        out.append({"name": where.rpartition("/")[2], "what": kv.get("What", ""), "path": where,
                    "mounted": is_on, "dead": is_on and not alive([where])[where]})
    return out


def netmount(args, payload=None, timeout=120):
    try:
        r = subprocess.run(["/usr/bin/sudo", "-n", NETMOUNT, *args], capture_output=True, text=True,
                           input=json.dumps(payload) if payload is not None else "", timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ValueError("timed out (is the server reachable?)")
    try:
        out = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
    except ValueError:
        out = {}
    if r.returncode != 0:
        msg = out.get("error") or r.stderr.strip()
        if not out.get("error") and ("password" in msg or "not allowed" in msg or "command not found" in msg
                                     or not os.path.exists(NETMOUNT)):
            msg = "mounting network shares is not set up on this machine (run install.sh again)"
        raise ValueError(msg or "failed")
    return out


# Lists a NAS's shares with Samba's client library (part of Ubuntu Desktop, used by the Files app). Runs as its own
# process, so a dead NAS or a library crash can't hurt the page; the login comes on stdin, never argv.
SMB_LIST_PY = r"""
import ctypes as C, json, os, sys
q = json.load(sys.stdin)
def out(**kw):
    print(json.dumps(kw), flush=True)
    os._exit(0)
try:
    L = C.CDLL("libsmbclient.so.0", use_errno=True)
except OSError:
    out(error="nolib")
class Dirent(C.Structure):
    _fields_ = [("type", C.c_uint), ("dirlen", C.c_uint), ("commentlen", C.c_uint), ("comment", C.c_char_p),
                ("namelen", C.c_uint), ("name", C.c_char * 1)]
AUTH = C.CFUNCTYPE(None, C.c_void_p, C.c_char_p, C.c_char_p, C.c_void_p, C.c_int, C.c_void_p, C.c_int,
                   C.c_void_p, C.c_int)
def put(buf, size, text):
    b = text.encode()[:size - 1] + b"\0"
    C.memmove(buf, b, len(b))
@AUTH
def auth(ctx, srv, shr, wg, wglen, un, unlen, pw, pwlen):
    if q["domain"]:
        put(wg, wglen, q["domain"])
    put(un, unlen, q["username"])
    put(pw, pwlen, q["password"])
def fn(name, res, *args):
    f = getattr(L, name)
    f.restype, f.argtypes = res, args
    return f
ctx = fn("smbc_new_context", C.c_void_p)()
fn("smbc_setDebug", None, C.c_void_p, C.c_int)(ctx, 0)
fn("smbc_setTimeout", None, C.c_void_p, C.c_int)(ctx, 8000)
fn("smbc_setFunctionAuthDataWithContext", None, C.c_void_p, AUTH)(ctx, auth)
# a wrong password must fail, not quietly show what a guest can see
fn("smbc_setOptionNoAutoAnonymousLogin", None, C.c_void_p, C.c_int)(ctx, 1)
if not fn("smbc_init_context", C.c_void_p, C.c_void_p)(ctx):
    out(error="init", errno=C.get_errno())
fn("smbc_set_context", C.c_void_p, C.c_void_p)(ctx)
d = fn("smbc_opendir", C.c_int, C.c_char_p)(("smb://" + q["server"] + "/").encode())
if d < 0:
    e = C.get_errno()
    out(error=os.strerror(e), errno=e)
rd, found = fn("smbc_readdir", C.POINTER(Dirent), C.c_uint), []
while True:
    p = rd(d)
    if not p:
        break
    if p.contents.type == 3:            # SMBC_FILE_SHARE (not printers or IPC$)
        name = C.string_at(C.addressof(p.contents) + Dirent.name.offset).decode("utf-8", "replace")
        found.append({"name": name, "comment": (p.contents.comment or b"").decode("utf-8", "replace")})
out(shares=found)
"""
SMB_SERVER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")   # same rules as the helper's add
SMB_SHARE_RE = re.compile(r"^[A-Za-z0-9._$-]+$")


def smb_shares(body):
    """Shares a NAS offers to this login, for the Add network share form. Nothing is mounted or saved."""
    q = {k: str(body.get(k, "")) for k in ("server", "username", "password", "domain")}
    for k in ("server", "username", "domain"):
        q[k] = q[k].strip()
    if not SMB_SERVER_RE.match(q["server"]):
        raise ValueError("give the NAS's IP address or host name first")
    if not q["username"] or not q["password"]:
        raise ValueError("fill in the NAS user and password first")
    if any(c in v for v in q.values() for c in "\r\n\0"):
        raise ValueError("the login must be one line")
    try:
        r = subprocess.run([sys.executable, "-I", "-c", SMB_LIST_PY], input=json.dumps(q), capture_output=True,
                           text=True, timeout=25)
        j = json.loads(r.stdout.strip().splitlines()[-1])
    except subprocess.TimeoutExpired:
        raise ValueError(f"{q['server']} did not answer in time")
    except (ValueError, IndexError):
        raise ValueError("could not read the list; type the share name instead")
    if "error" in j:
        code = j.get("errno")
        if j["error"] == "nolib":
            raise ValueError("libsmbclient is missing on this machine (sudo apt install libsmbclient0); "
                             "type the share name instead")
        if code in (errno.EACCES, errno.EPERM):
            raise ValueError("the NAS refused: wrong user or password, or this user may not list shares")
        if code in (errno.ETIMEDOUT, errno.ECONNREFUSED, errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ENOENT,
                    errno.ENODEV, errno.ECONNABORTED, errno.ECONNRESET):
            raise ValueError(f"no file sharing (SMB) answer from {q['server']}; check the address")
        raise ValueError(f"the NAS did not give a list ({j['error']}); type the share name instead")
    shares = [{"name": s["name"], "comment": s["comment"][:80], "ok": bool(SMB_SHARE_RE.match(s["name"]))}
              for s in j["shares"] if not s["name"].endswith("$")]
    return {"shares": sorted(shares, key=lambda s: s["name"].lower())}


def busy_under(path):
    with LOCK:
        return any(i["status"] in SORT_ACTIVE + ("queued",) and
                   (i["src"] == path or i["src"].startswith(path.rstrip("/") + "/")) for i in ITEMS)


def api_shares(action, body):
    if action == "list":
        return smb_shares(body)
    if action == "add":
        payload = {k: str(body.get(k, "")) for k in
                   ("server", "share", "name", "username", "password", "domain", "vers")}
        res = netmount(["add"], payload)
        where, note = res.get("path", ""), ""
        try:  # the share is mounted; can this user (who runs bbcp) actually write there?
            probe = os.path.join(where, f".transfer_write_test.{os.getpid()}")
            open(probe, "w").close()
            os.unlink(probe)
        except OSError as e:
            note = f" (mounted, but this machine's user cannot write there: {e.strerror}; " \
                   "check the NAS account's permissions on the share)"
        log.info("network share %s mounted at %s", res.get("what"), where)
        return {"ok": True, "path": where, "message": f"Mounted at {where}{note}"}
    if action == "forceunmount":
        # Any network share under /mnt or /media whose server stopped answering, added from the page or not.
        # Files being read from it fail; the folder stays (empty) and a page-added share can be mounted again.
        path = str(body.get("path", ""))
        if dict(detect_mounts()).get(path) not in NET_FS:
            raise ValueError("that is not a mounted network share")
        netmount(["forceunmount", path], timeout=60)
        with PROBE_LOCK:
            PROBES.pop(path, None)
        log.warning("network share at %s force-unmounted from the page", path)
        return {"ok": True, "message": f"{path} unmounted"}
    name = str(body.get("name", ""))
    if not SHARE_NAME_RE.match(name):
        raise ValueError("bad share name")
    if action in ("unmount", "remove") and busy_under(f"/mnt/{name}"):
        raise ValueError("files from this share are still queued or sending")
    if action not in ("mount", "unmount", "remove"):
        raise ValueError("unknown action")
    netmount([action, name])
    log.info("network share %s: %s", name, action)
    return {"ok": True, "message": {"mount": "Mounted", "unmount": "Unmounted", "remove": "Removed"}[action]}


# ------------------------------------------------------ SSH password logins (via root helper)
def ssh_window_check():
    """At start: if a password window ended while the machine was off or the timer was lost, close it."""
    time.sleep(10)
    if not os.path.exists(NETMOUNT):
        return
    try:
        st = netmount(["sshpw", "status"], timeout=30)
        if st.get("passwords") and st.get("expires") and st["expires"] <= st.get("now", time.time()):
            netmount(["sshpw", "expire"], timeout=60)
            log.warning("SSH password logins were still on after their window ended; turned them off")
    except ValueError:
        pass                    # helper from before this feature, or no sudo rule: nothing to check


def api_ssh(body=None):
    def call(args, timeout):
        try:
            return netmount(args, timeout=timeout)
        except ValueError as e:
            if str(e).startswith("usage:"):     # helper from before this feature
                raise ValueError("needs the updated helper on this machine (run install.sh again)")
            raise
    if body is None:
        return call(["sshpw", "status"], 30)
    on = bool(body.get("passwords"))
    res = call(["sshpw", "on" if on else "off"], 60)
    log.warning("SSH password logins turned %s from the page", "on" if on else "off")
    return res


# ------------------------------------------------- sites (shared list), peer token, site switcher
# One list of all sites (up to a handful of machines that send to each other), the same on every machine.
# Edited on any machine; "Sync" sends the newest version (highest "version") to all of them over SSH.
CONF_DIR = os.path.expanduser("~/.config/transfer-ui")
SITES_FILE = os.path.join(CONF_DIR, "sites.json")
TOKEN_FILE = os.path.join(CONF_DIR, "peer_token")
SITE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
ADDR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")
SITES_LOCK = threading.Lock()
SITE_PATH_RE = re.compile(r"^/site/([A-Za-z0-9][A-Za-z0-9_-]{0,31})(/.*)?$")
TUNNELS = {}                    # site name -> {"proc", "port", "args"}
TUNNEL_LOCK = threading.Lock()
PEER_TOKENS = {}                # site name -> that site's peer token (read over ssh)


def html_escape(t):
    return str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("'", "&#39;")


def read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_private(path, text):
    path = os.path.abspath(path)            # a bare file name (relative --state) has no folder part
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def peer_token():
    """Random token other sites use when they relay this page (they read it over ssh, so only machines that can
    already log in here as this user can use it). Accepted only on connections from 127.0.0.1 (the tunnel)."""
    tok = ""
    try:
        with open(TOKEN_FILE) as f:
            tok = f.read().strip()
    except OSError:
        pass
    if len(tok) < 32:
        tok = secrets.token_urlsafe(32)
        write_private(TOKEN_FILE, tok + "\n")
    return tok


def my_addresses():
    ips = set()
    try:
        r = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True, text=True, timeout=5)
        for ln in r.stdout.splitlines():
            p = ln.split()
            if len(p) > 3 and p[2] in ("inet", "inet6"):
                ips.add(p[3].split("/")[0])
    except (OSError, subprocess.TimeoutExpired):
        pass
    return ips


def clean_sites(data):
    """Check a sites list (from the page or from another site) and return it in standard form."""
    if not isinstance(data, dict) or not isinstance(data.get("sites"), list):
        raise ValueError("bad sites list")
    base = int(data.get("base_port", 5030))
    if not 1024 <= base <= 65533:
        raise ValueError("base port must be 1024 to 65533 (it uses base, base+1 and base+2)")
    out, names = [], set()
    for x in data["sites"][:16]:
        name = str(x.get("name", "")).strip()
        user = str(x.get("user", "")).strip() or "ustv"
        lan, wan = str(x.get("lan", "")).strip(), str(x.get("wan", "")).strip()
        if not SITE_NAME_RE.match(name):
            raise ValueError(f"site name '{name}': letters, digits, _ and - only (up to 32)")
        if name.lower() in names:
            raise ValueError(f"two sites are called {name}")
        if not re.match(r"^[A-Za-z0-9._-]{1,32}$", user):
            raise ValueError(f"{name}: bad user name")
        for a in (lan, wan):
            if a and not ADDR_RE.match(a):
                raise ValueError(f"{name}: bad address {a}")
        if not (lan or wan):
            raise ValueError(f"{name}: give a LAN or a WAN (public) address")
        alias = " ".join(str(x.get("alias") or "").split())[:40]          # friendly name shown on the page
        if any(ord(c) < 32 or c in "<>" for c in alias):
            raise ValueError(f"{name}: the alias may not contain < > or control characters")
        names.add(name.lower())
        out.append({"name": name, "alias": alias, "user": user, "lan": lan, "wan": wan,
                    "nat": bool(x.get("nat")),          # takes no incoming connections: keeps tunnels out
                    "t": int(x.get("t") or 0)})                        # last change (ms), for merging
    removed = {}                                                       # name -> when removed (ms)
    rm = data.get("removed")
    for k, v in (rm.items() if isinstance(rm, dict) else []):
        if SITE_NAME_RE.match(str(k)) and isinstance(v, (int, float)) and v > time.time() * 1000 - 90 * 86400e3:
            removed[str(k).lower()] = int(v)
    return {"version": int(data.get("version", 0)), "base_port": base, "base_t": int(data.get("base_t") or 0),
            "sites": out, "removed": removed}


SITE_FIELDS = ("alias", "user", "lan", "wan", "nat")


def now_ms():
    return int(time.time() * 1000)


def merge_lists(lists):
    """Combine sites lists from several machines: per site the most recently changed entry wins; a removal
    wins over entries older than it. So edits made on different sites don't overwrite each other."""
    removed, best, rank, order = {}, {}, {}, []
    for d in lists:
        for k, t in d.get("removed", {}).items():
            removed[k] = max(t, removed.get(k, 0))
        for x in d["sites"]:
            k = x["name"].lower()
            r = (x["t"], d["version"])          # equal times (entries saved before times were kept): newer list
            if k not in best:
                order.append(k)
            if k not in best or r > rank[k]:
                best[k], rank[k] = x, r
    base = max(lists, key=lambda d: d.get("base_t", 0))
    return {"version": max(d["version"] for d in lists), "base_port": base["base_port"],
            "base_t": base.get("base_t", 0),
            "sites": [best[k] for k in order if best[k]["t"] > removed.get(k, -1)],
            "removed": {k: t for k, t in removed.items() if k not in best or best[k]["t"] <= t}}


def same_list(a, b):
    key = lambda d: json.dumps([d["base_port"], sorted(d["sites"], key=lambda x: x["name"].lower()),
                                d.get("removed", {})], sort_keys=True)                   # order doesn't matter
    return key(a) == key(b)


def load_sites():
    try:
        return clean_sites(read_json(SITES_FILE, {"version": 0, "base_port": 5030, "sites": []}))
    except (ValueError, TypeError):
        return {"version": 0, "base_port": 5030, "base_t": 0, "sites": [], "removed": {}}


def save_sites(data):
    """Write the list here (caller holds SITES_LOCK) and sync it to the other sites a moment later."""
    write_private(SITES_FILE, json.dumps({**data, "version": max(data["version"], now_ms())}, indent=1) + "\n")
    SYNC["due"] = time.time() + 3


def self_site(sites, mine=None):
    mine = my_addresses() if mine is None else mine
    host = socket.gethostname().lower()
    for x in sites["sites"]:
        if x["lan"] in mine or x["wan"] in mine:
            return x
    return next((x for x in sites["sites"] if x["name"].lower() == host), None)


NET_STATE_FILE = "/etc/transfer-ui/wan.json"     # written by the root helper (net apply/keep/revert)
_NET_CACHE = {"mtime": None, "cur": None}


def net_current():
    """The network mode in force now: {"mode", "iface", "base", "peers"} (a pending test counts)."""
    try:
        mt = os.stat(NET_STATE_FILE).st_mtime_ns
    except OSError:
        return {"mode": "lan", "iface": "", "base": load_sites()["base_port"], "peers": []}
    if _NET_CACHE["mtime"] != mt:
        st = read_json(NET_STATE_FILE, {})
        cur = st.get("pending") or st.get("kept") or {}
        _NET_CACHE.update(mtime=mt, cur={"mode": cur.get("mode", "lan"), "iface": cur.get("iface", ""),
                                         "base": int(cur.get("base", 5030)), "peers": cur.get("peers", [])})
    return _NET_CACHE["cur"]


def wan_mode():
    return net_current()["mode"] == "wan"


def sync_own_nat():
    """"No incoming connections" follows this machine's kept network mode: LAN means no port forwards and no
    public IP (a machine that has either is put in DNAT or WAN to protect it), so the others can't
    connect to it and it keeps tunnels to them instead. DNAT and WAN mean they can. Only this machine's
    own entry is set; the change syncs like any edit (and undoes a different value pushed by another site)."""
    st = read_json(NET_STATE_FILE, {}) if os.path.exists(NET_STATE_FILE) else {}
    mode = (st.get("kept") or {}).get("mode", "lan")
    if mode == "lan" and getattr(CFG, "net_test", False):
        mode = "test"                    # Test: LAN firewall-wise, but the others connect directly (bench)
    want = mode == "lan"
    with SITES_LOCK:
        sites = load_sites()
        me = self_site(sites)
        if not me or me["nat"] == want:
            return
        me["nat"], me["t"] = want, now_ms()
        save_sites(sites)
    log.info("this site (%s) now %s incoming connections (%s mode)", me["name"], "takes no" if want else "takes",
             mode.replace("ports", "DNAT").upper())


_ON_LINK = {}                   # address -> (directly reachable?, when checked)


def on_link(addr):
    """True if <addr> is on one of this machine's own networks (its route has no gateway), so a site's LAN address
    is only used from the same LAN. Names (not IPs) count as reachable."""
    try:
        ipaddress.ip_address(addr)
    except ValueError:
        return True
    hit = _ON_LINK.get(addr)
    if hit and time.time() - hit[1] < 60:
        return hit[0]
    try:
        r = subprocess.run(["ip", "-o", "route", "get", addr], capture_output=True, text=True, timeout=5)
        ok = r.returncode == 0 and " via " not in r.stdout
    except (OSError, subprocess.TimeoutExpired):
        ok = True               # can't tell (no ip command): keep the old choice
    _ON_LINK[addr] = (ok, time.time())
    return ok


def site_ssh(x, sites=None):
    """(user@address, port) for reaching site x from here: its public (WAN) address on the base port in WAN mode
    (or when it has no LAN address, or that address is not on one of this machine's networks), otherwise its LAN
    address; always on the base port, which every site
    redirects to its sshd. ~/.ssh/config.d/transfer-ui.conf gives plain "ssh <address>" (bbcp too) the same port."""
    sites = sites or load_sites()
    if x["wan"] and (wan_mode() or not x["lan"] or not on_link(x["lan"])):
        return f"{x['user']}@{x['wan']}", sites["base_port"]
    return f"{x['user']}@{x['lan']}", sites["base_port"]          # every site address uses the base port


def site_ssh_args(x, sites=None):
    host, port = site_ssh(x, sites)
    if via_tunnel(x, sites):
        return [host]           # ~/.ssh/config.d/transfer-ui.conf sends this address into the site's tunnel
    return ["-p", str(port), host] if port != 22 else [host]


# --------------------------------------- sites that take no incoming connections (no port forwarding)
# Such a site (A, "nat" in its entry) keeps an SSH connection open to every other site (B) with a reverse forward:
# B's 127.0.0.1:<tunnel_port(A)> leads to A's sshd. B's ssh config sends A's addresses there, so B's page, sync,
# site switcher and transfers reach A as usual. Data can't go to A, so B starts bbcp *on A* (through the tunnel)
# with -z: A pulls the file from B's base+1 port (A connects out; B must take incoming connections).
RTUNNELS = {}                   # on A: other site name -> {"proc", "args", "start", "err", "up"}
RTUNNEL_LOCK = threading.Lock()


def tunnel_port(name):
    """Port on the other sites' loopback that leads to site <name>'s sshd (the same on every site)."""
    return 20000 + zlib.crc32(name.lower().encode()) % 20000


def via_tunnel(x, sites=None):
    """True if this machine reaches site x through the tunnel x keeps to it."""
    if not x.get("nat"):
        return False
    me = self_site(sites or load_sites())
    return bool(me) and me["name"] != x["name"] and not me.get("nat")


def direct(x, sites=None):
    """False if this machine and site x both take no incoming connections: they can't connect to each other
    (sync and sending skip the pair; the site switcher goes through an open site, see switch_routes)."""
    me = self_site(sites or load_sites())
    return not (me and x.get("nat") and me.get("nat") and me["name"] != x["name"])


def switch_routes(x, sites):
    """ssh arguments for reaching site x's sshd for the site switcher: direct, or (both sites take no incoming
    connections) through each open site in turn, into the tunnel x keeps to it."""
    if direct(x, sites):
        return [site_ssh_args(x, sites)]
    me = self_site(sites)
    out = []
    for y in sites["sites"]:
        if y.get("nat") or y["name"] in (x["name"], me["name"]):
            continue
        host, port = site_ssh(y, sites)
        out.append(["-J", f"{host}:{port}", "-p", str(tunnel_port(x["name"])),
                    "-o", f"HostKeyAlias=transfer-ui-{x['name']}", "-o", "CheckHostIP=no",
                    "-o", "StrictHostKeyChecking=accept-new", f"{x['user']}@127.0.0.1"])
    return out


ADD_KEY_SH = ('umask 077; mkdir -p ~/.ssh; IFS= read -r k; case "$k" in "ssh-ed25519 "*) ;; *) exit 3;; esac; '
              'grep -qxF "$k" ~/.ssh/authorized_keys 2>/dev/null || printf "%s\\n" "$k" >> ~/.ssh/authorized_keys')


def key_via(route, x):
    """Put this machine's key on site x through the open site in <route> (which can already log in to x through
    x's tunnel). It doesn't widen trust: this machine can already log in to that open site, and it to x."""
    jump = route[1].rsplit(":", 1)
    inner = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-p", str(tunnel_port(x["name"])),
             "-o", f"HostKeyAlias=transfer-ui-{x['name']}", "-o", "CheckHostIP=no",
             "-o", "StrictHostKeyChecking=accept-new", f"{x['user']}@127.0.0.1", ADD_KEY_SH]
    r = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-p", jump[1], jump[0],
                        " ".join(shlex.quote(a) for a in inner)], input=my_pubkey() + "\n",
                       capture_output=True, text=True, timeout=30)
    if r.returncode == 0:
        log.info("added this machine's key on %s through %s", x["name"], jump[0])
    return r.returncode == 0


def tunnel_listening(name):
    try:
        with socket.create_connection(("127.0.0.1", tunnel_port(name)), timeout=0.5):
            return True
    except OSError:
        return False


# The tunnel's command on the other site notes its sshd session ($PPID, owned by the page user) in
# ~/.config/transfer-ui/rtun/<name>.<pid>. After a dropped connection that session can hold the port for a long
# time; STALE_TUNNEL_SH ends it (only sshd processes of this user), so the new tunnel can take the port.
RTUN_DIR = "~/.config/transfer-ui/rtun"
RTUN_SH = "d=" + RTUN_DIR + "; mkdir -p $d; : > $d/{name}.$PPID; exec sleep infinity"
STALE_TUNNEL_SH = ("for f in " + RTUN_DIR + "/{name}.*; do [ -e \"$f\" ] || continue; p=${{f##*.}}; "
                   "if [ \"$(stat -c %u /proc/$p 2>/dev/null)\" = \"$(id -u)\" ]; then "
                   "case \"$(cat /proc/$p/comm 2>/dev/null)\" in sshd*) kill \"$p\" && echo \"$p\";; esac; fi; "
                   "rm -f \"$f\"; done")


def rtunnel_loop():
    """On a site marked "no incoming connections": keep a reverse tunnel to every other site that takes them."""
    time.sleep(8)
    wait = {}
    while True:
        try:
            sites = load_sites()
            me = self_site(sites)
            want = {}
            if me and me.get("nat"):
                for x in sites["sites"]:
                    if x["name"] != me["name"] and not x.get("nat"):
                        want[x["name"]] = site_ssh_args(x, sites)
            with RTUNNEL_LOCK:
                for name in list(RTUNNELS):
                    t = RTUNNELS[name]
                    if name not in want or t["args"] != want[name]:
                        if t["proc"] and t["proc"].poll() is None:
                            stop_tool(t["proc"])
                        del RTUNNELS[name]
            for name, args in want.items():
                with RTUNNEL_LOCK:
                    t = RTUNNELS.get(name)
                if t and t["proc"] and t["proc"].poll() is None:
                    if not t["up"] and time.time() - t["start"] > 4:
                        t["up"], t["err"] = True, ""
                        log.info("tunnel to %s is up (its port %d leads here)", name, tunnel_port(me["name"]))
                    continue
                if t and t["proc"]:                     # ended: note why, then try again after a pause
                    err = (t["proc"].stderr.read() or b"").decode(errors="replace").strip()
                    t["proc"], t["up"] = None, False
                    t["err"] = err.splitlines()[-1][-200:] if err else "connection closed"
                    log.warning("tunnel to %s ended: %s", name, t["err"])
                    if "forwarding failed" in err:      # its old session still holds the port there
                        subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", *args,
                                        STALE_TUNNEL_SH.format(name=me["name"])],
                                       capture_output=True, timeout=20, stdin=subprocess.DEVNULL)
                    wait[name] = time.time() + min(60, 5 + 10 * t.get("fails", 0))
                    t["fails"] = t.get("fails", 0) + 1
                if time.time() < wait.get(name, 0):
                    continue
                proc = subprocess.Popen(
                    ["ssh", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
                     "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3", "-o", "ControlMaster=no",
                     "-o", "ControlPath=none", "-o", "ConnectTimeout=10",
                     "-R", f"127.0.0.1:{tunnel_port(me['name'])}:127.0.0.1:22", *args,
                     RTUN_SH.format(name=me["name"])],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                    start_new_session=True)
                with RTUNNEL_LOCK:
                    old = RTUNNELS.get(name) or {}
                    RTUNNELS[name] = {"proc": proc, "args": args, "start": time.time(), "up": False,
                                      "err": old.get("err", ""), "fails": old.get("fails", 0) if not old.get(
                                          "up") else 0}
            for name, t in RTUNNELS.items():
                if t["up"]:
                    t["fails"] = 0
        except Exception:  # noqa: BLE001  (never stop the keeper)
            log.exception("tunnel keeper")
        time.sleep(2)


def tunnel_note(x, sites, me):
    """Short state of the tunnel between this machine and site x, for the Sites list ("" if none)."""
    if not me or x["name"] == me["name"]:
        return ""
    if me.get("nat") and not x.get("nat"):
        t = RTUNNELS.get(x["name"])
        if t and t["up"]:
            return "tunnel up"
        return "tunnel down" + (": " + t["err"] if t and t["err"] else " (starting)")
    if via_tunnel(x, sites):
        return "reached through its tunnel: " + ("up" if tunnel_listening(x["name"]) else "down")
    if x.get("nat") and me.get("nat"):
        return "no direct connection (both take no incoming connections): site switcher only, through an open site"
    return ""


def receiver_site():
    """The receiver's site entry when it is reached through its tunnel (takes no incoming connections), else None."""
    sites = load_sites()
    x = next((x for x in sites["sites"] if CFG.ssh_host and CFG.ssh_host in (x["lan"], x["wan"])), None)
    return x if x and via_tunnel(x, sites) else None


def pull_address():
    """user@address the tunnelled receiver uses to fetch from this machine (its own outgoing connection)."""
    me = self_site(load_sites())
    if not me or not (me["wan"] or me["lan"]):
        raise ValueError("this machine needs its own entry in Setup > Sites (with its WAN address) to send to a "
                         "site that takes no incoming connections")
    return f"{me['user']}@{me['wan'] or me['lan']}"


def remote_wrapped(cmd):
    """Shell command for the receiver that runs <cmd> in its own process group and kills that group when the
    ssh connection goes away (Cancel here kills ssh; the copy there must stop too). ssh's stdin must stay open."""
    return ("exec 3<&0; setsid " + cmd + " </dev/null & p=$!; "
            "{ cat <&3 >/dev/null; kill -KILL -- -$p; } >/dev/null 2>&1 & w=$!; "
            "wait $p; rc=$?; kill $w 2>/dev/null; exit $rc")


def site_label(name):
    x = next((x for x in load_sites()["sites"] if x["name"] == name), None)
    return (x["alias"] or x["name"]) if x else name


def find_site(name):
    sites = load_sites()
    x = next((s for s in sites["sites"] if s["name"] == name), None)
    if not x:
        raise ValueError(f"no site called {name}")
    me = self_site(sites)
    if me and me["name"] == name:
        raise ValueError(f"{name} is this machine")
    return x, sites


def my_site_addrs():
    """Addresses offered in the Sites editor for this machine's own entry: LAN = private IPv4 on each network
    port; WAN = the detected public IP (the router's, behind NAT) plus any public IPv4 on a port itself."""
    lan, wan = [], []
    for i in list_ifaces():
        for a in i["addrs"]:
            try:
                ip = ipaddress.ip_address(a)
            except ValueError:
                continue
            if ip.version != 4 or ip.is_loopback or ip.is_link_local:
                continue
            (lan if ip.is_private else wan).append({"ip": a, "label": i["name"] + ("" if i["up"] else " · down")})
    pub = public_ip()
    if pub:
        wan = [{"ip": pub, "label": "detected public IP"}] + [x for x in wan if x["ip"] != pub]
    return {"lan": lan, "wan": wan}


def api_sites():
    sites = load_sites()
    me = self_site(sites)
    out = []
    for x in sites["sites"]:
        host, port = site_ssh(x, sites)
        out.append({**x, "reach": host, "ssh_port": port, "self": bool(me and x["name"] == me["name"]),
                    "tunnel": tunnel_note(x, sites, me), "via_tunnel": via_tunnel(x, sites),
                    "direct": direct(x, sites)})
    return {**sites, "sites": out, "self": me["name"] if me else None, "mode": net_current()["mode"],
            "my_addrs": my_site_addrs(),
            "sync": SYNC["last"],
            "hostname": socket.gethostname()}


def api_sites_save(body):
    """Save an edited list here (new version number). Sync sends it to the others."""
    new = clean_sites({**body, "version": now_ms()})
    with SITES_LOCK:
        old, t = load_sites(), now_ms()
        prev = {x["name"].lower(): x for x in old["sites"]}
        for x in new["sites"]:
            o = prev.get(x["name"].lower())
            x["nat"] = o["nat"] if o else False      # set by each site itself from its network mode
            x["t"] = o["t"] if o and all(o[f] == x[f] for f in SITE_FIELDS) else t
        keep = {x["name"].lower() for x in new["sites"]}
        removed = {**old["removed"], **{k: t for k in prev if k not in keep}}
        for k in keep:
            removed.pop(k, None)
        base_t = old["base_t"] if new["base_port"] == old["base_port"] else t
        data = {**new, "base_t": base_t, "removed": removed}
        save_sites(data)
    log.info("sites list saved (%d sites)", len(data["sites"]))
    return api_sites()


SYNC = {"due": time.time() + 20, "last": None}      # next automatic sync; result of the last one


def sync_error(name, err):
    if "Permission denied (publickey" in err:
        return (f"this machine has no SSH key on {name} yet, so it can't send changes there ({name} still picks "
                f"them up when it syncs). Fix: on {name} open Setup > SSH password logins > Turn on, then "
                f"Connect to {name} from this machine once.")
    return err[-200:]


def sync_sites():
    """Fetch every other site's list, merge them all (see merge_lists), and send the result to every site whose
    list differs. Runs a few seconds after a change here, every 2 minutes, and from the Sync button."""
    sites = load_sites()
    me = self_site(sites)
    # Sites this one can't connect to (both take no incoming connections) get the changes through the others.
    others = [x for x in sites["sites"] if (not me or x["name"] != me["name"]) and direct(x, sites)]
    lists, theirs, report = [sites], {}, {}
    for x in others:
        try:
            r = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", *site_ssh_args(x, sites),
                                "cat ~/.config/transfer-ui/sites.json 2>/dev/null || echo '{}'"],
                               capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
            if r.returncode != 0:
                report[x["name"]] = sync_error(x["name"], r.stderr.strip() or "cannot reach")
                continue
            try:
                theirs[x["name"]] = clean_sites(json.loads(r.stdout or "{}"))
                lists.append(theirs[x["name"]])
            except (ValueError, TypeError):
                theirs[x["name"]] = None
            report[x["name"]] = "ok"
        except subprocess.TimeoutExpired:
            report[x["name"]] = "timed out"
    with SITES_LOCK:
        cur = load_sites()                      # it may have changed while we were fetching
        merged = merge_lists([cur] + lists[1:])
        if not same_list(merged, cur):
            write_private(SITES_FILE, json.dumps({**merged, "version": now_ms()}, indent=1) + "\n")
    text = json.dumps(merged, indent=1) + "\n"
    me = self_site(merged)
    for x in [x for x in merged["sites"] if (not me or x["name"] != me["name"]) and direct(x, merged)]:
        if report.get(x["name"], "ok") != "ok" or (theirs.get(x["name"]) and same_list(theirs[x["name"]], merged)):
            continue
        try:
            r = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", *site_ssh_args(x, merged),
                                "umask 077; mkdir -p ~/.config/transfer-ui && f=~/.config/transfer-ui/sites.json && "
                                "cat > \"$f.new\" && mv -f \"$f.new\" \"$f\""],
                               input=text, capture_output=True, text=True, timeout=20)
            report[x["name"]] = "ok" if r.returncode == 0 else sync_error(x["name"], r.stderr.strip()
                                                                          or "could not write")
        except subprocess.TimeoutExpired:
            report[x["name"]] = "timed out"
    SYNC["last"] = {"t": int(time.time()), "report": report}
    if any(v != "ok" for v in report.values()):
        log.info("sites list sync: %s", report)
    return report


def sync_loop():
    while True:
        time.sleep(1)
        if time.time() < SYNC["due"]:
            continue
        SYNC["due"] = time.time() + 120
        try:
            sync_sites()
        except Exception:  # noqa: BLE001
            log.exception("sites sync failed")


def api_sites_sync(_body):
    report = sync_sites()
    SYNC["due"] = time.time() + 120
    return {**api_sites(), "report": report}


# ------------------------------------------------------ LAN / WAN mode (firewall through the root helper)
SSH_CONF_D = os.path.expanduser("~/.ssh/config.d/transfer-ui.conf")
SSH_USER_CONF = os.path.expanduser("~/.ssh/config")
SSH_INCLUDE = "Include config.d/transfer-ui.conf"


def wan_hosts(sites):
    """Every other site's WAN address (as typed: IP or name)."""
    me = self_site(sites)
    return [x["wan"] for x in sites["sites"] if x["wan"] and not (me and x["name"] == me["name"])]


def wan_peers(sites):
    """(IP addresses the firewall lets in: every address of every other site, WAN addresses it cannot use
    because they are not IPs). LAN addresses count too: a site may reach this one through a private link."""
    ips, bad = [], []
    me = self_site(sites)
    for x in sites["sites"]:
        if x["lan"] and not (me and x["name"] == me["name"]):
            try:
                ips.append(str(ipaddress.ip_address(x["lan"])))
            except ValueError:
                pass
    for a in wan_hosts(sites):
        try:
            ips.append(str(ipaddress.ip_address(a)))
        except ValueError:
            bad.append(a)
    return sorted(set(ips)), bad


SSH_HOSTS_FILE = os.path.join(CONF_DIR, "ssh_hosts.json")   # receivers typed on this page (not in Sites yet)
SSH_HOSTS_LOCK = threading.Lock()


def site_hosts(sites):
    """Every address of every other site, plus every receiver typed on this page: all of them are reached on the
    base port (each machine redirects it to its own sshd), so site-to-site SSH never uses port 22."""
    me = self_site(sites)
    out = {a for x in sites["sites"] if not (me and x["name"] == me["name"]) for a in (x["lan"], x["wan"]) if a}
    typed = read_json(SSH_HOSTS_FILE, [])
    out |= set(typed) if isinstance(typed, list) else set()
    return sorted(a for a in out - my_addresses() if ADDR_RE.match(a))


def remember_ssh_host(host):
    """A receiver typed on the page (user@addr): reach it on the base port from now on, before connecting."""
    addr = host.rpartition("@")[2]
    with SSH_HOSTS_LOCK:
        known = read_json(SSH_HOSTS_FILE, [])
        known = known if isinstance(known, list) else []
        if addr not in known and ADDR_RE.match(addr):
            write_private(SSH_HOSTS_FILE, json.dumps((known + [addr])[-64:]) + "\n")
        write_ssh_config(load_sites())
    return host


def write_ssh_config(sites):
    """Make ssh (and bbcp, which runs ssh) use the base port for every other site and every receiver."""
    hosts = site_hosts(sites)
    tun = [x for x in sites["sites"] if via_tunnel(x, sites)]
    if not hosts and not tun and not os.path.exists(SSH_CONF_D):
        return
    text = ("# managed by transfer-ui: other sites and receivers are reached on the transfer SSH port, which\n"
            "# each machine redirects to its own sshd (so site-to-site SSH never needs port 22). Rewritten when\n"
            "# the sites list changes. accept-new: the port-22 host key entry doesn't cover [host]:port.\n")
    for x in tun:               # sites with no incoming connections: through the tunnel they keep to this machine
        addrs = [a for a in (x["lan"], x["wan"]) if a]
        hosts = [h for h in hosts if h not in addrs]
        text += (f"# {x['name']} takes no incoming connections: its tunnel to this machine\n"
                 "Host " + " ".join(addrs) + f"\n    HostName 127.0.0.1\n    Port {tunnel_port(x['name'])}\n"
                 f"    HostKeyAlias transfer-ui-{x['name']}\n    CheckHostIP no\n"
                 "    StrictHostKeyChecking accept-new\n")
    if hosts:
        text += ("Host " + " ".join(hosts) + f"\n    Port {sites['base_port']}\n"
                 "    StrictHostKeyChecking accept-new\n")
    try:
        with open(SSH_CONF_D) as f:
            same = f.read() == text
    except OSError:
        same = False
    os.makedirs(os.path.dirname(SSH_CONF_D), mode=0o700, exist_ok=True)
    os.chmod(os.path.dirname(os.path.dirname(SSH_CONF_D)), 0o700)
    if not same:
        write_private(SSH_CONF_D, text)
    try:
        with open(SSH_USER_CONF) as f:
            old = f.read()
    except FileNotFoundError:
        old = ""
    if SSH_INCLUDE not in old.splitlines():
        # Include must come before any Host block, or it only applies inside that block.
        write_private(SSH_USER_CONF, SSH_INCLUDE + "\n\n" + old)
        log.info("added '%s' to the top of %s", SSH_INCLUDE, SSH_USER_CONF)


def list_ifaces():
    try:
        r = subprocess.run(["ip", "-j", "addr", "show"], capture_output=True, text=True, timeout=5)
        data = json.loads(r.stdout or "[]")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return []
    out = []
    for d in data:
        if d.get("ifname") in (None, "lo") or "LOOPBACK" in d.get("flags", []):
            continue
        addrs = [a["local"] for a in d.get("addr_info", [])
                 if a.get("family") == "inet" or (a.get("family") == "inet6" and a.get("scope") == "global")]
        out.append({"name": d["ifname"], "up": d.get("operstate") == "UP", "addrs": addrs})
    return out


def net_helper(args, payload=None):
    try:
        return netmount(["net", *args], payload, timeout=60)
    except ValueError as e:
        if str(e).startswith("usage:"):
            raise ValueError("needs the updated helper on this machine (run install.sh again)")
        raise


def is_public(addr):
    try:
        return ipaddress.ip_address(addr).is_global
    except ValueError:
        return False


def route_dev(addr):
    """The network port this machine sends to <addr> through ("" if unknown)."""
    try:
        r = subprocess.run(["ip", "-o", "route", "get", addr], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    m = re.search(r"\bdev (\S+)", r.stdout)
    return m.group(1) if m and r.returncode == 0 else ""


def api_net(local_ip=""):
    sites = load_sites()
    peers, bad = wan_peers(sites)
    me = self_site(sites)
    ifaces = list_ifaces()
    try:
        st = net_helper(["status"])
    except ValueError as e:
        st = {"error": str(e)}
    names = {ip: x["alias"] or x["name"] for x in sites["sites"] for ip in (x["lan"], x["wan"]) if ip}
    return {**st, "ifaces": ifaces, "base": sites["base_port"], "peers_wanted": peers,
            "peer_names": {ip: names.get(ip, "") for ip in peers}, "not_ip": bad,
            "self": me["name"] if me else None, "self_wan": me["wan"] if me else "", "test": CFG.net_test,
            # WAN mode needs replies to the internet to leave by the WAN port: a second port with its own
            # default gateway (seen 2026-12-17: a 1G port switched on) sends them out there, and every
            # connection to the WAN address times out. Checked for the internet and each public peer.
            "routes": {ip: route_dev(ip) for ip in ["1.1.1.1"] + [p for p in peers if is_public(p)]},
            "via_iface": next((i["name"] for i in ifaces if local_ip in i["addrs"]), "")}


def api_net_set(body, local_ip=""):
    action = body.get("action")
    if action in ("keep", "revert"):
        st = net_helper([action])
        log.warning("network mode: %s (%s mode now)", action, (st.get("kept") or {}).get("mode"))
        return api_net(local_ip)
    if action != "apply":
        raise ValueError("unknown action")
    mode, iface = body.get("mode"), str(body.get("iface") or "")
    if mode in ("lan", "test"):
        # Test is LAN as far as the firewall goes (the helper only knows LAN); it differs only in "no incoming
        # connections" (off). Between LAN and Test nothing changes in the firewall, so no trial minute.
        was = CFG.net_test
        CFG.net_test = mode == "test"
        save_settings()
        if was != CFG.net_test:
            log.warning("network mode: %s (others %s)", "TEST" if CFG.net_test else "LAN",
                        "connect directly" if CFG.net_test else "reach this machine through its tunnels")
        try:
            st = net_helper(["status"])
        except ValueError:
            st = {}
        if not st.get("pending") and (st.get("kept") or {}).get("mode", "lan") == "lan":
            return api_net(local_ip)
        mode = "lan"
    sites = load_sites()
    peers, _bad = wan_peers(sites)
    if mode == "wan":
        via = next((i for i in list_ifaces() if local_ip in i["addrs"]), None)
        if via and via["name"] == iface:
            raise ValueError(f"this page is open through {iface} ({local_ip}), so WAN mode on that port would "
                             "cut you off. Pick the port that has the public address, or open the page through "
                             "the LAN port.")
    st = net_helper(["apply"], {"mode": mode, "iface": iface, "base": sites["base_port"], "peers": peers})
    log.warning("network mode: trying %s%s for %ds", {"ports": "DNAT"}.get(mode, str(mode).upper()),
                f" on {iface}" if mode == "wan" else "",
                max(0, st.get("until", 0) - st.get("now", 0)))
    return api_net(local_ip)


def net_watch():
    """Keep the firewall's peer list, the base port and the ssh config in step with the sites list (it also
    changes when another site syncs to this one), and undo a mode test that outlived its minute."""
    time.sleep(5)
    if CFG.host:
        try:
            remember_ssh_host(CFG.host)          # the saved receiver: base port too
        except OSError as e:
            log.warning("could not write the ssh config: %s", e)
    helper_ok = os.path.exists(NETMOUNT)
    if helper_ok:
        try:
            net_helper(["ensure"])
        except ValueError as e:
            helper_ok = False
            log.info("network mode not managed here: %s", e)
    seen = None
    while True:
        try:
            mt = os.stat(SITES_FILE).st_mtime_ns if os.path.exists(SITES_FILE) else 0
            if mt != seen:
                sites = load_sites()
                write_ssh_config(sites)
                if helper_ok:
                    cur, (peers, _bad) = net_current(), wan_peers(sites)
                    if cur["peers"] != peers or cur["base"] != sites["base_port"]:
                        net_helper(["apply"], {**cur, "base": sites["base_port"], "peers": peers})
                        log.info("firewall updated from the sites list: peers %s, ports %d-%d",
                                 ", ".join(peers) or "none", sites["base_port"], sites["base_port"] + 2)
                seen = mt
                if AUTO["added"] and helper_ok:
                    # The machine that just logged in is a site (and so a peer) now: close the SSH window.
                    AUTO["added"] = False
                    try:
                        st = netmount(["sshpw", "status"], timeout=30)
                        if st.get("expires") or st.get("passwords") and st.get("managed"):
                            netmount(["sshpw", "off"], timeout=60)
                            log.info("new site added: SSH password window closed")
                    except ValueError as e:
                        log.warning("could not close the SSH window: %s", e)
        except (OSError, ValueError) as e:
            log.warning("could not apply the sites list to the firewall/ssh config: %s", e)
        if helper_ok:
            try:
                sync_own_nat()
            except (OSError, ValueError) as e:
                log.warning("could not set this site's incoming connections: %s", e)
        try:
            take_joins()
            take_new_keys()
        except Exception:  # noqa: BLE001  (never stop the watcher)
            log.exception("adding sites from logins failed")
        time.sleep(5)


# ------------------------------------------------------ sites added by themselves after a successful login
JOIN_DIR = os.path.join(CONF_DIR, "joins")       # notes other sites leave here when they Connect to this one
KNOWN_KEYS = {"fps": None, "waiting": []}         # fingerprints already seen; keys waiting for a join note
AUTO = {"added": False}                           # a site was added after a login: close the SSH window


def page_user():
    import pwd
    return pwd.getpwuid(os.getuid()).pw_name


def site_name_from(host):
    """A valid site name from a hostname ("USTV-51x.local" -> "USTV-51x"), or ""."""
    n = re.sub(r"[^A-Za-z0-9_-]", "-", str(host or "").split(".")[0]).strip("-_")[:32]
    return n if SITE_NAME_RE.match(n) else ""


def addr_kind(a):
    """"lan" for private addresses, "wan" for public ones, None for anything else (names, junk)."""
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return None
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        return None
    return "lan" if ip.is_private else "wan"


def merge_site(sites, name, user, addr, public=None):
    """Add or complete one site entry in <sites> (in place). True if something changed."""
    kind = addr_kind(addr)
    if not kind or not re.match(r"^[A-Za-z0-9._-]{1,32}$", user or ""):
        return False
    pub = public if public and public != addr and addr_kind(public) == "wan" else None
    x = next((x for x in sites["sites"] if addr in (x["lan"], x["wan"])), None)
    if x is None and name:
        x = next((x for x in sites["sites"] if x["name"].lower() == name.lower()), None)
    if x is None:
        if not name:
            return False
        sites["sites"].append({"name": name, "alias": "", "nat": False, "user": user,
                               "lan": addr if kind == "lan" else "",
                               "wan": addr if kind == "wan" else (pub or ""), "t": now_ms()})
        sites.get("removed", {}).pop(name.lower(), None)
        return True
    changed = False
    if not x[kind]:
        x[kind], changed = addr, True
    if pub and not x["wan"]:
        x["wan"], changed = pub, True
    if changed:
        x["t"] = now_ms()
    return changed


def auto_add_sites(other, me_seen_as=None):
    """After a successful login between this machine and another one: put the other machine (and this one, if
    missing) in the sites list. other = (name, user, address, public ip or None). Never overwrites a filled-in
    field, never adds a machine twice (matched by address, then name). Sync still sends the list to the others."""
    mine = my_addresses()
    with SITES_LOCK:
        sites = load_sites()
        changed = False
        if other[2] not in mine and other[0].lower() != socket.gethostname().lower():
            changed |= merge_site(sites, *other)
        # This machine as the other one saw it: one of its own addresses, or (behind NAT) the public address
        # its connections come from. A private address that isn't ours (VPN, double NAT) is no use to anyone.
        if me_seen_as and (me_seen_as in mine or addr_kind(me_seen_as) == "wan"):
            me = self_site(sites, mine)
            name = me["name"] if me else site_name_from(socket.gethostname())
            changed |= merge_site(sites, name, page_user(), me_seen_as, own_public(mine))
        if not changed:
            return False
        try:
            data = clean_sites({**sites, "version": now_ms()})
        except ValueError as e:
            log.warning("could not add site %s automatically: %s", other[0], e)
            return False
        save_sites(data)
    AUTO["added"] = True
    log.info("sites list: added/updated %s (%s) after a successful login", other[0], other[2])
    return True


def own_public(mine=None):
    """The public address only if it sits on this machine itself (WAN port with the public IP), else None:
    behind NAT the router's address is learned from how other sites see this one instead."""
    ip = public_ip()
    return ip if ip and ip in (my_addresses() if mine is None else mine) else None


def announce_to(host):
    """Called after Connect works: leave a note on the other machine so its page adds this one as a site, and
    learn its name and how it sees this machine, to add it here."""
    note = json.dumps({"name": site_name_from(socket.gethostname()), "user": page_user(),
                       "public": own_public() or ""})[:-1]
    cmd = ("set -- $SSH_CONNECTION; umask 077; mkdir -p ~/.config/transfer-ui/joins && "
           f"printf '%s,\"from\":\"%s\",\"to\":\"%s\"}}\\n' {shlex.quote(note)} \"$1\" \"$3\" "
           "> ~/.config/transfer-ui/joins/$(date +%s%N).json; echo \"TUIJOIN $(hostname) $1 $3\"; "
           # its public key (made if it has none), so it can log in here too: sites send both ways
           "k=~/.ssh/id_ed25519; mkdir -p ~/.ssh && chmod 700 ~/.ssh; [ -f \"$k.pub\" ] || "
           "ssh-keygen -q -t ed25519 -N '' -f \"$k\" </dev/null >/dev/null 2>&1; "
           "if [ -f \"$k.pub\" ]; then echo \"TUIKEY $(head -1 \"$k.pub\")\"; fi; true")
    try:
        r = subprocess.run(["ssh", *SSH_OPTS, "-o", "ConnectTimeout=8", host, cmd], capture_output=True,
                           text=True, timeout=20, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return
    m = re.search(r"^TUIJOIN (\S+) (\S+) (\S+)$", r.stdout, re.M)
    if r.returncode != 0 or not m:
        return
    user, _, addr = host.rpartition("@")
    auto_add_sites((site_name_from(m.group(1)), user or page_user(), addr), me_seen_as=m.group(2))
    k = re.search(r"^TUIKEY (ssh-ed25519 [A-Za-z0-9+/]+={0,3}(?: [ -~]{0,100})?)$", r.stdout, re.M)
    if k:
        add_auth_key(k.group(1).strip(), f"{m.group(1)} ({addr})")


def add_auth_key(line, who):
    """Let a machine this one just connected to log in here too (its key into ~/.ssh/authorized_keys), so the
    two can send to each other. Nothing changes if the key is already there."""
    fp = key_fp(line)
    if not fp:
        return False
    with LOCK:
        lines = read_auth_keys()
        if any(key_fp(ln) == fp for ln in lines):
            return False
        os.makedirs(os.path.dirname(AUTH_KEYS), mode=0o700, exist_ok=True)
        os.chmod(os.path.dirname(AUTH_KEYS), 0o700)
        if os.path.exists(AUTH_KEYS):
            shutil.copy2(AUTH_KEYS, AUTH_KEYS + ".bak")
        tmp = AUTH_KEYS + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(lines + [line]) + "\n")
        os.replace(tmp, AUTH_KEYS)
        KNOWN_KEYS["fps"] = (KNOWN_KEYS["fps"] or set()) | {fp}     # added by us: not a new site to look up
    log.warning("SSH key of %s added to %s (it can now log in here and send to this machine)", who, AUTH_KEYS)
    return True


def take_joins():
    """Notes left by machines that connected here (announce_to on their side)."""
    try:
        names = sorted(os.listdir(JOIN_DIR))[:20]
    except OSError:
        return
    for fn in names:
        path = os.path.join(JOIN_DIR, fn)
        try:
            with open(path) as f:
                d = json.loads(f.read(4096))
            if isinstance(d, dict):
                auto_add_sites((site_name_from(d.get("name")), str(d.get("user", "")), str(d.get("from", "")),
                                str(d.get("public", "")) or None), me_seen_as=str(d.get("to", "")) or None)
        except (OSError, ValueError) as e:
            log.info("ignored join note %s: %s", fn, e)
        try:
            os.unlink(path)
        except OSError:
            pass


PW_LOGIN_RE = re.compile(r"^(\d+)\.\d+ .*Accepted (?:password|keyboard-interactive/pam) for (\S+) from (\S+) port")


def take_new_keys():
    """A key added by plain ssh-copy-id (no page on the other side): add a site from the key's comment
    (user@host) and the address of the password login that added it."""
    fps = {}
    for ln in read_auth_keys():
        fp = key_fp(ln)
        if fp:
            fps[fp] = ln
    if KNOWN_KEYS["fps"] is None:                 # page start: only keys added from now on count
        KNOWN_KEYS["fps"] = set(fps)
        return
    new = [ln for fp, ln in fps.items() if fp not in KNOWN_KEYS["fps"]]
    KNOWN_KEYS["fps"] = set(fps)
    # A key that waited 15 s without a join note (from a page) becomes a site from its comment.
    now, keep = time.time(), []
    for t0, name, user, ip in KNOWN_KEYS["waiting"]:
        if now - t0 < 15:
            keep.append((t0, name, user, ip))
        elif not any(ip in (x["lan"], x["wan"]) for x in load_sites()["sites"]):
            auto_add_sites((name, user, ip))
    KNOWN_KEYS["waiting"] = keep
    if not new:
        return
    try:
        r = subprocess.run(["journalctl", "-u", "ssh", "--since", "-10min", "--no-pager", "-o", "short-unix",
                            "-g", "Accepted (password|keyboard-interactive)"], capture_output=True, text=True,
                           timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return
    me = page_user()
    logins = [m for m in map(PW_LOGIN_RE.match, r.stdout.splitlines()) if m and m.group(2) == me]
    if not logins:
        return
    ip = logins[-1].group(3)
    for ln in new:
        m = AK_RE.search(ln.strip())
        user, _, host = (m.group(3) or "").strip().partition("@") if m else ("", "", "")
        if site_name_from(host):
            KNOWN_KEYS["waiting"].append((time.time(), site_name_from(host), user, ip))


def free_port():
    with socket.socket() as so:
        so.bind(("127.0.0.1", 0))
        return so.getsockname()[1]


def tunnel_to(name):
    """Local port of an ssh tunnel to site <name>'s page (127.0.0.1:8080 there), started if needed. Tries each
    route (switch_routes); through an open site, this machine's key is put on <name> first if it isn't there."""
    x, sites = find_site(name)
    routes = switch_routes(x, sites)
    if not routes:
        raise ValueError(f"cannot reach {name}: it takes no incoming connections and there is no open site to "
                         "go through")
    with TUNNEL_LOCK:
        t = TUNNELS.get(name)
        if t and t["proc"].poll() is None and t["args"] in routes:
            return t["port"]
        if t and t["proc"].poll() is None:
            stop_tool(t["proc"])
        TUNNELS.pop(name, None)
    err = ""
    for args in routes:
        for attempt in (1, 2):
            port, e = _start_tunnel(name, args)
            if port:
                return port
            err = e
            if attempt == 1 and args[0] == "-J" and "Permission denied" in e and key_via(args, x):
                continue                    # key added through the open site: try once more
            break
    raise ValueError(f"cannot reach {name}: {err}")


def _start_tunnel(name, args):
    port = free_port()
    proc = subprocess.Popen(["ssh", "-N", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
                             "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
                             "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ConnectTimeout=8",
                             "-L", f"127.0.0.1:{port}:127.0.0.1:{getattr(CFG, 'port', 8080)}", *args],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                            start_new_session=True)
    end = time.time() + 12
    while time.time() < end:
        if proc.poll() is not None:
            return None, (proc.stderr.read().decode(errors="replace").strip() or "ssh failed")[-200:]
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                with TUNNEL_LOCK:
                    TUNNELS[name] = {"proc": proc, "port": port, "args": args}
                return port, ""
        except OSError:
            time.sleep(0.2)
    stop_tool(proc)
    return None, "timed out"


def site_token(name, fresh=False):
    if fresh or name not in PEER_TOKENS:
        x, sites = find_site(name)
        t = TUNNELS.get(name)
        args = t["args"] if t else switch_routes(x, sites)[0]
        r = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", *args,
                            "cat ~/.config/transfer-ui/peer_token"], capture_output=True, text=True, timeout=20)
        tok = r.stdout.strip()
        if r.returncode != 0 or len(tok) < 32:
            raise ValueError(f"{name}'s page has no peer token yet (update and restart its page)")
        PEER_TOKENS[name] = tok
    return PEER_TOKENS[name]


def relay(handler, name, rest, body=None):
    """Pass one request to site <name>'s page through the tunnel and send its answer back."""
    for attempt in (1, 2):
        port = tunnel_to(name)
        hdr = {"X-Peer-Token": site_token(name, fresh=attempt == 2), "Host": "127.0.0.1"}
        for k in ("Content-Type", "X-Requested-With"):
            if handler.headers.get(k):
                hdr[k] = handler.headers[k]
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
            c.request(handler.command, "/" + rest, body=body, headers=hdr)
            r = c.getresponse()
            data = r.read()
            c.close()
        except OSError as e:
            with TUNNEL_LOCK:
                t = TUNNELS.pop(name, None)
            if t and t["proc"].poll() is None:
                stop_tool(t["proc"])
            if attempt == 2:
                raise ValueError(f"lost the connection to {name}: {e}")
            continue
        if r.status == 401 and attempt == 1:        # token changed there: read it again
            continue
        handler.send_response(r.status)
        handler.send_header("Content-Type", r.getheader("Content-Type", "application/octet-stream"))
        handler.send_header("Content-Length", str(len(data)))
        handler.send_header("Cache-Control", "no-store")
        handler.end_headers()
        handler.wfile.write(data)
        return


# ------------------------------------------------------------------ page password
def api_uipass(body):
    cur, new = str(body.get("current", "")), str(body.get("new", ""))
    if CFG.password and not hmac.compare_digest(cur, CFG.password):
        raise ValueError("the current password is wrong")
    try:
        netmount(["uipass"], {"password": new}, timeout=30)
    except ValueError as e:
        if str(e).startswith("usage:"):
            raise ValueError("needs the updated helper on this machine (run install.sh again)")
        raise
    CFG.password = new          # takes effect at once; the file keeps it for the next start
    log.warning("page password changed from the page")
    return {"ok": True}


# ------------------------------------- machines allowed to log in here (~/.ssh/authorized_keys)
AUTH_KEYS = os.path.expanduser("~/.ssh/authorized_keys")
AK_RE = re.compile(r"(?:^|\s)(ssh-ed25519|ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|"
                   r"sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+([A-Za-z0-9+/]+={0,3})"
                   r"(?:\s+(.*))?$")
LOGIN_RE = re.compile(r"^(\d+)\.\d+ .*Accepted publickey for (\S+) from (\S+) port \d+ ssh2: \S+ (SHA256:\S+)")


def key_fp(line):
    """OpenSSH-style SHA256 fingerprint of an authorized_keys line, or None if it holds no key."""
    m = AK_RE.search(line.strip())
    if not m:
        return None
    try:
        blob = base64.b64decode(m.group(2), validate=True)
    except ValueError:
        return None
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def last_logins():
    """{fingerprint: (unix time, from ip)} of the latest SSH key login as this user, from the journal
    (readable when the user is in the adm group, as Ubuntu's first user is)."""
    out, me = {}, os.environ.get("USER") or os.path.basename(os.path.expanduser("~"))
    try:
        r = subprocess.run(["journalctl", "-u", "ssh", "--since", "-90d", "--no-pager", "-o", "short-unix",
                            "-g", "Accepted publickey"], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return out
    for ln in r.stdout.splitlines():
        m = LOGIN_RE.match(ln)
        if m and m.group(2) == me:
            out[m.group(4)] = (int(m.group(1)), m.group(3))
    return out


def read_auth_keys():
    try:
        with open(AUTH_KEYS) as f:
            return f.read().splitlines()
    except FileNotFoundError:
        return []


def api_authkeys():
    seen = last_logins()
    keys = []
    for ln in read_auth_keys():
        fp = key_fp(ln)
        if not fp or any(k["fp"] == fp for k in keys):
            continue
        m = AK_RE.search(ln.strip())
        t, ip = seen.get(fp, (None, None))
        keys.append({"fp": fp, "type": m.group(1), "label": (m.group(3) or "").strip(),
                     "restricted": bool(ln[:m.start()].strip()), "last": t, "from": ip})
    return {"keys": keys, "user": os.environ.get("USER", ""), "file": AUTH_KEYS}


def api_authkeys_remove(body, relayed=False):
    fp = str(body.get("fp", ""))
    lines = read_auth_keys()
    keep = [ln for ln in lines if key_fp(ln) != fp]
    if len(keep) == len(lines):
        raise ValueError("that key is not in the list any more")
    if not any(key_fp(ln) for ln in keep):
        try:
            pw = api_ssh().get("passwords")
        except ValueError:
            pw = None
        if pw is not True and relayed:
            # The site switcher reaches this page over SSH: without a key it would cut itself off, and in
            # WAN mode port 8080 is closed too, so only someone at the keyboard could get back in.
            raise ValueError("this is the last key and SSH password logins are off, and this page is open "
                             "through the site switcher, which needs SSH: removing it would cut you off. Open "
                             "this machine's page directly (its LAN address, port 8080) to remove it.")
        if pw is not True and not body.get("last"):
            raise ValueError("this is the last key and SSH password logins are off (or unknown), so nobody "
                             "could log in to this machine over SSH any more. Confirm to remove it anyway.")
    with LOCK:
        shutil.copy2(AUTH_KEYS, AUTH_KEYS + ".bak")          # one step back, by hand if needed
        tmp = AUTH_KEYS + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(keep) + ("\n" if keep else ""))
        os.replace(tmp, AUTH_KEYS)
    log.warning("SSH key %s removed from %s from the page", fp, AUTH_KEYS)
    return {"ok": True}


# ------------------------------------------------------------------ queue state
def save_state():
    with LOCK:
        data = [{k: v for k, v in i.items() if not k.startswith("_")} for i in ITEMS]
        tmp = CFG.state + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f)
        os.replace(tmp, CFG.state)


def load_state():
    if not os.path.exists(CFG.state):
        return
    with open(CFG.state) as f:
        for i in json.load(f):
            if i["status"] in SORT_ACTIVE:
                i["status"], i["pct"], i["speed"] = "queued", 0, 0
            ITEMS.append(i)


def set_item(it, save=True, **kw):
    with LOCK:
        it.update(kw)
    if save:
        save_state()


def fail(it, msg):
    log.warning("FAILED %s: %s", it["rel"], msg)
    set_item(it, status="failed", error=msg, finished=time.time(), speed=0)


def progress(it, pct):
    now = time.time()
    with LOCK:
        samples = it.setdefault("_samples", [])
        samples.append((now, it["size"] * pct / 100.0))
        while samples and now - samples[0][0] > 10:
            samples.pop(0)
        speed = 0
        if len(samples) > 1 and samples[-1][0] - samples[0][0] >= 1:
            speed = (samples[-1][1] - samples[0][1]) / (samples[-1][0] - samples[0][0])
        it["pct"], it["speed"] = pct, speed


def stop_tool(proc):
    """Stop a running transfer: the whole process group, because bbcp forks copies of itself (and ssh)
    that keep sending if only the first one is signalled. SIGKILL after 5 s if anything is left."""
    def sig(s):
        try:
            os.killpg(proc.pid, s)
        except (ProcessLookupError, PermissionError):
            pass
    sig(signal.SIGTERM)
    threading.Timer(5, sig, (signal.SIGKILL,)).start()


# Every bbcp copy listens on the same data port (base+1) until its streams are connected, so two copies starting
# together fail with "Address already in use". Only one may be starting at a time; once it moves data the next goes.
START_GATE = threading.Lock()
START_MAX = 60          # seconds; a copy that shows no progress by then no longer holds up the others


def run_in_turn(it, cmd):
    """run_tool, but wait until no other bbcp copy is starting. (None, "") if cancelled while waiting."""
    if CFG.tool != "bbcp":
        return run_tool(it, cmd)
    while not START_GATE.acquire(timeout=0.5):
        if it.get("_cancel"):
            return None, ""
    once = threading.Lock()

    def started():                      # first progress line, the end of the copy or START_MAX: whichever is first
        if once.acquire(blocking=False):
            START_GATE.release()

    timer = threading.Timer(START_MAX, started)
    timer.daemon = True
    try:
        timer.start()
        if it.get("_cancel"):
            return None, ""
        return run_tool(it, cmd, started)
    finally:
        timer.cancel()
        started()


def run_tool(it, cmd, on_progress=None):
    # Own process group (start_new_session), so Cancel can stop bbcp and everything it started.
    # stdin stays an open pipe: a copy started on the receiver (remote_wrapped) stops when it closes.
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            bufsize=0, start_new_session=True)
    it["_proc"] = proc
    tail, buf = [], b""
    while True:
        chunk = proc.stdout.read(1024)
        if not chunk:
            break
        buf += chunk
        parts = re.split(rb"[\r\n]+", buf)
        buf = parts.pop()
        for line in parts:
            s = line.decode("utf-8", "replace").strip()
            if not s:
                continue
            tail = (tail + [s])[-5:]
            m = CFG.pct_re.search(line)
            if m:
                progress(it, min(int(m.group(1)), 100))
                if on_progress:
                    on_progress()
    rc = proc.wait()
    proc.stdin.close()
    it["_proc"] = None
    return rc, " | ".join(tail)[-300:]


def birth_time(path):
    """Creation time of a local file (statx via GNU stat), or None if the filesystem doesn't keep one."""
    try:
        r = subprocess.run(["stat", "-c", "%.9W", "--", path], capture_output=True, text=True, timeout=10)
        bt = float(r.stdout.strip())
        return bt if r.returncode == 0 and bt > 0 else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


# Sets an SMB file's creation time (Windows FILETIME: 100 ns steps since 1601) through the CIFS client.
SET_BTIME_PY = ("import os,struct,sys;os.setxattr(sys.argv[1],'user.cifs.creationtime',"
                "struct.pack('<Q',int((float(sys.argv[2])+11644473600)*10**7)))")


def target_of(it):
    sub = it.get("subfolder", "")
    return f"{CFG.remote_root}/{sub + '/' if sub else ''}{it['rel']}"


def remote_existing(paths):
    """{path: (size, mtime)} for those of <paths> already on the receiver, in one ssh call (paths go in on stdin,
    NUL-separated, so any file name works). None if the receiver couldn't be asked."""
    if not paths:
        return {}
    script = ("while IFS= read -r -d '' p; do [ -e \"$p\" ] && "
              "printf '%s %s\\0' \"$(stat -c '%s %Y' -- \"$p\")\" \"$p\"; done; true")
    try:
        r = subprocess.run(["ssh", *SSH_OPTS, CFG.host, script], input="\0".join(paths) + "\0",
                           capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    out = {}
    for rec in r.stdout.split("\0"):
        p = rec.split(" ", 2)
        if len(p) == 3 and p[0].isdigit() and p[1].isdigit():
            out[p[2]] = (int(p[0]), int(p[1]))
    return out


def hold_existing(it, info):
    """Don't send: the file is already on the receiver. The user picks Skip, Replace or Keep both."""
    set_item(it, status="exists", conflict={"size": info[0], "mtime": info[1], "path": target_of(it)},
             pct=0, speed=0)
    log.info("%s is already on the receiver; waiting for a choice", it["rel"])


def check_conflicts(ids):
    """Right after queueing: which of these files are already at their destination? (background)"""
    with LOCK:
        todo = [i for i in ITEMS if i["id"] in ids and i["status"] == "queued" and not i.get("on_conflict")]
        targets = {i["id"]: target_of(i) for i in todo}
    found = remote_existing(sorted(set(targets.values()))) if todo else {}
    if not found:
        return
    with LOCK:
        for i in todo:
            if i["status"] == "queued" and not i.get("on_conflict") and targets[i["id"]] in found:
                hold_existing(i, found[targets[i["id"]]])


def finish_remote_move(it, tmp):
    """Rename the finished file into place, then give it the source's dates. Dates are set after the rename
    (renaming on an SMB share resets the modified date) and failures are ignored. The creation date can only be
    set on SMB shares (stat -f type fe534d42/ff534d42); Linux disks always keep the arrival time."""
    q = shlex.quote
    target = target_of(it)
    dates = f'touch -c -m -d @{it["mtime"]:.6f} -- "$t" 2>/dev/null; '
    bt = birth_time(it["src"])
    if bt:
        dates += (f'case $(stat -f -c %t -- "$t") in fe534d42|ff534d42) '
                  f'python3 -I -c {q(SET_BTIME_PY)} "$t" {bt:.6f} 2>/dev/null;; esac; ')
    if it.get("on_conflict") == "replace":
        place = f'mv -fT -- {q(tmp)} "$t" || exit 1; '
    else:   # keep both (chosen, or the file appeared after the last check): "name (2).ext", "name (3).ext", ...
        place = ('if [ -e "$t" ]; then d=$(dirname -- "$t"); b=$(basename -- "$t"); '
                 'case "$b" in ?*.*) n="${b%.*}"; e=".${b##*.}";; *) n="$b"; e="";; esac; k=2; '
                 'while [ -e "$d/$n ($k)$e" ]; do k=$((k+1)); done; t="$d/$n ($k)$e"; fi; '
                 f'mv -- {q(tmp)} "$t" || exit 1; ')
    cmd = f"mkdir -p {q(os.path.dirname(target))} && t={q(target)} || exit 1; {place}{dates}echo \"$t\""
    r = ssh(cmd)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or "remote rename failed")
    return r.stdout.strip()


def move_source(it):
    st = os.stat(it["src"])
    if st.st_size != it["size"] or abs(st.st_mtime - it["mtime"]) > 1:
        raise RuntimeError("source changed during transfer; left in place")
    sent = it.get("sent_dir") or CFG.sent_dir           # the name in force when the file was queued
    target = os.path.join(it["root"], sent, os.path.relpath(it["src"], it["root"]))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    if os.path.exists(target):
        base, ext = os.path.splitext(target)
        target = f"{base}-{int(time.time())}{ext}"
    os.rename(it["src"], target)
    return target


def sha256_file(path, chunk=8 * 1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            block = f.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def rclone_quote(v):
    return "'" + str(v).replace("'", "''") + "'"


def build_cmd(src, tmp):
    """Command line that copies one local file to <tmp> on the receiver."""
    if CFG.tool == "rclone":
        opts = [f"host={rclone_quote(CFG.ssh_host)}"]
        sites = load_sites()
        if CFG.ssh_host in site_hosts(sites):           # rclone's own sftp does not read ~/.ssh/config
            opts.append(f"port={sites['base_port']}")
        if CFG.ssh_user:
            opts.append(f"user={rclone_quote(CFG.ssh_user)}")
        if CFG.rclone_key:
            opts.append(f"key_file={rclone_quote(CFG.rclone_key)}")
        if CFG.rclone_known_hosts:
            opts.append(f"known_hosts_file={rclone_quote(CFG.rclone_known_hosts)}")
        remote = ":sftp," + ",".join(opts) + ":" + tmp
        return (["rclone", "copyto", src, remote, "--sftp-concurrency", "64", "--sftp-chunk-size", "255k",
                 "-v", "--stats", "2s", "--stats-one-line"] + shlex.split(CFG.rclone_extra))
    # -n -j: connect to the receiver address exactly as typed, never to a hostname it reports.
    # -F: skip bbcp's own free-space check. It always fails on network shares (CIFS/SMB report
    # zero inodes and bbcp then demands f_favail > 0); transfer() checks free space with df instead.
    # -Z: data port base+1 on the receiver (5031 by default), the one the WAN firewall lets in.
    data_port = load_sites()["base_port"] + 1
    cmd = ["bbcp", "-f", "-F", "-n", "-j", "-Z", f"{data_port}:{data_port}",
           "-s", str(CFG.streams), "-w", CFG.window, "-P", "2"]
    if CFG.checksum:
        cmd += ["-E", "md5="]
    cmd += shlex.split(CFG.bbcp_extra)
    if receiver_site():
        # The receiver takes no incoming connections: run bbcp there (through its tunnel) and let it pull the
        # file with -z, so the data connection goes from the receiver to this machine's base+1 port.
        pull = cmd[:1] + ["-z"] + cmd[1:] + [f"{pull_address()}:{src}", tmp]
        return ["ssh", *SSH_OPTS, CFG.host, remote_wrapped(" ".join(shlex.quote(a) for a in pull))]
    return cmd + [src, f"{CFG.host}:{tmp}"]


def verify_after_error(it, tmp):
    """The transfer tool exited with an error. Accept the copy only when the remote
    file has the full size AND the same sha256 as the source (a tool that
    pre-allocates the file can leave a full-size but incomplete copy)."""
    if remote_size(tmp) != it["size"]:
        return False
    set_item(it, save=False, status="verifying", pct=100, speed=0)
    out = {}

    def local():
        try:
            out["local"] = sha256_file(it["src"])
        except OSError:
            out["local"] = None

    t = threading.Thread(target=local, daemon=True)
    t.start()
    r = ssh("sha256sum -- " + shlex.quote(tmp), timeout=6 * 3600)
    t.join()
    remote = r.stdout.split()[0] if r.returncode == 0 and r.stdout.split() else None
    ok = bool(remote) and remote == out.get("local")
    if not ok:
        set_item(it, save=False, status="sending")
    return ok


def transfer(it):
    src = it["src"]
    d = dead_share(src)
    if d:
        return fail(it, f"source share {d} is not responding (NAS off or unreachable)")
    try:
        st = os.stat(src)
    except OSError as e:
        return fail(it, f"source unavailable: {e}")
    if st.st_size != it["size"] or abs(st.st_mtime - it["mtime"]) > 1:
        return fail(it, "source changed since it was queued")
    if not it.get("on_conflict"):       # last check before sending: is it already there?
        found = remote_existing([target_of(it)])
        if found and target_of(it) in found:
            return hold_existing(it, found[target_of(it)])
    inc = f"{CFG.remote_root}/.incoming"
    err = ensure_remote_dir(inc)
    if err:
        return fail(it, f"cannot create remote folder: {err}")
    free = remote_free(inc)
    if free is not None and free < it["size"]:
        return fail(it, f"not enough space on receiver ({free / 1e9:.1f} GB free, "
                        f"file is {it['size'] / 1e9:.1f} GB)")
    tmp = f"{inc}/{it['id']}.part"
    last_err = ""
    for attempt in range(1, CFG.retries + 1):
        if it.get("_cancel"):
            break
        cmd = build_cmd(src, tmp)
        set_item(it, save=False, attempts=attempt)
        try:
            rc, tail = run_in_turn(it, cmd)
        except OSError as e:
            return fail(it, f"cannot run {CFG.tool}: {e}")
        if it.get("_cancel"):
            break
        if rc == 0:
            break
        log.warning("%s exited with code %s on %s (attempt %d): %s", CFG.tool, rc, it["rel"], attempt, tail)
        if verify_after_error(it, tmp):
            log.warning("%s: tool reported an error but the copy matches the source (sha256); accepting",
                        it["rel"])
            set_item(it, save=False, note=f"{CFG.tool} exited with an error after copying; "
                                          "contents verified by sha256")
            break
        last_err = tail
        time.sleep(5 * attempt)
    else:
        ssh("rm -f " + shlex.quote(tmp))
        return fail(it, f"{CFG.tool} failed: {last_err}")

    if it.get("_cancel"):
        ssh("rm -f " + shlex.quote(tmp))
        return set_item(it, status="cancelled", finished=time.time(), speed=0)

    set_item(it, status="verifying", pct=100, speed=0)
    got = remote_size(tmp)
    if got != it["size"]:
        ssh("rm -f " + shlex.quote(tmp))
        return fail(it, f"size mismatch after transfer (local {it['size']}, remote {got})")
    try:
        final = finish_remote_move(it, tmp)
    except Exception as e:  # noqa: BLE001
        return fail(it, f"could not place file on remote: {e}")
    secs = max(time.time() - it.get("started", time.time()), 0.001)
    log.info("sent %s (%.2f GB, %.2f Gbps)", it["rel"], it["size"] / 1e9, it["size"] * 8 / secs / 1e9)
    set_item(it, status="done", final=final, finished=time.time(), speed=0)
    if it.get("move_source"):
        try:
            set_item(it, moved_to=move_source(it))
        except Exception as e:  # noqa: BLE001
            log.warning("source move failed for %s: %s", it["rel"], e)
            set_item(it, note=f"sent, but source was not moved: {e}")


def run_item(it):
    try:
        transfer(it)
    except Exception as e:  # noqa: BLE001
        log.exception("unexpected error")
        fail(it, f"internal error: {e}")


def scheduler():
    while True:
        time.sleep(0.5)
        with LOCK:
            if CFG.paused:
                continue
            active = sum(1 for i in ITEMS if i["status"] in SORT_ACTIVE)
            while active < CFG.jobs:
                nxt = next((i for i in ITEMS if i["status"] == "queued"), None)
                if nxt is None:
                    break
                nxt.update(status="sending", started=time.time(), pct=0, speed=0, error="")
                nxt["_cancel"] = False
                threading.Thread(target=run_item, args=(nxt,), daemon=True).start()
                active += 1


# ---------------------------------------------------------------------- API ops
def api_status():
    with LOCK:
        counts, speed, done_bytes, total_bytes = {}, 0.0, 0, 0
        for i in ITEMS:
            counts[i["status"]] = counts.get(i["status"], 0) + 1
            total_bytes += i["size"]
            if i["status"] in ("done",):
                done_bytes += i["size"]
            elif i["status"] in SORT_ACTIVE:
                done_bytes += i["size"] * i.get("pct", 0) / 100.0
                speed += i.get("speed", 0)
        # Which items to send is capped per kind (a big queue stays light); they are listed in the order they
        # were added, so a file keeps its place when it starts, finishes, fails or is retried.
        show = {id(i) for i in ITEMS if i["status"] in SORT_ACTIVE}
        show.update(id(i) for i in [i for i in ITEMS if i["status"] in ("failed", "exists")][:300])
        show.update(id(i) for i in [i for i in ITEMS if i["status"] == "queued"][:100])
        show.update(id(i) for i in [i for i in ITEMS if i["status"] in ("done", "cancelled", "skipped")][-50:])
        items = [{k: v for k, v in i.items() if not k.startswith("_")} for i in ITEMS if id(i) in show]
        return {"paused": CFG.paused, "streams": CFG.streams, "jobs": CFG.jobs, "counts": counts,
                "sent_dir": CFG.sent_dir,
                "speed": speed, "done_bytes": done_bytes, "total_bytes": total_bytes,
                "health": HEALTH, "started": STARTED, "dest": CFG.dest, "host": CFG.host, "folder": CFG.remote_root,
                "dest_label": dest_label(), "recent": recent_dests(), "items": items}


def page_title():
    """Browser tab title: this machine's site alias, else its site name, else its hostname."""
    me = self_site(load_sites())
    return (me["alias"] or me["name"]) if me else socket.gethostname()


def dest_label():
    """The receiver's site alias (or site name), if the receiver is one of the sites."""
    x = next((x for x in load_sites()["sites"] if CFG.ssh_host and CFG.ssh_host in (x["lan"], x["wan"])), None)
    return (x["alias"] or x["name"]) if x else ""


# ------------------------------------------------------ updates from GitHub
UPDATE_REPO = "sissylettice/bbcp_transfer_ui"      # public repo; files compared by git blob id (no git needed)
PAGE_FILE = os.path.abspath(__file__)
VERSION_FILE = os.path.join(os.path.dirname(PAGE_FILE), ".version")      # commit the page was updated to
HELPER_STAGED = os.path.expanduser("~/transfer-netmount.new")
UPDATE = {"t": 0, "info": None}
UPDATE_LOCK = threading.Lock()


def blob_id(data):
    """Git's id for a file's content (what GitHub's API reports as a file's sha)."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def file_blob(path):
    try:
        with open(path, "rb") as f:
            return blob_id(f.read())
    except OSError:
        return None


def gh(url, raw=False):
    req = urllib.request.Request(url, headers={"User-Agent": "transfer-ui",
                                               "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            data = r.read(5_000_000)
    except urllib.error.HTTPError as e:
        if e.code == 403:
            raise ValueError("GitHub is limiting requests from this address for now (60 an hour); try later")
        raise ValueError(f"GitHub answered {e.code}")
    except OSError as e:
        raise ValueError(f"cannot reach GitHub: {getattr(e, 'reason', e)}")
    return data if raw else json.loads(data)


def update_check(fresh=False):
    """Latest commit on main and whether this page and the root helper match it. Cached for 10 minutes
    (GitHub allows 60 unauthenticated requests an hour)."""
    with UPDATE_LOCK:
        if not fresh and UPDATE["info"] and time.time() - UPDATE["t"] < 600:
            return UPDATE["info"]
        api = f"https://api.github.com/repos/{UPDATE_REPO}"
        c = gh(f"{api}/commits/main")
        sha = c["sha"]
        files = {}
        for key, path in (("page", "app/transfer_ui.py"), ("helper", "app/transfer_netmount.py")):
            files[key] = gh(f"{api}/contents/{path}?ref={sha}")["sha"]
        try:
            with open(VERSION_FILE) as f:
                installed = f.read().strip()[:40]
        except OSError:
            installed = ""
        news = []
        if installed and installed != sha and re.match(r"^[0-9a-f]{40}$", installed):
            try:
                cmp = gh(f"{api}/compare/{installed}...{sha}")
                news = [x["commit"]["message"].splitlines()[0] for x in cmp.get("commits", [])][-15:]
            except ValueError:
                pass
        page_ok = file_blob(PAGE_FILE) == files["page"]
        if page_ok and installed != sha:
            try:                                # this page is that commit: remember it for "what's new" later
                with open(VERSION_FILE, "w") as f:
                    f.write(sha + "\n")
                installed = sha
            except OSError:
                pass
        helper_ok = file_blob(NETMOUNT) == files["helper"] if os.path.exists(NETMOUNT) else None
        info = {"commit": sha, "short": sha[:7], "date": c["commit"]["committer"]["date"],
                "message": c["commit"]["message"].splitlines()[0], "news": news,
                "installed": installed[:7] if page_ok or installed else "",
                "page_current": page_ok, "helper_current": helper_ok,
                "helper_staged": file_blob(HELPER_STAGED) == files["helper"],
                "helper_cmd": f"sudo install -m 755 -o root -g root {HELPER_STAGED} {NETMOUNT} && rm {HELPER_STAGED}",
                "rollback": os.path.exists(PAGE_FILE + ".prev"), "checked": int(time.time()),
                "_blobs": files}
        UPDATE.update(t=time.time(), info=info)
        return info


def fetch_verified(sha, path, want):
    data = gh(f"https://raw.githubusercontent.com/{UPDATE_REPO}/{sha}/{path}", raw=True)
    if blob_id(data) != want:
        raise ValueError(f"the downloaded {path} does not match GitHub's record of it; nothing changed")
    try:
        compile(data, path, "exec")
    except SyntaxError as e:
        raise ValueError(f"the new {path} does not compile ({e}); nothing changed")
    return data


def install_helper(password):
    """Install the root helper update with this user's own sudo password (typed on the page; given to sudo on
    stdin, never in argv or logs, not kept). Only the exact file GitHub has for main is installed."""
    if not password or len(password) > 256 or any(c in password for c in "\r\n\0"):
        raise ValueError("type this machine's password for " + page_user())
    info = update_check(fresh=True)
    want = info["_blobs"]["helper"]
    if info["helper_current"]:
        return {"ok": True, "message": "The root helper is already up to date"}
    data = fetch_verified(info["commit"], "app/transfer_netmount.py", want)
    with open(HELPER_STAGED, "wb") as f:
        f.write(data)
    os.chmod(HELPER_STAGED, 0o644)
    if file_blob(HELPER_STAGED) != want:
        raise ValueError("the downloaded helper changed on disk; nothing installed")
    try:
        r = subprocess.run(["/usr/bin/sudo", "-S", "-k", "-p", "", "/usr/bin/install", "-m", "755", "-o", "root",
                            "-g", "root", HELPER_STAGED, NETMOUNT], input=password + "\n", capture_output=True,
                           text=True, timeout=30, env={**os.environ, "LC_ALL": "C"})
    except subprocess.TimeoutExpired:
        raise ValueError("sudo did not answer")
    if r.returncode != 0:
        err = r.stderr.strip()
        if "incorrect password" in err or "Sorry, try again" in err or "no password was provided" in err:
            raise ValueError("wrong password")
        if "not in the sudoers" in err or "not allowed" in err:
            raise ValueError(f"{page_user()} may not use sudo on this machine; run the command as an admin")
        raise ValueError("sudo failed: " + err[-200:])
    try:
        os.unlink(HELPER_STAGED)
    except OSError:
        pass
    UPDATE["t"] = 0
    if file_blob(NETMOUNT) != want:
        raise ValueError("install ran but the helper still differs; check " + NETMOUNT)
    log.warning("root helper updated to %s from the page (sudo by %s)", info["short"], page_user())
    return {"ok": True, "message": f"Root helper updated to {info['short']}"}


def api_update(body):
    action = body.get("action", "check")
    if action == "check":
        return {k: v for k, v in update_check(fresh=True).items() if not k.startswith("_")}
    if action == "rollback":
        prev = PAGE_FILE + ".prev"
        if not os.path.exists(prev):
            raise ValueError("there is no previous version to go back to")
        shutil.copy2(PAGE_FILE, PAGE_FILE + ".rolledback")
        os.replace(prev, PAGE_FILE)
        try:
            os.unlink(VERSION_FILE)
        except OSError:
            pass
        log.warning("page rolled back to the previous version")
        return {**api_restart({"force": body.get("force")}), "message": "Went back to the previous version"}
    if action == "install_helper":
        return install_helper(str(body.get("password", "")))
    if action != "apply":
        raise ValueError("unknown action")
    info = update_check(fresh=True)
    sha, blobs, msg = info["commit"], info["_blobs"], []
    helper_new = None
    if info["helper_current"] is False:
        helper_new = fetch_verified(sha, "app/transfer_netmount.py", blobs["helper"])
    page_new = None if info["page_current"] else fetch_verified(sha, "app/transfer_ui.py", blobs["page"])
    if page_new:
        tmp = PAGE_FILE + ".new"
        with open(tmp, "wb") as f:
            f.write(page_new)
        # Smoke test: the new file must at least start (its --help exits before serving anything).
        r = subprocess.run([sys.executable, tmp, "--help"], capture_output=True, timeout=30)
        if r.returncode != 0:
            os.unlink(tmp)
            raise ValueError("the new version does not start (" + r.stderr.decode(errors="replace").strip()[-200:]
                             + "); nothing changed")
    if helper_new:
        with open(HELPER_STAGED, "wb") as f:
            f.write(helper_new)
        os.chmod(HELPER_STAGED, 0o644)
        msg.append("The root helper has an update too: it needs sudo, so it is ready in " + HELPER_STAGED)
    if not page_new:
        with open(VERSION_FILE, "w") as f:
            f.write(sha + "\n")
        UPDATE["t"] = 0
        return {"ok": True, "restart": False,
                "message": " ".join(msg) or "This page is already the latest version", "helper_cmd": info["helper_cmd"]
                if helper_new else ""}
    with LOCK:
        active = sum(1 for i in ITEMS if i["status"] in SORT_ACTIVE)
    if active and not body.get("force"):
        os.unlink(PAGE_FILE + ".new")
        raise ValueError(f"{active} file(s) are sending")
    shutil.copy2(PAGE_FILE, PAGE_FILE + ".prev")
    os.replace(PAGE_FILE + ".new", PAGE_FILE)
    with open(VERSION_FILE, "w") as f:
        f.write(sha + "\n")
    log.warning("page updated to %s (%s)", sha[:7], info["message"])
    msg.insert(0, f"Updated to {sha[:7]}; restarting")
    return {**api_restart({"force": True}), "restart": True, "message": ". ".join(msg),
            "helper_cmd": info["helper_cmd"] if helper_new else ""}


def api_restart(body):
    """Restart the page's systemd service (to load an updated transfer_ui.py). The process exits with a
    nonzero code and systemd (Restart=on-failure) starts it again; files that were sending are queued again."""
    if not os.environ.get("INVOCATION_ID"):
        raise ValueError("the page is not running as a systemd service, so it would not come back by itself")
    with LOCK:
        active = sum(1 for i in ITEMS if i["status"] in SORT_ACTIVE)
    if active and not body.get("force"):
        raise ValueError(f"{active} file(s) are sending")
    save_state()
    log.warning("restart requested from the page (%d file(s) were sending)", active)
    threading.Timer(0.5, lambda: os._exit(RESTART_EXIT)).start()
    return {"ok": True, "active": active}


def api_queue(paths, subfolder, sent_dir=""):
    if not CFG.host:
        raise ValueError("set the receiver first (Receiver, at the top of the page)")
    sent = clean_sent_dir(sent_dir)            # "" = leave sent files where they are
    files, truncated = expand(paths)
    sub = clean_subfolder(subfolder)
    if sent != CFG.sent_dir:
        CFG.sent_dir = sent
        save_settings()
    added = skipped = 0
    new_ids = set()
    with LOCK:
        have = {(i["src"], i["size"], i["mtime"]) for i in ITEMS
                if i["status"] not in ("failed", "cancelled", "skipped")}
        for f in files:
            key = (f["src"], f["size"], f["mtime"])
            if key in have:
                skipped += 1
                continue
            have.add(key)
            new_ids.add(uid := uuid.uuid4().hex[:12])
            ITEMS.append({"id": uid, "src": f["src"], "root": f["root"], "rel": f["rel"],
                          "size": f["size"], "mtime": f["mtime"], "subfolder": sub, "status": "queued",
                          "pct": 0, "speed": 0, "move_source": bool(sent), "sent_dir": sent,
                          "added": time.time()})
            added += 1
    save_state()
    threading.Thread(target=check_conflicts, args=(new_ids,), daemon=True).start()
    return {"added": added, "skipped": skipped, "bytes": sum(f["size"] for f in files)}


def find_item(item_id):
    return next((i for i in ITEMS if i["id"] == item_id), None)


def api_action(action, body):
    with LOCK:
        if action == "pause":
            CFG.paused = True
        elif action == "resume":
            CFG.paused = False
        elif action == "settings":
            CFG.streams = max(1, min(64, int(body.get("streams", CFG.streams))))
            CFG.jobs = max(1, min(8, int(body.get("jobs", CFG.jobs))))
            if "sent_dir" in body:
                CFG.sent_dir = clean_sent_dir(body["sent_dir"])
            save_settings()
        elif action == "clear":
            ITEMS[:] = [i for i in ITEMS if i["status"] not in ("done", "cancelled", "skipped")]
        elif action in ("resolve", "resolve_all"):
            choice = body.get("choice")
            if choice not in ("skip", "replace", "keep"):
                raise ValueError("choice must be skip, replace or keep")
            its = [i for i in ITEMS if i["status"] == "exists"] if action == "resolve_all" else [find_item(body.get("id"))]
            for it in its:
                if not it or it["status"] != "exists":
                    raise ValueError("that file is not waiting for a choice")
                if choice == "skip":
                    it.update(status="skipped", finished=time.time())
                else:
                    it.update(status="queued", on_conflict=choice, error="")
        elif action == "clear_completed":
            ITEMS[:] = [i for i in ITEMS if i["status"] != "done"]
        elif action == "remove":
            it = find_item(body.get("id"))
            if not it:
                raise KeyError("no such item")
            if it["status"] not in ("cancelled", "failed", "done", "skipped", "exists"):
                raise ValueError("cancel it first")
            ITEMS.remove(it)
        elif action in ("cancel", "retry"):
            it = find_item(body.get("id"))
            if not it:
                raise KeyError("no such item")
            if action == "cancel":
                if it["status"] == "queued":
                    it.update(status="cancelled", finished=time.time())
                elif it["status"] in SORT_ACTIVE:
                    it["_cancel"] = True
                    proc = it.get("_proc")
                    if proc:
                        stop_tool(proc)
            elif it["status"] in ("failed", "cancelled", "skipped"):
                it.update(status="queued", error="", pct=0, speed=0, _cancel=False, on_conflict=None)
        elif action == "retry_failed":
            for it in ITEMS:
                if it["status"] == "failed":
                    it.update(status="queued", error="", pct=0, speed=0, _cancel=False)
        else:
            raise KeyError("unknown action")
    save_state()
    return {"ok": True}


# -------------------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "TransferUI"

    def log_message(self, fmt, *a):  # quiet
        log.debug(fmt, *a)

    def _send(self, code, payload, ctype="application/json"):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _local_ip(self):
        """This machine's address the browser connected to (127.0.0.1 when another site relays the page)."""
        ip = self.connection.getsockname()[0]
        return ip[7:] if ip.startswith("::ffff:") else ip

    def _relayed(self):
        """True when another site relays this page here (site switcher: over SSH)."""
        tok = self.headers.get("X-Peer-Token", "")
        return bool(tok) and self.client_address[0] in ("127.0.0.1", "::1") and \
            hmac.compare_digest(tok, CFG.peer_token)

    def _authed(self):
        tok = self.headers.get("X-Peer-Token", "")
        if tok and self.client_address[0] in ("127.0.0.1", "::1"):
            return hmac.compare_digest(tok, CFG.peer_token)       # another site relaying this page
        if not CFG.password:
            return True
        h = self.headers.get("Authorization", "")
        if h.startswith("Basic "):
            try:
                _u, _, pw = base64.b64decode(h[6:]).decode().partition(":")
                return hmac.compare_digest(pw, CFG.password)
            except Exception:  # noqa: BLE001
                return False
        return False

    def _deny(self):
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Transfer UI"')
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _site(self, raw=None):
        """/site/<name>/... : another site's page, relayed over ssh. True if this request was one."""
        m = SITE_PATH_RE.match(self.path)
        if not m:
            return False
        if m.group(2) is None:                      # /site/NAME -> /site/NAME/ (the page uses relative paths)
            self.send_response(302)
            self.send_header("Location", f"/site/{m.group(1)}/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return True
        try:
            relay(self, m.group(1), m.group(2)[1:], raw)
        except ValueError as e:
            if self.command == "GET" and m.group(2) == "/":
                msg = (f"<!DOCTYPE html><meta charset=utf-8><body style='background:#14161a;color:#e8eaed;"
                       f"font:15px system-ui;padding:40px'><h2>Cannot open {html_escape(site_label(m.group(1)))}</h2>"
                       f"<p>{html_escape(str(e))}</p><p><a style='color:#5b8cff' href='/'>Back to this machine</a>")
                self._send(502, msg.encode(), "text/html; charset=utf-8")
            else:
                self._send(502, {"error": str(e)})
        return True

    def do_GET(self):  # noqa: N802
        if not self._authed():
            return self._deny()
        if self._site():
            return None
        u = urlparse(self.path)
        q = parse_qs(u.query)
        try:
            if u.path == "/api/sites":
                return self._send(200, api_sites())
            if u.path == "/api/net":
                return self._send(200, api_net(self._local_ip()))
            if u.path == "/":
                return self._send(200, PAGE.replace("<title>Send files</title>",
                                                    f"<title>{html_escape(page_title())}</title>", 1).encode(),
                                  "text/html; charset=utf-8")
            if u.path == "/api/roots":
                return self._send(200, {"roots": get_roots()})
            if u.path == "/api/browse":
                return self._send(200, browse(q.get("path", [""])[0]))
            if u.path == "/api/devices":
                return self._send(200, {"devices": list_devices()})
            if u.path == "/api/remote_shares":
                return self._send(200, remote_shares(q.get("host", [""])[0]))
            if u.path == "/api/folders":
                return self._send(200, {"folders": [{"path": p, "exists": os.path.isdir(p)} for p in load_folders()]})
            if u.path == "/api/pickdir":
                return self._send(200, pick_dir(q.get("path", [""])[0]))
            if u.path == "/api/shares":
                return self._send(200, {"shares": list_shares(), "available": os.path.exists(NETMOUNT)})
            if u.path == "/api/status":
                return self._send(200, api_status())
            if u.path == "/api/authkeys":
                return self._send(200, api_authkeys())
            if u.path == "/api/whoami":
                return self._send(200, api_whoami())
            if u.path == "/api/ssh":
                try:
                    return self._send(200, api_ssh())
                except ValueError as e:
                    return self._send(200, {"error": str(e)})
            return self._send(404, {"error": "not found"})
        except PermissionError as e:
            return self._send(403, {"error": str(e)})
        except Exception as e:  # noqa: BLE001
            log.exception("GET failed")
            return self._send(500, {"error": str(e)})

    def do_POST(self):  # noqa: N802
        if not self._authed():
            return self._deny()
        if self.headers.get("X-Requested-With") != "ui":
            return self._send(403, {"error": "missing header"})
        try:
            n = int(self.headers.get("Content-Length", 0))
            if n > 20_000_000:
                return self._send(413, {"error": "too large"})
            raw = self.rfile.read(n)
            if self._site(raw):
                return None
            body = json.loads(raw or b"{}")
            path = urlparse(self.path).path
            if path == "/api/sites_save":
                return self._send(200, api_sites_save(body))
            if path == "/api/sites_sync":
                return self._send(200, api_sites_sync(body))
            if path == "/api/net":
                return self._send(200, api_net_set(body, self._local_ip()))
            if path == "/api/preview":
                files, trunc = expand(body.get("paths", []), limit=200000)
                return self._send(200, {"files": len(files), "bytes": sum(f["size"] for f in files),
                                        "truncated": trunc})
            if path == "/api/queue":
                return self._send(200, api_queue(body.get("paths", []), body.get("subfolder", ""),
                                                 body.get("sent_dir", "")))
            if path == "/api/test":
                return self._send(200, api_test(body))
            if path == "/api/ssh":
                return self._send(200, api_ssh(body))
            if path == "/api/restart":
                return self._send(200, api_restart(body))
            if path == "/api/update":
                return self._send(200, api_update(body))
            if path == "/api/uipass":
                return self._send(200, api_uipass(body))
            if path == "/api/authkeys_remove":
                return self._send(200, api_authkeys_remove(body, self._relayed()))
            if path == "/api/copy_key":
                return self._send(200, api_copy_key(body))
            if path == "/api/dest":
                return self._send(200, api_dest(body))
            if path == "/api/mount":
                return self._send(200, api_mount(str(body.get("dev", ""))))
            if path == "/api/eject":
                return self._send(200, api_eject(str(body.get("dev", ""))))
            if path.startswith("/api/folder_"):
                return self._send(200, api_folders(path[len("/api/folder_"):], body))
            if path.startswith("/api/share_"):
                return self._send(200, api_shares(path[len("/api/share_"):], body))
            if path.startswith("/api/") and path[5:] in (
                    "pause", "resume", "settings", "clear", "clear_completed", "cancel", "retry", "retry_failed",
                    "remove", "resolve", "resolve_all"):
                return self._send(200, api_action(path[5:], body))
            return self._send(404, {"error": "not found"})
        except PermissionError as e:
            return self._send(403, {"error": str(e)})
        except (KeyError, ValueError, TypeError) as e:
            return self._send(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001
            log.exception("POST failed")
            return self._send(500, {"error": str(e)})


# --------------------------------------------------------------------------- page
PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark">
<title>Send files</title>
<style>
:root{scrollbar-color:#3a3f48 transparent;color-scheme:dark;--bg:#14161a;--card:#1d2026;--fg:#e8eaed;--mut:#9aa1ab;--line:#2c3038;--acc:#5b8cff;--ok:#34c76b;--bad:#f06a6a;--warn:#f0a53a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.4 system-ui,-apple-system,Segoe UI,sans-serif;padding-bottom:150px}
#stick{position:sticky;top:0;z-index:15}
header{background:var(--card);border-bottom:1px solid var(--line);padding:10px 16px;display:flex;flex-wrap:wrap;gap:10px;align-items:center}
h1{font-size:18px;margin:0 8px 0 0}
.chip{font-size:12px;padding:3px 9px;border-radius:99px;background:var(--bg);border:1px solid var(--line);color:var(--mut)}
.chip.ok{color:var(--ok)}.chip.bad{color:var(--bad)}
nav{margin-left:auto;display:flex;gap:6px}
button{font:inherit;border:1px solid var(--line);background:var(--card);color:var(--fg);padding:7px 14px;border-radius:8px;cursor:pointer}
button:hover{border-color:var(--acc)}button.pri{background:var(--acc);border-color:var(--acc);color:#fff;font-weight:600}button.danger{background:var(--bad);border-color:var(--bad);color:#fff;font-weight:600}button.danger:hover{filter:brightness(1.1)}
button.tab.on{background:var(--acc);color:#fff;border-color:var(--acc)}button:disabled{opacity:.5;cursor:default}
main{max-width:1000px;margin:0 auto;padding:14px 16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:12px}
.tile{padding:16px;cursor:pointer}.tile:hover{border-color:var(--acc)}
.tile.dead{cursor:default;border-color:var(--bad)}.tile.dead:hover{border-color:var(--bad)}.tile small.bad{color:var(--bad)}
.tile b{display:block;font-size:16px;margin-bottom:4px}.tile small{color:var(--mut);word-break:break-all}
.crumbs{display:flex;flex-wrap:wrap;gap:4px;align-items:center;margin-bottom:10px}
.crumbs a{color:var(--acc);cursor:pointer;padding:2px 4px}.crumbs span{color:var(--mut)}
.tools{display:flex;gap:10px;align-items:center;margin-bottom:10px}
input[type=text],input[type=password],select{font:inherit;padding:8px 10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--fg);min-width:0}
.tools input{flex:1}
.row{display:flex;align-items:center;gap:10px;padding:9px 12px;border-bottom:1px solid var(--line)}
.row:last-child{border-bottom:0}.row.head{color:var(--mut);font-size:13px}
.row .nm{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.row .nm.dir{color:var(--acc);cursor:pointer;font-weight:500}
.row .meta{color:var(--mut);font-size:13px;white-space:nowrap}
.sorth{cursor:pointer;user-select:none}.sorth:hover{color:var(--fg)}.sorth.on{color:var(--acc)}
.row .sz{width:72px;text-align:right}.row .sp{width:86px;text-align:right}.row .dt{width:150px;text-align:right}
@media(max-width:560px){.row .dt,.row .sp{display:none}}
input[type=checkbox]{width:18px;height:18px}
#bar{position:fixed;left:0;right:0;bottom:0;background:var(--card);border-top:1px solid var(--line);padding:12px 16px;box-shadow:0 -4px 16px rgba(0,0,0,.08)}
#bar .in{max-width:1000px;margin:0 auto}
#bar .line{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-top:8px}
#bar .line input[type=text]{flex:1;min-width:180px}
#selList{margin-top:6px;max-height:160px;overflow:auto;font-size:13px}
.it{padding:12px;border-bottom:1px solid var(--line)}.it:last-child{border-bottom:0}
.it .top{display:flex;gap:10px;align-items:center}.it .nm{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.st{font-size:12px;padding:2px 8px;border-radius:99px;border:1px solid var(--line);color:var(--mut)}
#dirArrow{color:var(--acc);font-size:20px;line-height:1;margin:0 -2px}#siteSel[hidden]+#dirArrow{display:none}
#topbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:10px 16px;background:var(--card);border-bottom:1px solid var(--line)}
.tb{font:inherit;font-size:13px;height:34px;padding:0 12px;border-radius:8px;border:1px solid var(--line);background:var(--bg);color:var(--fg);cursor:pointer;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tb:hover{border-color:var(--acc)}.tb.on{background:var(--acc);border-color:var(--acc);color:#fff}
.tb.ok{color:var(--ok)}.tb.bad{color:var(--bad);border-color:var(--bad)}
.rwrap{position:relative;min-width:0;max-width:100%}
.menu{position:absolute;top:40px;left:0;z-index:20;min-width:340px;max-width:min(620px,92vw);background:var(--card);border:1px solid var(--line);border-radius:10px;box-shadow:0 8px 24px rgba(0,0,0,.4);padding:6px}
.menu .mh{font-size:12px;color:var(--mut);padding:6px 10px}
.menu button{display:block;width:100%;text-align:left;border:0;background:none;padding:8px 10px;border-radius:6px;font-size:13px}
.menu button:hover{background:var(--bg)}.menu button:disabled{cursor:default;opacity:.8}.menu button small{color:var(--mut)}
#destwrap #destbox{margin:0 0 14px}
.via{background:#2a2410;border-bottom:1px solid var(--warn);color:var(--warn);padding:8px 16px;font-size:14px;text-align:center}
.via a{color:var(--fg);margin-left:10px}
.st.exists{color:var(--warn)}.st.skipped{color:var(--mut)}
.conflicts{border:1px solid var(--warn);border-radius:10px;padding:10px 12px;display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.conflicts b{flex:1 1 100%;color:var(--warn);font-weight:500}
.st.sending,.st.verifying{color:var(--acc)}.st.done{color:var(--ok)}.st.failed{color:var(--bad)}
.barbg{height:6px;background:var(--bg);border-radius:4px;margin-top:8px;overflow:hidden}.barfg{height:100%;background:var(--acc);width:0}
.err{color:var(--bad);font-size:13px;margin-top:4px}.note{color:var(--warn);font-size:13px;margin-top:4px}
.empty{padding:28px;text-align:center;color:var(--mut)}
.sum{display:flex;flex-wrap:wrap;gap:12px;align-items:center;padding:12px;margin-bottom:12px}
.sum label{font-size:13px;color:var(--mut)}.sum input[type=number]{width:64px;font:inherit;padding:5px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg)}
#toast{position:fixed;left:50%;top:70px;transform:translateX(-50%);background:var(--fg);color:var(--bg);padding:10px 16px;border-radius:10px;display:none;z-index:30}
[hidden]{display:none!important}
button.small{font-size:12px;padding:3px 10px;border-radius:99px}button.small.on{background:var(--acc);border-color:var(--acc);color:#fff}
@media(max-width:1199px){#setupBtn{display:none}}
@media(min-width:1200px){
 body{padding-bottom:20px}
 main{max-width:1760px;display:grid;grid-template-columns:minmax(0,3fr) minmax(420px,2fr);gap:18px;align-items:start}
 header{display:none}
 #right{position:sticky;top:calc(var(--stick,60px) + 14px);max-height:calc(100vh - var(--stick,60px) - 28px);overflow:auto}
 #tests{margin-bottom:14px}
 #tabChoose,#tabXfer{display:none}
 #bar{position:sticky;bottom:10px;margin-top:12px;border:1px solid var(--line);border-radius:12px}
 #bar .in{max-width:none}
}
</style></head><body>
<div id="stick">
<header>
 <h1>Send files</h1>
 <nav><button id="tabChoose" class="tab on">Choose files</button><button id="tabXfer" class="tab">Transfers <span id="badge"></span></button><button id="tabTests" class="tab">Setup</button></nav>
</header>
<div id="viaBanner" class="via" hidden></div>
<div id="topbar">
 <select id="siteSel" class="tb" title="Operate another site's page from here" hidden></select>
 <span id="dirArrow" title="sends to">➜</span>
 <div class="rwrap"><button id="nyc" class="tb" title="Recent receivers">Receiver: checking…</button><div id="rmenu" class="menu" hidden></div></div>
 <button id="dbtn" class="tb" title="Receiver, transfer settings and speed tests">Destination ▾</button>
 <span style="flex:1"></span>
 <button id="setupBtn" class="tb" title="SSH, sites, network mode, updates, restart">Setup</button>
</div>
</div>
<main>
 <div id="left">
<div id="destwrap">  <div id="destbox" class="card" style="padding:12px 16px;margin-bottom:12px" hidden>
 <b>Destination</b>
 <div id="dsites" style="margin:8px 0 0"></div>
 <div id="dshares" style="margin:8px 0 4px"></div>
 <div class="tools" style="margin:8px 0 0;flex-wrap:wrap">
  <input id="dhost" type="text" placeholder="user@192.168.1.20" style="flex:1 1 200px">
  <input id="dfolder" type="text" placeholder="/mnt/nas/incoming" style="flex:2 1 260px">
  <button id="dsave" class="pri" title="Log in to the receiver, check the folder can be written, and save it">Connect</button>
 </div>
 <div id="dkey" class="tools" style="margin:8px 0 0;flex-wrap:wrap" hidden>
  <span id="dkeyNote" style="flex:1 1 100%;font-size:13px"></span>
  <input id="dpass" type="password" autocomplete="off" placeholder="receiver's password" style="flex:1 1 200px">
  <button id="dkeyGo" class="pri">Copy key and connect</button>
 </div>
 <small id="dnote" style="color:var(--mut)">Receiver is user@ip; the folder is a full path on the receiver. It is created if missing and tested for writing before it is saved. Can't change while files are queued or sending.</small>
 <div id="dme" style="font-size:13px;color:var(--mut);margin-top:6px"></div>
 <div style="border-top:1px solid var(--line);margin:14px 0 12px"></div>
 <b>Transfer settings</b>
 <div class="tools sum" style="flex-wrap:wrap;margin:8px 0 0;padding:0">
  <label>Streams per file <input id="streams" type="number" min="1" max="64"></label>
  <label>Files at once <input id="jobs" type="number" min="1" max="8"></label>
 </div>
 <div style="border-top:1px solid var(--line);margin:14px 0 12px"></div>
 <b>Speed tests</b>
 <p style="color:var(--mut);margin:6px 0 12px">Find out which part is the slowest: the link, the source drive or the receiver's disk. The lowest number is your ceiling. Tests slow down running transfers.</p>
 <div class="tools" style="flex-wrap:wrap">
  <input id="tpath" type="text" placeholder="File to read for the drive test (full path, or tick a file in the list)" style="flex:1 1 320px">
 </div>
 <div class="tools" style="flex-wrap:wrap">
  <button id="tLink">Link speed</button><button id="tNet">Network (iperf3)</button>
  <button id="tRead">Read source file</button><button id="tWrite">Write on receiver</button>
  <button id="tAll" class="pri">Run all</button>
 </div>
 <div id="tout"></div>
</div></div>
 <section id="choose">
  <div id="crumbs" class="crumbs"></div>
  <div id="tools" class="tools" hidden><input id="filter" type="text" placeholder="Filter this folder"></div>
  <div id="view"></div>
  <div id="shares" hidden>
   <h3 style="margin:18px 0 8px;display:flex;align-items:center;gap:10px">Network shares (NAS) <button id="shAddBtn" style="font-size:13px;padding:4px 10px">Add network share</button></h3>
   <div id="shList"></div>
   <div id="shForm" class="card" style="padding:12px 16px;margin-top:10px" hidden>
    <div class="tools" style="flex-wrap:wrap">
     <input id="shServer" type="text" placeholder="NAS address, e.g. 192.168.102.50" style="flex:1 1 200px">
     <input id="shUser" type="text" placeholder="NAS user" autocomplete="off" style="flex:1 1 140px">
     <input id="shPass" type="password" placeholder="NAS password" autocomplete="new-password" style="flex:1 1 140px">
     <input id="shDomain" type="text" placeholder="Domain (usually blank)" style="flex:1 1 140px">
     <label style="font-size:13px;color:var(--mut)">SMB <select id="shVers"><option>3.1.1</option><option>3.0</option><option>2.1</option></select></label>
    </div>
    <div class="tools" style="flex-wrap:wrap">
     <button id="shFind">List shares</button>
     <select id="shPick" style="flex:1 1 180px" hidden></select>
     <input id="shShare" type="text" placeholder="Share, e.g. media or media/incoming" style="flex:1 1 200px">
     <input id="shName" type="text" placeholder="Name on this machine" style="flex:1 1 160px">
    </div>
    <div class="tools"><button id="shSave" class="pri">Mount and save</button><button id="shCancel">Cancel</button><span id="shNote" style="font-size:13px;color:var(--mut)"></span></div>
    <small style="color:var(--mut)"><b>List shares</b> asks the NAS what this user can see; you can also type a share, a folder inside one (media/incoming) or a hidden share. Mounted on <b>this</b> machine at /mnt/&lt;name&gt; and mounted again after a restart. Use an IP address for the NAS (.local names often fail at boot). To receive into a NAS, add it on the receiving machine's own page, then set the Receiver folder to /mnt/&lt;name&gt;.</small>
   </div>
   <h3 style="margin:18px 0 8px;display:flex;align-items:center;gap:10px">Local folders <button id="lfAddBtn" style="font-size:13px;padding:4px 10px">Add local folder</button></h3>
   <div id="lfList"></div>
   <div id="lfForm" class="card" style="padding:12px 16px;margin-top:10px" hidden>
    <div class="tools"><button id="lfUp" title="Parent folder">↑</button><button id="lfHome">Home</button><input id="lfPath" type="text" placeholder="/home/user/folder" style="flex:1 1 260px"><button id="lfGo">Open</button></div>
    <div id="lfDirs" class="card" style="max-height:260px;overflow:auto;margin:8px 0"></div>
    <div class="tools"><button id="lfSave" class="pri">Add this folder</button><button id="lfCancel">Cancel</button><span id="lfNote" style="font-size:13px;color:var(--mut)"></span></div>
    <small style="color:var(--mut)">A folder on <b>this</b> machine's own disks (for example for testing), offered as a source next to the drives. Files moved after sending go into its own "move sent files to" folder. Folders that hold the drives or network shares (/mnt, /media) can't be added.</small>
   </div>
  </div>
 </section>
 <div id="bar" hidden><div class="in">
 <div><b id="selInfo"></b> <a id="selToggle" style="color:var(--acc);cursor:pointer;font-size:13px">show list</a></div>
 <div id="selList" hidden></div>
 <div class="line">
  <input id="sentDir" type="text" maxlength="64" placeholder="Move sent files to folder on source drive (optional), e.g. _Sent" title="Leave empty to keep sent files where they are. With a folder name, each sent file moves into that folder at the top of its drive. Remembered.">
  <input id="sub" type="text" placeholder="Subfolder on receiver (optional), e.g. Show/Day 1">
  <button id="clearSel">Clear</button><button id="send" class="pri">Send</button>
 </div>
</div></div>
 </div>
 <div id="right">
 <section id="tests" hidden>
  <div class="card" style="padding:14px 16px">
   <div class="row" style="padding:0">
    <span class="nm" style="white-space:normal"><b>SSH password logins</b> <span id="sshState" style="font-size:13px;color:var(--mut)">checking…</span></span>
    <button id="sshBtn" hidden></button>
   </div>
   <div style="margin-top:10px"><small style="color:var(--mut)">Machines allowed to log in here with an SSH key (and so to send files to this machine):</small>
    <div id="akList" style="margin-top:6px"></div></div>
   <div style="border-top:1px solid var(--line);margin-top:14px;padding:12px 0 0">
    <b>Sites</b> <small style="color:var(--mut)">All machines that send to each other. The same list on every site: edit it here, then Sync.</small>
    <div id="sitesList" style="margin-top:6px"></div>
    <div class="tools" style="margin:8px 0 0;flex-wrap:wrap">
     <input id="stName" type="text" placeholder="name (hostname)" style="flex:1 1 120px">
     <input id="stAlias" type="text" placeholder="alias, e.g. Chicago edit bay" maxlength="40" style="flex:1 1 150px">
     <input id="stUser" type="text" placeholder="user (ustv)" style="flex:0 1 90px">
     <select id="stLanSel" hidden style="flex:1 1 130px" title="This machine's addresses"></select><input id="stLan" type="text" placeholder="LAN address" style="flex:1 1 130px">
     <select id="stWanSel" hidden style="flex:1 1 150px" title="This machine's public address"></select><input id="stWan" type="text" placeholder="WAN (public) address" style="flex:1 1 150px">
     <button id="stAdd">Add site</button><button id="stCancel" hidden>Cancel</button>
    </div>
    <div class="tools" style="margin:8px 0 0;flex-wrap:wrap;align-items:center">
     <small id="stPorts" style="color:var(--mut)"></small>
     <span style="flex:1"></span><button id="stSync" class="pri" title="Fetch every site's list, keep the newest, and send it to all of them">Sync with all sites</button>
    </div>
    <div id="stNote" style="font-size:13px;color:var(--mut);margin-top:6px"></div>
   </div>
   <div style="border-top:1px solid var(--line);margin-top:14px;padding:12px 0 0">
    <b>Network mode</b> <span id="nmState" style="font-size:13px;color:var(--mut)">checking…</span><br>
    <div id="nmCtl" class="tools" style="margin:8px 0 0;flex-wrap:wrap" hidden>
     <label style="font-size:14px" title="For machines on the same network (bench): no firewall, like LAN, but the other sites connect to this one directly instead of through a tunnel"><input type="radio" name="nmMode" value="test"> Test</label>
     <label style="font-size:14px"><input type="radio" name="nmMode" value="lan"> LAN</label>
     <label style="font-size:14px"><input type="radio" name="nmMode" value="ports"> DNAT (port forward)</label>
     <label style="font-size:14px"><input type="radio" name="nmMode" value="wan"> WAN (public IP)</label>
     <select id="nmIface" style="flex:1 1 220px" hidden></select>
     <button id="nmApply" class="pri">Apply</button>
    </div>
    <div id="nmPend" class="conflicts" style="margin-top:8px" hidden>
     <b id="nmLeft"></b><button id="nmKeep" class="pri">Keep</button><button id="nmBack">Go back now</button>
    </div>
    <div id="nmNote" style="font-size:13px;color:var(--mut);margin-top:6px"></div>
    <div id="nmRoute" class="note" style="margin-top:8px" hidden></div>
    <small style="color:var(--mut);display:block;line-height:1.5;margin-top:8px">Pick how this machine is connected to the internet:<br>
     <b>Test</b>: machines on the same network (bench). No firewall; the other sites connect directly.<br>
     <b>LAN</b>: no port forwards and no public IP. No firewall; this machine keeps a tunnel to the other sites and they reach it through that.<br>
     <b>DNAT</b>: a router forwards TCP <span id="nmPorts">5030 to 5032</span> to this machine. Those ports let in only the other sites; nothing else is blocked.<br>
     <b>WAN</b>: the public address is on one of this machine's network ports. On that port only the other sites get in, on TCP <span class="nmP">5030 to 5032</span>; everything else there is blocked, including this page and Cockpit.<br>
     A change to DNAT or WAN, or away from them, is tried for 1 minute and goes back by itself unless you press Keep.</small>
   </div>
   <div class="row" style="border-top:1px solid var(--line);margin-top:14px;padding:12px 0 0">
    <span class="nm" style="white-space:normal"><b>Page password</b><br>
     <small style="color:var(--mut)">The password for this page (any user name works). Saved in /etc/transfer-ui.env.</small></span>
    <button id="pwBtn">Change password</button>
   </div>
   <div id="pwForm" class="tools" style="margin:8px 0 0;flex-wrap:wrap" hidden>
    <input id="pwCur" type="password" autocomplete="current-password" placeholder="current password" style="flex:1 1 160px">
    <input id="pwNew" type="password" autocomplete="new-password" placeholder="new password (8+ characters)" style="flex:1 1 160px">
    <input id="pwNew2" type="password" autocomplete="new-password" placeholder="new password again" style="flex:1 1 160px">
    <button id="pwSave" class="pri">Save</button>
    <span id="pwNote" style="flex:1 1 100%;font-size:13px;color:var(--mut)"></span>
   </div>
   <div class="row" style="border-top:1px solid var(--line);margin-top:14px;padding:12px 0 0">
    <span class="nm" style="white-space:normal"><b>Updates</b> <span id="upState" style="font-size:13px;color:var(--mut)">from GitHub</span>
     <span id="upNote" style="display:block;font-size:13px;color:var(--mut)"></span></span>
    <button id="upRoll" hidden>Roll back</button><button id="upApply" class="pri" hidden>Update and restart</button><button id="upCheck">Check for updates</button>
   </div>
   <div id="upHelper" class="tools" style="margin:8px 0 0;flex-wrap:wrap" hidden>
    <span style="font-size:13px;color:var(--warn);flex:1 1 100%">The root helper (firewall, SSH and NAS settings) has an update. Installing it needs this machine's sudo password:</span>
    <input id="upPw" type="password" autocomplete="current-password" placeholder="password for this machine's user" style="flex:1 1 220px">
    <button id="upHelperBtn" class="pri">Install helper update</button>
   </div>
   <div class="row" style="border-top:1px solid var(--line);margin-top:14px;padding:12px 0 0">
    <span class="nm" style="white-space:normal"><b>Transfer page service</b> <span id="started" style="color:var(--mut);font-size:13px"></span><br>
     <small style="color:var(--mut)">Restart it after updating transfer_ui.py. Takes a few seconds; files that were sending start over.</small></span>
    <button id="restart" class="danger">Restart service</button>
   </div>
  </div>
 </section>
 <section id="xfer" hidden>
  <div class="card sum" style="flex-direction:column;align-items:stretch;gap:10px">
   <div style="display:flex;align-items:baseline;gap:12px">
    <div id="summary" style="flex:1;min-width:0"></div>
    <b id="speed" style="font-size:20px;color:var(--acc);white-space:nowrap" title="Total transfer rate" hidden></b>
   </div>
   <div id="conflicts" class="conflicts" hidden></div>
   <div style="display:flex;flex-wrap:wrap;gap:10px"><button id="pause">Pause</button><button id="retryAll">Retry failed</button></div>
  </div>
  <div id="items" class="card"></div>
  <div id="doneCard" class="card" style="margin-top:14px" hidden>
   <div style="display:flex;align-items:baseline;gap:12px;padding:12px 16px 4px">
    <b id="doneTitle" style="flex:1">Completed</b><button id="clearCompleted" title="Take all completed files off this list (the files on the receiver are not touched)">Clear all</button>
   </div>
   <div id="doneItems"></div>
  </div>
 </section>
 </div>
</main>
<div id="toast"></div>
<script>
const $=s=>document.querySelector(s);
// "/" here, or "/site/NAME/" when another site's page relays this one: all requests go to the page being shown.
const BASE=(location.pathname.match(/^\/site\/[A-Za-z0-9][A-Za-z0-9_-]*\//)||['/'])[0];
async function api(p,body){const o=body!==undefined?{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'ui'},body:JSON.stringify(body)}:{};const r=await fetch(BASE+p.replace(/^\//,''),o);const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||('HTTP '+r.status));return j}
function el(tag,attrs,...kids){const e=document.createElement(tag);for(const[k,v]of Object.entries(attrs||{})){if(k==='class')e.className=v;else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else if(v!==false&&v!=null)e.setAttribute(k,v===true?'':v)}for(const kid of kids.flat()){if(kid==null)continue;e.append(kid.nodeType?kid:document.createTextNode(kid))}return e}
function put(node,...kids){node.replaceChildren(...kids.flat().filter(k=>k!=null&&k!==false&&k!==''))}
function fb(n){const u=['B','KB','MB','GB','TB','PB'];let i=0;while(n>=1000&&i<5){n/=1000;i++}return(i?n.toFixed(n>=100?0:1):Math.round(n))+' '+u[i]}
function fdate(t){if(!t)return'';const d=new Date(t*1000),now=new Date();
 return d.toLocaleString([],d.getFullYear()===now.getFullYear()?{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}:{year:'numeric',month:'short',day:'numeric'})}
function fr(bps){const b=bps*8;if(b>=1e9)return(b/1e9).toFixed(2)+' Gbps';if(b>=1e6)return(b/1e6).toFixed(0)+' Mbps';return(b/1e3).toFixed(0)+' kbps'}
function toast(m){const t=$('#toast');t.textContent=m;t.style.display='block';clearTimeout(toast.t);toast.t=setTimeout(()=>t.style.display='none',3500)}
const sel=new Map();let cur='',entries=[];

const WIDE=matchMedia('(min-width:1200px)');
// The top block (header, banner, top bar) stays on screen; the right column sticks just below it.
new ResizeObserver(()=>document.documentElement.style.setProperty('--stick',$('#stick').offsetHeight+'px')).observe($('#stick'));
let testsOpen=false;
WIDE.addEventListener('change',()=>showTab('choose'));
function showTab(n){
 if(WIDE.matches){if(n==='tests')testsOpen=!testsOpen;$('#choose').hidden=false;$('#xfer').hidden=false;$('#tests').hidden=!testsOpen;
  $('#tabTests').classList.toggle('on',testsOpen);$('#setupBtn').classList.toggle('on',testsOpen);updateBar();poll();return}
 testsOpen=false;$('#choose').hidden=n!=='choose';$('#xfer').hidden=n!=='xfer';$('#tests').hidden=n!=='tests';$('#tabChoose').classList.toggle('on',n==='choose');$('#tabXfer').classList.toggle('on',n==='xfer');$('#tabTests').classList.toggle('on',n==='tests');updateBar();if(n==='xfer')poll()}
$('#tabTests').onclick=()=>{loadSsh();loadKeys();loadSites();loadNet();showTab('tests')};
const esc=t=>String(t).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
async function runTest(kind,keep){const out=$('#tout');const box=document.createElement('div');box.className='row';box.innerHTML='<span class="nm">'+kind+': running…</span>';if(!keep)out.innerHTML='';out.appendChild(box);
 try{const j=await api('/api/test',{kind,path:$('#tpath').value.trim()});box.outerHTML=j.results.map(r=>'<div class="row"><span class="nm" style="white-space:normal;overflow-wrap:anywhere;user-select:text"><b>'+esc(r.label)+'</b> <span style="color:var(--mut)">'+esc(r.note||'')+'</span></span><b style="color:var(--'+(r.ok?'ok':'bad')+')">'+esc(r.value||(r.ok?'':'failed'))+'</b></div>').join('')}catch(e){box.innerHTML='<span class="nm" style="color:var(--bad);white-space:normal">'+kind+': '+esc(e.message)+'</span>'}}
for(const k of['link','net','read','write'])$('#t'+k[0].toUpperCase()+k.slice(1)).onclick=async()=>{const b=event.target;b.disabled=true;await runTest(k,false);b.disabled=false};
$('#tAll').onclick=async()=>{const b=$('#tAll');b.disabled=true;$('#tout').innerHTML='';for(const k of['link','net','read','write'])await runTest(k,true);b.disabled=false};
$('#tabChoose').onclick=()=>showTab('choose');$('#setupBtn').onclick=()=>$('#tabTests').click();
let startedAt=null;
let sshTick=null,sshPoll=null;
async function loadSsh(){const st=$('#sshState'),b=$('#sshBtn');clearInterval(sshTick);clearTimeout(sshPoll);
 try{const j=await api('/api/ssh');if(j.error){st.textContent='· '+j.error;st.style.color='var(--mut)';b.hidden=true;return}
  const keys=' · '+j.keys+' key'+(j.keys===1?'':'s')+' can log in as '+j.user;b.hidden=false;
  if(j.passwords&&j.expires){const end=Date.now()+(j.expires-j.now)*1000;st.style.color='var(--warn)';
   const tick=()=>{const left=Math.max(0,Math.round((end-Date.now())/1000));
    st.textContent='· allowed for '+Math.floor(left/60)+':'+String(left%60).padStart(2,'0')+' more, or until a new key arrives'+(j.wan_open?' · SSH (port 5030) open to anyone':'')+keys;
    if(left<=0){clearInterval(sshTick);setTimeout(loadSsh,3000)}};
   tick();sshTick=setInterval(tick,1000);sshPoll=setTimeout(()=>{if(!$('#tests').hidden)loadSsh()},3000);b.textContent='Turn off now';b.className=''}
  else if(j.wan_open&&j.expires){const end=Date.now()+(j.expires-j.now)*1000;st.style.color='var(--warn)';
   const tick=()=>{const left=Math.max(0,Math.round((end-Date.now())/1000));
    st.textContent='· off: new key received. The WAN SSH port (keys only) closes once the new machine is in Sites, at most '+left+' s'+keys;
    if(left<=0){clearInterval(sshTick);setTimeout(loadSsh,3000)}};
   tick();sshTick=setInterval(tick,1000);sshPoll=setTimeout(()=>{if(!$('#tests').hidden)loadSsh()},3000);b.textContent='Close now';b.className=''}
  else if(j.passwords){st.style.color='var(--warn)';st.textContent='· allowed (always on: not limited by this page)'+keys;b.textContent='Turn off';b.className='pri'}
  else{st.style.color='var(--ok)';st.textContent='· off (keys only)'+keys;b.textContent='Turn on for '+(j.window>=120?Math.round(j.window/60)+' minutes':j.window?Math.round(j.window/60)+' minute':'a moment');b.className=''}
  b.onclick=async()=>{const off=j.passwords||!!(j.wan_open&&j.expires);
   if(off&&!j.keys){toast('Add an SSH key for '+j.user+' first (ssh-copy-id from the other machine), or nobody could log in over SSH');return}
   if(!off&&!confirm('Allow SSH password logins on this machine for 1 minute?\n\nUse it to add a new machine\'s key (ssh-copy-id, or Connect on that machine\'s page). They turn off again as soon as the new key is added, or after the minute; sessions already open stay.'+(j.wan?'\n\nWAN mode: for that time the WAN port lets ANYONE on the internet reach SSH (port 5030). Have the new machine ready to connect first.':'')))return;
   b.disabled=true;try{await api('/api/ssh',{passwords:!off});toast(off?'SSH password logins are off':'SSH password logins allowed for 1 minute')}catch(e){toast(e.message)}b.disabled=false;loadSsh()}}
 catch(e){st.textContent='· '+e.message;b.hidden=true}}
async function loadKeys(){const L=$('#akList');
 try{const j=await api('/api/authkeys');
  if(!j.keys.length){L.replaceChildren(el('div',{class:'empty',style:'padding:8px 0'},'No SSH keys yet: no other machine can log in here without a password.'));return}
  L.replaceChildren(...j.keys.map(k=>el('div',{class:'row',style:'padding:6px 0'},
   el('span',{class:'nm',style:'white-space:normal'},'🔑 '+(k.label||'(no label)'),el('br'),
    el('small',{style:'color:var(--mut)'},k.type.replace('ssh-','').toUpperCase()+' '+k.fp.slice(0,19)+'…'+(k.restricted?' · restricted':'')+' · '+
     (k.last?'last login '+new Date(k.last*1000).toLocaleString()+' from '+k.from:'no login in the last 90 days'))),
   el('button',{onclick:async()=>{const last=j.keys.length===1;if(!confirm('Remove the key "'+(k.label||k.fp)+'"?\n\nThat machine can no longer log in here over SSH, so it can\'t send files to this machine until its key is added again. A copy of the old list is kept in '+j.file+'.bak.'+(last?'\n\nThis is the LAST key. Unless SSH password logins are on, nobody will be able to log in to this machine over SSH (other sites, the site switcher, remote admin) until a key is added again or password logins are turned on from this page (Setup > SSH password logins).':'')))return;
    try{await api('/api/authkeys_remove',{fp:k.fp,last});toast('Key removed')}catch(e){toast(e.message)}loadKeys()}},'Remove'))))}
 catch(e){L.replaceChildren(el('div',{class:'empty'},'Error: '+e.message))}}
// ---- sites: switcher (from the machine you opened, so the list is the same on every relayed page), editor
let sitesData=null;
const label=x=>x.alias||x.name;
async function loadSwitcher(){try{const r=await fetch('/api/sites');if(!r.ok)return;const j=await r.json();
 const byName=n=>j.sites.find(x=>x.name===n),me=byName(j.self),meLabel=me?label(me):j.hostname;
 const here=BASE==='/'?(j.self||j.hostname):decodeURIComponent(BASE.split('/')[2]),hx=byName(here),hereLabel=hx?label(hx):here;
 document.title=hereLabel;$('h1').textContent=hx&&hx.alias?'Send files · '+hx.alias:'Send files';
 const others=j.sites.filter(x=>!x.self);if(!j.sites.length||!others.length&&BASE==='/')return;
 for(const sel of[$('#siteSel')]){sel.replaceChildren(...j.sites.map(x=>{const o=el('option',{value:x.self?'/':'/site/'+x.name+'/'},'Site: '+label(x)+(x.self?' (this machine)':''));if(x.name===here)o.selected=true;return o}));
  if(!hx)sel.prepend(el('option',{value:BASE,selected:true},'Site: '+here));
  sel.hidden=false;sel.onchange=()=>{location.href=sel.value}}
 if(BASE!=='/'){const b=$('#viaBanner');b.hidden=false;put(b,'You are operating ',el('b',{},hereLabel),' through '+meLabel+'. ',el('a',{href:'/'},'Back to '+meLabel))}}catch(e){}}
async function loadSites(){try{sitesData=await api('/api/sites');renderSites();const y=sitesData.sync;
 if(y){const bad=Object.entries(y.report).filter(([k,v])=>v!=='ok');$('#stNote').textContent=(bad.length?bad.map(([k,v])=>k+': '+v).join(' · '):'In sync with '+(Object.keys(y.report).join(', ')||'no other sites'))+' (checked '+new Date(y.t*1000).toLocaleTimeString()+'; syncs by itself every 2 minutes and after each change)'}}
 catch(e){$('#stNote').textContent=e.message}}
function renderSites(){const j=sitesData,L=$('#sitesList');
 $('#stPorts').textContent='Ports '+j.base_port+'–'+(j.base_port+2)+' (SSH, bbcp, iperf3) between sites; port 22 is not used · this machine is in '+({wan:'WAN',ports:'DNAT',lan:'LAN'}[j.mode]||'LAN')+' mode';
 L.replaceChildren(...(j.sites.length?j.sites.map(x=>el('div',{class:'row',style:'padding:6px 0'},
  el('span',{class:'nm',style:'white-space:normal'},el('b',{},label(x)),x.alias?el('span',{style:'color:var(--mut)'},' ('+x.name+')'):null,x.self?el('span',{style:'color:var(--ok)'},' · this machine'):null,el('br'),
   el('small',{style:'color:var(--mut)'},x.user+' · LAN '+(x.lan||'–')+' · WAN '+(x.wan||'–')+(x.nat?' · no incoming connections (LAN mode)':'')+(x.self?'':x.via_tunnel?'':' · reached as '+x.reach+(x.ssh_port!==22?' port '+x.ssh_port:''))),
   x.tunnel?el('small',{style:'display:block;color:var(--'+(/up$|tunnel up/.test(x.tunnel)?'ok':'warn')+')'},x.tunnel):null),
  el('button',{title:'Change alias, user or addresses (the name '+x.name+' stays)',onclick:()=>editSite(x)},'Edit'),
  el('button',{onclick:()=>{if(confirm('Remove '+label(x)+' from the sites list? (Sync to tell the other sites.)'))saveSites(j.sites.filter(y=>y.name!==x.name))}},'Remove'))):
  [el('div',{class:'empty',style:'padding:8px 0'},'No sites yet. Add this machine and the others below, then Sync.')]))}
async function saveSites(list,base){try{sitesData=await api('/api/sites_save',{base_port:base||sitesData.base_port,sites:list.map(({name,alias,user,lan,wan,nat})=>({name,alias:alias||'',user,lan,wan,nat:!!nat}))});renderSites();loadSwitcher();loadDestSites();$('#stNote').textContent='Saved. Sending it to the other sites in a few seconds…';setTimeout(loadSites,9000);return true}catch(e){$('#stNote').textContent=e.message;return false}}
let stEditing=null;
const stFields=['stName','stAlias','stUser','stLan','stWan'];
// This machine's own entry: LAN/WAN are picked from its addresses (or Custom… to type one)
function stAddrPick(own){const A=(sitesData&&sitesData.my_addrs)||{lan:[],wan:[]};
 for(const [k,kind] of [['Lan','lan'],['Wan','wan']]){const sel=$('#st'+k+'Sel'),inp=$('#st'+k),list=A[kind]||[];
  if(!own){sel.hidden=true;inp.hidden=false;continue}
  sel.replaceChildren(el('option',{value:''},kind==='lan'?'LAN address: none':'WAN address: none'),
   ...list.map(a=>el('option',{value:a.ip},a.ip+' · '+a.label)),el('option',{value:'*'},'Custom…'));
  const v=inp.value.trim();sel.value=!v?'':list.some(a=>a.ip===v)?v:'*';
  sel.hidden=false;inp.hidden=sel.value!=='*';
  sel.onchange=()=>{if(sel.value==='*'){inp.hidden=false;inp.focus()}else{inp.value=sel.value;inp.hidden=true}}}}
$('#stName').oninput=()=>{if(!stEditing)stAddrPick($('#stName').value.trim().toLowerCase()===String(sitesData.hostname||'').toLowerCase())};
function editSite(x){stEditing=x.name;$('#stName').value=x.name;$('#stName').disabled=true;$('#stAlias').value=x.alias||'';$('#stUser').value=x.user;$('#stLan').value=x.lan;$('#stWan').value=x.wan;stAddrPick(!!x.self);
 $('#stAdd').textContent='Save site';$('#stAdd').className='pri';$('#stCancel').hidden=false;$('#stAlias').focus();$('#stNote').textContent='Editing '+label(x)+'. The name stays '+x.name+' (it is the site\'s ID).'}
function stReset(){stEditing=null;for(const id of stFields)$('#'+id).value='';stAddrPick(false);$('#stName').disabled=false;$('#stAdd').textContent='Add site';$('#stAdd').className='';$('#stCancel').hidden=true}
$('#stCancel').onclick=()=>{stReset();$('#stNote').textContent=''};
$('#stAdd').onclick=async()=>{const x={name:$('#stName').value.trim(),alias:$('#stAlias').value.trim(),user:$('#stUser').value.trim()||'ustv',lan:$('#stLan').value.trim(),wan:$('#stWan').value.trim()};
 if(!x.name){$('#stName').focus();return}
 if(!stEditing&&sitesData.sites.some(y=>y.name.toLowerCase()===x.name.toLowerCase())){$('#stNote').textContent='There is already a site called '+x.name+': use its Edit button.';return}
 const list=stEditing?sitesData.sites.map(y=>y.name===stEditing?{...y,...x,name:y.name}:y):[...sitesData.sites,x];
 if(await saveSites(list))stReset()};
$('#stSync').onclick=async()=>{const b=$('#stSync'),n=$('#stNote');b.disabled=true;n.textContent='Syncing…';
 try{const j=await api('/api/sites_sync',{});sitesData=j;renderSites();loadSwitcher();
  n.textContent=Object.entries(j.report).map(([k,v])=>k+': '+v).join(' · ')||'No other sites in the list.'}catch(e){n.textContent=e.message}b.disabled=false};
async function loadDestSites(){try{const j=await api('/api/sites');const others=j.sites.filter(x=>!x.self&&x.direct!==false);
 put($('#dsites'),others.length?el('span',{style:'font-size:13px;color:var(--mut);margin-right:6px'},'Sites:'):null,
  ...others.map(x=>el('button',{style:'font-size:13px;padding:4px 10px;margin:0 6px 6px 0',title:'Send to '+label(x)+' ('+x.name+', '+x.reach+(x.ssh_port!==22?', port '+x.ssh_port:'')+')',
   onclick:()=>{$('#dhost').value=x.reach;findShares();$('#dnote').textContent='Pick a folder on '+label(x)+' (or type one), then Connect.'}},'🏢 '+label(x))))}catch(e){}}
// ---- LAN / WAN mode
let nmTick=null,nmTouched=false,nmLast=null;
// WAN mode: warn when replies to the internet (or to a site) would leave by another port than the WAN one
function nmRouteWarn(){const w=$('#nmRoute'),j=nmLast;if(!j||!j.routes){w.hidden=true;return}
 const r=document.querySelector('input[name=nmMode]:checked'),cur=j.pending||j.kept||{};
 const iface=r&&r.value==='wan'?$('#nmIface').value:cur.mode==='wan'&&!nmTouched?cur.iface:'';
 const bad=iface?Object.entries(j.routes).filter(([ip,dev])=>dev&&dev!==iface):[];
 if(!bad.length){w.hidden=true;return}
 const devs=[...new Set(bad.map(([,d])=>d))].join(', ');
 w.hidden=false;w.style.color='var(--warn)';
 w.textContent='Replies to '+bad.map(([ip])=>ip==='1.1.1.1'?'the internet':(j.peer_names[ip]||ip)).join(', ')+' leave by '+devs+', not by '+iface+'. Sites connecting to '+iface+' will time out. Usually '+devs+' has its own default gateway: in Settings > Network > '+devs+' > IPv4 tick "Use this connection only for resources on its network" (or nmcli con mod <name> ipv4.never-default yes), or turn that connection off.'}
function peerText(j,ips){return ips.map(ip=>(j.peer_names[ip]?j.peer_names[ip]+' (':'')+ip+(j.peer_names[ip]?')':'')).join(', ')}
async function loadNet(){const st=$('#nmState'),n=$('#nmNote'),P=$('#nmPend');clearInterval(nmTick);
 try{const j=await api('/api/net');$('#nmPorts').textContent=j.base+' to '+(j.base+2);for(const x of document.querySelectorAll('.nmP'))x.textContent=j.base+' to '+(j.base+2);
  if(j.error){st.textContent='· '+j.error;st.style.color='var(--mut)';$('#nmCtl').hidden=true;P.hidden=true;n.textContent='';return}
  $('#nmCtl').hidden=false;nmLast=j;const cur=j.pending||j.kept,sel=$('#nmIface');
  if(!nmTouched){const guess=(j.ifaces.find(i=>j.self_wan&&i.addrs.includes(j.self_wan))||{}).name;
   sel.replaceChildren(...j.ifaces.map(i=>el('option',{value:i.name},i.name+' · '+(i.addrs.join(', ')||'no address')+(i.up?'':' · down')+(i.name===j.via_iface?' · this page is open through it':''))));
   sel.value=cur.iface||guess||(j.ifaces.find(i=>i.name!==j.via_iface)||{}).name||'';
   for(const r of document.querySelectorAll('input[name=nmMode]'))r.checked=r.value===(cur.mode==='lan'&&j.test?'test':cur.mode);nmIfaceShow()}
  nmRouteWarn();
  const who=j.peers_wanted.length?peerText(j,j.peers_wanted):'';
  if(cur.mode==='wan'){st.style.color='var(--ok)';st.textContent='· WAN on '+cur.iface+': only '+(cur.peers.length?peerText(j,cur.peers):'nobody')+' can connect there'+(j.dropped?' · '+j.dropped+' packets dropped so far':'')}
  else if(cur.mode==='ports'){st.style.color='var(--ok)';st.textContent='· DNAT: TCP '+j.base+' to '+(j.base+2)+' only from '+(cur.peers.length?peerText(j,cur.peers):'nobody')+(j.dropped?' · '+j.dropped+' packets dropped so far':'')}
  else if(j.test){st.style.color='var(--mut)';st.textContent='· Test: no firewall; the other sites connect to this machine directly'+(j.live?'':' · port '+j.base+' is not set up yet (restart the page after installing the helper)')}
  else{st.style.color='var(--mut)';st.textContent='· LAN'+(j.live?'':' · port '+j.base+' is not set up yet (restart the page after installing the helper)')}
  put(n,cur.mode==='lan'?(who?'WAN and DNAT would let in: '+who+'.':'No other site has an address yet, so WAN and DNAT would let nobody in.'):null,
   j.not_ip.length?el('div',{style:'color:var(--warn)'},'Not IP addresses, so the firewall cannot let them in: '+j.not_ip.join(', ')+'. Use the public IP under Sites.'):null,
   !j.self?el('div',{style:'color:var(--warn)'},'This machine is not in the Sites list (by address or name), so its own WAN address may be counted as a peer.'):null);
  if(j.pending){const end=Date.now()+(j.until-j.now)*1000,to=j.kept.mode.toUpperCase();P.hidden=false;
   const tick=()=>{const left=Math.max(0,Math.round((end-Date.now())/1000));
    $('#nmLeft').textContent='Trying '+(j.pending.mode==='wan'?'WAN on '+j.pending.iface:j.pending.mode==='ports'?'DNAT':j.test?'Test':'LAN')+'. If this page and the transfers still work, press Keep. Otherwise it goes back to '+to+' in '+left+' s.';
    if(left<=0){clearInterval(nmTick);setTimeout(loadNet,2500)}};tick();nmTick=setInterval(tick,1000)}
  else P.hidden=true}
 catch(e){st.textContent='· '+e.message}}
function nmIfaceShow(){const r=document.querySelector('input[name=nmMode]:checked');$('#nmIface').hidden=!r||r.value!=='wan'}
for(const r of document.querySelectorAll('input[name=nmMode]'))r.onchange=()=>{nmTouched=true;nmIfaceShow();nmRouteWarn()};
$('#nmIface').onchange=()=>{nmTouched=true;nmRouteWarn()};
$('#nmApply').onclick=async()=>{const r=document.querySelector('input[name=nmMode]:checked');if(!r)return;
 const mode=r.value,iface=$('#nmIface').value,b=$('#nmApply');
 if(mode==='ports'&&!confirm('Switch to DNAT?\n\nOn every network port, TCP '+$('#nmPorts').textContent+' (SSH, bbcp, iperf3) then only lets in the other sites. Nothing else is blocked: this page, Cockpit and port 22 from the LAN keep working. A machine that is not a site yet needs the SSH password window to connect the first time.\n\nYou then have 1 minute to press Keep; otherwise it goes back by itself.'))return;
 if(mode==='wan'&&!confirm('Switch to WAN mode on '+iface+'?\n\nOn that port only the other sites can connect, on TCP '+$('#nmPorts').textContent+'. This page, Cockpit and everything else there will be blocked. Other ports (LAN) are not affected.\n\nYou then have 1 minute to press Keep; otherwise it goes back by itself.'))return;
 b.disabled=true;try{const j=await api('/api/net',{action:'apply',mode,iface});nmTouched=false;toast({wan:'WAN mode on',ports:'DNAT on',lan:'LAN mode',test:'Test mode'}[mode]+(j.pending?': press Keep within a minute':''))}catch(e){toast(e.message)}b.disabled=false;loadNet()};
$('#nmKeep').onclick=async()=>{try{await api('/api/net',{action:'keep'});toast('Kept')}catch(e){toast(e.message)}loadNet()};
$('#nmBack').onclick=async()=>{try{await api('/api/net',{action:'revert'});toast('Gone back')}catch(e){toast(e.message)}nmTouched=false;loadNet()};
$('#pwBtn').onclick=()=>{const f=$('#pwForm');f.hidden=!f.hidden;if(!f.hidden)$('#pwCur').focus()};
$('#pwSave').onclick=async()=>{const n=$('#pwNote'),a=$('#pwNew').value;n.style.color='var(--bad)';
 if(a.length<8){n.textContent='The new password needs at least 8 characters.';return}
 if(a!==$('#pwNew2').value){n.textContent='The two new passwords differ.';return}
 try{await api('/api/uipass',{current:$('#pwCur').value,new:a});for(const id of['pwCur','pwNew','pwNew2'])$('#'+id).value='';
  n.style.color='var(--ok)';n.textContent='Saved. Your browser will now ask for the new password.';setTimeout(()=>location.reload(),2500)}
 catch(e){n.textContent=e.message}};
// ---- updates from GitHub
function waitRestart(before,note){const t0=Date.now();const wait=async()=>{try{const s=await api('/api/status');if(s.started!==before){location.reload();return}}catch(e){}
 if(Date.now()-t0>60000){note.textContent='Did not come back within a minute; check: journalctl -u transfer-ui';return}setTimeout(wait,1000)};setTimeout(wait,1500)}
function sendingNow(){return (lastStatus&&((lastStatus.counts.sending||0)+(lastStatus.counts.verifying||0)))||0}
$('#upCheck').onclick=async()=>{const st=$('#upState'),n=$('#upNote'),b=$('#upCheck');b.disabled=true;st.textContent='checking…';
 try{const j=await api('/api/update',{action:'check'});const when=new Date(j.date).toLocaleString();
  if(j.page_current){st.style.color='var(--ok)';st.textContent='up to date ('+j.short+', '+when+')';$('#upApply').hidden=true}
  else{st.style.color='var(--warn)';st.textContent='update available: '+j.short+' ('+when+')';$('#upApply').hidden=false}
  put(n,(j.news.length?j.news:[j.message]).slice(-6).map(m=>el('div',{},'• '+m)));
  $('#upHelper').hidden=!(j.helper_current===false&&j.page_current);
  if(j.helper_current===false&&!j.page_current)n.append(el('div',{style:'color:var(--warn)'},'The root helper has an update too: after the page restarts, check again to install it.'));
  $('#upRoll').hidden=!j.rollback}
 catch(e){st.style.color='var(--bad)';st.textContent=e.message}b.disabled=false};
$('#upApply').onclick=async()=>{const c=sendingNow(),n=$('#upNote'),b=$('#upApply');
 if(!confirm('Download the latest version from GitHub and restart the page?'+(c?'\n\n'+c+' file(s) are sending right now; they will start over.':'')))return;
 b.disabled=true;const before=startedAt;
 try{const j=await api('/api/update',{action:'apply',force:c>0});put(n,el('div',{},j.message),j.helper_cmd?el('div',{style:'color:var(--warn)'},'Root helper: run on this machine: '+j.helper_cmd):null);
  if(j.restart){$('#upState').textContent='restarting…';waitRestart(before,n)}else{b.disabled=false;$('#upCheck').click()}}
 catch(e){n.textContent=e.message;b.disabled=false}};
$('#upHelperBtn').onclick=async()=>{const b=$('#upHelperBtn'),pw=$('#upPw');if(!pw.value){pw.focus();return}
 b.disabled=true;b.textContent='Installing…';
 try{const j=await api('/api/update',{action:'install_helper',password:pw.value});pw.value='';toast(j.message);$('#upHelper').hidden=true;$('#upCheck').click()}
 catch(e){toast(e.message);pw.select()}b.disabled=false;b.textContent='Install helper update'};
$('#upPw').onkeydown=e=>{if(e.key==='Enter')$('#upHelperBtn').click()};
$('#upRoll').onclick=async()=>{const c=sendingNow();if(!confirm('Go back to the version before the last update and restart?'+(c?'\n\n'+c+' file(s) are sending right now; they will start over.':'')))return;
 const before=startedAt;try{await api('/api/update',{action:'rollback',force:c>0});$('#upState').textContent='restarting…';waitRestart(before,$('#upNote'))}catch(e){$('#upNote').textContent=e.message}};
$('#restart').onclick=async()=>{const b=$('#restart');const c=(lastStatus&&((lastStatus.counts.sending||0)+(lastStatus.counts.verifying||0)))||0;
 if(!confirm(c?c+' file(s) are sending right now. They will start over after the restart. Restart anyway?':'Restart the transfer page service now?'))return;
 b.disabled=true;const before=startedAt;
 try{await api('/api/restart',{force:c>0});$('#started').textContent='· restarting…';
  const t0=Date.now();const wait=async()=>{try{const s=await api('/api/status');if(s.started!==before){location.reload();return}}catch(e){}
   if(Date.now()-t0>60000){$('#started').textContent='· did not come back within a minute; check: journalctl -u transfer-ui';b.disabled=false;return}setTimeout(wait,1000)};
  setTimeout(wait,1500)}
 catch(e){toast(e.message);b.disabled=false}};$('#tabXfer').onclick=()=>showTab('xfer');

async function loadRoots(quiet){cur='';entries=[];$('#tools').hidden=true;$('#crumbs').replaceChildren(el('b',{},'Drives and network shares'));
 const v=$('#view');if(!quiet)v.replaceChildren(el('div',{class:'empty'},'Loading…'));
 try{const[j,d]=await Promise.all([api('/api/roots'),api('/api/devices')]);if(cur!=='')return;
 const byMp={};for(const x of d.devices)if(x.mountpoint)byMp[x.mountpoint]=x;
 const un=d.devices.filter(x=>!x.mountpoint);
 const tiles=j.roots.map(r=>{if(r.dead)return el('div',{class:'card tile dead'},el('b',{},r.name),el('small',{class:'bad'},r.kind+' · not responding (NAS off or unreachable)'),el('div',{},el('small',{},r.path)),el('button',{style:'margin-top:8px',onclick:()=>forceUnmount(r.path)},'Force unmount'));
  const dv=byMp[r.path];return el('div',{class:'card tile',onclick:()=>browse(r.path)},el('b',{},r.name),el('small',{},r.kind+' · '+fb(r.free)+' free of '+fb(r.total)),el('div',{},el('small',{},r.path)),dv?el('button',{style:'margin-top:8px',onclick:ev=>{ev.stopPropagation();eject(dv.dev)}},'Eject'):null)});
 put(v,
  tiles.length?el('div',{class:'tiles'},tiles):el('div',{class:'card empty'},'No mounted drives or shares yet. Plug in a drive and mount it below, add a network share or a local folder below.'),
  un.length?el('h3',{style:'margin:18px 0 8px'},'Plugged in, not mounted'):null,
  un.length?el('div',{class:'card'},un.map(x=>el('div',{class:'row'},el('span',{class:'nm'},'🔌 '+x.label+' · '+x.fstype),el('span',{class:'meta'},fb(x.size)),el('button',{class:'pri',onclick:()=>mountDev(x.dev)},'Mount')))):null)}
 catch(e){if(!quiet)v.replaceChildren(el('div',{class:'empty'},'Error: '+e.message))}
 loadShares()}
async function loadShares(){$('#shares').hidden=cur!=='';if(cur!=='')return;
 loadFolders();
 try{const j=await api('/api/shares');const L=$('#shList');
  if(!j.available){$('#shAddBtn').hidden=true;L.replaceChildren(el('div',{class:'card empty'},'Mounting network shares from this page is not set up on this machine. Run install.sh again.'));return}
  $('#shAddBtn').hidden=false;
  L.replaceChildren(j.shares.length?el('div',{class:'card'},j.shares.map(s=>el('div',{class:'row'},
   el('span',{class:'nm'},'🗄 '+s.name+' · '+s.what+' → '+s.path),
   el('span',{class:'meta',style:'color:var(--'+(s.mounted&&!s.dead?'ok':'bad')+')'},s.dead?'not responding':s.mounted?'mounted':'not mounted'),
   s.dead?el('button',{onclick:()=>forceUnmount(s.path)},'Force unmount'):s.mounted?el('button',{onclick:()=>shareAct('unmount',s.name)},'Unmount'):el('button',{class:'pri',onclick:()=>shareAct('mount',s.name)},'Mount'),
   el('button',{onclick:()=>{if(confirm('Remove '+s.name+'? It is unmounted and forgotten on this machine (files on the NAS are not touched).'))shareAct('remove',s.name)}},'Remove')))):'')}
 catch(e){}}
async function loadFolders(){if(cur!=='')return;
 try{const j=await api('/api/folders');
  $('#lfList').replaceChildren(j.folders.length?el('div',{class:'card'},j.folders.map(f=>el('div',{class:'row'},
   el('span',{class:'nm'},'📁 '+f.path),
   el('span',{class:'meta',style:'color:var(--'+(f.exists?'ok':'bad')+')'},f.exists?'available':'missing'),
   el('button',{onclick:async()=>{if(!confirm('Remove '+f.path+' from the list? Its files are not touched.'))return;
    try{const r=await api('/api/folder_remove',{path:f.path});toast(r.message);loadRoots(true)}catch(e){toast(e.message)}}},'Remove')))):'')}
 catch(e){}}
let lfCur='';
async function lfOpen(path){const n=$('#lfNote');n.style.color='';n.textContent='';
 try{const j=await api('/api/pickdir?path='+encodeURIComponent(path||''));lfCur=j.path;$('#lfPath').value=j.path;$('#lfUp').disabled=!j.parent;$('#lfUp').dataset.p=j.parent;
  $('#lfSave').disabled=!j.ok;if(!j.ok){n.textContent=j.why;n.style.color='var(--warn)'}
  $('#lfDirs').replaceChildren(...(j.dirs.length?j.dirs.map(d=>el('div',{class:'row',style:'cursor:pointer',onclick:()=>lfOpen((j.path==='/'?'':j.path)+'/'+d)},el('span',{class:'nm'},'📁 '+d))):[el('div',{class:'empty'},'No subfolders')]))}
 catch(e){n.textContent=e.message;n.style.color='var(--bad)'}}
$('#lfAddBtn').onclick=()=>{const f=$('#lfForm');f.hidden=!f.hidden;if(!f.hidden)lfOpen(lfCur)};
$('#lfCancel').onclick=()=>{$('#lfForm').hidden=true};
$('#lfUp').onclick=()=>lfOpen($('#lfUp').dataset.p);
$('#lfHome').onclick=()=>lfOpen('');
$('#lfGo').onclick=()=>lfOpen($('#lfPath').value.trim());
$('#lfPath').onkeydown=e=>{if(e.key==='Enter')lfOpen($('#lfPath').value.trim())};
$('#lfSave').onclick=async()=>{const b=$('#lfSave');b.disabled=true;
 try{const j=await api('/api/folder_add',{path:lfCur});toast(j.message);$('#lfForm').hidden=true;loadRoots(true)}
 catch(e){$('#lfNote').textContent=e.message;$('#lfNote').style.color='var(--bad)'}b.disabled=false};
async function forceUnmount(path){if(!confirm('Force-unmount '+path+'?\n\nIts server is not answering. The share is cut off right away: anything still reading from it gets an error, and files on the NAS are not touched. The empty folder stays; shares added on this page can be mounted again with Mount once the NAS is back.'))return;
 try{toast('Unmounting…');const j=await api('/api/share_forceunmount',{path});toast(j.message);loadRoots(true)}catch(e){toast(e.message)}}
async function shareAct(action,name){try{toast(action==='mount'?'Mounting…':'Working…');const j=await api('/api/share_'+action,{name});toast(j.message);loadRoots(true)}catch(e){toast(e.message)}}
$('#shAddBtn').onclick=()=>{$('#shForm').hidden=!$('#shForm').hidden};
$('#shCancel').onclick=()=>{$('#shForm').hidden=true;$('#shPass').value='';shReset()};
let shSeq=0;
function shReset(){shSeq++;const p=$('#shPick');p.hidden=true;p.replaceChildren();$('#shFind').disabled=false;$('#shNote').textContent='';$('#shNote').style.color=''}
for(const id of['shServer','shUser','shPass','shDomain'])$('#'+id).addEventListener('input',shReset);
$('#shPass').onkeydown=e=>{if(e.key==='Enter')$('#shFind').click()};
$('#shFind').onclick=async()=>{shReset();const n=$('#shNote'),p=$('#shPick'),seq=shSeq;$('#shFind').disabled=true;n.textContent='Asking the NAS…';
 try{const j=await api('/api/share_list',{server:$('#shServer').value,username:$('#shUser').value,password:$('#shPass').value,domain:$('#shDomain').value});
  if(seq!==shSeq)return;
  if(!j.shares.length)n.textContent='The NAS shows no shares to this user. Type the share name if you know it.';
  else{n.textContent='';p.replaceChildren(el('option',{value:''},'Choose a share ('+j.shares.length+')'),...j.shares.map(s=>el('option',{value:s.name,disabled:!s.ok},s.name+(s.ok?(s.comment?' · '+s.comment:''):' (can\'t be mounted here: space or special character in the name)'))));p.hidden=false;p.focus()}}
 catch(e){if(seq!==shSeq)return;n.textContent='No list: '+e.message;n.style.color='var(--bad)'}
 $('#shFind').disabled=false};
$('#shPick').onchange=()=>{const v=$('#shPick').value;if(v){$('#shShare').value=v;$('#shShare').oninput()}};
$('#shShare').oninput=()=>{if(!$('#shName').dataset.touched)$('#shName').value=$('#shShare').value.split('/').filter(Boolean).pop()?.toLowerCase().replace(/[^a-z0-9_]/g,'_')||''};
$('#shName').oninput=()=>{$('#shName').dataset.touched=1};
$('#shSave').onclick=async()=>{const b=$('#shSave');b.disabled=true;$('#shNote').style.color='';$('#shNote').textContent='Mounting…';
 try{const j=await api('/api/share_add',{server:$('#shServer').value,share:$('#shShare').value,name:$('#shName').value,username:$('#shUser').value,password:$('#shPass').value,domain:$('#shDomain').value,vers:$('#shVers').value});
  $('#shNote').textContent='';$('#shPass').value='';$('#shForm').hidden=true;delete $('#shName').dataset.touched;for(const id of['shServer','shShare','shName','shUser','shDomain'])$('#'+id).value='';shReset();toast(j.message);loadRoots(true)}
 catch(e){$('#shNote').textContent='Not mounted: '+e.message;$('#shNote').style.color='var(--bad)'}b.disabled=false};
async function mountDev(dev){try{toast('Mounting…');await api('/api/mount',{dev});toast('Mounted');loadRoots(true)}catch(e){toast(e.message)}}
async function eject(dev){try{toast('Unmounting…');const j=await api('/api/eject',{dev});toast(j.message);loadRoots(true)}catch(e){toast(e.message)}}
setInterval(()=>{if(cur===''&&!$('#choose').hidden)loadRoots(true)},4000);

async function browse(path){if(!path)return loadRoots();
 try{const j=await api('/api/browse?path='+encodeURIComponent(path));cur=j.path;entries=j.entries;$('#filter').value='';$('#tools').hidden=false;$('#shares').hidden=true;
 $('#crumbs').replaceChildren(...j.crumbs.flatMap((c,i)=>[i?el('span',{},'›'):null,el('a',{onclick:()=>browse(c.path)},c.name)]).filter(Boolean));
 renderList(j.truncated)}catch(e){toast(e.message)}}

function testFile(e){if(e.dir||$('#destbox').hidden)return;const t=$('#tpath');t.value=e.path;t.style.borderColor='var(--acc)';clearTimeout(testFile.t);testFile.t=setTimeout(()=>t.style.borderColor='',1200)}
// Sort by name, size or modified date (click a heading; again to reverse). Folders stay above files;
// sorting by size orders the folders by name. Remembered in this browser.
let fsort=JSON.parse(localStorage.getItem('fsort')||'{"k":"name","d":1}');
const nameCmp=(a,b)=>a.name.localeCompare(b.name,undefined,{numeric:true,sensitivity:'base'});
function sortEntries(list){const{k,d}=fsort;return[...list].sort((a,b)=>{if(a.dir!==b.dir)return a.dir?-1:1;
 let c=k==='size'&&!a.dir?a.size-b.size:k==='mtime'?a.mtime-b.mtime:0;return(c||nameCmp(a,b))*(k==='size'&&a.dir?1:d)})}
function sortBy(k,trunc){fsort=fsort.k===k?{k,d:-fsort.d}:{k,d:k==='name'?1:-1};localStorage.setItem('fsort',JSON.stringify(fsort));renderList(trunc)}
function sortHead(k,label,cls,trunc){const on=fsort.k===k;return el('span',{class:cls+' sorth'+(on?' on':''),title:'Sort by '+label.toLowerCase(),onclick:()=>sortBy(k,trunc)},label+(on?(fsort.d>0?' ▲':' ▼'):''))}
function renderList(trunc){const f=$('#filter').value.trim().toLowerCase();const v=$('#view');const shown=sortEntries(entries.filter(e=>!f||e.name.toLowerCase().includes(f)));
 if(!shown.length){v.replaceChildren(el('div',{class:'card empty'},entries.length?'Nothing matches the filter.':'This folder is empty.'));return}
 const all=el('input',{type:'checkbox',onchange:ev=>{for(const e of shown){if(ev.target.checked)sel.set(e.path,e);else sel.delete(e.path)}renderList(trunc);updateBar()}});
 all.checked=shown.every(e=>sel.has(e.path));
 all.title='Select all';
 const head=el('div',{class:'row head'},all,el('span',{class:'nm'},sortHead('name','Name','',trunc),el('span',{style:'color:var(--mut);font-size:13px'},'  ·  '+shown.length+' item'+(shown.length===1?'':'s'))),
  sortHead('size','Size','meta sz',trunc),sortHead('mtime','Modified','meta dt',trunc));
 const rows=shown.map(e=>{const cb=el('input',{type:'checkbox',onchange:ev=>{if(ev.target.checked){sel.set(e.path,e);testFile(e)}else sel.delete(e.path);renderList(trunc);updateBar()}});cb.checked=sel.has(e.path);
  const nm=el('span',{class:'nm'+(e.dir?' dir':''),onclick:e.dir?()=>browse(e.path):()=>testFile(e)},(e.dir?'📁 ':'🎞 ')+e.name);
  return el('div',{class:'row'},cb,nm,el('span',{class:'meta sz'},e.dir?'':fb(e.size)),el('span',{class:'meta dt',title:new Date(e.mtime*1000).toLocaleString()},fdate(e.mtime)))});
 v.replaceChildren(el('div',{class:'card'},head,rows,trunc?el('div',{class:'empty'},'Showing the first 5000 entries. Use the filter.'):null))}
$('#filter').oninput=()=>renderList(false);

let pv=0;
function updateBar(){const bar=$('#bar');if(!sel.size||$('#choose').hidden){bar.hidden=true;return}bar.hidden=false;
 $('#selInfo').textContent=sel.size+' item'+(sel.size>1?'s':'')+' selected · counting…';
 const L=$('#selList');L.replaceChildren(...[...sel.values()].map(e=>el('div',{class:'row'},el('span',{class:'nm'},(e.dir?'📁 ':'🎞 ')+e.path),el('a',{style:'cursor:pointer;color:var(--bad)',onclick:()=>{sel.delete(e.path);renderList(false);updateBar()}},'remove'))));
 const id=++pv;clearTimeout(updateBar.t);updateBar.t=setTimeout(async()=>{try{const j=await api('/api/preview',{paths:[...sel.keys()]});if(id!==pv)return;
  $('#selInfo').textContent=j.files.toLocaleString()+' file'+(j.files===1?'':'s')+' · '+fb(j.bytes)+(j.truncated?'+':'')+' selected';$('#send').disabled=j.files===0}catch(e){if(id===pv)$('#selInfo').textContent='Could not count: '+e.message}},350)}
$('#selToggle').onclick=()=>{const L=$('#selList');L.hidden=!L.hidden;$('#selToggle').textContent=L.hidden?'show list':'hide list'};
$('#clearSel').onclick=()=>{sel.clear();renderList(false);updateBar()};
$('#send').onclick=async()=>{const b=$('#send');b.disabled=true;try{const j=await api('/api/queue',{paths:[...sel.keys()],subfolder:$('#sub').value,sent_dir:$('#sentDir').value});
 toast('Queued '+j.added+' file'+(j.added===1?'':'s')+' ('+fb(j.bytes)+')'+(j.skipped?' · '+j.skipped+' already queued':''));sel.clear();renderList(false);updateBar();showTab('xfer')}catch(e){toast(e.message)}b.disabled=false};

let paused=false,lastStatus=null;
async function poll(){try{const s=await api('/api/status');lastStatus=s;if(startedAt===null){startedAt=s.started;$('#started').textContent='· running since '+new Date(s.started*1000).toLocaleString()}render(s)}catch(e){}}
let destShown=false;
function openDest(show){const b=$('#destbox');b.hidden=show===undefined?!b.hidden:!show;$('#dbtn').classList.toggle('on',!b.hidden);
 if(!b.hidden){loadMe();loadDestSites();if($('#dhost').value.trim())findShares();
  if(!$('#tpath').value&&sel.size)$('#tpath').value=[...sel.keys()].find(p=>!entries.some(e=>e.path===p&&e.dir))||''}}
$('#dbtn').onclick=()=>{$('#rmenu').hidden=true;openDest()};
function renderRecent(){const M=$('#rmenu'),r=(lastStatus&&lastStatus.recent)||[];
 put(M,el('div',{class:'mh'},r.length?'Recent receivers (pick one to switch)':'No receivers used yet'),
  ...r.map(x=>el('button',{disabled:x.current,title:x.host+':'+x.folder,onclick:async()=>{M.hidden=true;
    try{await api('/api/dest',{host:x.host,folder:x.folder});toast('Receiver: '+(x.label||x.host)+' · '+x.folder);$('#dhost').value=x.host;$('#dfolder').value=x.folder;poll()}catch(e){toast(e.message)}}},
   (x.current?'✓ ':'')+(x.label||x.host),' ',el('small',{},x.folder+(x.label?' · '+x.host:'')))),
  el('button',{onclick:()=>{M.hidden=true;openDest(true);$('#dhost').focus()}},el('small',{},'Another receiver…')))}
$('#nyc').onclick=e=>{e.stopPropagation();const M=$('#rmenu');if(M.hidden){renderRecent();M.hidden=false}else M.hidden=true};
document.addEventListener('click',e=>{if(!$('#rmenu').hidden&&!$('#rmenu').contains(e.target))$('#rmenu').hidden=true});
document.addEventListener('keydown',e=>{if(e.key==='Escape')$('#rmenu').hidden=true});
function showShares(f){const box=$('#dshares');if(!f){box.replaceChildren();return}
 const cur=$('#dfolder').value.trim().replace(/\/+$/,''),st='font-size:13px;padding:4px 10px;margin:0 6px 6px 0';
 const user=f.host.split('@')[0];
 const mk=(list,icon)=>list.map(s=>{const on=cur===s.path||cur.startsWith(s.path+'/');
  if(s.dead)return el('button',{disabled:true,style:st+';color:var(--bad)',title:s.source+' is not answering on '+f.host},icon+' '+s.path+' · not responding');
  if(!s.writable)return el('button',{disabled:true,style:st,title:user+' cannot write here ('+s.source+', '+s.fstype+')'},icon+' '+s.path+' · read-only');
  return el('button',{class:on?'pri':'',style:st,title:s.source+' ('+s.fstype+')',
   onclick:()=>{$('#dfolder').value=s.path;$('#dsave').click()}},icon+' '+s.path+(s.free!=null?' · '+fb(s.free)+' free':''))});
 const lbl=t=>el('div',{style:'font-size:13px;color:var(--mut);margin:4px 0 6px'},t);
 const drives=f.drives||[];
 put(box,
  lbl(f.shares.length?'Network shares mounted on '+f.host+' (click to use; add a subfolder after it if you like):':'No network shares are mounted on '+f.host+'. Add one on that machine\'s own page (Choose files > Network shares).'),
  f.shares.length?el('div',{},mk(f.shares,'🗄')):null,
  drives.length?lbl('Drives mounted on '+f.host+':'):null,
  drives.length?el('div',{},mk(drives,'💽')):null,
  (f.folders||[]).length?lbl('Local folders on '+f.host+':'):null,
  (f.folders||[]).length?el('div',{},mk(f.folders,'📁')):null,
  f.gvfs.length?el('div',{class:'note'},'Opened in the Files app on '+f.host+', which bbcp cannot write to: '+f.gvfs.map(p=>p.split('/').pop()).join(', ')+'. Mount it from that machine\'s page instead.'):null)}
let findSeq=0;
async function findShares(){const id=++findSeq;try{const f=await api('/api/remote_shares?host='+encodeURIComponent($('#dhost').value.trim()));if(id===findSeq)showShares(f)}catch(e){if(id===findSeq)$('#dshares').replaceChildren()}}
$('#dhost').onchange=()=>{if($('#dhost').value.trim())findShares()};
$('#dsave').onclick=async()=>{const b=$('#dsave');b.disabled=true;$('#dnote').textContent='Connecting…';$('#dkey').hidden=true;++findSeq;try{const j=await api('/api/dest',{host:$('#dhost').value,folder:$('#dfolder').value});++findSeq;$('#dhost').value=j.host;$('#dfolder').value=j.folder;$('#dnote').textContent='Connected and saved: '+j.dest;toast('Destination set');if(j.found)showShares(j.found);else findShares();poll()}catch(e){$('#dnote').textContent='Not saved: '+e.message;
  if(!keyTried&&/Permission denied \(|Host key verification failed/.test(e.message))keySetup()}b.disabled=false;keyTried=false};
let keyTried=false;   // a save right after copying the key must not start the key setup again (no loops)
// The receiver doesn't accept this machine yet: save its host key, and copy this machine's SSH key with its password.
async function keySetup(password){const host=$('#dhost').value.trim(),n=$('#dkeyNote');$('#dkey').hidden=false;
 n.style.color='var(--mut)';n.textContent=password?'Copying the key…':'Checking…';$('#dkeyGo').disabled=true;
 try{const j=await api('/api/copy_key',{host,password:password||''});
  if(j.need_password){n.textContent='This machine can\'t log in to '+host+' with an SSH key yet. Enter that user\'s password on the receiver once to copy this machine\'s key there (the password is not saved).';$('#dpass').hidden=false;$('#dkeyGo').hidden=false;$('#dpass').focus()}
  else{$('#dpass').value='';$('#dkey').hidden=true;toast(j.message);keyTried=true;$('#dsave').click()}}
 catch(e){n.style.color='var(--bad)';n.textContent=e.message;$('#dpass').hidden=!password;$('#dkeyGo').hidden=!password}
 $('#dkeyGo').disabled=false}
$('#dkeyGo').onclick=()=>{const p=$('#dpass').value;if(!p){$('#dpass').focus();return}keySetup(p)};
$('#dpass').onkeydown=e=>{if(e.key==='Enter')$('#dkeyGo').click()};
async function loadMe(){try{const j=await api('/api/whoami');
 put($('#dme'),'This machine ('+j.hostname+'): ',j.lan.map(a=>a.ip+' ('+a.iface+')').join(', ')||'no LAN address',
  ' · public IP: ',j.public?el('b',{style:'color:var(--fg)'},j.public):'unknown',
  j.public?' (other sites send here via '+(j.user||'user')+'@'+j.public+', with TCP 22 and 5031 forwarded on the router)':'')}catch(e){}}
function render(s){paused=s.paused;const h=s.health;
 if(!destShown){$('#dhost').value=s.host||'';$('#dfolder').value=s.folder||'/srv/incoming';destShown=true;if(!s.host){openDest(true)}else if(!$('#destbox').hidden)findShares()}
 for(const n of[$('#nyc')]){n.title=(s.dest?s.dest+' · ':'')+'click for recent receivers';if(h.ok===null){n.textContent='Receiver: checking… ▾';n.className='tb'}else if(h.ok){n.textContent='● '+(s.dest_label?s.dest_label+' · '+s.folder:s.dest)+(h.free!=null?' · '+fb(h.free)+' free':'')+' ▾';n.className='tb ok'}else{n.textContent=s.dest?'● '+(s.dest_label||s.dest)+' · unreachable ▾':'Receiver: not set ▾';n.className='tb bad'}}
 const c=s.counts;const active=(c.sending||0)+(c.verifying||0),q=c.queued||0,fl=c.failed||0;
 const sp=$('#speed');if(active){sp.hidden=false;sp.textContent=fr(s.speed)}else sp.hidden=true;
 $('#badge').textContent=(active+q+fl)?'('+(active+q)+(fl?' · '+fl+' failed':'')+')':'';
 const ex=c.exists||0;
 $('#summary').textContent=(s.paused?'Paused · ':'')+active+' sending · '+q+' queued · '+(c.done||0)+' done'+(fl?' · '+fl+' failed':'')+(ex?' · '+ex+' already on the receiver':'')+' · '+fb(s.done_bytes)+' of '+fb(s.total_bytes);
 const cf=$('#conflicts');cf.hidden=!ex;
 if(ex){const all=ch=>el('button',{class:ch==='skip'?'pri':'',onclick:async()=>{try{await api('/api/resolve_all',{choice:ch});poll()}catch(e){toast(e.message)}}},{skip:'Skip all',replace:'Replace all',keep:'Keep both for all'}[ch]);
  put(cf,el('b',{},(ex===1?'1 file is':ex+' files are')+' already on the receiver and waiting for you. They are not sent until you choose.'),all('skip'),all('replace'),all('keep'))}
 if(ex>(render.ex||0))toast((ex===1?'A file is':ex+' files are')+' already on the receiver: choose Skip, Replace or Keep both');render.ex=ex;
 $('#pause').textContent=s.paused?'Resume':'Pause';
 for(const[id,k]of[['streams','streams'],['jobs','jobs']]){const i=$('#'+id);if(document.activeElement!==i)i.value=s[k]}
 if(!render.sentLoaded){$('#sentDir').value=s.sent_dir||'';render.sentLoaded=true}
 const row=i=>{const bar=el('div',{class:'barfg'});bar.style.width=(i.status==='done'?100:(i.pct||0))+'%';
  const acts=[];if(i.status==='failed'||i.status==='cancelled'||i.status==='skipped')acts.push(el('button',{title:i.status==='skipped'?'Queue it again (checks the receiver again)':'',onclick:()=>act('retry',i.id)},'Retry'));
  if(i.status==='exists')acts.push(
   el('button',{class:'pri',title:'Don\'t send it',onclick:()=>resolve(i.id,'skip')},'Skip'),
   el('button',{title:'Send it and overwrite the file on the receiver',onclick:()=>{if(confirm('Replace '+i.rel+' on the receiver with this copy?'))resolve(i.id,'replace')}},'Replace'),
   el('button',{title:'Send it under a new name, e.g. "name (2).mov"',onclick:()=>resolve(i.id,'keep')},'Keep both'));
  if(i.status==='failed'||i.status==='cancelled'||i.status==='skipped')acts.push(el('button',{title:'Take it off the list',onclick:()=>act('remove',i.id)},'Remove'));
  if(i.status==='queued'||i.status==='sending')acts.push(el('button',{onclick:()=>act('cancel',i.id)},'Cancel'));
  const secs=i.finished&&i.started?i.finished-i.started:0;
  const info=i.status==='sending'?((i.pct||0)+'%'+(i.speed?' · '+fr(i.speed):'')):i.status==='verifying'?'verifying…':
   i.status==='done'?((secs>0?fr(i.size/secs)+' avg · ':'')+(i.finished?new Date(i.finished*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'}):'')):'';
  return el('div',{class:'it'},el('div',{class:'top'},el('span',{class:'nm',title:i.status==='done'&&i.final?'On the receiver: '+i.final:i.src},(i.subfolder?i.subfolder+'/':'')+i.rel),el('span',{class:'meta',style:'color:var(--mut);font-size:13px'},fb(i.size)),info?el('span',{class:'meta',style:'font-size:13px'},info):null,el('span',{class:'st '+i.status},{exists:'already there'}[i.status]||i.status),acts),
   (i.status==='sending'||i.status==='verifying')?el('div',{class:'barbg'},bar):null,
   i.status==='done'&&i.final?el('div',{class:'note',style:'color:var(--mut)'},'→ '+i.final):null,
   i.status==='exists'&&i.conflict?el('div',{class:'note',style:'color:var(--warn)'},conflictText(i)):null,
   i.error?el('div',{class:'err'},i.error):null,i.note?el('div',{class:'note'},i.note):null)};
 const live=s.items.filter(i=>i.status!=='done'),done=s.items.filter(i=>i.status==='done'),box=$('#items');
 if(live.length)box.replaceChildren(...live.map(row));
 else box.replaceChildren(el('div',{class:'empty'},done.length?'Nothing sending or queued.':'Nothing queued yet. Choose files and press Send.'));
 const nd=(s.counts.done||0);$('#doneCard').hidden=!done.length;
 $('#doneTitle').textContent='Completed ('+nd+(nd>done.length?', last '+done.length+' shown':'')+')';
 lastDone=done;if(done.length)renderDone()}
// Completed card: columns like the file browser; click Name, Size, Speed or Completed to sort (again to reverse).
let lastDone=[],csort=JSON.parse(localStorage.getItem('csort')||'{"k":"finished","d":-1}');
const avgSpeed=i=>i.finished&&i.started&&i.finished>i.started?i.size/(i.finished-i.started):0;
function renderDone(){const{k,d}=csort,key={name:null,size:i=>i.size,speed:avgSpeed,finished:i=>i.finished||0}[k];
 const list=[...lastDone].sort((a,b)=>((key?key(a)-key(b):0)||nameCmp({name:a.rel},{name:b.rel}))*d);
 const hd=(k2,label,cls)=>{const on=csort.k===k2;return el('span',{class:cls+' sorth'+(on?' on':''),title:'Sort by '+label.toLowerCase(),
  onclick:()=>{csort=csort.k===k2?{k:k2,d:-csort.d}:{k:k2,d:k2==='name'?1:-1};localStorage.setItem('csort',JSON.stringify(csort));renderDone()}},label+(on?(csort.d>0?' ▲':' ▼'):''))};
 const head=el('div',{class:'row head'},hd('name','Name','nm'),hd('size','Size','meta sz'),hd('speed','Speed','meta sp'),hd('finished','Completed','meta dt'));
 const rows=list.map(i=>{const sp=avgSpeed(i);return el('div',{class:'row'},
  el('span',{class:'nm',title:(i.final?'On the receiver: '+i.final:i.src)},(i.subfolder?i.subfolder+'/':'')+i.rel,
   i.final?el('small',{style:'display:block;color:var(--mut);overflow:hidden;text-overflow:ellipsis'},'→ '+i.final):null,
   i.note?el('small',{class:'note',style:'display:block'},i.note):null),
  el('span',{class:'meta sz'},fb(i.size)),el('span',{class:'meta sp'},sp?fr(sp):''),
  el('span',{class:'meta dt',title:i.finished?new Date(i.finished*1000).toLocaleString():''},fdate(i.finished)))});
 $('#doneItems').replaceChildren(head,...rows)}
function conflictText(i){const c=i.conflict,same=c.size===i.size&&Math.abs(c.mtime-i.mtime)<=2;
 return 'Already on the receiver: '+c.path+' ('+fb(c.size)+', modified '+new Date(c.mtime*1000).toLocaleString()+'). '+
  (same?'Same size and date: probably the same file.':c.size===i.size?'Same size, different date.':'Different size: '+fb(i.size)+' here.')}
async function resolve(id,choice){try{await api('/api/resolve',{id,choice});poll()}catch(e){toast(e.message)}}
async function act(a,id){try{await api('/api/'+a,{id});poll()}catch(e){toast(e.message)}}
$('#pause').onclick=async()=>{await api('/api/'+(paused?'resume':'pause'),{});poll()};
$('#retryAll').onclick=async()=>{await api('/api/retry_failed',{});poll()};
$('#clearCompleted').onclick=async()=>{const n=lastStatus&&lastStatus.counts.done||0;
 if(!confirm('Clear all '+n+' completed file'+(n===1?'':'s')+' from this list?\n\nOnly the list is cleared: the files on the receiver are not touched.'))return;
 try{await api('/api/clear_completed',{});poll()}catch(e){toast(e.message)}};
// Optional "move sent files" folder: one plain folder name, or empty for "don't move". Remembered by the page.
const sentOk=v=>{v=v.trim();return!v||(v!=='.'&&v!=='..'&&v.length<=64&&!/[\/\\]/.test(v))};
$('#sentDir').oninput=()=>{$('#sentDir').style.borderColor=sentOk($('#sentDir').value)?'':'var(--bad)'};
$('#sentDir').onchange=async()=>{if(!sentOk($('#sentDir').value))return;try{await api('/api/settings',{sent_dir:$('#sentDir').value})}catch(e){toast(e.message)}};
for(const id of['streams','jobs'])$('#'+id).onchange=async()=>{try{await api('/api/settings',{streams:+$('#streams').value,jobs:+$('#jobs').value});poll()}catch(e){toast(e.message)}};
setInterval(poll,1500);
showTab('choose');loadRoots();loadSwitcher();
</script></body></html>
"""


def lan_ips():
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    return sorted(ips)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dest", default="", help="starting receiver, e.g. user@192.168.1.20:/mnt/nas/incoming "
                    "(can be changed from the page; a destination saved from the page wins on restart)")
    ap.add_argument("--roots", default="", help="comma-separated folders to offer in addition to auto-detected "
                                                "mounts under /media, /mnt, /run/media")
    ap.add_argument("--tool", choices=("bbcp", "rclone"), default="bbcp",
                    help="program that moves each file (default bbcp). rclone uses one SFTP "
                         "connection per file, so raise --jobs (6-8) to fill a fast link")
    ap.add_argument("--rclone-key-file", default="", help="SSH private key for rclone "
                    "(default: first of ~/.ssh/id_ed25519, id_rsa, id_ecdsa that exists)")
    ap.add_argument("--rclone-known-hosts", default="", help="known_hosts file for rclone "
                    "(default ~/.ssh/known_hosts if it exists)")
    ap.add_argument("--rclone-extra", default="", help="extra rclone flags")
    ap.add_argument("--streams", type=int, default=16, help="bbcp streams per file (default 16; not used by rclone)")
    ap.add_argument("--jobs", type=int, default=2, help="files sent at once (default 2)")
    ap.add_argument("--window", default="8M", help="bbcp TCP window (default 8M)")
    ap.add_argument("--retries", type=int, default=3)
    ap.add_argument("--checksum", action="store_true", help="ask bbcp for an in-flight md5 check ('-E md5=')")
    ap.add_argument("--bbcp-extra", default="", help="extra bbcp flags, e.g. '-z'")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--bind", default="0.0.0.0", help="address to listen on (default all interfaces)")
    ap.add_argument("--password", default=os.environ.get("TRANSFER_UI_PASSWORD", ""),
                    help="optional password (browser asks; any user name); defaults to $TRANSFER_UI_PASSWORD")
    ap.add_argument("--state", default="transfer_ui_state.json")
    args = ap.parse_args()

    CFG.state = args.state
    CFG.dest_file = args.state + ".dest"
    dest = args.dest
    try:
        with open(CFG.dest_file) as f:
            d = json.load(f)
        dest = f"{d['host']}:{d['folder']}"
    except (OSError, ValueError, KeyError):
        pass
    if ":" in dest:
        CFG.dest = dest
        CFG.host, CFG.remote_root = dest.split(":", 1)
        CFG.remote_root = CFG.remote_root.rstrip("/") or "/"
    else:   # no receiver yet: start anyway, set it from the page
        CFG.dest = CFG.host = CFG.remote_root = ""
    CFG.roots = [r for r in (x.strip() for x in args.roots.split(",")) if r]
    CFG.streams, CFG.jobs, CFG.window = args.streams, args.jobs, args.window
    CFG.sent_dir = ""                     # "move sent files to" folder; "" = don't move
    CFG.net_test = False                  # network mode Test: LAN (no firewall) but the others connect directly
    try:  # settings saved from the page win over the command line
        with open(args.state + ".settings") as f:
            saved = json.load(f)
        CFG.streams = max(1, min(64, int(saved.get("streams", CFG.streams))))
        CFG.jobs = max(1, min(8, int(saved.get("jobs", CFG.jobs))))
        CFG.net_test = bool(saved.get("net_test"))
        try:   # (settings from the checkbox version: unticked meant "don't move")
            CFG.sent_dir = clean_sent_dir(saved.get("sent_dir", "") if saved.get("move_source", True) else "")
        except ValueError:
            pass
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    CFG.retries, CFG.checksum, CFG.bbcp_extra = args.retries, args.checksum, args.bbcp_extra
    CFG.password, CFG.state, CFG.paused = args.password, args.state, False
    CFG.port, CFG.peer_token = args.port, peer_token()
    CFG.tool, CFG.rclone_extra = args.tool, args.rclone_extra
    CFG.pct_re = RCLONE_PCT_RE if args.tool == "rclone" else PCT_RE
    CFG.ssh_user, _, CFG.ssh_host = CFG.host.rpartition("@")
    ssh_dir = os.path.expanduser("~/.ssh")
    CFG.rclone_key = args.rclone_key_file or next(
        (p for p in (os.path.join(ssh_dir, n) for n in ("id_ed25519", "id_rsa", "id_ecdsa"))
         if os.path.exists(p)), "")
    kh = args.rclone_known_hosts or os.path.join(ssh_dir, "known_hosts")
    CFG.rclone_known_hosts = kh if os.path.exists(kh) else ""
    for r in CFG.roots:
        if not os.path.isdir(r):
            sys.exit(f"--roots entry is not a folder: {r}")

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.StreamHandler(), logging.FileHandler("transfer_ui.log")])
    if not shutil.which(CFG.tool):
        log.warning("%s was not found in PATH; transfers will fail until it is installed", CFG.tool)
    if CFG.tool == "rclone":
        if not CFG.rclone_key:
            log.warning("no SSH key found for rclone; use --rclone-key-file")
        if not CFG.rclone_known_hosts:
            log.warning("no known_hosts file found: rclone will not verify the receiver's host key")
        if CFG.jobs < 4:
            log.warning("rclone sends each file over one SFTP connection; consider --jobs 6 to 8")
    load_state()
    threading.Thread(target=scheduler, daemon=True).start()
    threading.Thread(target=health_loop, daemon=True).start()
    threading.Thread(target=ssh_window_check, daemon=True).start()
    threading.Thread(target=net_watch, daemon=True).start()
    threading.Thread(target=sync_loop, daemon=True).start()
    threading.Thread(target=rtunnel_loop, daemon=True).start()

    srv = ThreadingHTTPServer((args.bind, args.port), Handler)
    srv.daemon_threads = True
    where = lan_ips() if args.bind in ("0.0.0.0", "") else [args.bind]
    log.info("open %s", " or ".join(f"http://{ip}:{args.port}" for ip in where) or f"port {args.port}")
    if not CFG.password and args.bind in ("0.0.0.0", ""):
        log.warning("no --password set: anyone on this network can use this page")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        log.info("stopping; in-flight transfers will be cut off and resume as queued on restart")


if __name__ == "__main__":
    main()
