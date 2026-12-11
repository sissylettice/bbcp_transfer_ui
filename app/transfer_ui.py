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
  * Optionally moves sent source files into a "_Sent" folder on the same drive.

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
import hashlib
import hmac
import json
import logging
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SKIP_DIRS = {"@eaDir", "#recycle", "#snapshot", ".snapshots", "$RECYCLE.BIN",
             "System Volume Information", "lost+found", "_Sent"}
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


def allowed_roots():
    roots = {os.path.realpath(r) for r in CFG.roots}
    roots.update(mp for mp, _ in detect_mounts())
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
                    "kind": kinds.get(path, "folder"), "total": du.total, "free": du.free})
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


def test_link():
    import socket
    try:
        ip = socket.gethostbyname(CFG.ssh_host)
    except OSError as e:
        return [_res("Link", note=f"cannot resolve {CFG.ssh_host}: {e}", ok=False)]
    r = subprocess.run(["ip", "-o", "route", "get", ip], capture_output=True, text=True)
    m = re.search(r"dev (\S+)", r.stdout)
    if not m:
        return [_res("Link", note=r.stderr.strip() or "no route", ok=False)]
    dev = m.group(1)
    src = re.search(r"src (\S+)", r.stdout)
    try:
        with open(f"/sys/class/net/{dev}/speed") as f:
            speed = int(f.read().strip())
    except (OSError, ValueError):
        speed = None
    note = f"{dev}" + (f", from {src.group(1)}" if src else "")
    if speed is None:
        return [_res("Link to receiver", note=note + " (speed unknown)")]
    ok = speed >= 10000
    return [{"label": "Link to receiver", "ok": ok, "value": f"{speed} Mb/s",
             "note": note + ("" if ok else " (below 10G: wrong port, cable or switch?)")}]


def _iperf(reverse):
    srv = subprocess.Popen(["ssh", *SSH_OPTS, CFG.host, "timeout 45 iperf3 -s -1"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    time.sleep(2)
    try:
        r = subprocess.run(["iperf3", "-c", CFG.ssh_host, "-P", "8", "-t", "10", "-J"] +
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


def test_net():
    if not shutil.which("iperf3"):
        return [_res("Network", note="iperf3 is not installed here (sudo apt install iperf3)", ok=False)]
    out = []
    for rev, label in ((False, "Network, sender to receiver"), (True, "Network, receiver to sender")):
        mbs, err = _iperf(rev)
        out.append(_res(label, mbs, err or "8 streams, 10 s", ok=mbs is not None))
        if mbs is None:
            out[-1]["note"] += "  (receiver needs iperf3 installed and TCP port 5201 reachable)"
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
        raise ValueError("set the receiver first (click the Receiver status above Transfers)")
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


def remote_shares(host):
    """Network shares mounted on the receiver (CIFS/NFS), offered as destination folders.
    Shares opened in the Files app (gvfs) are listed separately: bbcp cannot write to them."""
    host = norm_host(host)
    # Free space per share with a 3 s limit each: findmnt's own AVAIL column would hang on a share whose
    # server is gone, and so would the whole list. A share that doesn't answer is reported as "dead".
    script = ("findmnt -rn -t cifs,smb3,nfs,nfs4 -o TARGET,SOURCE,FSTYPE | while read -r t s f; do "
              "a=$(timeout -s KILL 3 stat -f -c '%a*%S' \"$(printf '%b' \"$t\")\" 2>/dev/null) "
              "&& echo \"$t $s $f $((a))\" || echo \"$t $s $f dead\"; done; echo ---; "
              "ls -1d /run/user/*/gvfs/*/ 2>/dev/null; true")
    try:
        r = subprocess.run(["ssh", *SSH_OPTS, "-o", "ConnectTimeout=8", host, script],
                           capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        raise ValueError("timed out connecting to " + host)
    if r.returncode != 0:
        raise ValueError((r.stderr.strip() or "cannot reach receiver")[-300:])
    mounts, _, gv = r.stdout.partition("---")
    shares = []
    for line in mounts.splitlines():
        p = line.split()
        if len(p) < 3:
            continue
        dead = len(p) > 3 and p[3] == "dead"
        try:
            free = int(p[3]) if len(p) > 3 and not dead else None
        except ValueError:
            free = None
        shares.append({"path": _unhex(p[0]), "source": _unhex(p[1]), "fstype": p[2], "free": free,
                       "dead": dead})
    gvfs = [ln.rstrip("/") for ln in gv.splitlines() if ln.strip()]
    return {"host": host, "shares": shares, "gvfs": gvfs}


def api_dest(body):
    """Change the receiver (user@ip) and/or folder from the page, after testing it."""
    host = norm_host(body.get("host", ""))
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
        raise ValueError((r.stderr.strip() or "cannot reach receiver or write to that folder")[-300:])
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
    return {"ok": True, "dest": CFG.dest, "host": host, "folder": folder, "found": found}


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


def list_devices():
    """Removable / USB partitions, mounted or not, from lsblk."""
    cols = "NAME,PATH,LABEL,SIZE,FSTYPE,MOUNTPOINTS,TRAN,HOTPLUG,TYPE,MODEL"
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


def busy_under(path):
    with LOCK:
        return any(i["status"] in SORT_ACTIVE + ("queued",) and
                   (i["src"] == path or i["src"].startswith(path.rstrip("/") + "/")) for i in ITEMS)


def api_shares(action, body):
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


def run_tool(it, cmd):
    # Own process group (start_new_session), so Cancel can stop bbcp and everything it started.
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0,
                            start_new_session=True)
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
    rc = proc.wait()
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


def finish_remote_move(it, tmp):
    """Rename the finished file into place, then give it the source's dates. Dates are set after the rename
    (renaming on an SMB share resets the modified date) and failures are ignored. The creation date can only be
    set on SMB shares (stat -f type fe534d42/ff534d42); Linux disks always keep the arrival time."""
    q = shlex.quote
    sub = it.get("subfolder", "")
    target = f"{CFG.remote_root}/{sub + '/' if sub else ''}{it['rel']}"
    dates = f'touch -c -m -d @{it["mtime"]:.6f} -- "$t" 2>/dev/null; '
    bt = birth_time(it["src"])
    if bt:
        dates += (f'case $(stat -f -c %t -- "$t") in fe534d42|ff534d42) '
                  f'python3 -I -c {q(SET_BTIME_PY)} "$t" {bt:.6f} 2>/dev/null;; esac; ')
    cmd = (f"mkdir -p {q(os.path.dirname(target))} && t={q(target)} && "
           f'if [ -e "$t" ]; then t="$t.$(date +%s)"; fi && mv -- {q(tmp)} "$t" || exit 1; '
           f'{dates}echo "$t"')
    r = ssh(cmd)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or "remote rename failed")
    return r.stdout.strip()


def move_source(it):
    st = os.stat(it["src"])
    if st.st_size != it["size"] or abs(st.st_mtime - it["mtime"]) > 1:
        raise RuntimeError("source changed during transfer; left in place")
    target = os.path.join(it["root"], "_Sent", os.path.relpath(it["src"], it["root"]))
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
    cmd = ["bbcp", "-f", "-F", "-n", "-j", "-s", str(CFG.streams), "-w", CFG.window, "-P", "2"]
    if CFG.checksum:
        cmd += ["-E", "md5="]
    return cmd + shlex.split(CFG.bbcp_extra) + [src, f"{CFG.host}:{tmp}"]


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
            rc, tail = run_tool(it, cmd)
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
        active = [i for i in ITEMS if i["status"] in SORT_ACTIVE]
        failed = [i for i in ITEMS if i["status"] == "failed"][:200]
        queued = [i for i in ITEMS if i["status"] == "queued"][:100]
        finished = [i for i in ITEMS if i["status"] in ("done", "cancelled")][-50:]
        pub = lambda l: [{k: v for k, v in i.items() if not k.startswith("_")} for i in l]  # noqa: E731
        return {"paused": CFG.paused, "streams": CFG.streams, "jobs": CFG.jobs, "counts": counts,
                "speed": speed, "done_bytes": done_bytes, "total_bytes": total_bytes,
                "health": HEALTH, "started": STARTED, "dest": CFG.dest, "host": CFG.host, "folder": CFG.remote_root,
                "items": pub(active) + pub(failed) + pub(queued) + pub(finished)}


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


def api_queue(paths, subfolder, move_src):
    if not CFG.host:
        raise ValueError("set the receiver first (click the Receiver status above Transfers)")
    files, truncated = expand(paths)
    sub = clean_subfolder(subfolder)
    added = skipped = 0
    with LOCK:
        have = {(i["src"], i["size"], i["mtime"]) for i in ITEMS if i["status"] not in ("failed", "cancelled")}
        for f in files:
            key = (f["src"], f["size"], f["mtime"])
            if key in have:
                skipped += 1
                continue
            have.add(key)
            ITEMS.append({"id": uuid.uuid4().hex[:12], "src": f["src"], "root": f["root"], "rel": f["rel"],
                          "size": f["size"], "mtime": f["mtime"], "subfolder": sub, "status": "queued",
                          "pct": 0, "speed": 0, "move_source": bool(move_src), "added": time.time()})
            added += 1
    save_state()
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
            try:
                with open(CFG.state + ".settings", "w") as f:
                    json.dump({"streams": CFG.streams, "jobs": CFG.jobs}, f)
            except OSError:
                log.warning("could not save settings to %s.settings", CFG.state)
        elif action == "clear":
            ITEMS[:] = [i for i in ITEMS if i["status"] not in ("done", "cancelled")]
        elif action == "remove":
            it = find_item(body.get("id"))
            if not it:
                raise KeyError("no such item")
            if it["status"] not in ("cancelled", "failed", "done"):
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
            elif it["status"] in ("failed", "cancelled"):
                it.update(status="queued", error="", pct=0, speed=0, _cancel=False)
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

    def _authed(self):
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

    def do_GET(self):  # noqa: N802
        if not self._authed():
            return self._deny()
        u = urlparse(self.path)
        q = parse_qs(u.query)
        try:
            if u.path == "/":
                return self._send(200, PAGE.encode(), "text/html; charset=utf-8")
            if u.path == "/api/roots":
                return self._send(200, {"roots": get_roots()})
            if u.path == "/api/browse":
                return self._send(200, browse(q.get("path", [""])[0]))
            if u.path == "/api/devices":
                return self._send(200, {"devices": list_devices()})
            if u.path == "/api/remote_shares":
                return self._send(200, remote_shares(q.get("host", [""])[0]))
            if u.path == "/api/shares":
                return self._send(200, {"shares": list_shares(), "available": os.path.exists(NETMOUNT)})
            if u.path == "/api/status":
                return self._send(200, api_status())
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
            body = json.loads(self.rfile.read(n) or b"{}")
            path = urlparse(self.path).path
            if path == "/api/preview":
                files, trunc = expand(body.get("paths", []), limit=200000)
                return self._send(200, {"files": len(files), "bytes": sum(f["size"] for f in files),
                                        "truncated": trunc})
            if path == "/api/queue":
                return self._send(200, api_queue(body.get("paths", []), body.get("subfolder", ""),
                                                 body.get("move_source", False)))
            if path == "/api/test":
                return self._send(200, api_test(body))
            if path == "/api/restart":
                return self._send(200, api_restart(body))
            if path == "/api/dest":
                return self._send(200, api_dest(body))
            if path == "/api/mount":
                return self._send(200, api_mount(str(body.get("dev", ""))))
            if path == "/api/eject":
                return self._send(200, api_eject(str(body.get("dev", ""))))
            if path.startswith("/api/share_"):
                return self._send(200, api_shares(path[len("/api/share_"):], body))
            if path.startswith("/api/") and path[5:] in (
                    "pause", "resume", "settings", "clear", "cancel", "retry", "retry_failed", "remove"):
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
header{position:sticky;top:0;z-index:5;background:var(--card);border-bottom:1px solid var(--line);padding:10px 16px;display:flex;flex-wrap:wrap;gap:10px;align-items:center}
h1{font-size:18px;margin:0 8px 0 0}
.chip{font-size:12px;padding:3px 9px;border-radius:99px;background:var(--bg);border:1px solid var(--line);color:var(--mut)}
.chip.ok{color:var(--ok)}.chip.bad{color:var(--bad)}
nav{margin-left:auto;display:flex;gap:6px}
button{font:inherit;border:1px solid var(--line);background:var(--card);color:var(--fg);padding:7px 14px;border-radius:8px;cursor:pointer}
button:hover{border-color:var(--acc)}button.pri{background:var(--acc);border-color:var(--acc);color:#fff;font-weight:600}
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
input[type=checkbox]{width:18px;height:18px}
#bar{position:fixed;left:0;right:0;bottom:0;background:var(--card);border-top:1px solid var(--line);padding:12px 16px;box-shadow:0 -4px 16px rgba(0,0,0,.08)}
#bar .in{max-width:1000px;margin:0 auto}
#bar .line{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-top:8px}
#bar .line input[type=text]{flex:1;min-width:180px}
#selList{margin-top:6px;max-height:160px;overflow:auto;font-size:13px}
.it{padding:12px;border-bottom:1px solid var(--line)}.it:last-child{border-bottom:0}
.it .top{display:flex;gap:10px;align-items:center}.it .nm{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.st{font-size:12px;padding:2px 8px;border-radius:99px;border:1px solid var(--line);color:var(--mut)}
.st.sending,.st.verifying{color:var(--acc)}.st.done{color:var(--ok)}.st.failed{color:var(--bad)}
.barbg{height:6px;background:var(--bg);border-radius:4px;margin-top:8px;overflow:hidden}.barfg{height:100%;background:var(--acc);width:0}
.err{color:var(--bad);font-size:13px;margin-top:4px}.note{color:var(--warn);font-size:13px;margin-top:4px}
.empty{padding:28px;text-align:center;color:var(--mut)}
.sum{display:flex;flex-wrap:wrap;gap:12px;align-items:center;padding:12px;margin-bottom:12px}
.sum label{font-size:13px;color:var(--mut)}.sum input[type=number]{width:64px;font:inherit;padding:5px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg)}
#toast{position:fixed;left:50%;top:70px;transform:translateX(-50%);background:var(--fg);color:var(--bg);padding:10px 16px;border-radius:10px;display:none;z-index:9}
[hidden]{display:none!important}
button.small{font-size:12px;padding:3px 10px;border-radius:99px}button.small.on{background:var(--acc);border-color:var(--acc);color:#fff}
@media(min-width:1200px){
 body{padding-bottom:20px}
 main{max-width:1760px;display:grid;grid-template-columns:minmax(0,3fr) minmax(420px,2fr);gap:18px;align-items:start}
 header{display:none}
 #right{position:sticky;top:14px;max-height:calc(100vh - 28px);overflow:auto}
 #tests{margin-bottom:14px}
 #tabChoose,#tabXfer,#nycTop{display:none}
 #bar{position:sticky;bottom:10px;margin-top:12px;border:1px solid var(--line);border-radius:12px}
 #bar .in{max-width:none}
}
</style></head><body>
<header>
 <h1>Send files</h1>
 <span id="nycTop" class="chip" style="cursor:pointer" title="Change destination">Receiver: checking…</span>
 <nav><button id="tabChoose" class="tab on">Choose files</button><button id="tabXfer" class="tab">Transfers <span id="badge"></span></button><button id="tabTests" class="tab">Setup</button></nav>
</header>
<main>
 <div id="left">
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
     <input id="shShare" type="text" placeholder="Share, e.g. media or media/incoming" style="flex:1 1 200px">
     <input id="shName" type="text" placeholder="Name on this machine" style="flex:1 1 160px">
    </div>
    <div class="tools" style="flex-wrap:wrap">
     <input id="shUser" type="text" placeholder="NAS user" autocomplete="off" style="flex:1 1 140px">
     <input id="shPass" type="password" placeholder="NAS password" autocomplete="new-password" style="flex:1 1 140px">
     <input id="shDomain" type="text" placeholder="Domain (usually blank)" style="flex:1 1 140px">
     <label style="font-size:13px;color:var(--mut)">SMB <select id="shVers"><option>3.1.1</option><option>3.0</option><option>2.1</option></select></label>
    </div>
    <div class="tools"><button id="shSave" class="pri">Mount and save</button><button id="shCancel">Cancel</button><span id="shNote" style="font-size:13px;color:var(--mut)"></span></div>
    <small style="color:var(--mut)">Mounted on <b>this</b> machine at /mnt/&lt;name&gt; and mounted again after a restart. Use an IP address for the NAS (.local names often fail at boot). To receive into a NAS, add it on the receiving machine's own page, then set the Receiver folder to /mnt/&lt;name&gt;.</small>
   </div>
  </div>
 </section>
 <div id="bar" hidden><div class="in">
 <div><b id="selInfo"></b> <a id="selToggle" style="color:var(--acc);cursor:pointer;font-size:13px">show list</a></div>
 <div id="selList" hidden></div>
 <div class="line">
  <input id="sub" type="text" placeholder="Subfolder on receiver (optional), e.g. Show/Day 1">
  <label style="font-size:13px"><input id="mv" type="checkbox"> Move sent files to _Sent on the source drive</label>
  <button id="clearSel">Clear</button><button id="send" class="pri">Send</button>
 </div>
</div></div>
 </div>
 <div id="right">
 <div id="xtop">
  <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:0 0 10px">
   <span id="nyc" class="chip" style="cursor:pointer" title="Change destination">Receiver: checking…</span>
   <button id="setupBtn" class="small" title="Speed tests and service restart">Setup</button>
  </div>
  <div id="destbox" class="card" style="padding:12px 16px;margin-bottom:12px" hidden>
 <b>Destination</b>
 <div class="tools" style="margin:8px 0 0;flex-wrap:wrap">
  <input id="dhost" type="text" placeholder="user@192.168.1.20" style="flex:1 1 200px">
  <input id="dfolder" type="text" placeholder="/mnt/nas/incoming" style="flex:2 1 260px">
  <button id="dsave" class="pri">Test and save</button><button id="dclose">Close</button>
 </div>
 <div id="dshares" style="margin:8px 0 4px"></div>
 <small id="dnote" style="color:var(--mut)">Receiver is user@ip; the folder is a full path on the receiver. It is created if missing and tested for writing before it is saved. Can't change while files are queued or sending.</small>
</div>
 </div>
 <section id="tests" hidden>
  <div class="card" style="padding:14px 16px">
   <b>Transfer settings</b>
   <div class="tools sum" style="flex-wrap:wrap;margin:8px 0 0;padding:0">
    <label>Streams per file <input id="streams" type="number" min="1" max="64"></label>
    <label>Files at once <input id="jobs" type="number" min="1" max="8"></label>
    <small style="color:var(--mut)">Saved, and used from the next file on.</small>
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
   <div class="row" style="border-top:1px solid var(--line);margin-top:14px;padding:12px 0 0">
    <span class="nm" style="white-space:normal"><b>Transfer page service</b> <span id="started" style="color:var(--mut);font-size:13px"></span><br>
     <small style="color:var(--mut)">Restart it after updating transfer_ui.py. Takes a few seconds; files that were sending start over.</small></span>
    <button id="restart">Restart service</button>
   </div>
  </div>
 </section>
 <section id="xfer" hidden>
  <div class="card sum" style="flex-direction:column;align-items:stretch;gap:10px">
   <div style="display:flex;align-items:baseline;gap:12px">
    <div id="summary" style="flex:1;min-width:0"></div>
    <b id="speed" style="font-size:20px;color:var(--acc);white-space:nowrap" title="Total transfer rate" hidden></b>
   </div>
   <div style="display:flex;flex-wrap:wrap;gap:10px"><button id="pause">Pause</button><button id="retryAll">Retry failed</button><button id="clearDone">Clear finished</button></div>
  </div>
  <div id="items" class="card"></div>
 </section>
 </div>
</main>
<div id="toast"></div>
<script>
const $=s=>document.querySelector(s);
async function api(p,body){const o=body!==undefined?{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'ui'},body:JSON.stringify(body)}:{};const r=await fetch(p,o);const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||('HTTP '+r.status));return j}
function el(tag,attrs,...kids){const e=document.createElement(tag);for(const[k,v]of Object.entries(attrs||{})){if(k==='class')e.className=v;else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else if(v!==false&&v!=null)e.setAttribute(k,v===true?'':v)}for(const kid of kids.flat()){if(kid==null)continue;e.append(kid.nodeType?kid:document.createTextNode(kid))}return e}
function put(node,...kids){node.replaceChildren(...kids.flat().filter(k=>k!=null&&k!==false&&k!==''))}
function fb(n){const u=['B','KB','MB','GB','TB','PB'];let i=0;while(n>=1000&&i<5){n/=1000;i++}return(i?n.toFixed(n>=100?0:1):Math.round(n))+' '+u[i]}
function fr(bps){const b=bps*8;if(b>=1e9)return(b/1e9).toFixed(2)+' Gbps';if(b>=1e6)return(b/1e6).toFixed(0)+' Mbps';return(b/1e3).toFixed(0)+' kbps'}
function toast(m){const t=$('#toast');t.textContent=m;t.style.display='block';clearTimeout(toast.t);toast.t=setTimeout(()=>t.style.display='none',3500)}
const sel=new Map();let cur='',entries=[];

const WIDE=matchMedia('(min-width:1200px)');
let testsOpen=false;
WIDE.addEventListener('change',()=>showTab('choose'));
function showTab(n){
 if(WIDE.matches){if(n==='tests')testsOpen=!testsOpen;$('#choose').hidden=false;$('#xfer').hidden=false;$('#tests').hidden=!testsOpen;
  $('#xtop').hidden=false;$('#tabTests').classList.toggle('on',testsOpen);$('#setupBtn').classList.toggle('on',testsOpen);updateBar();poll();return}
 testsOpen=false;$('#xtop').hidden=n!=='xfer';$('#choose').hidden=n!=='choose';$('#xfer').hidden=n!=='xfer';$('#tests').hidden=n!=='tests';$('#tabChoose').classList.toggle('on',n==='choose');$('#tabXfer').classList.toggle('on',n==='xfer');$('#tabTests').classList.toggle('on',n==='tests');updateBar();if(n==='xfer')poll()}
$('#tabTests').onclick=()=>{if(!$('#tpath').value&&sel.size)$('#tpath').value=[...sel.keys()].find(p=>!entries.some(e=>e.path===p&&e.dir))||'';showTab('tests')};
const esc=t=>String(t).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
async function runTest(kind,keep){const out=$('#tout');const box=document.createElement('div');box.className='row';box.innerHTML='<span class="nm">'+kind+': running…</span>';if(!keep)out.innerHTML='';out.appendChild(box);
 try{const j=await api('/api/test',{kind,path:$('#tpath').value.trim()});box.outerHTML=j.results.map(r=>'<div class="row"><span class="nm"><b>'+esc(r.label)+'</b> <span style="color:var(--mut)">'+esc(r.note||'')+'</span></span><b style="color:var(--'+(r.ok?'ok':'bad')+')">'+esc(r.value||(r.ok?'':'failed'))+'</b></div>').join('')}catch(e){box.innerHTML='<span class="nm" style="color:var(--bad)">'+kind+': '+esc(e.message)+'</span>'}}
for(const k of['link','net','read','write'])$('#t'+k[0].toUpperCase()+k.slice(1)).onclick=async()=>{const b=event.target;b.disabled=true;await runTest(k,false);b.disabled=false};
$('#tAll').onclick=async()=>{const b=$('#tAll');b.disabled=true;$('#tout').innerHTML='';for(const k of['link','net','read','write'])await runTest(k,true);b.disabled=false};
$('#tabChoose').onclick=()=>showTab('choose');$('#setupBtn').onclick=()=>$('#tabTests').click();
let startedAt=null;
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
  tiles.length?el('div',{class:'tiles'},tiles):el('div',{class:'card empty'},'No mounted drives or shares yet. Plug in a drive and mount it below, or mount a NAS share on this machine (under /mnt), or start the app with --roots.'),
  un.length?el('h3',{style:'margin:18px 0 8px'},'Plugged in, not mounted'):null,
  un.length?el('div',{class:'card'},un.map(x=>el('div',{class:'row'},el('span',{class:'nm'},'🔌 '+x.label+' · '+x.fstype),el('span',{class:'meta'},fb(x.size)),el('button',{class:'pri',onclick:()=>mountDev(x.dev)},'Mount')))):null)}
 catch(e){if(!quiet)v.replaceChildren(el('div',{class:'empty'},'Error: '+e.message))}
 loadShares()}
async function loadShares(){$('#shares').hidden=cur!=='';if(cur!=='')return;
 try{const j=await api('/api/shares');const L=$('#shList');
  if(!j.available){$('#shAddBtn').hidden=true;L.replaceChildren(el('div',{class:'card empty'},'Mounting network shares from this page is not set up on this machine. Run install.sh again.'));return}
  $('#shAddBtn').hidden=false;
  L.replaceChildren(j.shares.length?el('div',{class:'card'},j.shares.map(s=>el('div',{class:'row'},
   el('span',{class:'nm'},'🗄 '+s.name+' · '+s.what+' → '+s.path),
   el('span',{class:'meta',style:'color:var(--'+(s.mounted&&!s.dead?'ok':'bad')+')'},s.dead?'not responding':s.mounted?'mounted':'not mounted'),
   s.dead?el('button',{onclick:()=>forceUnmount(s.path)},'Force unmount'):s.mounted?el('button',{onclick:()=>shareAct('unmount',s.name)},'Unmount'):el('button',{class:'pri',onclick:()=>shareAct('mount',s.name)},'Mount'),
   el('button',{onclick:()=>{if(confirm('Remove '+s.name+'? It is unmounted and forgotten on this machine (files on the NAS are not touched).'))shareAct('remove',s.name)}},'Remove')))):'')}
 catch(e){}}
async function forceUnmount(path){if(!confirm('Force-unmount '+path+'?\n\nIts server is not answering. The share is cut off right away: anything still reading from it gets an error, and files on the NAS are not touched. The empty folder stays; shares added on this page can be mounted again with Mount once the NAS is back.'))return;
 try{toast('Unmounting…');const j=await api('/api/share_forceunmount',{path});toast(j.message);loadRoots(true)}catch(e){toast(e.message)}}
async function shareAct(action,name){try{toast(action==='mount'?'Mounting…':'Working…');const j=await api('/api/share_'+action,{name});toast(j.message);loadRoots(true)}catch(e){toast(e.message)}}
$('#shAddBtn').onclick=()=>{$('#shForm').hidden=!$('#shForm').hidden};
$('#shCancel').onclick=()=>{$('#shForm').hidden=true;$('#shPass').value=''};
$('#shShare').oninput=()=>{if(!$('#shName').dataset.touched)$('#shName').value=$('#shShare').value.split('/').filter(Boolean).pop()?.toLowerCase().replace(/[^a-z0-9_]/g,'_')||''};
$('#shName').oninput=()=>{$('#shName').dataset.touched=1};
$('#shSave').onclick=async()=>{const b=$('#shSave');b.disabled=true;$('#shNote').style.color='';$('#shNote').textContent='Mounting…';
 try{const j=await api('/api/share_add',{server:$('#shServer').value,share:$('#shShare').value,name:$('#shName').value,username:$('#shUser').value,password:$('#shPass').value,domain:$('#shDomain').value,vers:$('#shVers').value});
  $('#shNote').textContent='';$('#shPass').value='';$('#shForm').hidden=true;delete $('#shName').dataset.touched;for(const id of['shServer','shShare','shName','shUser','shDomain'])$('#'+id).value='';toast(j.message);loadRoots(true)}
 catch(e){$('#shNote').textContent='Not mounted: '+e.message;$('#shNote').style.color='var(--bad)'}b.disabled=false};
async function mountDev(dev){try{toast('Mounting…');await api('/api/mount',{dev});toast('Mounted');loadRoots(true)}catch(e){toast(e.message)}}
async function eject(dev){try{toast('Unmounting…');const j=await api('/api/eject',{dev});toast(j.message);loadRoots(true)}catch(e){toast(e.message)}}
setInterval(()=>{if(cur===''&&!$('#choose').hidden)loadRoots(true)},4000);

async function browse(path){if(!path)return loadRoots();
 try{const j=await api('/api/browse?path='+encodeURIComponent(path));cur=j.path;entries=j.entries;$('#filter').value='';$('#tools').hidden=false;$('#shares').hidden=true;
 $('#crumbs').replaceChildren(...j.crumbs.flatMap((c,i)=>[i?el('span',{},'›'):null,el('a',{onclick:()=>browse(c.path)},c.name)]).filter(Boolean));
 renderList(j.truncated)}catch(e){toast(e.message)}}

function testFile(e){if(e.dir||$('#tests').hidden)return;const t=$('#tpath');t.value=e.path;t.style.borderColor='var(--acc)';clearTimeout(testFile.t);testFile.t=setTimeout(()=>t.style.borderColor='',1200)}
function renderList(trunc){const f=$('#filter').value.trim().toLowerCase();const v=$('#view');const shown=entries.filter(e=>!f||e.name.toLowerCase().includes(f));
 if(!shown.length){v.replaceChildren(el('div',{class:'card empty'},entries.length?'Nothing matches the filter.':'This folder is empty.'));return}
 const all=el('input',{type:'checkbox',onchange:ev=>{for(const e of shown){if(ev.target.checked)sel.set(e.path,e);else sel.delete(e.path)}renderList(trunc);updateBar()}});
 all.checked=shown.every(e=>sel.has(e.path));
 const head=el('div',{class:'row head'},all,el('span',{class:'nm'},'Select all ('+shown.length+')'),el('span',{class:'meta'},'Size'));
 const rows=shown.map(e=>{const cb=el('input',{type:'checkbox',onchange:ev=>{if(ev.target.checked){sel.set(e.path,e);testFile(e)}else sel.delete(e.path);renderList(trunc);updateBar()}});cb.checked=sel.has(e.path);
  const nm=el('span',{class:'nm'+(e.dir?' dir':''),onclick:e.dir?()=>browse(e.path):()=>testFile(e)},(e.dir?'📁 ':'🎞 ')+e.name);
  return el('div',{class:'row'},cb,nm,el('span',{class:'meta'},e.dir?'':fb(e.size)))});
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
$('#send').onclick=async()=>{const b=$('#send');b.disabled=true;try{const j=await api('/api/queue',{paths:[...sel.keys()],subfolder:$('#sub').value,move_source:$('#mv').checked});
 toast('Queued '+j.added+' file'+(j.added===1?'':'s')+' ('+fb(j.bytes)+')'+(j.skipped?' · '+j.skipped+' already queued':''));sel.clear();renderList(false);updateBar();showTab('xfer')}catch(e){toast(e.message)}b.disabled=false};

let paused=false,lastStatus=null;
async function poll(){try{const s=await api('/api/status');lastStatus=s;if(startedAt===null){startedAt=s.started;$('#started').textContent='· running since '+new Date(s.started*1000).toLocaleString()}render(s)}catch(e){}}
let destShown=false;
$('#nyc').onclick=()=>{const b=$('#destbox');b.hidden=!b.hidden;if(!b.hidden&&$('#dhost').value.trim())findShares()};
$('#nycTop').onclick=()=>{showTab('xfer');if($('#destbox').hidden)$('#nyc').click()};
function showShares(f){const box=$('#dshares');if(!f){box.replaceChildren();return}
 const cur=$('#dfolder').value.trim().replace(/\/+$/,'');
 const btns=f.shares.map(s=>{const on=cur===s.path||cur.startsWith(s.path+'/');
  if(s.dead)return el('button',{disabled:true,style:'font-size:13px;padding:4px 10px;margin:0 6px 6px 0;color:var(--bad)',title:s.source+' is not answering on '+f.host},'🗄 '+s.path+' · not responding');
  return el('button',{class:on?'pri':'',style:'font-size:13px;padding:4px 10px;margin:0 6px 6px 0',title:s.source+' ('+s.fstype+')',
  onclick:()=>{$('#dfolder').value=s.path;$('#dsave').click()}},'🗄 '+s.path+(s.free!=null?' · '+fb(s.free)+' free':''))});
 put(box,
  el('div',{style:'font-size:13px;color:var(--mut);margin-bottom:6px'},f.shares.length?'Network shares mounted on '+f.host+' (click to use; add a subfolder after it if you like):':'No network shares are mounted on '+f.host+'. Add one on that machine\'s own page (Choose files > Network shares).'),
  btns.length?el('div',{},btns):null,
  f.gvfs.length?el('div',{class:'note'},'Opened in the Files app on '+f.host+', which bbcp cannot write to: '+f.gvfs.map(p=>p.split('/').pop()).join(', ')+'. Mount it from that machine\'s page instead.'):null)}
let findSeq=0;
async function findShares(){const id=++findSeq;try{const f=await api('/api/remote_shares?host='+encodeURIComponent($('#dhost').value.trim()));if(id===findSeq)showShares(f)}catch(e){if(id===findSeq)$('#dshares').replaceChildren()}}
$('#dhost').onchange=()=>{if($('#dhost').value.trim())findShares()};
$('#dclose').onclick=()=>{$('#destbox').hidden=true};
$('#dsave').onclick=async()=>{const b=$('#dsave');b.disabled=true;$('#dnote').textContent='Testing…';try{const j=await api('/api/dest',{host:$('#dhost').value,folder:$('#dfolder').value});$('#dhost').value=j.host;$('#dfolder').value=j.folder;$('#dnote').textContent='Saved: '+j.dest;toast('Destination set');showShares(j.found);poll()}catch(e){$('#dnote').textContent='Not saved: '+e.message}b.disabled=false};
function render(s){paused=s.paused;const h=s.health;
 if(!destShown){$('#dhost').value=s.host||'';$('#dfolder').value=s.folder||'/srv/incoming';destShown=true;if(!s.host)$('#destbox').hidden=false;else if(!$('#destbox').hidden)findShares()}
 for(const n of[$('#nyc'),$('#nycTop')]){if(h.ok===null){n.textContent='Receiver: checking…';n.className='chip'}else if(h.ok){n.textContent='Receiver: '+s.dest+' · connected'+(h.free!=null?' · '+fb(h.free)+' free':'');n.className='chip ok'}else{n.textContent=s.dest?'Receiver: '+s.dest+' · unreachable (click to change)':'Receiver: not set (click to set)';n.className='chip bad'}}
 const c=s.counts;const active=(c.sending||0)+(c.verifying||0),q=c.queued||0,fl=c.failed||0;
 const sp=$('#speed');if(active){sp.hidden=false;sp.textContent=fr(s.speed)}else sp.hidden=true;
 $('#badge').textContent=(active+q+fl)?'('+(active+q)+(fl?' · '+fl+' failed':'')+')':'';
 $('#summary').textContent=(s.paused?'Paused · ':'')+active+' sending · '+q+' queued · '+(c.done||0)+' done'+(fl?' · '+fl+' failed':'')+' · '+fb(s.done_bytes)+' of '+fb(s.total_bytes);
 $('#pause').textContent=s.paused?'Resume':'Pause';
 for(const[id,k]of[['streams','streams'],['jobs','jobs']]){const i=$('#'+id);if(document.activeElement!==i)i.value=s[k]}
 const box=$('#items');if(!s.items.length){box.replaceChildren(el('div',{class:'empty'},'Nothing queued yet. Choose files and press Send.'));return}
 box.replaceChildren(...s.items.map(i=>{const bar=el('div',{class:'barfg'});bar.style.width=(i.status==='done'?100:(i.pct||0))+'%';
  const acts=[];if(i.status==='failed'||i.status==='cancelled')acts.push(el('button',{onclick:()=>act('retry',i.id)},'Retry'),el('button',{title:'Take it off the list',onclick:()=>act('remove',i.id)},'Remove'));
  if(i.status==='queued'||i.status==='sending')acts.push(el('button',{onclick:()=>act('cancel',i.id)},'Cancel'));
  const info=i.status==='sending'?((i.pct||0)+'%'+(i.speed?' · '+fr(i.speed):'')):i.status==='verifying'?'verifying…':'';
  return el('div',{class:'it'},el('div',{class:'top'},el('span',{class:'nm',title:i.src},(i.subfolder?i.subfolder+'/':'')+i.rel),el('span',{class:'meta',style:'color:var(--mut);font-size:13px'},fb(i.size)),info?el('span',{class:'meta',style:'font-size:13px'},info):null,el('span',{class:'st '+i.status},i.status),acts),
   (i.status==='sending'||i.status==='verifying'||i.status==='done')?el('div',{class:'barbg'},bar):null,
   i.error?el('div',{class:'err'},i.error):null,i.note?el('div',{class:'note'},i.note):null)}))}
async function act(a,id){try{await api('/api/'+a,{id});poll()}catch(e){toast(e.message)}}
$('#pause').onclick=async()=>{await api('/api/'+(paused?'resume':'pause'),{});poll()};
$('#retryAll').onclick=async()=>{await api('/api/retry_failed',{});poll()};
$('#clearDone').onclick=async()=>{await api('/api/clear',{});poll()};
for(const id of['streams','jobs'])$('#'+id).onchange=async()=>{try{await api('/api/settings',{streams:+$('#streams').value,jobs:+$('#jobs').value});poll()}catch(e){toast(e.message)}};
setInterval(poll,1500);
showTab('choose');loadRoots();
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
    try:  # streams / files at once saved from the Setup panel win over the command line
        with open(args.state + ".settings") as f:
            saved = json.load(f)
        CFG.streams = max(1, min(64, int(saved.get("streams", CFG.streams))))
        CFG.jobs = max(1, min(8, int(saved.get("jobs", CFG.jobs))))
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    CFG.retries, CFG.checksum, CFG.bbcp_extra = args.retries, args.checksum, args.bbcp_extra
    CFG.password, CFG.state, CFG.paused = args.password, args.state, False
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
