#!/usr/bin/python3 -I
"""Root helper for the transfer page: add, mount, unmount and remove SMB (CIFS) shares under /mnt.

Installed as /usr/local/sbin/transfer-netmount (root:root, 755). The page runs it through sudo, allowed by
/etc/sudoers.d/transfer-netmount:  <user> ALL=(root) NOPASSWD: /usr/local/sbin/transfer-netmount

Each share is a systemd mount unit /etc/systemd/system/mnt-<name>.mount (so it comes back after a restart and
never blocks boot) with its login in /etc/transfer-ui/smb/<name>.cred (root only, mode 600). Files on the share
belong to the user who ran sudo. Only units this helper wrote (first line is the marker) are ever touched.

  transfer-netmount add        JSON on stdin: server, share, name, username, password, domain, vers
  transfer-netmount mount NAME
  transfer-netmount unmount NAME
  transfer-netmount remove NAME
  transfer-netmount forceunmount PATH   cut off any CIFS/NFS mount under /mnt or /media whose server is gone
  transfer-netmount check
Prints one JSON object. Exit 0 on success, 1 on error ({"error": "..."}).
"""
import ctypes
import json
import os
import re
import subprocess
import sys
import time

MARK = "# managed by transfer-ui (transfer-netmount)"
UNIT_DIR = "/etc/systemd/system"
CRED_DIR = "/etc/transfer-ui/smb"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_]{0,39}$")          # becomes /mnt/<name> and mnt-<name>.mount
SERVER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")       # host name or IPv4 address
SHARE_RE = re.compile(r"^[A-Za-z0-9._$-]+(/[A-Za-z0-9._$-]+)*$")   # share, optionally share/sub/folder
USER_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9.-]{0,64}$")
VERSIONS = ("3.1.1", "3.0", "2.1")
NET_FS = {"cifs", "smb3", "nfs", "nfs4"}
MNT_FORCE, MNT_DETACH = 1, 2


class Fail(Exception):
    pass


def run(*cmd, timeout=60):
    return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)


def mounts():
    """{mount point: fs type} from the kernel. Never stats the mount points (a dead share would hang)."""
    out = {}
    with open("/proc/self/mounts") as f:
        for line in f:
            p = line.split()
            if len(p) >= 3:
                out[re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), p[1])] = p[2]
    return out


def detach(where):
    """Force + lazy unmount straight through umount2(2): aborts requests stuck on the dead server and
    detaches the mount at once, without the umount command stat'ing the path first."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.umount2(where.encode(), MNT_FORCE | MNT_DETACH) != 0:
        raise Fail(f"could not unmount {where}: {os.strerror(ctypes.get_errno())}")


def stop(unit, where, force=False):
    """Unmount through systemd; with force, cut it off if systemd can't (server gone, files open)."""
    try:
        r = run("systemctl", "stop", os.path.basename(unit), timeout=45)
        err = r.stderr.strip()
    except subprocess.TimeoutExpired:
        err = "timed out"
    if where in mounts():
        if not force:
            raise Fail("could not unmount (files in use, or the server is not answering; "
                       "use Force unmount) " + err)
        detach(where)


def force_unmount(path):
    if (not path.startswith(("/mnt/", "/media/")) or os.path.normpath(path) != path
            or any(c in path for c in "\n\0")):
        raise Fail("only shares under /mnt or /media")
    if mounts().get(path) not in NET_FS:
        raise Fail(f"{path} is not a mounted network share")
    detach(path)
    return {"ok": True}


def paths(name):
    if not NAME_RE.match(name or ""):
        raise Fail("name: use letters, digits and _ only (up to 40), starting with a letter or digit")
    return (f"{UNIT_DIR}/mnt-{name}.mount", f"{CRED_DIR}/{name}.cred", f"/mnt/{name}")


def ours(unit):
    try:
        with open(unit) as f:
            return f.readline().rstrip("\n") == MARK
    except OSError:
        return False


def owned(name):
    unit, cred, where = paths(name)
    if not ours(unit):
        raise Fail(f"no network share named '{name}' was added from the page")
    return unit, cred, where


def mount_error(unit, since):
    """The useful lines (mount.cifs errors) systemd logged for <unit> since <since>."""
    r = run("journalctl", "-u", os.path.basename(unit), "--since", f"@{int(since)}", "-o", "cat",
            "--no-pager", timeout=20)
    lines = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
    useful = [ln for ln in lines if "error" in ln.lower() and "manual page" not in ln]
    msg = "; ".join(useful[-3:]) or (lines[-1] if lines else "mount failed")
    hints = {"error(13)": "wrong user name or password, or the user has no access to this share",
             "error(2)": "share not found on the server (check the share name)",
             "error(112)": "server not reachable (check the address)",
             "error(115)": "server not reachable (check the address and that SMB is on)",
             "error(113)": "no route to the server",
             "error(95)": "SMB version not supported by the server (try 3.0 or 2.1)"}
    for code, hint in hints.items():
        if code in msg:
            return f"{hint} [{msg}]"
    return msg


def start(unit):
    since = time.time() - 1
    r = run("systemctl", "start", os.path.basename(unit), timeout=90)
    if r.returncode != 0:
        raise Fail(mount_error(unit, since))


def add(data):
    server = str(data.get("server", "")).strip()
    share = str(data.get("share", "")).strip().strip("/")
    name = str(data.get("name", "")).strip()
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    domain = str(data.get("domain", "")).strip()
    vers = str(data.get("vers", "3.1.1")).strip() or "3.1.1"
    if not SERVER_RE.match(server):
        raise Fail("server: give the NAS's IP address or host name")
    if not SHARE_RE.match(share) or ".." in share.split("/"):
        raise Fail("share: letters, digits and . _ $ - only (no spaces), e.g. media or media/incoming")
    if not USER_RE.match(username):
        raise Fail("user: letters, digits and . _ @ - only")
    if not password or len(password) > 256 or any(c in password for c in "\r\n\0"):
        raise Fail("password: required, one line")
    if not DOMAIN_RE.match(domain):
        raise Fail("domain: letters, digits, . and - only")
    if vers not in VERSIONS:
        raise Fail("SMB version must be one of " + ", ".join(VERSIONS))
    uid, gid = os.environ.get("SUDO_UID", ""), os.environ.get("SUDO_GID", "")
    if not (uid.isdigit() and gid.isdigit()) or uid == "0":
        raise Fail("run through sudo by the page's user")

    unit, cred, where = paths(name)
    if os.path.lexists(unit):
        raise Fail(f"a mount named '{name}' already exists on this machine")
    if where in mounts() or os.path.islink(where) or (os.path.isdir(where) and os.listdir(where)):
        raise Fail(f"{where} is already in use; choose another name")
    if os.path.lexists(where) and not os.path.isdir(where):
        raise Fail(f"{where} exists and is not a folder; choose another name")

    os.makedirs(CRED_DIR, mode=0o700, exist_ok=True)
    os.chmod(CRED_DIR, 0o700)
    fd = os.open(cred, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(f"username={username}\npassword={password}\n" + (f"domain={domain}\n" if domain else ""))
    made_dir = not os.path.exists(where)
    os.makedirs(where, exist_ok=True)
    opts = (f"credentials={cred},vers={vers},uid={uid},gid={gid},file_mode=0664,dir_mode=0775,"
            "iocharset=utf8")
    with open(unit, "w") as f:
        f.write(f"""{MARK}
[Unit]
Description=Network share //{server}/{share} (added from the transfer page)
Wants=network-online.target
After=network-online.target

[Mount]
What=//{server}/{share}
Where={where}
Type=cifs
Options={opts}
TimeoutSec=30

[Install]
WantedBy=remote-fs.target
""")
    run("systemctl", "daemon-reload")
    try:
        start(unit)
    except Exception:
        run("systemctl", "stop", os.path.basename(unit))
        for p in (unit, cred):
            try:
                os.unlink(p)
            except OSError:
                pass
        if made_dir:
            try:
                os.rmdir(where)
            except OSError:
                pass
        run("systemctl", "daemon-reload")
        raise
    run("systemctl", "enable", os.path.basename(unit))
    return {"ok": True, "name": name, "path": where, "what": f"//{server}/{share}"}


def remove(name):
    unit, cred, where = owned(name)
    stop(unit, where, force=True)       # removing means it should go, even if the NAS is gone
    run("systemctl", "disable", os.path.basename(unit))
    for p in (unit, cred):
        try:
            os.unlink(p)
        except OSError:
            pass
    try:
        os.rmdir(where)
    except OSError:
        pass
    run("systemctl", "daemon-reload")
    return {"ok": True}


def main():
    if os.geteuid() != 0:
        raise Fail("must run as root (through sudo)")
    args = sys.argv[1:]
    if args == ["check"]:
        return {"ok": True}
    if args == ["add"]:
        try:
            data = json.loads(sys.stdin.read(65536) or "{}")
        except ValueError:
            raise Fail("bad input")
        if not isinstance(data, dict):
            raise Fail("bad input")
        return add(data)
    if len(args) == 2 and args[0] == "forceunmount":
        return force_unmount(args[1])
    if len(args) == 2 and args[0] in ("mount", "unmount", "remove"):
        if args[0] == "remove":
            return remove(args[1])
        unit, _cred, where = owned(args[1])
        if args[0] == "mount":
            start(unit)
        else:
            stop(unit, where)
        return {"ok": True}
    raise Fail("usage: transfer-netmount add|mount NAME|unmount NAME|remove NAME|forceunmount PATH|check")


if __name__ == "__main__":
    try:
        out, code = main(), 0
    except Fail as e:
        out, code = {"error": str(e)}, 1
    except subprocess.TimeoutExpired:
        out, code = {"error": "timed out (is the server reachable?)"}, 1
    except OSError as e:
        out, code = {"error": str(e)}, 1
    print(json.dumps(out))
    sys.exit(code)
