#!/usr/bin/python3 -I
"""Root helper for the transfer page: add, mount, unmount and remove SMB (CIFS) shares under /mnt,
turn SSH password logins on or off, set the transfer page's password, and switch LAN/WAN mode (firewall).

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
  transfer-netmount sshpw status|on|off|expire|keycheck
                     SSH password logins: on = for 1 minute, then a timer runs "expire" (forced off), or
                     sooner: a path watcher runs "keycheck" when authorized_keys changes and turns them off
                     once a new key is there. In WAN mode the window also opens SSH (the base port; 22 stays
                     closed) on the WAN port to anyone. off = keys only, refused if the user has no key
  transfer-netmount net status|keep|revert|ensure
  transfer-netmount net apply    JSON on stdin: mode (lan|wan), iface, base, peers
                     LAN/WAN mode (nftables table inet transfer_ui, boot unit transfer-ui-firewall.service).
                     A mode change goes back by itself after 60 s unless "keep" follows.
  transfer-netmount uipass       JSON on stdin: password   (the page's own login, in /etc/transfer-ui.env)
  transfer-netmount check
Prints one JSON object. Exit 0 on success, 1 on error ({"error": "..."}).
"""
import ctypes
import ipaddress
import json
import os
import pwd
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
# sshd uses the first value it reads and Ubuntu includes sshd_config.d/*.conf in name order at the top of
# sshd_config, so "05-" wins over the main file and over later drop-ins (e.g. 50-cloud-init.conf).
SSHD_CONF = "/etc/ssh/sshd_config.d/05-transfer-ui.conf"
KEY_RE = re.compile(r"^(\S+\s+)?(ssh-(ed25519|rsa|dss)|ecdsa-sha2-\S+|sk-\S+)\s+AAAA")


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


SSH_WINDOW = 60                         # seconds password logins stay on after "Turn on"
OFF_TIMER = "transfer-ui-sshpw-off"     # transient systemd timer that turns them off again
KEY_WATCH = "transfer-ui-sshpw-newkey"  # transient path unit: off as soon as a new key arrives
HELPER = "/usr/local/sbin/transfer-netmount"


def sshd_notes():
    """The "# key value" lines of the managed file (expires, keys-file, keys)."""
    out = {}
    try:
        with open(SSHD_CONF) as f:
            for ln in f:
                p = ln.split(None, 2)
                if len(p) == 3 and p[0] == "#" and p[1] in ("expires", "keys-file", "keys"):
                    out[p[1]] = p[2].strip()
    except OSError:
        pass
    return out


def ssh_expires():
    """Unix time the page's "on" window ends (written into the managed file), or None."""
    try:
        return int(sshd_notes()["expires"])
    except (KeyError, ValueError):
        return None


def ssh_window_open():
    e = ssh_expires()
    return bool(e and e > time.time())


def user_keys():
    """(authorized_keys path, number of keys) of the user who ran sudo, or (None, 0)."""
    uid = os.environ.get("SUDO_UID", "")
    if not uid.isdigit():
        return None, 0
    path = os.path.join(pwd.getpwuid(int(uid)).pw_dir, ".ssh", "authorized_keys")
    return path, count_keys(path)


def count_keys(path):
    try:
        with open(path) as f:
            return sum(1 for ln in f if KEY_RE.match(ln.strip()))
    except OSError:
        return 0


def ssh_status():
    r = run("sshd", "-T", timeout=20)
    if r.returncode != 0:
        raise Fail("cannot read the SSH server settings: " + (r.stderr.strip() or "sshd -T failed"))
    eff = dict(ln.split(" ", 1) for ln in r.stdout.splitlines() if " " in ln)
    passwords = eff.get("passwordauthentication") == "yes" or eff.get("kbdinteractiveauthentication") == "yes"
    uid = os.environ.get("SUDO_UID", "")
    user = pwd.getpwuid(int(uid)).pw_name if uid.isdigit() else ""
    _path, keys = user_keys()
    cur = read_net()
    wan = (cur["pending"] or cur["kept"])["mode"] in ("wan", "ports")       # a filter that the window opens
    return {"ok": True, "passwords": passwords, "user": user, "keys": keys,
            "managed": os.path.exists(SSHD_CONF), "expires": ssh_expires() if ssh_window_open() else None,
            "now": int(time.time()), "window": SSH_WINDOW, "wan": wan,
            "wan_open": wan and ssh_window_open()}


def write_sshd(on, expires=None, notes=""):
    old = None
    try:
        with open(SSHD_CONF) as f:
            old = f.read()
    except OSError:
        pass
    with open(SSHD_CONF, "w") as f:
        f.write("# managed by transfer-ui (Setup > SSH password logins)\n"
                + (f"# expires {expires}\n" if expires else "") + notes
                + f"PasswordAuthentication {'yes' if on else 'no'}\nKbdInteractiveAuthentication no\n")
    os.chmod(SSHD_CONF, 0o644)
    t = run("sshd", "-t", timeout=20)
    if t.returncode != 0:                       # never leave a config that sshd rejects
        if old is None:
            os.unlink(SSHD_CONF)
        else:
            with open(SSHD_CONF, "w") as f:
                f.write(old)
        raise Fail("SSH rejected the change, nothing changed: " + t.stderr.strip())
    # Reload, not restart: open sessions stay. If sshd isn't running (socket-activated), it reads the file at start.
    run("systemctl", "try-reload-or-restart", "ssh.service", timeout=30)


def stop_off_timer():
    run("systemctl", "stop", OFF_TIMER + ".timer", KEY_WATCH + ".path", timeout=20)
    run("systemctl", "reset-failed", OFF_TIMER + ".timer", OFF_TIMER + ".service", KEY_WATCH + ".path",
        KEY_WATCH + ".service", timeout=20)


def wan_ssh(open_):
    """Open (window on) or close SSH to anyone on the WAN port. Only matters in WAN mode."""
    st = read_net()
    cur = st["pending"] or st["kept"]
    if cur["mode"] in ("wan", "ports"):
        nft_load(cur, ssh_open=open_)


def ssh_on():
    """Allow password logins for SSH_WINDOW seconds. A transient root timer turns them off again, so it happens
    even if the page is stopped; the expiry in the file covers a reboot (the page checks it when it starts)."""
    expires = int(time.time()) + SSH_WINDOW
    kpath, keys = user_keys()
    write_sshd(True, expires, f"# keys-file {kpath}\n# keys {keys}\n" if kpath else "")
    stop_off_timer()
    # A fixed time, not --on-active: systemd re-arms relative timers on every daemon-reload (apt, enable, ...).
    r = run("systemd-run", f"--unit={OFF_TIMER}", f"--on-calendar=@{expires}", "--timer-property=AccuracySec=1s",
            "--description=Turn SSH password logins off again (transfer page)", HELPER, "sshpw", "expire",
            timeout=30)
    if r.returncode != 0:                       # no timer, no "on": never leave passwords on without an end
        write_sshd(False)
        raise Fail("could not start the 1-minute timer, so password logins stay off: " + r.stderr.strip())
    if kpath:                   # close early once the new machine's key is in (ssh-copy-id, Connect)
        run("systemd-run", f"--unit={KEY_WATCH}", f"--path-property=PathModified={kpath}",
            "--description=Turn SSH password logins off once a new key is added (transfer page)",
            HELPER, "sshpw", "keycheck", timeout=30)
    try:
        wan_ssh(True)
    except Fail:
        ssh_off(force=True)
        raise
    return ssh_status()


def ssh_keycheck():
    """Run by the path watcher: off as soon as authorized_keys has more keys than when the window opened."""
    n = sshd_notes()
    if not ssh_window_open():
        return ssh_status()
    try:
        before = int(n["keys"])
    except (KeyError, ValueError):
        return ssh_status()
    if count_keys(n.get("keys-file", "")) > before:
        # Passwords off at once. The WAN SSH port stays open (keys only now) until the page has added the new
        # machine as a site, so it is let in as a peer; the page then runs "off". The timer closes it anyway.
        print("new SSH key added: password logins off", file=sys.stderr)
        write_sshd(False, ssh_expires())
        run("systemctl", "stop", KEY_WATCH + ".path", timeout=20)
    return ssh_status()


def ssh_off(force=False):
    """Keys only. The manual switch refuses when the user has no key; the timer (force) always turns them off:
    logging in at the keyboard is not affected, so nobody is locked out of the machine."""
    if not force and ssh_status()["keys"] == 0:
        raise Fail("this user has no SSH keys in ~/.ssh/authorized_keys; add one first, or nobody could log "
                   "in over SSH")
    try:
        wan_ssh(False)
    finally:
        try:
            write_sshd(False)
        finally:
            stop_off_timer()
    return ssh_status()


# ---------------------------------------------------------------- LAN / WAN mode (nftables)
# Both modes: TCP <base> is redirected to this machine's sshd (port 22), so other sites can always use
# base, base+1 (bbcp data) and base+2 (iperf3). WAN mode adds a filter on the WAN port: only the other sites'
# public addresses get in, and only on those three ports; everything else arriving there is dropped.
# A mode change is "pending" for REVERT_AFTER seconds (a root timer undoes it) until the page says "keep".
# The boot file only ever holds the kept setting, so a reboot during the test also goes back.
NET_DIR = "/etc/transfer-ui"
NET_STATE = NET_DIR + "/wan.json"
NET_BOOT = NET_DIR + "/wan.nft"
NET_UNIT_NAME = "transfer-ui-firewall.service"
NET_UNIT = UNIT_DIR + "/" + NET_UNIT_NAME
REVERT_TIMER = "transfer-ui-net-revert"
REVERT_AFTER = 60
NFT = "/usr/sbin/nft"
IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$")
NET_DEFAULT = {"mode": "lan", "iface": "", "base": 5030, "peers": []}
NET_UNIT_TEXT = f"""{MARK}
[Unit]
Description=Transfer page firewall (LAN/WAN mode, ports for other sites)
DefaultDependencies=no
Before=network-pre.target shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target
ConditionPathExists={NET_BOOT}

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={NFT} -f {NET_BOOT}

[Install]
WantedBy=sysinit.target
"""


def clean_net(d):
    if not isinstance(d, dict):
        raise Fail("bad input")
    mode = d.get("mode")
    if mode not in ("lan", "wan", "ports"):
        raise Fail("mode must be lan, wan or ports")
    try:
        base = int(d.get("base", 5030))
    except (TypeError, ValueError):
        raise Fail("bad port")
    if not 1024 <= base <= 65533:
        raise Fail("ports must be 1024 to 65535")
    iface = str(d.get("iface") or "")
    if iface and (not IFACE_RE.match(iface) or iface == "lo"):
        raise Fail("bad network port name")
    if mode == "ports":
        iface = ""                  # every port: only the transfer ports are filtered
    if mode == "wan":
        if not iface:
            raise Fail("choose the WAN network port")
        if not os.path.isdir("/sys/class/net/" + iface):
            raise Fail(f"there is no network port {iface}")
    peers = []
    for p in (d.get("peers") or [])[:32]:
        try:
            a = ipaddress.ip_address(str(p))
        except ValueError:
            raise Fail(f"{p} is not an IP address")
        if a.is_loopback or a.is_unspecified or a.is_multicast:
            raise Fail(f"{p} cannot be a site address")
        if str(a) not in peers:
            peers.append(str(a))
    return {"mode": mode, "iface": iface, "base": base, "peers": sorted(peers)}


def read_net():
    try:
        with open(NET_STATE) as f:
            st = json.load(f)
        kept = clean_net(st.get("kept") or NET_DEFAULT)
        pending = clean_net(st["pending"]) if st.get("pending") else None
        return {"kept": kept, "pending": pending, "until": int(st.get("until") or 0) if pending else 0}
    except (OSError, ValueError, Fail, AttributeError):
        return {"kept": dict(NET_DEFAULT), "pending": None, "until": 0}


def write_atomic(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    tmp = path + ".new"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def save_net(st):
    write_atomic(NET_STATE, json.dumps(st, indent=1) + "\n")      # no secrets: the page reads it


def ruleset(c, ssh_open=False):
    b = c["base"]
    out = ["# " + MARK[2:] + f": {c['mode'].upper()} mode", "table inet transfer_ui {}",
           "delete table inet transfer_ui", "table inet transfer_ui {",
           "  chain prerouting {", "    type nat hook prerouting priority dstnat; policy accept;",
           f"    tcp dport {b} redirect to :22", "  }"]
    if c["mode"] == "wan":
        v4 = [p for p in c["peers"] if ":" not in p]
        v6 = [p for p in c["peers"] if ":" in p]
        for name, typ, els in (("peers4", "ipv4_addr", v4), ("peers6", "ipv6_addr", v6)):
            out += [f"  set {name} {{", f"    type {typ};"] + \
                   ([f"    elements = {{ {', '.join(els)} }}"] if els else []) + ["  }"]
        out += ["  chain input {", "    type filter hook input priority filter - 10; policy accept;",
                f'    iifname != "{c["iface"]}" accept',
                "    ct state established,related accept",
                "    ct state invalid drop",
                "    meta l4proto ipv6-icmp accept",
                "    icmp type echo-request limit rate 10/second accept",
                "    icmp type { destination-unreachable, time-exceeded, parameter-problem } accept",
                "    udp sport 67 udp dport 68 accept",
                "    udp sport 547 udp dport 546 accept",
                "    ip saddr @peers4 tcp dport 22 ct status dnat accept",     # only via the base port:
                "    ip6 saddr @peers6 tcp dport 22 ct status dnat accept",    # 22 itself stays closed
                f"    ip saddr @peers4 tcp dport {{ {b + 1}, {b + 2} }} accept",
                f"    ip6 saddr @peers6 tcp dport {{ {b + 1}, {b + 2} }} accept"] + \
               (["    tcp dport 22 ct status dnat accept comment \"SSH password window: anyone, base port\""]
                if ssh_open else []) + ["    counter drop", "  }"]
    elif c["mode"] == "ports":
        # "Sites only": for a machine behind a router that forwards the transfer ports to it. Every port, but
        # only the transfer ports are filtered: other sites in, anyone else dropped; everything else untouched.
        out += peer_sets(c) + [
            "  chain input {", "    type filter hook input priority filter - 10; policy accept;",
            '    iifname "lo" accept',
            "    ct state established,related accept",
            "    ip saddr @peers4 tcp dport 22 ct status dnat accept",
            "    ip6 saddr @peers6 tcp dport 22 ct status dnat accept",
            f"    ip saddr @peers4 tcp dport {{ {b + 1}, {b + 2} }} accept",
            f"    ip6 saddr @peers6 tcp dport {{ {b + 1}, {b + 2} }} accept"] + \
            (["    tcp dport 22 ct status dnat accept comment \"SSH password window: anyone, base port\""]
             if ssh_open else []) + [
            '    tcp dport 22 ct status dnat counter drop comment "ports mode"',
            f'    tcp dport {{ {b + 1}, {b + 2} }} counter drop comment "ports mode"', "  }"]
    return "\n".join(out + ["}"]) + "\n"


def peer_sets(c):
    out = []
    v4 = [p for p in c["peers"] if ":" not in p]
    v6 = [p for p in c["peers"] if ":" in p]
    for name, typ, els in (("peers4", "ipv4_addr", v4), ("peers6", "ipv6_addr", v6)):
        out += [f"  set {name} {{", f"    type {typ};"] + \
               ([f"    elements = {{ {', '.join(els)} }}"] if els else []) + ["  }"]
    return out


def nft_load(c, ssh_open=None):
    """Replace the live table with config c (checked first; on any error the old table stays). SSH is open to
    anyone on the WAN port while a password window is on (never in the boot file)."""
    text = ruleset(c, ssh_window_open() if ssh_open is None else ssh_open)
    tmp = NET_DIR + "/wan.nft.try"
    write_atomic(tmp, text, 0o600)
    try:
        r = run(NFT, "-c", "-f", tmp, timeout=20)
        if r.returncode != 0:
            raise Fail("firewall rules rejected, nothing changed: " + r.stderr.strip()[-300:])
        r = run(NFT, "-f", tmp, timeout=20)
        if r.returncode != 0:
            raise Fail("could not load the firewall rules: " + r.stderr.strip()[-300:])
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    return text


def net_boot_file(c):
    write_atomic(NET_BOOT, ruleset(c), 0o600)
    unit_ok = False
    try:
        with open(NET_UNIT) as f:
            unit_ok = f.read() == NET_UNIT_TEXT
    except OSError:
        pass
    if not unit_ok:
        write_atomic(NET_UNIT, NET_UNIT_TEXT)
        run("systemctl", "daemon-reload")
    if run("systemctl", "is-enabled", NET_UNIT_NAME, timeout=20).stdout.strip() != "enabled":
        run("systemctl", "enable", NET_UNIT_NAME, timeout=30)          # enable also reloads systemd


def stop_revert_timer():
    run("systemctl", "stop", REVERT_TIMER + ".timer", timeout=20)
    run("systemctl", "reset-failed", REVERT_TIMER + ".timer", REVERT_TIMER + ".service", timeout=20)


def net_status():
    st = read_net()
    live = run(NFT, "list", "table", "inet", "transfer_ui", timeout=20)
    drops = re.findall(r"counter packets (\d+) bytes \d+ drop", live.stdout)
    mode = ("ports" if "ports mode" in live.stdout else "wan" if "chain input" in live.stdout
            else "lan" if live.returncode == 0 else None)
    return {"ok": True, **st, "now": int(time.time()), "live": live.returncode == 0, "live_mode": mode,
            "dropped": sum(int(d) for d in drops)}


def risky(a, b):
    """True if going from a to b could cut this machine off (so it is tried for a minute first)."""
    return a["mode"] != b["mode"] or (b["mode"] == "wan" and a["iface"] != b["iface"])


def net_apply(data):
    st = read_net()
    new = clean_net(data)
    cur = st["pending"] or st["kept"]
    if not risky(cur, new):                         # peers or ports only: applied and kept at once
        if st["pending"]:
            st["pending"] = new
            st["kept"] = {**st["kept"], "peers": new["peers"], "base": new["base"]}
        else:
            st["kept"] = new
        nft_load(new)
        net_boot_file(st["kept"])
        save_net(st)
        return net_status()
    stop_revert_timer()
    if new == st["kept"]:                           # going back to the kept setting: no test needed
        nft_load(new)
        save_net({**st, "pending": None, "until": 0})
        return net_status()
    nft_load(new)
    until = int(time.time()) + REVERT_AFTER
    save_net({**st, "pending": new, "until": until})
    r = run("systemd-run", f"--unit={REVERT_TIMER}", f"--on-calendar=@{until}",       # fixed time (see ssh_on)
            "--timer-property=AccuracySec=1s",
            "--description=Undo the transfer page's network mode change unless it was kept",
            HELPER, "net", "revert", timeout=30)
    if r.returncode != 0:                           # no timer, no test: never leave an untested change
        net_revert()
        raise Fail("could not start the 1-minute timer, so nothing changed: " + r.stderr.strip())
    if not os.path.exists(NET_BOOT):
        net_boot_file(st["kept"])
    return net_status()


def net_keep():
    st = read_net()
    stop_revert_timer()
    if st["pending"]:
        st = {"kept": st["pending"], "pending": None, "until": 0}
        save_net(st)
    net_boot_file(st["kept"])
    return net_status()


def net_revert():
    st = read_net()
    stop_revert_timer()
    nft_load(st["kept"])
    save_net({"kept": st["kept"], "pending": None, "until": 0})
    return net_status()


def net_ensure():
    """At page start: undo a test that outlived its minute, and make sure the rules and boot unit are in place."""
    st = read_net()
    if st["pending"] and st["until"] <= time.time():
        return net_revert()
    nft_load(st["pending"] or st["kept"])
    net_boot_file(st["kept"])
    return net_status()


UI_ENV = "/etc/transfer-ui.env"
# systemd reads EnvironmentFile values with its own quoting rules; keep to characters that need none.
UI_PASS_RE = re.compile(r"^[A-Za-z0-9!#$%&()*+,\-./:;<=>?@\[\]^_`{|}~][ -!#-&(-\[\]-~]{6,126}[A-Za-z0-9!#$%&()*+,\-./:;<=>?@\[\]^_`{|}~]$")


def ui_password(data):
    pw = str(data.get("password", ""))
    if not UI_PASS_RE.match(pw):
        raise Fail("password: 8 to 128 characters; no quotes or backslashes, no spaces at the start or end")
    try:
        with open(UI_ENV) as f:
            lines = [ln for ln in f.read().splitlines() if not ln.startswith("TRANSFER_UI_PASSWORD=")]
    except FileNotFoundError:
        lines = []
    tmp = UI_ENV + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write("\n".join(lines + [f"TRANSFER_UI_PASSWORD={pw}"]) + "\n")
    os.replace(tmp, UI_ENV)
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
    if args == ["uipass"]:
        try:
            data = json.loads(sys.stdin.read(4096) or "{}")
        except ValueError:
            raise Fail("bad input")
        if not isinstance(data, dict):
            raise Fail("bad input")
        return ui_password(data)
    if args == ["add"]:
        try:
            data = json.loads(sys.stdin.read(65536) or "{}")
        except ValueError:
            raise Fail("bad input")
        if not isinstance(data, dict):
            raise Fail("bad input")
        return add(data)
    if len(args) == 2 and args[0] == "sshpw" and args[1] in ("status", "on", "off", "expire", "keycheck"):
        return {"status": ssh_status, "on": ssh_on, "off": ssh_off, "keycheck": ssh_keycheck,
                "expire": lambda: ssh_off(force=True)}[args[1]]()
    if args == ["net", "apply"]:
        try:
            data = json.loads(sys.stdin.read(65536) or "{}")
        except ValueError:
            raise Fail("bad input")
        return net_apply(data)
    if len(args) == 2 and args[0] == "net" and args[1] in ("status", "keep", "revert", "ensure"):
        return {"status": net_status, "keep": net_keep, "revert": net_revert, "ensure": net_ensure}[args[1]]()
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
    raise Fail("usage: transfer-netmount add|mount NAME|unmount NAME|remove NAME|forceunmount PATH|sshpw status|on|off|expire|keycheck|net status|apply|keep|revert|ensure|uipass|check")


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
