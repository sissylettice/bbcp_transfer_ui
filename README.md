# bbcp_transfer_ui

Fast file transfer for large media files between two Ubuntu 24.04 machines over a long 10 Gbps path
(tested design target: about 3 Gbps at 65 to 80 ms). It sets up TCP tuning, [bbcp](https://github.com/ICRAR/bbcp),
Cockpit, and a small web page on the **sender** for picking files from an external drive or NAS and sending them.

Every machine is installed the same way and can both send and receive:

- **Sending**: the web page (`app/transfer_ui.py`, standard-library Python only) runs on every machine.
- **Receiving**: SSH, bbcp and a writable folder (`/srv/incoming` by default) are set up on every machine.
- The page's *Receiver* status chooses which other machine it sends to, so no machine is tied to one peer.

## Install

On each machine, as a normal admin user:

```bash
git clone https://github.com/<you>/bbcp_transfer_ui.git && cd bbcp_transfer_ui
sudo ./install.sh
```

Then, from each machine, set up key login to the other one (needed in each direction you send):

```bash
ssh-copy-id ustv@<other-machine-ip>
```

Or skip this: when *Connect* in the page's Receiver box finds that the receiver doesn't accept this machine's
key yet, it asks for the receiver's password once and copies the key itself (the password is not saved). The
receiver must still allow password logins at that moment. The box also shows this machine's LAN and public IP
addresses, so you know what to enter on the other side.

Log out and back in once (drive-mount group). Open `http://<machine-ip>:8080`, click the **Receiver** status, and enter the
other machine's IP and folder. The install prints a generated page password (stored in `/etc/transfer-ui.env`,
mode 600); any user name works. Add `--receiver user@ip` to preset the receiver.

`./install.sh --help` lists options (`--dry-run` shows what it would do; `sender` or `receiver` limits a machine to one role).
It is safe to run again.

## Things to know

- **Use IP addresses.** The page runs bbcp with `-n -j`, so it connects to the receiver exactly as typed and needs no DNS or `/etc/hosts` edits.
- **Source files for bbcp by hand:** give `./file` or a full path, never a bare `file` (the 2020 build crashes at exit otherwise).
- **Direct 10G link next to a 1G LAN:** put the 10G ports on their own subnet (for example 10.1.1.0/24, no gateway).
- **Ports between sites:** TCP 5030 (SSH: every machine redirects it to its own port 22), 5031 (bbcp data) and
  5032 (iperf3). Sites never use port 22 with each other: the page reaches every site and every receiver typed on it
  on 5030 (by hand: `ssh -p 5030 ...`, `ssh-copy-id -p 5030 ...`). Behind a router, forward those three to the machine, from the other sites only if the router can.
  Never forward Cockpit (9090) or the page (8080): use the site switcher instead.
- **Sites and the site switcher:** *Setup* > *Sites* lists every machine (name, optional alias, user, LAN address,
  WAN/public address); edit it on any machine. The sites sync by themselves (a few seconds after a change and every
  2 minutes; *Sync* does it at once), merging per site: the most recent change to each entry wins, so edits made on
  different machines don't overwrite each other. A machine can only send its changes where it has an SSH key, but
  the others still fetch them when they sync. Each site has an *Edit* button (alias, user, addresses; the name is fixed). The alias (
  up to 40 characters) is what the page shows: switcher, banner, Receiver status and buttons, Network mode, tab
  title (alias, or the machine name when none is set). The name (normally the hostname) stays the site's fixed ID, used in `/site/<name>/` addresses. Each site then gets a one-click
  Receiver button, and the *Site* dropdown opens another site's page through this one (over SSH, so port 8080 stays
  closed). Other sites' WAN addresses always use port 5030 (the page writes `~/.ssh/config.d/transfer-ui.conf`
  and includes it from `~/.ssh/config`, so plain `ssh <wan address>` and bbcp use it too).
  Sites add themselves: when *Connect* works, this machine adds the other one (by its hostname) and the other
  machine adds this one, each with the address the other side actually saw (private = LAN, public = WAN). A key
  added with plain `ssh-copy-id` also adds a site, named from the key's comment (`user@host`). Existing entries are
  only completed, never overwritten. Keys go both ways too: after *Connect* works, the other machine's key is added
  to this machine's `~/.ssh/authorized_keys` (shown in *Setup*, removable there), so it can send back here without
  its own password step.
- **Network mode (LAN/WAN):** for a machine whose WAN port has the public address itself (no NAT router).
  *Setup* > *Network mode* > *WAN* on that port drops everything arriving there (port 22 too) except TCP
  5030-5032 from the other sites' addresses (plus replies to this machine's own connections, and ping/path-MTU ICMP). Other ports (the
  LAN) are not filtered. A change is tried for 1 minute and goes back by itself unless you press *Keep*, so a mistake
  can't lock you out; the page also refuses WAN mode on the port your browser is using. The allowed list follows the
  Sites list automatically. The rules are the nftables table `inet transfer_ui`, loaded at boot (before the network
  comes up) by `transfer-ui-firewall.service` from `/etc/transfer-ui/wan.nft`; the setting is in
  `/etc/transfer-ui/wan.json`. Sites' WAN addresses must be IP addresses for the firewall.
- **NAS shares:** on the page, *Choose files* > *Network shares* > *Add network share* mounts an SMB share at
  `/mnt/<name>` on that machine and mounts it again after a restart. It works through a small root helper
  (`/usr/local/sbin/transfer-netmount`) that the page user may run with sudo; logins are kept in
  `/etc/transfer-ui/smb/` (root only). To receive into a NAS, add the share on the receiving machine's page and set
  the Receiver folder to `/mnt/<name>`. Use the NAS's IP address. Don't use shares opened in the Files app
  (`/run/user/.../gvfs/...`): bbcp can't write to them.
  If a NAS goes offline, its shares show as *not responding* (the page checks with a 3-second limit, so it doesn't
  hang) with a *Force unmount* button. That button works on any SMB/NFS share under `/mnt` or `/media`, including
  ones not added from the page. Shares added from the page can be mounted again with *Mount* once the NAS is back.
- **Page password:** *Setup* > *Page password* changes it (asks for the current one). It takes effect at once and is
  kept in `/etc/transfer-ui.env`.
- **SSH password logins:** normally off (keys only). *Setup* > *SSH password logins* > *Turn on for 1 minute*
  allows them just long enough for a new machine to copy its key (ssh-copy-id, or *Connect* on that machine's page).
  They turn off again as soon as a new key lands in `~/.ssh/authorized_keys` (a root path watcher), or after the
  minute (a root timer); the page also checks at start in case the machine rebooted in between. In WAN mode the
  window also opens SSH (port 5030) on the WAN port to anyone, so a site that is not in the list yet can
  connect. When its key arrives, passwords go off at once but the port stays open (keys only) until the page has
  added the new machine to Sites, which lets it in for good; then it closes (at the latest when the minute ends).
  A login already under way is not cut off. The page refuses a manual *Turn off* if the user has no SSH key yet. It writes `/etc/ssh/sshd_config.d/05-transfer-ui.conf` through the same root helper as the NAS shares.
  Below it is the list of machines allowed to log in with a key (`~/.ssh/authorized_keys`), with each key's last
  login time and address, and a *Remove* button (the old list is kept as `authorized_keys.bak`; the last key can't
  be removed while password logins are off).
- **Files already on the receiver** are not sent until you choose: the transfers list shows them as *already there*
  (with the receiver's size and date, and "probably the same file" when both match) with *Skip*, *Replace* and *Keep
  both* (saves the new copy as `name (2).ext`), and a banner offers the same for all of them at once.
- **File dates:** received files keep the source's modified date. On SMB shares they also keep its creation date;
  on the receiver's own Linux disks the creation date is the arrival time (Linux can't change it).
- **Updates:** *Setup* > *Updates* > *Check for updates* compares this machine's page and root helper with the
  latest commit on GitHub (`main` of this repo; no git needed on the machine) and lists what's new. *Update and
  restart* downloads the page, checks it against GitHub's record of the file, makes sure it starts, keeps the old
  one as `transfer_ui.py.prev` (*Roll back*), and restarts. The root helper needs sudo: when it is out of date, *Updates*
  shows a password box (*Install helper update*); the page gives the password to sudo on stdin (never stored or
  logged) and installs only the exact file GitHub has for `main`. The page is plain HTTP, so on the LAN that
  password crosses the network unencrypted (through the site switcher it goes inside SSH). Update each site from its
  own page (the site switcher works for this).
- **Speeds and settings:** *Connection ▾* measures link speed, iperf3, source-drive read and receiver write, and
  sets streams per file and files at once (saved). *Setup* restarts the page's service after an update.
- **Changing the receiver:** the bar across the top holds the site switcher, the Receiver status, a *Connection ▾*
  button and *Setup*. Click the Receiver status for the last 10 receivers that worked (pick one to switch), or
  *Connection ▾* for the receiver details, transfer settings (streams, files at once) and speed tests. It tests the connection and folder first, and lists
  the network shares mounted on that machine as one-click folders.
- bbcp is old (last upstream commit 2020). The page checks size and sha256 when bbcp exits with an error after copying.
  `--tool rclone --jobs 6` is the fallback (install with `--with-rclone`; untested at 3 Gbps).

## Layout

```
install.sh                      installer
app/transfer_ui.py              the web page
app/transfer_netmount.py        root helper that mounts NAS shares for the page
config/99-transfer.conf         TCP tuning (BBR, 64 MB buffers)
config/50-udisks-transfer.rules lets the plugdev group mount drives headless
config/transfer-ui.service.in   systemd unit template
```
