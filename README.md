# bbcp_transfer_ui

Fast transfer of large media files between Ubuntu 24.04 machines over long 10 Gbps paths. The design target is
about 3 Gbps at 65 to 80 ms round-trip time. The installer sets up TCP tuning, [bbcp](https://github.com/ICRAR/bbcp),
Cockpit, and a small web page for picking files from a drive or NAS and sending them.

Every machine is installed the same way and can both send and receive. The page (`app/transfer_ui.py`, standard-library
Python only) runs on each one, and you choose on the page which machine to send to.

## Install

On each machine, as a normal admin user:

```bash
git clone https://github.com/sissylettice/bbcp_transfer_ui.git && cd bbcp_transfer_ui
sudo ./install.sh
```

The installer prints a generated page password, which is stored in `/etc/transfer-ui.env` (mode 600). Any user name
works with it. Log out and back in once so the drive-mount group applies. The installer is safe to run again;
`./install.sh --help` lists its options (`--dry-run`, `--receiver user@ip`, `--folder`, `--with-rclone`, and others).

## First connection

1. Open `http://<machine-ip>:8080` and click **Destination ▾** in the top bar.
2. Enter the receiver as `user@ip` and its folder (default `/srv/incoming`), then press **Connect**.
3. If the receiver doesn't accept this machine's SSH key yet, the page asks for the receiver's password once and
   copies the key itself. The password is not saved. The receiver must allow password logins at that moment
   (on the receiver: *Setup* > *SSH password logins* > *Turn on for 1 minute*).

The Destination box also shows this machine's LAN and public addresses, so you know what to type on the other side.
After the first Connect, both machines add each other to *Sites* and exchange keys, so the other machine can send back
without its own password step.

To copy a key by hand instead: `ssh-copy-id -p 5030 user@<other-machine-ip>`.

## Using the page

- **Top bar:** site switcher, Receiver status, *Destination ▾* and *Setup*. Click the Receiver status to pick one of the
  last 10 receivers (and folders) that worked.
- **Destination ▾:** receiver details, transfer settings (streams per file, files at once) and speed tests (link,
  iperf3, source-drive read, receiver write). From the top: the Sites as one-click receivers, then the
  receiver's network shares, drives and Local folders as one-click folders, then the receiver and folder boxes with
  Connect.
- **Link speed test:** for this machine's port and the receiver's, shows the speed, the receive buffer and how many
  packets the network card dropped. If a small buffer is losing packets, it shows the commands that fix it.
- **Files already on the receiver** are held until you choose. The transfers list shows them as *already there*, with
  the receiver's size and date, and offers *Skip*, *Replace* or *Keep both* (saves the new copy as `name (2).ext`).
  A banner offers the same choice for all of them at once.
- **File dates:** received files keep the source's modified date. On SMB shares they also keep its creation date. On
  the receiver's own Linux disks, the creation date is the arrival time, because Linux can't change it.
- **NAS shares:** *Choose files* > *Network shares* > *Add network share* mounts an SMB share at `/mnt/<name>` and
  remounts it after a restart. Use the NAS's IP address. After the address and login, *List shares* offers the NAS's
  shares in a dropdown; you can also type one (needed for hidden shares and folders inside a share). To receive into a NAS, add the share on the receiving
  machine's page and set the Receiver folder to `/mnt/<name>`. Don't use shares opened in the Files app
  (`/run/user/.../gvfs/...`): bbcp can't write to them.
- **Local folders:** *Choose files* > *Local folders* > *Add local folder* offers a folder on the machine's own disks
  (for example a test folder) as a source next to the drives. A picker browses the folders; type a path to jump.
  The page user must be able to read it. Folders that hold drives or shares (`/`, `/mnt`, `/media`) and system folders
  (`/proc`, `/sys`, `/dev`, `/run`) are refused. *Remove* only takes it off the list. "Move sent files to" puts sent
  files in a folder inside the chosen one. The list is per machine (`<state>.folders`).
- **NAS offline:** its shares show as *not responding* (checked with a 3-second limit so the page doesn't hang), with a
  *Force unmount* button. It works on any SMB/NFS share under `/mnt` or `/media`.

## Setup page

- **Sites:** every machine, with name, optional alias, user, LAN address and WAN (public) address. The name (normally
  the hostname) is the fixed ID; the alias, up to 40 characters, is what the page shows, including the browser tab
  title. Each site gets a one-click Receiver button, and the *Site* dropdown opens another site's page through this
  one over SSH, so port 8080 stays closed.
  On this machine's own entry (Edit, or a new entry named after its hostname) LAN and WAN are dropdowns of its
  addresses: LAN = private IPv4 on each network port, WAN = the detected public IP plus any public IPv4 on a port;
  *Custom…* to type one. Other sites' entries are typed.
  A site's LAN address is used only from a machine on that same network (no gateway in between); otherwise
  its WAN address.
  - The list syncs between machines by itself (a few seconds after a change and every 2 minutes; *Sync* does it at
    once). Each entry's most recent change wins, so edits on different machines don't overwrite each other.
  - Sites add themselves after a successful Connect, each with the address the other side saw (private = LAN,
    public = WAN). A key added with plain `ssh-copy-id` also adds a site, named from the key's comment. Existing
    entries are only filled in, never overwritten.
- **Network mode DNAT:** for a machine behind a router (pfSense etc.) that forwards TCP 5030-5032 to it.
  On every network port, those three ports (and SSH arriving through 5030) let in only the other sites' LAN and WAN
  addresses, and the list follows *Sites*. Nothing else is filtered: the page, Cockpit and port 22 from the LAN keep
  working. The router must keep the original source address on the forward (pfSense port forwards do). Like WAN
  mode, it is tried for 1 minute until *Keep*, and the SSH password window opens 5030 to anyone for new sites.
- **No incoming connections:** set automatically from each site's network mode. A site in LAN mode is taken to
  have no port forwards and no public IP (a site that has either belongs in DNAT or WAN mode, to protect
  it); DNAT and WAN mean the others can connect to it. Each site sets this on its own entry (shown in the
  Sites list as "no incoming connections (LAN mode)"). Such a site then keeps an SSH tunnel open to every other site, and the others
  reach it through that tunnel: site switcher, sync, and sending to it. When another site sends to it, the page
  starts bbcp on the receiving site, which fetches the file itself (`bbcp -z`), so the data connection goes out from
  the receiving site to the sender's port 5031. The sender must therefore take incoming connections (ports
  5030-5032 forwarded) and have its WAN address in *Sites*. The iperf3 test works the same way round. Two sites
  that both take no incoming connections can't send to each other: they sync through the open sites, aren't
  offered as Receivers to each other, and the site switcher reaches the other one through an open site (adding
  this machine's key there the first time, through that open site). The Sites list shows each tunnel's state. Two sites
  on the same LAN, both in LAN mode, therefore can't send to each other: put them in **Test** mode (Network
  mode card), which is LAN without a firewall but lets the others connect directly. Switching between LAN and Test
  takes effect at once (the firewall doesn't change); from WAN or DNAT it is tried for 1 minute like any change.
- **Network mode (LAN/WAN):** for a machine whose network port has the public address itself (no NAT router). WAN mode
  on that port drops everything except TCP 5030-5032 from the other sites' addresses, replies to this machine's own
  connections, and ping/path-MTU ICMP. Other ports are not filtered.
  - A change is tried for 1 minute and goes back by itself unless you press *Keep*. The page refuses WAN mode on the
    port your browser is using.
  - The allowed list follows *Sites*. Sites' WAN addresses must be IP addresses.
- **SSH password logins:** normally off (keys only). *Turn on for 1 minute* lets a new machine copy its key. Password
  logins turn off as soon as a new key arrives, or when the minute ends. In WAN mode the window also opens port 5030
  to anyone, so a site not yet in the list can connect; it closes once the new machine is added to Sites.
  - Below it is the list of keys allowed to log in (`~/.ssh/authorized_keys`), with each key's last login and a
    *Remove* button. The last key can't be removed while password logins are off.
- **Page password:** changes it (asks for the current one). It takes effect at once.
- **Updates:** compares this machine's page and root helper with the latest commit on GitHub (`main`; no git needed on
  the machine). *Update and restart* downloads the page, checks it against GitHub's record of the file, makes sure it
  starts, keeps the old one (*Roll back*), and restarts. The root helper needs sudo, so the page asks for the password
  and gives it to sudo on stdin (never stored or logged). The page is plain HTTP: on the LAN that password crosses the
  network unencrypted (through the site switcher it goes inside SSH). Update each site from its own page.
- **Restart service:** restarts the page, for example after copying in a new version by hand.

## Network

- **Ports between sites:** TCP 5030 (SSH; every machine redirects it to its own port 22), 5031 (bbcp data) and 5032
  (iperf3). Sites never use port 22 with each other. The page writes `~/.ssh/config.d/transfer-ui.conf` so plain
  `ssh` and bbcp use port 5030 for every site and receiver. Behind a router, forward those three ports to the machine,
  from the other sites only if the router can. Never forward Cockpit (9090) or the page (8080).
- **Use IP addresses.** The page runs bbcp with `-n -j`, so it connects exactly as typed and needs no DNS or
  `/etc/hosts` entries.
- **Direct 10G link next to a 1G LAN:** put the 10G ports on their own subnet (for example 10.1.1.0/24, no gateway),
  or Linux replies on the wrong port and transfers hang.

## Under the hood

- Root tasks (NAS mounts, firewall, SSH password setting, page password) go through one helper,
  `/usr/local/sbin/transfer-netmount`, which the page user may run with sudo. NAS logins are kept in
  `/etc/transfer-ui/smb/` (root only).
- The firewall is the nftables table `inet transfer_ui`, loaded at boot by `transfer-ui-firewall.service` from
  `/etc/transfer-ui/wan.nft`. The setting is in `/etc/transfer-ui/wan.json`.
- The SSH password setting is `/etc/ssh/sshd_config.d/05-transfer-ui.conf`.
- bbcp is old (last upstream commit 2020). When it exits with an error after copying, the page accepts the file only
  if size and sha256 match. Running bbcp by hand, give `./file` or a full path, never a bare `file`: it crashes at
  exit otherwise.
- `--tool rclone --jobs 6` is a fallback (install with `--with-rclone`; untested at 3 Gbps).

## Layout

```
install.sh                      installer
app/transfer_ui.py              the web page
app/transfer_netmount.py        root helper (NAS shares, firewall, SSH password logins, page password)
config/99-transfer.conf         TCP tuning (BBR, 64 MB buffers); install.sh also sets the 10G ports' receive buffer
config/50-udisks-transfer.rules lets the plugdev group mount drives headless
config/transfer-ui.service.in   systemd unit template
```
