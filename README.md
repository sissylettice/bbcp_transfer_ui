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
- **Ports on the receiver:** TCP 22 and 5031 from the sender only. Do not forward Cockpit (9090) or the page (8080).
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
- **SSH password logins:** normally off (keys only). *Setup* > *SSH password logins* > *Turn on for 5 minutes*
  allows them just long enough for a new machine to copy its key (ssh-copy-id, or *Connect* on that machine's page);
  a root systemd timer turns them off again, and the page also checks at start in case the machine rebooted in
  between. The page refuses a manual *Turn off* if the user has no SSH key yet. It writes `/etc/ssh/sshd_config.d/05-transfer-ui.conf` through the same root helper as the NAS shares.
  Below it is the list of machines allowed to log in with a key (`~/.ssh/authorized_keys`), with each key's last
  login time and address, and a *Remove* button (the old list is kept as `authorized_keys.bak`; the last key can't
  be removed while password logins are off).
- **Files already on the receiver** are not sent until you choose: the transfers list shows them as *already there*
  (with the receiver's size and date, and "probably the same file" when both match) with *Skip*, *Replace* and *Keep
  both* (saves the new copy as `name (2).ext`), and a banner offers the same for all of them at once.
- **File dates:** received files keep the source's modified date. On SMB shares they also keep its creation date;
  on the receiver's own Linux disks the creation date is the arrival time (Linux can't change it).
- **Speeds and settings:** the page's *Setup* panel measures link speed, iperf3, source-drive read and receiver write,
  sets streams per file and files at once (saved), and restarts the page's service after an update.
- **Changing the receiver:** click the Receiver status on the page. It tests the connection and folder first, and lists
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
