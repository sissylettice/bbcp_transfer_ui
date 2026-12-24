# bbcp_transfer_ui: project notes for Claude

## What this is
Fast transfer of large video files (3 Gbps target, 65 to 80 ms RTT, 10G ends) between two bare-metal
Ubuntu 24.04 Desktop machines. Every machine is both sender and receiver. The user usually sends a few big
files, not many small ones. The user is replacing Signiant. Setup guide (Claude Docs):
https://claude.ai/artifact/UzEgKnABv5dg8GDbyupyp7

- `app/transfer_ui.py`: standard-library-only web page (port 8080) run by systemd as the admin user. Pick files from
  drives/NAS, queue, send with bbcp (or rclone), optional move-to-`_Sent` on source and destination subfolder.
  Views: Choose files, Transfers, Setup (settings; tests: link, iperf3, source read, receiver write; restart).
  Receiver and folder are set from the page (the "Receiver" status); the saved choice lives in `<state>.dest` and overrides `--dest` on restart.
  The Receiver box offers to copy this machine's SSH key when Connect fails with "Permission denied" or an
  unknown host key (`api_copy_key`: tries the key with StrictHostKeyChecking=accept-new, then one password login
  via SSH_ASKPASS + SSH_ASKPASS_REQUIRE=force, password only in the env, never argv/logs; appends the key, fixes
  modes). It also shows this machine's LAN IPs and public IP (Cloudflare `1.1.1.1/cdn-cgi/trace`, cached 10 min).
  The Destination box (top to bottom: Sites buttons, receiver's network shares, drives, Local folders, then the
  user@host / folder inputs with Connect) lists the receiving machine's mounted CIFS/NFS shares (`findmnt`
  over SSH), drives and its page's Local folders (`<WorkingDirectory>/transfer_ui_state.json.folders`, statvfs via
  python3 there) as one-click folders, and flags Files-app (gvfs) shares as unusable.
  A full-width `#topbar` (all widths) holds the site switcher, the Receiver status (click: menu of the last 10
  receivers that Connected, `<state>.recent`, picking one runs api_dest), a "Destination ▾" button (details box
  `#destwrap` at the top of the left column, so only the file browser moves down: receiver, transfer settings,
  speed tests) and Setup (wide screens only; narrow ones use the header tab). Wide screens (>=1200px)
  split it: files left, transfers right, no header. Always dark theme.
  Setup has "Restart service": the page exits with code 75 and systemd (Restart=on-failure) starts it again,
  so updates need no sudo: copy the new file into `/opt/transfer` (owned by the admin user) and press Restart.
  Streams and files-at-once (Setup) and the send bar's optional "move sent files to" folder (one name, "" = don't
  move; stored per item at queue time; shown in the browser like any folder) are saved in `<state>.settings` (wins over `--streams/--jobs`).
  Setup > Updates (`api_update`): GitHub API (public repo, unauthenticated, 60 req/h, check cached 10 min) gives
  main's commit and the blob ids of app/transfer_ui.py and app/transfer_netmount.py; local files are compared with
  `blob_id` (= `git hash-object`). Apply: raw file at that commit, blob id verified, compile + `--help` smoke test,
  old kept as `.prev`, `.version` = commit, restart. Helper: `install_helper` with the user's sudo password from the
  page (`sudo -S -k -p ""`, stdin only), after re-verifying the downloaded file's blob id; never without a password. Pushing to main is therefore what the machines update to.
- `install.sh`: idempotent installer (default role `both`). Builds bbcp from the pinned ICRAR commit.
- `config/`: sysctl tuning (BBR, fq, 64 MB buffers), polkit rule for udisks, systemd unit template.

## Decisions already made
- Ubuntu 24.04 Desktop on both ends (staff manage them at the keyboard), Cockpit for admin, bbcp as the engine
  (rclone `--tool rclone --jobs 6` is only a fallback, untested at 3 Gbps). External access hardening deferred.
- Sender "headless" use: drives are mounted through udisks2 (Mount/Eject buttons). NAS shares are added from the page
  (Network shares): `app/transfer_netmount.py` installed as root-only `/usr/local/sbin/transfer-netmount`, run via a
  sudoers rule allowing just that file. Each share is a systemd unit `mnt-<name>.mount` (marker on line 1; only marked
  units are touched), login in `/etc/transfer-ui/smb/<name>.cred` (600). Not fstab, so a bad entry can't block boot.
  "List shares" in the add form (`smb_shares`, `/api/share_list`, 2026-12-24): ctypes on `libsmbclient.so.0` (in Ubuntu
  Desktop) in a child python, login on stdin, no root, nothing saved; anonymous fallback off so a wrong password fails.
  Hidden `$` shares are left out; names the helper refuses (spaces) are shown disabled. Tested against a local
  Samba 4.19 (good/wrong login, no server); the user confirmed it on MC-54 with a real NAS (2026-12-24).
  A dead NAS (server gone) makes any stat/statvfs/realpath on its mount hang, so the page never touches CIFS/NFS
  mounts directly: `alive()` probes them in a thread with a 3 s limit (one probe per share at a time) and
  `detect_mounts()` uses /proc/mounts paths as-is. Dead shares get "Force unmount" (helper `forceunmount PATH`:
  umount2 with MNT_FORCE|MNT_DETACH, any CIFS/NFS mount under /mnt or /media). Seen 2026-12-11: NAS 192.168.103.213
  dropped off and `ls /mnt` hung on both machines.
  Local folders (Choose files > Local folders, user asked 2026-12-16 for remote-install testing): `<state>.folders`
  (list of real paths, max 20, no root needed) joins `allowed_roots()`; `clean_local_folder` refuses /proc /sys /dev
  /run, any ancestor of /media /mnt /run/media (incl. /), folders on or holding a detected mount; picker
  `/api/pickdir` lists subfolder names only (no stat, skips NET_FS mount points).
  No `x-systemd.automount` (autofs is hidden from the page). gvfs (Files-app) mounts don't work with bbcp.
- Page password comes from `$TRANSFER_UI_PASSWORD` (`/etc/transfer-ui.env`, mode 600), not argv.
  Setup > Page password changes it (current password required; helper `uipass` gets the new one as JSON on stdin and
  rewrites only that line; the page switches in memory at once). Allowed: 8-128 printable ASCII, no quotes or
  backslash, no edge spaces, so systemd's EnvironmentFile reads it back unchanged (verified with systemd-run).
- Names used in docs: "sender" and "receiver", not city names.
- Sites, site switcher, LAN/WAN mode (built 2026-12-12; plan in memory). `~/.config/transfer-ui/sites.json` (same on
  every site; merged per entry, pushed with ssh `cat`). `/site/<name>/...` relays to that site's page through
  an `ssh -N -L` tunnel (ControlMaster=no) with `X-Peer-Token` (its `peer_token`, read over ssh; accepted only from
  127.0.0.1). Ports: base 5030 = SSH, 5031 = bbcp data (`-Z p:p`, applies on the receiver, verified), 5032 = iperf3.
  Every machine's helper loads nftables table `inet transfer_ui` with `tcp dport 5030 redirect to :22` in BOTH modes
  (no sshd/ssh.socket edits); WAN mode adds an input filter on the chosen iface (peers sets, `ct status dnat` for the
  redirected SSH, counter drop). Page writes `~/.ssh/config.d/transfer-ui.conf` (Host <other sites' WAN> Port 5030),
  Include line prepended to `~/.ssh/config`. `net_watch` re-applies peers/base when sites.json changes and runs
  `net ensure` at start. Helper `net apply|keep|revert|status|ensure`, state `/etc/transfer-ui/wan.json` (kept +
  pending), boot file `wan.nft` = kept only; mode/iface change = pending with timer `transfer-ui-net-revert`.
  **Timers use `--on-calendar=@<unix>`**: `--on-active` timers are re-armed by every daemon-reload (seen: the revert
  slipped 36 s after a `systemctl enable`). Auto sites (user asked 2026-12-12): `api_dest` success -> `announce_to` (ssh: writes
  `~/.config/transfer-ui/joins/<ns>.json` on the other machine with name/user/own public IP + `$SSH_CONNECTION` from/to,
  echoes `TUIJOIN host from to`); `net_watch` runs `take_joins` and `take_new_keys` (new authorized_keys fp + last
  password login in the journal, name from key comment). `merge_site` matches by address then name, fills only empty
  fields; a public IP is used only if observed or on the machine itself (Cloudflare's IP behind NAT is the router).
  First real try (2026-12-12) failed: the window closed on key-add before the newcomer's next ssh, and its private
  address went to `lan`, which wasn't a peer. Now: keycheck = passwords off but `# expires` kept (port stays open,
  keys only) until `net_watch` sees AUTO["added"], applies peers, runs `sshpw off`; peers = all other sites' IPs (LAN
  and WAN); key-only sites wait 15 s for a join note (better name).
  No port 22 between sites (user's request): the managed ssh config lists every other site address plus every
  receiver typed on the page (`ssh_hosts.json`) with Port 5030 + StrictHostKeyChecking accept-new (known_hosts keys
  are per [host]:port); WAN filter allows SSH only as `tcp dport 22 ct status dnat` (= arrived on 5030).
  Key back (user asked 2026-12-12): `announce_to` also prints the other machine's `~/.ssh/id_ed25519.pub` (made if
  missing) as `TUIKEY ...`; `add_auth_key` appends it here (.bak, atomic, 600) and marks it known for take_new_keys.
  Network mode `ports` (shown as "DNAT" since 2026-12-17, first "Sites only"; user asked 2026-12-17: server behind pfSense forwarding 5030-5032; UFW would
  need port 22 rules because of the redirect, and wouldn't follow Sites): helper input chain on all ifaces, lo +
  established accepted, peers on 22-with-dnat and base+1/+2, window rule, then `counter drop comment "ports mode"`
  for those ports only; `live_mode` from that comment. `wan_mode()` (prefer WAN addresses) stays mode == "wan".
  Site `nat` ("No incoming connections", user asked 2026-12-16: sender behind a firewall without forwarding;
  automatic since 2026-12-17, user's choice: `sync_own_nat` in `net_watch` sets this machine's own entry to
  kept mode == "lan" (no wan.json = lan), pending tests ignored; `api_sites_save` keeps stored nat, no checkbox.
  Network mode "test" (bench, same LAN) is page-only: helper sees lan, `CFG.net_test` in `<state>.settings` makes
  nat False; lan<->test needs no helper call/trial, from wan/ports it applies lan with the usual trial):
  `rtunnel_loop` on that site keeps `ssh -R 127.0.0.1:<tunnel_port(name)>:127.0.0.1:22 <other>` (port = 20000 +
  crc32(lower name) % 20000) running `RTUN_SH` (notes its sshd session $PPID in `~/.config/transfer-ui/rtun/`;
  on "forwarding failed" `STALE_TUNNEL_SH` kills that stale session: `ss -p` can't see it). Others' ssh config maps
  its addresses to HostName 127.0.0.1 + that port + HostKeyAlias transfer-ui-<name> (`site_ssh_args` then omits -p).
  Sending to it: `build_cmd` runs `ssh <rcv> remote_wrapped("bbcp -z ... <me.user>@<me.wan or lan>:<src> <tmp>")`
  (bbcp -z with a local source would hand the receiver this machine's own address: `MyAddr`, private behind NAT;
  with a remote source and -n it uses the typed IP). `remote_wrapped` = setsid + `cat <&3` watcher that kills the
  group when ssh's stdin closes (run_tool keeps stdin=PIPE open). Bench-tested 2026-12-16: tunnel, stale-session
  kill, 2 GB space-named pull with sha256 match, cancel stops bbcp on both ends.
  `site_ssh` uses a site's LAN address only if `on_link` (`ip route get` has no `via`), else its WAN address
  (fixed 2026-12-16: a LAN-mode tunnel site dialled the other site's private address).
  Two nat sites (`direct()` False): skipped in sync and Receiver buttons, refused in api_dest; switcher uses
  `switch_routes` = `-J <open site> -p tunnel_port(x) HostKeyAlias ... user@127.0.0.1`, and on "Permission denied"
  `key_via` appends this machine's key on x by running ssh on the open site (`ADD_KEY_SH`, ed25519 lines only).
  Site `alias` (optional, <=40 chars, no < > or control chars) is display-only; `name` stays the ID (URLs, matching).
  Sync = `sync_sites` (pull all, `merge_lists`, push to those that differ; `sync_loop`: 3 s after `save_sites`, then
  every 120 s). Per entry `t` (ms of last change; ties -> higher list `version`), `removed` {name: t} tombstones
  (90 days), `base_t` for the port. Whole-list newest-wins was replaced 2026-12-12 after aliases didn't sync (51x had
  no key on 54x; also an unrelated newer list would have wiped them). `same_list` ignores order (else ping-pong). Bench test 2026-12-12 (51x WAN on enp21s0f0, peer 10.1.1.1): ssh 5030,
  iperf3 5032 (9.4 Gb/s), bbcp OK; 22/8080/9090 dropped; non-peer dropped on 5030; LAN port unaffected; revert OK.

## bbcp facts (verified on 24.04 / GCC 13, ICRAR fork commit eaa53b6, version 17.12.00.00.0)
- Needs `ENVCFLAGS="-Dunix -D_BSD -D_ALL_SOURCE -std=gnu++11"` and `LNXLIBS64="-lpthread -lrt -lz -lcrypto"`.
  The SLAC git server hangs, so use the GitHub fork. Same binary must be on both ends.
- **Always run with `-n -j`.** By default the receiver reports its own hostname and the sender connects to that name,
  not to the IP typed (fails with no DNS; Ubuntu maps the hostname to 127.0.1.1). `-j` (not in `bbcp -h`) uses the typed
  address. Confirmed with strace in a test where the hostname resolved elsewhere.
- **bbcp looks up a name for every incoming stream, even with `-n`** (`Accept` -> `Name` -> `Resolve`, `getnameinfo`).
  If the reverse DNS of the sender's IP never answers, that is about 8 s per stream (seen 2026-12-24: AMV-51
  160.72.98.132 -> ER-Dell, 32 GB at 1.4 Gbps, "Accept timed out"; listen queue is only 8). `install.sh` patches
  `Resolve` to `NI_NUMERICHOST` (user wants IPs only). Only the receiving end needs the patch; it works with unpatched
  bbcp on the other end. Patched: 7.8 Gbps for the same file. Existing machines need `install.sh --rebuild-bbcp`
  (Setup > Updates does not update bbcp).
- **A bare relative source (`bbcp test.bin host:/x`) segfaults at exit (signal 11, exit 255)** though data arrives.
  `./test.bin` or an absolute path is fine. The page uses absolute paths.
- **bbcp's free-space check always fails on network shares** ("Insufficient space to copy all the files", exit 28).
  CIFS/SMB and gvfs report zero inodes, and `bbcp_FS_Unix::Enough` then requires `f_favail > 0`. The page passes `-F`
  (skip the check) and checks free space itself with `df` on the receiver before each file.
- `-r` is recursive (not a rate limit; `-x` is). `-P` prints about once a second despite the help text.
  Data port defaults to 5031; all streams use that one port. Progress line: `bbcp: 261209 16:33:58  6% done; 20.1 MB/s`.
- bbcp forks copies of itself (and ssh): SIGTERM to the first process alone leaves the others sending to the end.
  The page starts each transfer in its own process group and Cancel signals the group (SIGKILL after 5 s).
- Copies that start together collide on the one data port ("Address already in use binding socket", exit 255); once
  the streams are connected the port is free again. `run_in_turn` (START_GATE) lets one copy start at a time, until its
  first progress line, its end or 60 s. Per page only: two machines starting to send to the same receiver at the same
  moment can still collide (the retries cover it). Tested 2026-12-24: 3 at once, about 3 s apart, 7.5 Gbps in total.
- Dates: after the final rename the page sets the source's modified time (`touch`) and, on SMB receivers only,
  its creation time (`user.cifs.creationtime` xattr; source btime via `stat -c %.9W`). Must be after the rename:
  renaming on the Synology share reset mtime. ext4/exFAT receivers can't take a creation time. Verified 2026-12-11.
- Existing destination files: `check_conflicts` (background, one ssh call, NUL-separated paths on stdin) after
  queueing and `remote_existing` again in `transfer()` before sending; a hit sets status `exists` (+`conflict`), and
  `resolve`/`resolve_all` set `on_conflict` = replace (`mv -fT`) or keep ("name (2).ext"), or status `skipped`.
  A file that appears between the check and the rename is kept under a new name, never overwritten.
- The page accepts a nonzero exit from the tool only if remote size matches and local and remote sha256 match.

## Network gotchas found in testing
- Two ports on one subnet (1G LAN plus 10G direct) make Linux reply on the wrong port and transfers hang. Give the
  direct 10G link its own subnet (the user used 10.1.1.1 and 10.1.1.2, no gateway) and use those addresses as the destination.
- A second port with its own default gateway on a WAN-mode machine (seen 2026-12-17 on ER-JET: someone turned its 1G
  port on) sends replies out that port: the WAN address stops answering entirely (no ping either; looks like a
  timeout). Fix: `ipv4.never-default yes` on that connection, or turn it off. The Network mode card warns
  (`api_net` "routes": `ip route get` for 1.1.1.1 and each public peer; dev != WAN iface).
- 10G card receive buffer (ring): the default 512 dropped packets on ER-JET near full speed (`rx_missed_errors`, 0.04 %);
  4096 stopped it (2026-12-24, no speed change: iperf3 8.5, bbcp 7.1-7.3 Gbps). `install.sh` saves `ethtool.ring-rx`
  4096 in the NetworkManager profile of each connected 10G port, never live (`ethtool -G` drops the link for seconds).
  Link speed test (`PORT_SH`, `port_result`) shows ring and drops on both ends, warns above 0.01 % (since the last test
  if there was one). No page control for it, on purpose.
- MC-54's site has a 1 Gbps internet line (iperf3 0.9 Gbps both ways to both sites); its own port links at 10G.
- Ports between sites: TCP 5030-5032 (SSH via redirect, bbcp, iperf3); 22 still works on the LAN. Never forward 9090
  (Cockpit) or 8080 (page): the site switcher relays the page over SSH.
- Public port 22 is acceptable only with key-only logins, `AllowUsers`, fail2ban, or (better) a source-IP restriction or VPN.

## Bench machines (both send and receive; call them by hostname)
- USTV-54x: LAN 192.168.102.41, direct link 10.1.1.1. USTV-51x: LAN 192.168.102.228, direct link 10.1.1.2.
- User `ustv` on both; the Mac reaches them over SSH with keys. The page is installed in `/opt/transfer` (owned by ustv);
  restarting the service needs sudo with a password.

## Test results so far (LAN bench)
- Single 30 GB file from a Samsung T7 to the receiver's NVMe over the direct 10G link: about 3.5 to 4 Gbps. Not yet
  split into network, drive-read and disk-write ceilings (use Setup > Speed tests). Not yet tested over the real WAN.
- 2026-12-11: fresh Ubuntu 24.04 install with `install.sh` (user ustv) on an offsite machine behind a 1 Gb internet
  link worked, and it sent to a LAN machine through NAT (router forwards TCP 22 and 5031 only; receiver set to
  `ustv@<public-ip>`). Key added with ssh-copy-id, then password logins turned off on the receiver. 1 Gb caps at about
  0.94 Gbps, so this did not test the 3 Gbps target.

## Open items
- Real WAN test at 10G (65 to 80 ms): confirm BBR and buffers, raise `--streams` if below 3 Gbps, check shared uplink.
- Both LAN machines allowed SSH password logins (no fail2ban). Turn them off on any machine whose port 22 is forwarded:
  Setup > SSH password logins, normally off; "Turn on for 1 minute" (user's choice 2026-12-12; helper `sshpw on` writes
  `# expires <unix>`, `# keys-file`, `# keys N` and starts transient root timer `transfer-ui-sshpw-off` running
  `sshpw expire` = forced off, plus path unit `transfer-ui-sshpw-newkey` (PathModified=authorized_keys) running
  `sshpw keycheck` = off once the key count rises. In WAN mode the window adds `tcp dport 22 accept` (anyone; covers
  the 5030 redirect) to the live nft table only, never the boot file: user chose "anyone" so unlisted new sites can
  register; the page runs the same check
  at start for reboots). Helper `sshpw status|on|off|expire` writes `sshd_config.d/05-transfer-ui.conf`, which wins
  because sshd takes the first value and the Include is at the top; checked with `sshd -t`, rolled back on failure;
  "off" refused when the user has no authorized key). Setup also lists `~/.ssh/authorized_keys` (no root needed: the
  page user owns it) with SHA256 fingerprints and last login from `journalctl -u ssh` (user is in adm), and removes
  keys by fingerprint (backup `.bak`, atomic replace; last key: extra confirm (`last`) when password logins are not known to be on, refused when the page is relayed by the site switcher, `_relayed`, since that runs over SSH).
- Optional: two-way/multi-sender section in the setup doc; multi-destination dropdown; per-sender landing folders
  when several senders write to one receiver; `watch_and_send.py` (old folder watcher) is superseded and not in the repo.
- GitHub: repo `sissylettice/bbcp_transfer_ui`; no license file yet.
