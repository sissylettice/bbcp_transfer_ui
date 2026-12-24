#!/usr/bin/env bash
# Installs the transfer kit on an Ubuntu 24.04 machine.
#   sudo ./install.sh receiver
#   sudo ./install.sh sender --receiver ustv@10.1.1.2 [--folder /srv/incoming]
#   sudo ./install.sh both   --receiver ustv@10.1.1.2     (a machine that sends and receives)
# Safe to run again: each step checks what is already there.
set -euo pipefail

ROLE=both
case "${1:-}" in sender|receiver|both) ROLE="$1"; shift;; esac
ADMIN_USER="${SUDO_USER:-}"
RECEIVER=""; FOLDER="/srv/incoming"; PORT=8080
STREAMS=16; JOBS=2; PASSWORD_FILE=""; SET_PASSWORD=""
DESKTOP_HARDENING=1; TUNING=1; WITH_RCLONE=0; DRY_RUN=0; REBUILD_BBCP=0
BBCP_REPO="https://github.com/ICRAR/bbcp.git"
BBCP_COMMIT="eaa53b663dea1ae975408924716201b179fe1361"   # last commit, 2020-02-12
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<USAGE
Usage: sudo ./install.sh [both|sender|receiver] [options]     (default: both)

  --receiver user@host   starting receiver for the page (optional; set or change it later from the page)
  --folder /path         folder on the receiver (default $FOLDER)
  --user NAME            admin account the services run as (default: the user who ran sudo)
  --port N               port for the transfer page (default $PORT)
  --streams N --jobs N   defaults for the page (default $STREAMS / $JOBS)
  --password-file FILE   file holding the page password (first line); otherwise one is generated
  --no-tuning            skip the TCP tuning file
  --no-desktop-hardening skip: disable sleep (Cockpit, auto-update checks are not changed)
  --with-rclone          also install rclone (fallback tool)
  --rebuild-bbcp         rebuild and reinstall bbcp even if it is present
  --dry-run              print what would be done
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --receiver) RECEIVER="$2"; shift 2;;
    --folder) FOLDER="$2"; shift 2;;
    --user) ADMIN_USER="$2"; shift 2;;
    --port) PORT="$2"; shift 2;;
    --streams) STREAMS="$2"; shift 2;;
    --jobs) JOBS="$2"; shift 2;;
    --password-file) PASSWORD_FILE="$2"; shift 2;;
    --no-tuning) TUNING=0; shift;;
    --no-desktop-hardening) DESKTOP_HARDENING=0; shift;;
    --with-rclone) WITH_RCLONE=1; shift;;
    --rebuild-bbcp) REBUILD_BBCP=1; shift;;
    --dry-run) DRY_RUN=1; shift;;
    -h|--help) usage; exit 0;;
    *) echo "unknown option: $1" >&2; usage; exit 2;;
  esac
done

IS_SENDER=0; IS_RECEIVER=0
[ "$ROLE" != receiver ] && IS_SENDER=1
[ "$ROLE" != sender ] && IS_RECEIVER=1

say() { printf '\n==> %s\n' "$*"; }
run() { if [ "$DRY_RUN" = 1 ]; then printf '   [dry-run] %s\n' "$*"; else "$@"; fi; }
die() { echo "error: $*" >&2; exit 1; }

if [ "$DRY_RUN" = 0 ]; then
  [ "$(id -u)" = 0 ] || die "run with sudo"
fi
[ -n "$ADMIN_USER" ] && [ "$ADMIN_USER" != root ] || die "cannot tell which admin user to use; pass --user NAME (not root)"
if [ "$DRY_RUN" = 0 ]; then id "$ADMIN_USER" >/dev/null 2>&1 || die "user '$ADMIN_USER' does not exist"; fi
if [ "$IS_SENDER" = 1 ]; then
  if [ -n "$RECEIVER" ]; then
    [[ "$RECEIVER" =~ ^([A-Za-z0-9._-]+@)?[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "--receiver must look like user@192.168.1.20"
    [[ "$RECEIVER" == *@* ]] || RECEIVER="$ADMIN_USER@$RECEIVER"
  fi
fi
[[ "$FOLDER" == /* ]] || die "--folder must be a full path"
if [ -r /etc/os-release ]; then
  . /etc/os-release
  [ "${ID:-}" = ubuntu ] || echo "warning: tested on Ubuntu 24.04 only (this is ${PRETTY_NAME:-unknown})"
fi

say "Installing packages"
PKGS=(build-essential git python3 openssh-server iperf3 ethtool cifs-utils libsmbclient0 zlib1g-dev libssl-dev cockpit curl nftables)
[ "$IS_SENDER" = 1 ] && PKGS+=(udisks2)
[ "$WITH_RCLONE" = 1 ] && PKGS+=(rclone)
run apt-get update
run env DEBIAN_FRONTEND=noninteractive apt-get install -y "${PKGS[@]}"
run systemctl enable --now ssh
run systemctl enable --now cockpit.socket

if [ "$TUNING" = 1 ]; then
  say "TCP tuning for the long-distance link"
  run install -m 644 "$HERE/config/99-transfer.conf" /etc/sysctl.d/99-transfer.conf
  run sysctl --system >/dev/null

  # Ubuntu's default receive buffer (512) drops packets near 10 Gbps. Saved in the port's connection only:
  # changing it live drops the network for a few seconds, which could cut off a remote install.
  say "Receive buffer of the 10G ports"
  if ! command -v nmcli >/dev/null 2>&1 || ! command -v ethtool >/dev/null 2>&1; then
    echo "   skipped: needs NetworkManager and ethtool"
  else
    for D in /sys/class/net/*; do
      [ -e "$D/device" ] || continue
      DEV="${D##*/}"
      MODES="$(LC_ALL=C ethtool "$DEV" 2>/dev/null || true)"
      [[ "$MODES" =~ (10000|25000|40000|50000|100000)base ]] || continue
      read -r RING_MAX RING_NOW <<<"$(LC_ALL=C ethtool -g "$DEV" 2>/dev/null | awk '/^RX:/{printf "%s ", $2}' || true)" || true
      [[ "${RING_MAX:-}" =~ ^[0-9]+$ && "${RING_NOW:-}" =~ ^[0-9]+$ ]] || continue
      WANT=4096; [ "$RING_MAX" -ge "$WANT" ] || WANT="$RING_MAX"
      UUID="$(nmcli -g GENERAL.CON-UUID device show "$DEV" 2>/dev/null || true)"
      if [ -z "$UUID" ]; then
        echo "   $DEV: not connected; run install.sh again if you start using this port"
        continue
      fi
      SAVED="$(nmcli -g ethtool.ring-rx connection show "$UUID" 2>/dev/null || true)"
      if [[ "$SAVED" =~ ^[0-9]+$ ]] && [ "$SAVED" -gt 0 ]; then
        echo "   $DEV: already set to $SAVED"
        continue
      fi
      if run nmcli connection modify "$UUID" ethtool.ring-rx "$WANT"; then
        [ "$RING_NOW" -ge "$WANT" ] || echo "   $DEV: $RING_NOW now, $WANT after the next restart"
      else
        echo "   $DEV: could not be saved (transfers still work)"
      fi
    done
  fi
fi

if [ "$DESKTOP_HARDENING" = 1 ]; then
  say "Turning off sleep so a transfer is never interrupted"
  run systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target
fi

say "bbcp"
if [ "$REBUILD_BBCP" = 0 ] && command -v bbcp >/dev/null 2>&1; then
  echo "   already installed: $(command -v bbcp)"
else
  if [ "$DRY_RUN" = 1 ]; then BUILD=/tmp/bbcp-build; else BUILD="$(mktemp -d)"; fi
  run git clone "$BBCP_REPO" "$BUILD/bbcp"
  run git -C "$BUILD/bbcp" checkout --quiet "$BBCP_COMMIT"
  # Use plain IP addresses only: bbcp looks up a name for every incoming stream, even with -n, and waits
  # about 8 s for each one when the DNS for that address does not answer (16 streams = 2 minutes per file).
  run sed -i 's/sizeof(hBuff)-2, 0, 0, 0)/sizeof(hBuff)-2, 0, 0, NI_NUMERICHOST)/' "$BUILD/bbcp/src/bbcp_NetAddrInfo.C"
  if [ "$DRY_RUN" = 0 ]; then
    grep -q 'sizeof(hBuff)-2, 0, 0, NI_NUMERICHOST)' "$BUILD/bbcp/src/bbcp_NetAddrInfo.C" || die "bbcp IP-only patch did not apply"
  fi
  # The 2020 sources need an older C++ standard and no -lnsl on Ubuntu 24.04.
  run make -C "$BUILD/bbcp/src" \
      ENVCFLAGS="-Dunix -D_BSD -D_ALL_SOURCE -std=gnu++11" \
      LNXLIBS64="-lpthread -lrt -lz -lcrypto"
  if [ "$DRY_RUN" = 0 ]; then
    BIN="$(ls "$BUILD"/bbcp/bin/*/bbcp 2>/dev/null | head -n1)"
    [ -n "$BIN" ] || die "bbcp build failed (no binary produced)"
    install -m 755 "$BIN" /usr/local/bin/bbcp
    rm -rf "$BUILD"
    bbcp -h >/dev/null 2>&1 || true
  fi
fi

if [ "$IS_RECEIVER" = 1 ]; then
  say "Receiver folder $FOLDER"
  run mkdir -p "$FOLDER"
  run chown "$ADMIN_USER" "$FOLDER"
fi

if [ "$IS_SENDER" = 1 ]; then
  say "Sender: drive mounting"
  run usermod -aG plugdev "$ADMIN_USER"
  run install -m 644 "$HERE/config/50-udisks-transfer.rules" /etc/polkit-1/rules.d/50-udisks-transfer.rules

  say "Sender: network shares from the page (root helper, allowed through sudo)"
  run install -m 755 -o root -g root "$HERE/app/transfer_netmount.py" /usr/local/sbin/transfer-netmount
  if [ "$DRY_RUN" = 1 ]; then
    echo "   [dry-run] would write /etc/sudoers.d/transfer-netmount ($ADMIN_USER may run only that helper as root)"
  else
    SUDOERS_TMP="$(mktemp)"
    printf '%s ALL=(root) NOPASSWD: /usr/local/sbin/transfer-netmount\n' "$ADMIN_USER" > "$SUDOERS_TMP"
    visudo -cqf "$SUDOERS_TMP" || die "sudoers rule failed validation"
    install -m 440 -o root -g root "$SUDOERS_TMP" /etc/sudoers.d/transfer-netmount
    rm -f "$SUDOERS_TMP"
  fi

  say "Sender: transfer page"
  run install -d -o "$ADMIN_USER" /opt/transfer
  run install -m 755 -o "$ADMIN_USER" "$HERE/app/transfer_ui.py" /opt/transfer/transfer_ui.py

  if [ -n "$PASSWORD_FILE" ]; then
    [ -r "$PASSWORD_FILE" ] || die "cannot read $PASSWORD_FILE"
    SET_PASSWORD="$(head -n1 "$PASSWORD_FILE")"
  elif [ ! -f /etc/transfer-ui.env ]; then
    SET_PASSWORD="$(head -c 18 /dev/urandom | base64 | tr -d '/+=' | head -c 16)"
    GENERATED=1
  fi
  if [ -n "$SET_PASSWORD" ] && [ "$DRY_RUN" = 0 ]; then
    umask 077
    printf 'TRANSFER_UI_PASSWORD=%s\n' "$SET_PASSWORD" > /etc/transfer-ui.env
    chmod 600 /etc/transfer-ui.env
  elif [ -n "$SET_PASSWORD" ]; then
    echo "   [dry-run] would write /etc/transfer-ui.env (mode 600)"
  fi

  EXTRA="--port $PORT"
  DESTARG=""; [ -n "$RECEIVER" ] && DESTARG="--dest $RECEIVER:$FOLDER "
  if [ "$DRY_RUN" = 0 ]; then
    sed -e "s|@USER@|$ADMIN_USER|" -e "s|@DEST@|${DESTARG}|" \
        -e "s|@STREAMS@|$STREAMS|" -e "s|@JOBS@|$JOBS|" -e "s|@EXTRA@|$EXTRA|" \
        "$HERE/config/transfer-ui.service.in" > /etc/systemd/system/transfer-ui.service
  else
    echo "   [dry-run] would write /etc/systemd/system/transfer-ui.service (${RECEIVER:+dest $RECEIVER:$FOLDER}${RECEIVER:-receiver not set yet, choose it in the page})"
  fi
  run systemctl daemon-reload
  run systemctl enable transfer-ui
  run systemctl restart transfer-ui

  say "Sender: SSH key"
  KEY="$(getent passwd "$ADMIN_USER" 2>/dev/null | cut -d: -f6)/.ssh/id_ed25519"
  if [ "$DRY_RUN" = 1 ]; then
    echo "   [dry-run] would create $KEY if missing"
  elif [ -f "$KEY" ]; then
    echo "   key exists: $KEY"
  else
    sudo -u "$ADMIN_USER" ssh-keygen -q -t ed25519 -N "" -f "$KEY"
    echo "   created $KEY"
  fi
fi

say "Done"
IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo "Cockpit:           https://${IP:-<this-machine>}:9090   (keep on the local network)"
if [ "$IS_SENDER" = 1 ]; then
  echo "Transfer page:     http://${IP:-<this-machine>}:$PORT"
  [ "${GENERATED:-0}" = 1 ] && [ "$DRY_RUN" = 0 ] && echo "Page password:     $SET_PASSWORD   (saved in /etc/transfer-ui.env; log in with any user name)"
  echo
  echo "Next steps on this sender:"
  echo "  1. Log out and back in once (drive-mount group)."
  echo "  2. Let it log in to the other machine without a password:  ssh-copy-id <user>@<other-machine-ip>"
  echo "  3. Open the page, click the Receiver status (top of the transfers side), enter the other machine's IP and folder ($FOLDER)."
fi
if [ "$IS_RECEIVER" = 1 ]; then
  echo
  echo "Other sites reach this machine on TCP 5030 (SSH, redirected to 22), 5031 (bbcp) and 5032 (iperf3)."
  echo "With a public address on its own port, use Setup > Network mode > WAN: only the other sites get in there."
  echo "Behind a router instead: forward TCP 5030-5032 to this machine, from the other sites only if you can."
fi
echo "Mount NAS shares from the page (Network shares, under the drive list); test speeds and change settings under Setup."
