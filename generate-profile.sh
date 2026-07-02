#!/bin/bash
#
# wg-add-peer.sh — safely add a new WireGuard peer with the next free IP.
#
# Usage (run INSIDE the wireguard container, with bash NOT sh):
#     bash wg-add-peer.sh <peer-name> [endpoint-ip] [peer-ip]
#   e.g.
#     bash wg-add-peer.sh laptop                          # auto-picks next free IP
#     bash wg-add-peer.sh laptop 92.176.179.116           # endpoint given, IP auto
#     bash wg-add-peer.sh laptop 92.176.179.116 192.168.1.170   # both given
#
#   The peer IP can also be set with the WG_PEER_IP environment variable.
#   If a peer IP is given it must be inside the subnet and not already used;
#   otherwise the script auto-picks the lowest free address.
#
# What it does:
#   1. Backs up wg0.conf before touching anything.
#   2. Scans existing AllowedIPs and picks the next free host in the subnet.
#   3. Generates a keypair for the peer (NO preshared key — matches existing peers).
#   4. Appends the [Peer] block to the server config.
#   5. VALIDATES the new config; if it fails, rolls back and exits (live tunnel untouched).
#   6. Applies with `wg syncconf` (never brings the interface down).
#   7. Writes a client .conf matching the known-working peer format.
#
# Safe by design: nothing is applied to the running interface until the
# config passes validation, and syncconf never restarts the interface.

set -euo pipefail

# ----------------------------------------------------------------------------
# CONFIG — adjust these if your setup differs.
# ----------------------------------------------------------------------------
IFACE="wg0"
CONF="/config/wg_confs/${IFACE}.conf"   # linuxserver path (maps to host /etc/wireguard/wg_confs/)
SUBNET_PREFIX="192.168.1"               # the /24 your peers live on
SERVER_PORT="51820"

# Your server's PUBLIC IP or hostname that clients connect to.
# Set it via the WG_ENDPOINT environment variable, e.g.:
#     export WG_ENDPOINT=92.176.179.116
# or pass it as the 2nd argument (which overrides the env var).
# No hard-coded default on purpose: the script errors out if it's unset,
# so you can never silently ship a config pointing at a stale IP.
ENDPOINT="${WG_ENDPOINT:-}"

# --- Client-side settings, matched to your working .163 peer ----------------
CLIENT_DNS="192.168.1.203, 8.8.8.8, 192.168.1.1"
CLIENT_MTU="1280"
CLIENT_ALLOWED_IPS="0.0.0.0/0, ::/0, 192.168.1.0/24"
CLIENT_KEEPALIVE="25"

# Range of host numbers to consider (skip .0 network and .255 broadcast).
IP_MIN=2
IP_MAX=254
# ----------------------------------------------------------------------------

die() { echo "ERROR: $*" >&2; exit 1; }

# --- sanity checks ----------------------------------------------------------
[ "$#" -ge 1 ] || die "Usage: bash $0 <peer-name> [endpoint-ip]"
PEER_NAME="$1"
[ "$#" -ge 2 ] && ENDPOINT="$2"
# Optional requested peer IP: 3rd argument overrides WG_PEER_IP env var.
REQUESTED_IP="${WG_PEER_IP:-}"
[ "$#" -ge 3 ] && REQUESTED_IP="$3"
[ -n "$ENDPOINT" ] || die "No endpoint set. Do one of:
    export WG_ENDPOINT=92.176.179.116   (then re-run)
  or pass it as the 2nd argument:
    bash $0 $PEER_NAME 92.176.179.116"
[ -f "$CONF" ] || die "Config not found at $CONF — edit CONF= at top of script."
command -v wg >/dev/null        || die "wg not found."
command -v wg-quick >/dev/null  || die "wg-quick not found."

# --- backup -----------------------------------------------------------------
BACKUP="${CONF}.bak.$(date +%Y%m%d-%H%M%S)"
cp "$CONF" "$BACKUP"
echo "Backup saved: $BACKUP"

# --- determine the peer IP --------------------------------------------------
# Collect used final octets from AllowedIPs lines in the config.
USED=$(grep -oE "${SUBNET_PREFIX//./\\.}\.[0-9]+" "$CONF" | awk -F. '{print $4}' | sort -un)

if [ -n "$REQUESTED_IP" ]; then
    # A specific IP was requested — validate it.
    # Accept either a bare octet (e.g. 170) or a full address (e.g. 192.168.1.170).
    if [[ "$REQUESTED_IP" =~ ^[0-9]+$ ]]; then
        REQ_OCTET="$REQUESTED_IP"
        REQUESTED_IP="${SUBNET_PREFIX}.${REQ_OCTET}"
    else
        # full address: must be in our subnet
        case "$REQUESTED_IP" in
            ${SUBNET_PREFIX}.*) REQ_OCTET="${REQUESTED_IP##*.}" ;;
            *) die "Requested IP ${REQUESTED_IP} is not in subnet ${SUBNET_PREFIX}.0/24." ;;
        esac
    fi
    # range check
    if ! [[ "$REQ_OCTET" =~ ^[0-9]+$ ]] || [ "$REQ_OCTET" -lt "$IP_MIN" ] || [ "$REQ_OCTET" -gt "$IP_MAX" ]; then
        die "Requested IP ${REQUESTED_IP} is outside the allowed host range ${IP_MIN}-${IP_MAX}."
    fi
    # collision check
    if echo "$USED" | grep -qx "$REQ_OCTET"; then
        die "Requested IP ${REQUESTED_IP} is already in use. Pick another, or omit it to auto-assign."
    fi
    PEER_IP="${SUBNET_PREFIX}.${REQ_OCTET}"
    echo "Using requested IP: ${PEER_IP}"
else
    # No IP requested — auto-pick the lowest free host in the subnet.
    NEXT=""
    for ((i=IP_MIN; i<=IP_MAX; i++)); do
        if ! echo "$USED" | grep -qx "$i"; then
            NEXT="$i"
            break
        fi
    done
    [ -n "$NEXT" ] || die "No free IP available in ${SUBNET_PREFIX}.${IP_MIN}-${IP_MAX}."
    PEER_IP="${SUBNET_PREFIX}.${NEXT}"
    echo "Auto-assigned next free IP: ${PEER_IP}"
fi

# --- generate keys (no PSK) -------------------------------------------------
WORKDIR="$(dirname "$CONF")"
cd "$WORKDIR"
umask 077
PRIV="$(wg genkey)"
PUB="$(echo "$PRIV" | wg pubkey)"
SERVER_PUB="$(wg show "$IFACE" public-key)"

# --- append peer block to server config (no PresharedKey) -------------------
{
    echo ""
    echo "# ${PEER_NAME} (added $(date +%Y-%m-%d))"
    echo "[Peer]"
    echo "PublicKey = ${PUB}"
    echo "AllowedIPs = ${PEER_IP}/32"
} >> "$CONF"

# --- validate BEFORE applying; roll back on failure -------------------------
if ! wg-quick strip "$IFACE" >/dev/null 2>&1; then
    echo "Validation FAILED — restoring backup, live tunnel untouched." >&2
    cp "$BACKUP" "$CONF"
    die "Config was invalid; nothing applied. Restored from $BACKUP."
fi

# --- apply live (does not restart the interface) ----------------------------
wg syncconf "$IFACE" <(wg-quick strip "$IFACE")
echo "Peer added and applied. Verifying..."
wg show "$IFACE" | grep -A2 "$PUB" || true

# --- write client config (matches working .163 format, no PSK) --------------
CLIENT_FILE="${WORKDIR}/client-${PEER_NAME}.conf"
cat > "$CLIENT_FILE" <<EOF
[Interface]
PrivateKey = ${PRIV}
Address = ${PEER_IP}/32
DNS = ${CLIENT_DNS}
MTU = ${CLIENT_MTU}

[Peer]
PublicKey = ${SERVER_PUB}
AllowedIPs = ${CLIENT_ALLOWED_IPS}
Endpoint = ${ENDPOINT}:${SERVER_PORT}
PersistentKeepalive = ${CLIENT_KEEPALIVE}
EOF
chmod 600 "$CLIENT_FILE"

echo ""
echo "=================================================================="
echo " Peer '${PEER_NAME}' added successfully."
echo "   IP assigned : ${PEER_IP}/32"
echo "   Endpoint    : ${ENDPOINT}:${SERVER_PORT}"
echo "   Client file : ${CLIENT_FILE}"
echo "   (on host at : /etc/wireguard/wg_confs/client-${PEER_NAME}.conf )"
echo "=================================================================="
echo ""
echo "To copy it to your NAS from the HOST shell (adjust NAS path):"
echo "   sudo cp /etc/wireguard/wg_confs/client-${PEER_NAME}.conf /mnt/nas/share/"
echo ""
echo "To view it:   cat ${CLIENT_FILE}"

# --- optional QR (if qrencode is present) -----------------------------------
if command -v qrencode >/dev/null 2>&1; then
    echo ""
    echo "QR (run 'clear' first, shrink console font so it fits on one screen):"
    echo ""
    qrencode -t ansiutf8 -m 2 < "$CLIENT_FILE" || true
fi