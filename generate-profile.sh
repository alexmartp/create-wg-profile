#!/bin/bash
#
# wg-add-peer.sh — safely add a new WireGuard peer with the next free IP.
#
# Usage (run INSIDE the wireguard container):
#     ./wg-add-peer.sh <peer-name>
#   e.g.
#     ./wg-add-peer.sh laptop
#
# What it does:
#   1. Backs up wg0.conf before touching anything.
#   2. Scans existing AllowedIPs and picks the next free host in the subnet.
#   3. Generates a keypair + preshared key for the peer.
#   4. Appends the [Peer] block to the server config.
#   5. VALIDATES the new config; if it fails, rolls back and exits (live tunnel untouched).
#   6. Applies with `wg syncconf` (never brings the interface down).
#   7. Writes a client .conf and prints a QR code for phones.
#
# Safe by design: nothing is applied to the running interface until the
# config passes validation, and syncconf never restarts the interface.

set -euo pipefail

# ----------------------------------------------------------------------------
# CONFIG — adjust these three if your setup differs.
# ----------------------------------------------------------------------------
IFACE="wg0"
CONF="/config/wg_confs/${IFACE}.conf"   # linuxserver path; use /etc/wireguard/${IFACE}.conf for plain images
SUBNET_PREFIX="192.168.1"               # the /24 your peers live on
SERVER_PORT="51820"

# Your server's PUBLIC IP or hostname that clients connect to.
# Set it here once, or export WG_ENDPOINT before calling, or pass as $2.
ENDPOINT="${WG_ENDPOINT:-CHANGE_ME_PUBLIC_IP}"

# Client-side routing: 0.0.0.0/0 = full tunnel, or a subnet for split tunnel.
CLIENT_ALLOWED_IPS="${SUBNET_PREFIX}.0/24"
CLIENT_DNS="1.1.1.1"

# Range of host numbers to consider (skip .0 network and .255 broadcast).
IP_MIN=2
IP_MAX=254
# ----------------------------------------------------------------------------

die() { echo "ERROR: $*" >&2; exit 1; }

# --- sanity checks ----------------------------------------------------------
[ "$#" -ge 1 ] || die "Usage: $0 <peer-name> [endpoint-ip]"
PEER_NAME="$1"
[ "$#" -ge 2 ] && ENDPOINT="$2"
[ -f "$CONF" ] || die "Config not found at $CONF — edit CONF= at top of script."
command -v wg >/dev/null        || die "wg not found."
command -v wg-quick >/dev/null  || die "wg-quick not found."

# --- backup -----------------------------------------------------------------
BACKUP="${CONF}.bak.$(date +%Y%m%d-%H%M%S)"
cp "$CONF" "$BACKUP"
echo "Backup saved: $BACKUP"

# --- find the next free IP --------------------------------------------------
# Collect used final octets from AllowedIPs lines in the config.
USED=$(grep -oE "${SUBNET_PREFIX//./\\.}\.[0-9]+" "$CONF" | awk -F. '{print $4}' | sort -un)

NEXT=""
for ((i=IP_MIN; i<=IP_MAX; i++)); do
    if ! echo "$USED" | grep -qx "$i"; then
        NEXT="$i"
        break
    fi
done
[ -n "$NEXT" ] || die "No free IP available in ${SUBNET_PREFIX}.${IP_MIN}-${IP_MAX}."
PEER_IP="${SUBNET_PREFIX}.${NEXT}"
echo "Next free IP: ${PEER_IP}"

# --- generate keys ----------------------------------------------------------
WORKDIR="$(dirname "$CONF")"
cd "$WORKDIR"
umask 077
PRIV="$(wg genkey)"
PUB="$(echo "$PRIV" | wg pubkey)"
PSK="$(wg genpsk)"
SERVER_PUB="$(wg show "$IFACE" public-key)"

# --- append peer block to server config -------------------------------------
{
    echo ""
    echo "# ${PEER_NAME} (added $(date +%Y-%m-%d))"
    echo "[Peer]"
    echo "PublicKey = ${PUB}"
    echo "PresharedKey = ${PSK}"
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

# --- write client config ----------------------------------------------------
CLIENT_FILE="${WORKDIR}/client-${PEER_NAME}.conf"
cat > "$CLIENT_FILE" <<EOF
[Interface]
PrivateKey = ${PRIV}
Address = ${PEER_IP}/32
DNS = ${CLIENT_DNS}

[Peer]
PublicKey = ${SERVER_PUB}
PresharedKey = ${PSK}
Endpoint = ${ENDPOINT}:${SERVER_PORT}
AllowedIPs = ${CLIENT_ALLOWED_IPS}
PersistentKeepalive = 25
EOF
chmod 600 "$CLIENT_FILE"

echo ""
echo "=================================================================="
echo " Peer '${PEER_NAME}' added successfully."
echo "   IP assigned : ${PEER_IP}/32"
echo "   Client file : ${CLIENT_FILE}"
if [ "$ENDPOINT" = "CHANGE_ME_PUBLIC_IP" ]; then
    echo ""
    echo " WARNING: Endpoint is a placeholder. Edit ${CLIENT_FILE} and set"
    echo "          the real public IP, or re-run with the IP as 2nd arg."
fi
echo "=================================================================="

# --- QR code for phones (if qrencode is available) --------------------------
if command -v qrencode >/dev/null 2>&1; then
    echo ""
    echo "Scan this with the WireGuard app (+ → Scan from QR code):"
    echo ""
    qrencode -t ansiutf8 < "$CLIENT_FILE"
else
    echo ""
    echo "(qrencode not installed — view the client config with:"
    echo "   cat ${CLIENT_FILE} )"
fi