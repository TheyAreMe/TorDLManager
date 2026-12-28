#!/usr/bin/env bash
# ==============================================================================
# TorLoader - Optional OS-Level Egress Kill-Switch (nftables / iptables)
# ==============================================================================
# Restricts ALL outbound network traffic of the dedicated `torloader` service
# user (Python, Gunicorn, LinkGrabber, yt-dlp, gallery-dl, ffmpeg, plugins) so
# that ONLY:
#   1. Replies to established inbound connections (LAN web UI / proxy bridge)
#   2. Loopback (`lo`: local Tor daemon 127.0.0.1:9050 / 9051)
#   3. Private LAN TCP subnets (for Direct LAN SFTP / FTPS / FTP transfers;
#      UDP/TCP DNS ports 53 & 853 to non-loopback are explicitly REJECTED!)
# are allowed. Every other IPv4 & IPv6 packet is rate-limit logged and REJECTED.
#
# IMPORTANT: Run TorLoader under a dedicated system account (default: torloader)
# rather than your SSH deploy user (e.g. deploy), so SSH, git, apt, and
# pip installs remain completely unrestricted!
#
# Usage:
#   sudo bash deploy/setup_tor_killswitch.sh --apply    # Install & persist
#   sudo bash deploy/setup_tor_killswitch.sh --verify   # Run live leak proof
#   sudo bash deploy/setup_tor_killswitch.sh --status   # Show active rules/logs
#   sudo bash deploy/setup_tor_killswitch.sh --remove   # Disable & clean up
#
# Optional env overrides:
#   KILLSWITCH_USER=torloader          (default: torloader)
#   KILLSWITCH_ALLOW_LAN_SFTP=true     (default: true; set false to block LAN TCP too)
# ==============================================================================
set -euo pipefail

ACTION="${1:---help}"
KS_USER="${KILLSWITCH_USER:-torloader}"
ALLOW_LAN_SFTP="${KILLSWITCH_ALLOW_LAN_SFTP:-true}"
NFT_TABLE="torloader_killswitch"
IPT_CHAIN="TORLOADER_EGRESS"
UNIT_PATH="/etc/systemd/system/torloader-killswitch.service"
SCRIPT_DEST="/usr/local/sbin/torloader-killswitch.sh"

require_root() {
    if [ "${EUID:-$(id -u)}" -ne 0 ]; then
        echo "ERROR: Please run as root (sudo bash $0 ${ACTION})." >&2
        exit 1
    fi
}

ensure_user_exists() {
    if ! id -u "${KS_USER}" >/dev/null 2>&1; then
        echo ">>> Creating dedicated non-login system user '${KS_USER}'..."
        useradd --system --no-create-home --shell /usr/sbin/nologin "${KS_USER}"
    fi
    if getent group debian-tor >/dev/null 2>&1; then
        usermod -a -G debian-tor "${KS_USER}" >/dev/null 2>&1 || true
    fi
}

has_nft() {
    command -v nft >/dev/null 2>&1
}

apply_nft_rules() {
    local ks_uid
    ks_uid="$(id -u "${KS_USER}")"
    local lan_rules_v4=""
    if [ "${ALLOW_LAN_SFTP}" = "true" ]; then
        lan_rules_v4=$(cat << 'LANEOF'
        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } meta l4proto tcp accept
LANEOF
)
    fi

    nft delete table inet "${NFT_TABLE}" 2>/dev/null || true
    nft -f - << EOF
table inet ${NFT_TABLE} {
    chain output {
        type filter hook output priority 0; policy accept;
        meta skuid != ${ks_uid} accept
        ct state established,related accept
        oifname "lo" accept
        meta l4proto { tcp, udp } th dport { 53, 853 } limit rate 10/minute log prefix "[TORLOADER-KS-DNS] "
        meta l4proto { tcp, udp } th dport { 53, 853 } reject
${lan_rules_v4}
        limit rate 10/minute log prefix "[TORLOADER-KS-DROP] "
        reject with icmpx type admin-prohibited
    }
}
EOF
    echo "✅ Applied nftables inet table '${NFT_TABLE}' for user '${KS_USER}' (uid=${ks_uid})."
}

remove_nft_rules() {
    if has_nft; then
        nft delete table inet "${NFT_TABLE}" 2>/dev/null || true
    fi
}

apply_iptables_rules() {
    local ks_uid
    ks_uid="$(id -u "${KS_USER}")"

    # IPv4 chain
    iptables -N "${IPT_CHAIN}" 2>/dev/null || iptables -F "${IPT_CHAIN}"
    iptables -D OUTPUT -m owner --uid-owner "${ks_uid}" -j "${IPT_CHAIN}" 2>/dev/null || true
    iptables -A "${IPT_CHAIN}" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A "${IPT_CHAIN}" -o lo -j ACCEPT
    iptables -A "${IPT_CHAIN}" -p udp --dport 53 -m limit --limit 10/min -j LOG --log-prefix "[TORLOADER-KS-DNS] "
    iptables -A "${IPT_CHAIN}" -p udp --dport 53 -j REJECT
    iptables -A "${IPT_CHAIN}" -p tcp --dport 53 -m limit --limit 10/min -j LOG --log-prefix "[TORLOADER-KS-DNS] "
    iptables -A "${IPT_CHAIN}" -p tcp --dport 53 -j REJECT
    iptables -A "${IPT_CHAIN}" -p tcp --dport 853 -j REJECT
    iptables -A "${IPT_CHAIN}" -p udp --dport 853 -j REJECT
    if [ "${ALLOW_LAN_SFTP}" = "true" ]; then
        for cidr in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10; do
            iptables -A "${IPT_CHAIN}" -p tcp -d "${cidr}" -j ACCEPT
        done
    fi
    iptables -A "${IPT_CHAIN}" -m limit --limit 10/min -j LOG --log-prefix "[TORLOADER-KS-DROP] "
    iptables -A "${IPT_CHAIN}" -j REJECT --reject-with icmp-admin-prohibited
    iptables -I OUTPUT 1 -m owner --uid-owner "${ks_uid}" -j "${IPT_CHAIN}"

    # IPv6 chain (block ALL non-loopback IPv6 outbound from torloader user)
    if command -v ip6tables >/dev/null 2>&1; then
        ip6tables -N "${IPT_CHAIN}" 2>/dev/null || ip6tables -F "${IPT_CHAIN}"
        ip6tables -D OUTPUT -m owner --uid-owner "${ks_uid}" -j "${IPT_CHAIN}" 2>/dev/null || true
        ip6tables -A "${IPT_CHAIN}" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        ip6tables -A "${IPT_CHAIN}" -o lo -j ACCEPT
        ip6tables -A "${IPT_CHAIN}" -m limit --limit 10/min -j LOG --log-prefix "[TORLOADER-KS-DROP6] "
        ip6tables -A "${IPT_CHAIN}" -j REJECT
        ip6tables -I OUTPUT 1 -m owner --uid-owner "${ks_uid}" -j "${IPT_CHAIN}"
    fi
    echo "✅ Applied iptables/ip6tables chain '${IPT_CHAIN}' for user '${KS_USER}' (uid=${ks_uid})."
}

remove_iptables_rules() {
    local ks_uid=""
    if id -u "${KS_USER}" >/dev/null 2>&1; then
        ks_uid="$(id -u "${KS_USER}")"
    fi
    if command -v iptables >/dev/null 2>&1; then
        if [ -n "${ks_uid}" ]; then
            iptables -D OUTPUT -m owner --uid-owner "${ks_uid}" -j "${IPT_CHAIN}" 2>/dev/null || true
        fi
        iptables -F "${IPT_CHAIN}" 2>/dev/null || true
        iptables -X "${IPT_CHAIN}" 2>/dev/null || true
    fi
    if command -v ip6tables >/dev/null 2>&1; then
        if [ -n "${ks_uid}" ]; then
            ip6tables -D OUTPUT -m owner --uid-owner "${ks_uid}" -j "${IPT_CHAIN}" 2>/dev/null || true
        fi
        ip6tables -F "${IPT_CHAIN}" 2>/dev/null || true
        ip6tables -X "${IPT_CHAIN}" 2>/dev/null || true
    fi
}

install_persistence_unit() {
    cp "$0" "${SCRIPT_DEST}"
    chmod 755 "${SCRIPT_DEST}"
    cat > "${UNIT_PATH}" << EOF
[Unit]
Description=TorLoader OS-Level Egress Kill-Switch (${KS_USER})
DefaultDependencies=no
After=network-pre.target local-fs.target
Before=torloader.service

[Service]
Type=oneshot
RemainAfterExit=yes
Environment="KILLSWITCH_USER=${KS_USER}"
Environment="KILLSWITCH_ALLOW_LAN_SFTP=${ALLOW_LAN_SFTP}"
ExecStart=${SCRIPT_DEST} --apply-rules-only
ExecStop=${SCRIPT_DEST} --remove-rules-only

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable torloader-killswitch.service >/dev/null 2>&1 || true
    echo "✅ Installed persistent boot unit: ${UNIT_PATH}"
}

case "${ACTION}" in
    --apply)
        require_root
        ensure_user_exists
        if has_nft; then
            remove_iptables_rules
            apply_nft_rules
        elif command -v iptables >/dev/null 2>&1; then
            apply_iptables_rules
        else
            echo "ERROR: Neither nftables (nft) nor iptables is installed." >&2
            exit 1
        fi
        install_persistence_unit
        ;;
    --apply-rules-only)
        require_root
        if has_nft; then
            apply_nft_rules
        else
            apply_iptables_rules
        fi
        ;;
    --remove-rules-only)
        require_root
        remove_nft_rules
        remove_iptables_rules
        ;;
    --remove)
        require_root
        remove_nft_rules
        remove_iptables_rules
        systemctl disable torloader-killswitch.service >/dev/null 2>&1 || true
        rm -f "${UNIT_PATH}" "${SCRIPT_DEST}"
        systemctl daemon-reload
        echo "✅ Removed TorLoader OS-level egress kill-switch."
        ;;
    --status)
        require_root
        if has_nft && nft list table inet "${NFT_TABLE}" 2>/dev/null; then
            true
        elif command -v iptables >/dev/null 2>&1; then
            iptables -S "${IPT_CHAIN}" 2>/dev/null || echo "(no iptables chain ${IPT_CHAIN})"
            command -v ip6tables >/dev/null 2>&1 && (ip6tables -S "${IPT_CHAIN}" 2>/dev/null || true)
        fi
        echo ">>> Recent blocked leak attempts (kernel log):"
        journalctl -k -n 15 --no-pager 2>/dev/null | grep "TORLOADER-KS-" || echo "(none recorded)"
        ;;
    --verify)
        require_root
        if ! id -u "${KS_USER}" >/dev/null 2>&1; then
            echo "ERROR: User '${KS_USER}' does not exist." >&2
            exit 1
        fi
        echo ">>> 1. Testing direct clearnet HTTPS as '${KS_USER}' (MUST FAIL)..."
        if su -s /bin/sh "${KS_USER}" -c "curl -sS --max-time 4 https://check.torproject.org/api/ip" >/dev/null 2>&1; then
            echo "❌ FAIL: Direct clearnet request succeeded! Kill-switch is NOT blocking '${KS_USER}'." >&2
            exit 1
        else
            echo "✅ PASS: Direct clearnet HTTPS blocked by OS firewall."
        fi
        echo ">>> 2. Testing direct DNS lookup as '${KS_USER}' (MUST FAIL)..."
        if su -s /bin/sh "${KS_USER}" -c "getent hosts check.torproject.org" >/dev/null 2>&1; then
            echo "⚠️ WARN: getent returned a result (may be cached in /etc/hosts or nscd/systemd-resolved socket)."
        else
            echo "✅ PASS: Direct DNS resolution blocked."
        fi
        echo ">>> 3. Testing Tor SOCKS5h (127.0.0.1:9050) as '${KS_USER}' (MUST RETURN IsTor:true)..."
        TOR_RESP="$(su -s /bin/sh "${KS_USER}" -c "curl -sS --max-time 15 --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip" 2>/dev/null || true)"
        echo "    Tor check response: ${TOR_RESP:-<empty/timeout>}"
        if echo "${TOR_RESP}" | grep -q '"IsTor":true'; then
            echo "✅ PASS: Tor SOCKS5h traffic works cleanly through the kill-switch!"
        else
            echo "⚠️ WARN: Tor SOCKS5h check did not return IsTor:true (Tor may still be bootstrapping)."
        fi
        ;;
    *)
        sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
        ;;
esac
