#!/bin/sh
# Hydra VPN : installation sur un PC Linux (tout le PC passe par le VPN).
#   sudo ./install.sh              installe ou met à jour, puis démarre le service
#   sudo ./install.sh --uninstall  retire le service et le programme (garde tes données)
set -eu

APP=/opt/hydra-vpn
DATA=/var/lib/hydra-vpn
UNIT=/etc/systemd/system/hydra-vpn.service
PORT=${HYDRA_PORT:-8080}

say() { printf '\033[1;35m▸\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m✗\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "lance-moi avec sudo : sudo ./install.sh"
[ "$(uname -s)" = Linux ] || die "ce script est pour Linux (Windows / macOS : voir le README)"
command -v systemctl >/dev/null || die "systemd est nécessaire"

if [ "${1:-}" = "--uninstall" ]; then
    systemctl disable --now hydra-vpn 2>/dev/null || true
    rm -f "$UNIT" && systemctl daemon-reload
    rm -rf "$APP"
    say "Hydra VPN désinstallé. Tes données (comptes, apprentissage) restent dans $DATA : supprime ce dossier si tu n'en veux plus."
    exit 0
fi

say "Paquets nécessaires (python3, openvpn, wireguard-tools, nftables, iproute2, ping, curl, iso-codes)…"
if command -v apt-get >/dev/null; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 openvpn wireguard-tools nftables iproute2 iputils-ping curl iso-codes ca-certificates >/dev/null
elif command -v dnf >/dev/null; then
    dnf install -y -q python3 openvpn wireguard-tools nftables iproute iputils curl iso-codes ca-certificates
elif command -v pacman >/dev/null; then
    pacman -S --needed --noconfirm python openvpn wireguard-tools nftables iproute2 iputils curl iso-codes ca-certificates
elif command -v zypper >/dev/null; then
    zypper -q install -y python3 openvpn wireguard-tools nftables iproute2 iputils curl iso-codes ca-certificates
elif command -v apk >/dev/null; then
    apk add -q python3 openvpn wireguard-tools-wg nftables iproute2 iputils curl iso-codes ca-certificates
else
    die "gestionnaire de paquets inconnu : installe à la main python3 openvpn wireguard-tools nftables iproute2 ping curl iso-codes"
fi
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || die "Python 3.9 ou plus récent est nécessaire"

say "Copie du programme dans $APP…"
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$APP" "$DATA"
chmod 700 "$DATA"
rm -rf "$APP/app.new" && cp -r "$HERE/app" "$APP/app.new"
rm -rf "$APP/app" && mv "$APP/app.new" "$APP/app"

# Données d'une installation Docker existante : reprises une seule fois (comptes, réglages, apprentissage).
if [ -d "$HERE/data" ] && [ ! -e "$DATA/settings.json" ] && [ -e "$HERE/data/settings.json" ]; then
    say "Reprise des données de l'installation Docker ($HERE/data)…"
    cp -a "$HERE/data/." "$DATA/"
fi

# Ancienne version Docker sur ce PC : arrêtée (même port 8080, et un seul VPN à la fois).
if command -v docker >/dev/null && docker ps -q -f name='^hydra-vpn$' 2>/dev/null | grep -q .; then
    say "Arrêt du conteneur Docker hydra-vpn (remplacé par le service)…"
    docker update --restart=no hydra-vpn >/dev/null && docker stop hydra-vpn >/dev/null
fi

cat > "$UNIT" <<EOF
[Unit]
Description=Hydra VPN (tout le PC passe par le VPN)
Documentation=https://github.com/Kestrall/hydra-vpn
Wants=network-online.target
After=network-online.target NetworkManager.service systemd-resolved.service

[Service]
Environment=HYDRA_DATA=$DATA HYDRA_PORT=$PORT PYTHONDONTWRITEBYTECODE=1
ExecStart=/usr/bin/env python3 -u $APP/app/main.py
# Après un arrêt ou un plantage : coupe-circuit retiré et DNS d'origine remis, le PC retrouve Internet.
ExecStopPost=/usr/bin/env python3 $APP/app/main.py --cleanup
Restart=on-failure
RestartSec=3
RuntimeDirectory=hydra-vpn
RuntimeDirectoryPreserve=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable hydra-vpn >/dev/null 2>&1
systemctl restart hydra-vpn

for _ in $(seq 1 20); do
    python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:$PORT/api/status', timeout=1)" 2>/dev/null && break
    sleep 1
done
if systemctl is-active -q hydra-vpn; then
    say "Hydra VPN tourne. Ouvre http://localhost:$PORT"
    say "Arrêter : sudo systemctl stop hydra-vpn · Journal : journalctl -u hydra-vpn -f · Désinstaller : sudo ./install.sh --uninstall"
else
    die "le service ne démarre pas : journalctl -u hydra-vpn -n 50"
fi
