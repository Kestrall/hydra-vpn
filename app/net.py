"""Réseau : coupe-circuit (nftables), routage, DNS. Deux modes (HYDRA_MODE) :

host (défaut, service sur le PC Linux) : tout le PC passe par le tunnel. Hors tunnel ne sortent que
- les paquets vers le serveur VPN en cours (set « endpoints » : ip . proto . port) et le DNS d'amorçage ;
- le réseau local (box, NAS, imprimante, conteneurs Docker…), sauf ses DNS : les noms passent par le tunnel ;
- tout, uniquement quand on a coupé le VPN exprès avec le coupe-circuit « entre serveurs » (chaîne direct).
IPv6 hors réseau local : jeté (le tunnel est en IPv4, pas de fuite par une route v6).

container (image Docker) : rien ne sort par eth0 sauf le serveur VPN, le réseau Docker et les réponses aux connexions
entrantes (page web, proxys), marquées 0x2 à l'arrivée et renvoyées par eth0 grâce à une règle de routage.
"""
import atexit
import ipaddress
import os
import random
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
from pathlib import Path

HOST = os.environ.get("HYDRA_MODE", "host") != "container"
RUN = Path(os.environ.get("HYDRA_RUN", "/run/hydra-vpn"))
TUNNELS = ("tun0", "wg0")
DNS = ["1.1.1.1", "9.9.9.9"]
# Résolveur d'amorçage, distinct de celui des applis : seul autorisé hors tunnel, et seulement pour trouver
# l'adresse des serveurs VPN.
BOOT = "1.0.0.1"
LAN4 = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255"
LAN6 = "fe80::/10, fc00::/7, ff00::/8"
RESOLV = Path("/etc/resolv.conf")
RESOLV_BACKUP = RUN / "resolv.conf.orig"


def is_lan(ip):
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return any(a in ipaddress.ip_network(n.strip()) for n in LAN4.split(","))


def uses_resolved():
    """systemd-resolved gère le DNS (Ubuntu, Fedora…) : on règle le DNS du lien tunnel au lieu de resolv.conf."""
    return bool(shutil.which("resolvectl")) and RESOLV.is_symlink() and "/systemd/resolve/" in os.path.realpath(RESOLV)


def sh(*cmd, check=True, input=None):
    p = subprocess.run(cmd, capture_output=True, text=True, input=input)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(cmd)} : {(p.stderr or p.stdout).strip()}")
    return p.stdout


class Net:
    def __init__(self):
        self.dev = self.gw = self.subnet = None
        self.bootstrap = []               # résolveurs pour trouver l'IP des serveurs VPN
        self.direct = None
        self.dns = DNS
        self.resolved = False

    def setup(self, dns=None):
        route = sh("ip", "-4", "route", "show", "default").split()
        if "via" not in route:
            raise RuntimeError("pas de route par défaut : pas de réseau ?")
        self.gw, self.dev = route[route.index("via") + 1], route[route.index("dev") + 1]
        addr = re.search(r"inet (\S+)", sh("ip", "-4", "addr", "show", "dev", self.dev)).group(1)
        self.subnet = str(ipaddress.ip_interface(addr).network)
        self.dns = dns or DNS
        self.resolved = HOST and uses_resolved()
        src = RESOLV_BACKUP if RESOLV_BACKUP.exists() else RESOLV      # après un plantage, l'original est la sauvegarde
        old = re.findall(r"(?m)^nameserver\s+(\S+)", src.read_text()) if src.exists() else []
        old = [x for x in old if ":" not in x and x not in self.dns and not (HOST and not is_lan(x))]
        self.bootstrap = old[:1] + [BOOT]
        boot = ", ".join(x for x in self.bootstrap if not x.startswith("127."))
        boot = f"ip daddr {{ {boot} }} meta l4proto {{ udp, tcp }} th dport 53 accept"
        # DNS choisi dans le réseau local (Pi-hole…) : autorisé, c'est le choix de l'utilisateur
        lan_dns = [x for x in self.dns if is_lan(x)]
        lan_dns = f"ip daddr {{ {', '.join(lan_dns)} }} meta l4proto {{ udp, tcp }} th dport 53 accept" if lan_dns else ""
        if HOST:
            rules = f"""
  chain output {{
    type filter hook output priority filter; policy drop;
    oifname "lo" accept
    oifname {{ "tun0", "wg0" }} accept
    ip daddr . meta l4proto . th dport @endpoints accept
    ip daddr @fetch tcp dport {{ 80, 443 }} accept
    {boot}
    {lan_dns}
    meta l4proto {{ udp, tcp }} th dport {{ 53, 853 }} jump direct
    meta l4proto {{ udp, tcp }} th dport {{ 53, 853 }} drop
    ip daddr {{ {LAN4} }} accept
    ip6 daddr {{ {LAN6} }} accept
    jump direct
    counter comment "coupe-circuit : jeté hors tunnel"
  }}
  chain forward {{
    type filter hook forward priority filter; policy accept;
    oifname {{ "tun0", "wg0" }} accept
    iifname {{ "tun0", "wg0" }} accept
    ip daddr {{ {LAN4} }} accept
    ip6 daddr {{ {LAN6} }} accept
    jump direct
    drop
  }}"""
        else:
            rules = f"""
  chain pre {{
    type filter hook prerouting priority mangle; policy accept;
    iifname "{self.dev}" ct state new ct mark set 0x2
  }}
  chain out_route {{
    type route hook output priority mangle; policy accept;
    ct mark 0x2 meta mark set 0x2
  }}
  chain output {{
    type filter hook output priority filter; policy drop;
    oifname "lo" accept
    oifname {{ "tun0", "wg0" }} accept
    ct mark 0x2 accept
    ip daddr . meta l4proto . th dport @endpoints accept
    ip daddr @fetch tcp dport {{ 80, 443 }} accept
    ip daddr {self.subnet} accept
    {boot}
    jump direct
    counter comment "coupe-circuit : jeté hors tunnel"
  }}"""
        RUN.mkdir(parents=True, exist_ok=True)
        sh("nft", "-f", "-", input=f"""
table inet hydra
delete table inet hydra
table inet hydra {{
  set endpoints {{ type ipv4_addr . inet_proto . inet_service; }}
  set fetch {{ type ipv4_addr; }}
  {rules}
  chain direct {{
  }}
}}
""")
        if HOST:
            atexit.register(self.teardown)
            signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        else:
            sh("ip", "rule", "del", "fwmark", "0x2", "lookup", "100", check=False)
            sh("ip", "rule", "add", "fwmark", "0x2", "lookup", "100", "pref", "100")
            sh("ip", "route", "replace", self.subnet, "dev", self.dev, "table", "100")
            sh("ip", "route", "replace", "default", "via", self.gw, "dev", self.dev, "table", "100")
        self.ensure_dns()
        self.set_direct(False)

    # --------------------------------------------------------------- DNS des applis
    def ensure_dns(self):
        """Les applis résolvent par le tunnel, jamais par le DNS de la box. Réécrit resolv.conf si NetworkManager
        ou le DHCP l'a remplacé (appelé régulièrement)."""
        if self.resolved:
            return                                      # réglé sur le lien tunnel (tunnel_up)
        want = "# Hydra VPN : DNS par le tunnel (l'original est restauré à l'arrêt)\n" + \
               "".join(f"nameserver {x}\n" for x in self.dns) + "options timeout:2 attempts:2\n"
        try:
            cur = RESOLV.read_text()
        except OSError:
            cur = None
        if cur == want:
            return
        if HOST and not RESOLV_BACKUP.exists():
            if RESOLV.is_symlink():
                RESOLV_BACKUP.write_text("symlink:" + os.readlink(RESOLV))
            else:
                RESOLV_BACKUP.write_text(cur or "")
        if RESOLV.is_symlink():
            RESOLV.unlink()
        RESOLV.write_text(want)

    def tunnel_up(self, iface):
        if self.resolved:
            sh("resolvectl", "dns", iface, *self.dns, check=False)
            sh("resolvectl", "domain", iface, "~.", check=False)
            sh("resolvectl", "default-route", iface, "yes", check=False)

    def teardown(self):
        """Remet le PC comme avant : plus de coupe-circuit, DNS d'origine."""
        cleanup()

    def set_direct(self, on):
        """Sortie directe autorisée (VPN coupé exprès, coupe-circuit « entre serveurs »)."""
        if on == self.direct:
            return
        sh("nft", "flush", "chain", "inet", "hydra", "direct")
        if on:
            sh("nft", "add", "rule", "inet", "hydra", "direct", *(() if HOST else ("oifname", self.dev)), "accept")
        self.direct = on

    def set_endpoints(self, eps):
        """eps : [(ip, 'udp'|'tcp', port)] — seuls ces serveurs VPN sont joignables hors tunnel."""
        sh("nft", "flush", "set", "inet", "hydra", "endpoints")
        if eps:
            el = ", ".join(f"{ip} . {proto} . {int(port)}" for ip, proto, port in eps)
            sh("nft", "add", "element", "inet", "hydra", "endpoints", "{ " + el + " }")

    def allow_fetch(self, host):
        """Site officiel d'un fournisseur joignable hors tunnel le temps de télécharger sa liste de serveurs
        (sinon : VPN activé, pas encore de liste, rien ne passe). Renvoie les IP ouvertes, à refermer."""
        ips = self.resolve(host)
        if ips:
            sh("nft", "add", "element", "inet", "hydra", "fetch", "{ " + ", ".join(ips) + " }", check=False)
        return ips

    def close_fetch(self, ips):
        if ips:
            sh("nft", "delete", "element", "inet", "hydra", "fetch", "{ " + ", ".join(ips) + " }", check=False)

    def blocked(self):
        out = sh("nft", "list", "chain", "inet", "hydra", "output", check=False)
        m = re.search(r"counter packets (\d+) bytes (\d+) comment", out)
        return int(m.group(1)) if m else 0

    # --------------------------------------------------------------- DNS d'amorçage
    def resolve(self, host):
        """Adresses IPv4 d'un serveur VPN. Hors tunnel, seuls les résolveurs d'amorçage sont joignables."""
        try:
            ipaddress.IPv4Address(host)
            return [host]
        except ValueError:
            pass
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
            return []
        for server in self.bootstrap:
            try:
                ips = query_a(host, server, timeout=2)
                if ips:
                    return ips
            except OSError:
                pass
        try:                                                # tunnel déjà monté ou sortie directe autorisée
            return sorted({a[4][0] for a in socket.getaddrinfo(host, None, socket.AF_INET)})
        except OSError:
            return []


def cleanup():
    """Retire tout ce que Hydra a posé sur la machine (aussi lancé par systemd après un arrêt ou un plantage)."""
    for dev in TUNNELS:
        sh("ip", "link", "del", dev, check=False)
    sh("nft", "delete", "table", "inet", "hydra", check=False)
    if RESOLV_BACKUP.exists():
        old = RESOLV_BACKUP.read_text()
        if old.startswith("symlink:"):
            RESOLV.unlink(missing_ok=True)
            RESOLV.symlink_to(old[len("symlink:"):])
        else:
            RESOLV.write_text(old)                      # en place : le fichier peut être un point de montage
        RESOLV_BACKUP.unlink()


def query_a(host, server, timeout=3):
    """Requête DNS A minimale (UDP), réponse non récursive suivie par le résolveur. Renvoie les IPv4."""
    tid = random.randrange(65536)
    q = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in host.rstrip(".").split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(q, (server, 53))
        r = s.recv(4096)
    rid, flags, qd, an = struct.unpack(">HHHH", r[:8])
    if rid != tid or flags & 0xF:
        return []

    def skip(i):
        while True:
            n = r[i]
            if n == 0:
                return i + 1
            if n & 0xC0 == 0xC0:
                return i + 2
            i += n + 1

    i = 12
    for _ in range(qd):
        i = skip(i) + 4
    ips = []
    for _ in range(an):
        i = skip(i)
        typ, _cls, _ttl, ln = struct.unpack(">HHIH", r[i:i + 10])
        i += 10
        if typ == 1 and ln == 4:
            ips.append(socket.inet_ntoa(r[i:i + 4]))
        i += ln
    return ips
