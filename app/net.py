"""Réseau du conteneur : coupe-circuit (nftables), routage des réponses, DNS.

Principe : rien ne sort par l'interface Docker (eth0) sauf
- les paquets vers le serveur VPN en cours (set « endpoints » : ip . proto . port) ;
- les réponses aux connexions entrantes (page web, proxys) : marquées 0x2 à l'arrivée, elles repartent par eth0
  grâce à une règle de routage, même quand le tunnel a pris la route par défaut ;
- le réseau Docker lui-même (autres conteneurs) ;
- tout, uniquement quand on a coupé le VPN exprès avec le coupe-circuit « entre serveurs » (chaîne direct).
Le reste ne sort que par tun0 / wg0. IPv6 : tout est jeté (pas de fuite par une route v6 oubliée).
"""
import ipaddress
import random
import re
import socket
import struct
import subprocess
from pathlib import Path

TUNNELS = ("tun0", "wg0")
DNS = ["1.1.1.1", "9.9.9.9"]
# Résolveur d'amorçage, distinct de celui des applis : seul autorisé hors tunnel, et seulement pour trouver
# l'adresse des serveurs VPN (le résolveur Docker 127.0.0.11 relaie depuis le conteneur, donc bloqué tunnel coupé).
BOOT = "1.0.0.1"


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

    def setup(self, dns=None):
        route = sh("ip", "-4", "route", "show", "default").split()
        if "via" not in route:
            raise RuntimeError("pas de route par défaut : le conteneur doit être sur un réseau Docker classique")
        self.gw, self.dev = route[route.index("via") + 1], route[route.index("dev") + 1]
        addr = re.search(r"inet (\S+)", sh("ip", "-4", "addr", "show", "dev", self.dev)).group(1)
        self.subnet = str(ipaddress.ip_interface(addr).network)
        rc = Path("/etc/resolv.conf")
        old = re.findall(r"(?m)^nameserver\s+(\S+)", rc.read_text()) if rc.exists() else []
        old = [x for x in old if ":" not in x and x not in (dns or DNS)]
        self.bootstrap = old[:1] + [BOOT]
        # Les applis du conteneur (proxys) résolvent par le tunnel, jamais par le DNS de la box ou de Docker.
        rc.write_text("".join(f"nameserver {x}\n" for x in (dns or DNS)) + "options timeout:2 attempts:2\n")
        boot = ", ".join(x for x in self.bootstrap if not x.startswith("127."))
        boot = f"ip daddr {{ {boot} }} meta l4proto {{ udp, tcp }} th dport 53 accept"
        sh("nft", "-f", "-", input=f"""
table inet bigvpn
delete table inet bigvpn
table inet bigvpn {{
  set endpoints {{ type ipv4_addr . inet_proto . inet_service; }}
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
    ip daddr {self.subnet} accept
    {boot}
    jump direct
    counter comment "coupe-circuit : jeté hors tunnel"
  }}
  chain direct {{
  }}
}}
""")
        sh("ip", "rule", "del", "fwmark", "0x2", "lookup", "100", check=False)
        sh("ip", "rule", "add", "fwmark", "0x2", "lookup", "100", "pref", "100")
        sh("ip", "route", "replace", self.subnet, "dev", self.dev, "table", "100")
        sh("ip", "route", "replace", "default", "via", self.gw, "dev", self.dev, "table", "100")
        self.set_direct(False)

    def set_direct(self, on):
        """Sortie directe autorisée (VPN coupé exprès, coupe-circuit « entre serveurs »)."""
        if on == self.direct:
            return
        sh("nft", "flush", "chain", "inet", "bigvpn", "direct")
        if on:
            sh("nft", "add", "rule", "inet", "bigvpn", "direct", "oifname", self.dev, "accept")
        self.direct = on

    def set_endpoints(self, eps):
        """eps : [(ip, 'udp'|'tcp', port)] — seuls ces serveurs VPN sont joignables hors tunnel."""
        sh("nft", "flush", "set", "inet", "bigvpn", "endpoints")
        if eps:
            el = ", ".join(f"{ip} . {proto} . {int(port)}" for ip, proto, port in eps)
            sh("nft", "add", "element", "inet", "bigvpn", "endpoints", "{ " + el + " }")

    def blocked(self):
        out = sh("nft", "list", "chain", "inet", "bigvpn", "output", check=False)
        m = re.search(r"counter packets (\d+) bytes (\d+) comment", out)
        return int(m.group(1)) if m else 0

    # --------------------------------------------------------------- DNS d'amorçage
    def resolve(self, host):
        """Adresses IPv4 d'un serveur VPN. Avant le tunnel, seul le résolveur Docker d'origine est joignable."""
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
