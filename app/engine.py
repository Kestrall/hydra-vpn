"""Moteur VPN : choix du serveur, lancement d'OpenVPN ou WireGuard, fin de session et ses raisons.

Une boucle (fil dédié) : tant que le VPN est voulu, choisir un serveur → se connecter → attendre la fin →
recommencer. Chaque tentative est une session en base (learn.py) avec sa raison de fin :
- posée par qui a demandé l'arrêt (manuel, arret, maj, ping, perte, debit) ;
- sinon déduite : auth (AUTH_FAILED), echec (jamais connecté), coupure (tunnel tombé).
Identifiants refusés : un serveur isolé est écarté ; refus sur 3 serveurs différents = compte en cause →
compte suivant du même fournisseur, puis d'un autre fournisseur, sinon arrêt.
"""
import json
import os
import re
import secrets
import subprocess
import threading
import time
from collections import deque
from pathlib import Path

import learn
import providers
from net import RUN, sh

DATA = providers.DATA

SETTINGS = DATA / "settings.json"
ACCOUNTS = DATA / "accounts.json"
DEFAULTS = {"provider": None, "account": None, "mode": "smart", "enabled": False,
            "auto": True, "max_ping": 200, "min_mbps": 10, "killswitch": "between"}
AUTH_ACCOUNT_FAILS = 3
BAD_FOR = 1800                      # serveur écarté 30 min après un échec
DATA_CIPHERS = "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC:AES-128-CBC"

# Directives d'un .ovpn importé jamais transmises à OpenVPN : exécution de scripts, fichiers hors du dossier,
# ou réglages qui casseraient le routage et le coupe-circuit.
FORBIDDEN = {"up", "down", "route-up", "route-pre-down", "ipchange", "tls-verify", "auth-user-pass-verify",
             "learn-address", "client-connect", "client-disconnect", "script-security", "plugin", "management",
             "management-client-auth", "management-query-passwords", "log", "log-append", "writepid", "cd",
             "chroot", "daemon", "status", "config", "user", "group", "dev", "dev-node", "dev-type", "iproute",
             "route-noexec", "ifconfig-noexec", "route-nopull", "auth-user-pass", "askpass", "tmp-dir",
             "remote", "resolv-retry", "keysize", "ncp-disable", "block-outside-dns", "register-dns",
             "service", "syslog", "redirect-gateway", "redirect-private", "connection", "machine-readable-output",
             "http-proxy", "socks-proxy", "lladdr", "ifconfig", "route", "route-ipv6", "ifconfig-ipv6",
             "tun-ipv6", "pull-filter", "echo", "setenv", "auth-nocache",
             "keepalive", "ping", "ping-restart", "ping-exit", "inactive"}   # détection de panne : imposée par le moteur
FILE_OPTS = {"ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "crl-verify", "pkcs12", "dh",
             "extra-certs", "secret", "auth-gen-token-secret"}


def read_json(path, default):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return default


def write_json(path, data, mode=0o600):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1))
    tmp.chmod(mode)
    tmp.replace(path)


def settings():
    return {**DEFAULTS, **read_json(SETTINGS, {})}


def save_settings(**kw):
    s = settings()
    s.update(kw)
    write_json(SETTINGS, s, 0o644)
    return s


def accounts():
    return read_json(ACCOUNTS, [])


def save_accounts(a):
    write_json(ACCOUNTS, a)


def new_account_id():
    return secrets.token_hex(4)


class ConfigError(Exception):
    pass


def openvpn_config(srv_dir, text):
    """Config nettoyée + liste des serveurs distants [(hôte, port, proto)] + chiffrement de repli."""
    out, remotes, port, proto, cipher, verify = [], [], "1194", "udp", None, False
    block = None
    for line in text.splitlines():
        s = line.strip()
        if block:                                   # contenu d'un bloc <ca>…</ca> : recopié tel quel
            out.append(line)
            if s.lower() == f"</{block}>":
                block = None
            continue
        m = re.fullmatch(r"<([a-z0-9-]+)>", s.lower())
        if m:
            if m.group(1) == "connection":
                raise ConfigError("les blocs <connection> ne sont pas gérés")
            block = m.group(1)
            out.append(line)
            continue
        if not s or s[0] in "#;":
            continue
        parts = s.split()
        opt = parts[0].lstrip("-").lower()
        if opt == "remote" and len(parts) >= 2:
            remotes.append([parts[1], parts[2] if len(parts) > 2 else None, parts[3] if len(parts) > 3 else None])
            continue
        if opt == "port" and len(parts) > 1:
            port = parts[1]
        elif opt == "proto" and len(parts) > 1:
            proto = parts[1]
        elif opt == "cipher" and len(parts) > 1:
            cipher = parts[1]
        elif opt in ("remote-cert-tls", "verify-x509-name"):
            verify = True
        if opt in FORBIDDEN:
            continue
        if opt in FILE_OPTS and len(parts) > 1 and parts[1] != "[inline]":
            f = (srv_dir / parts[1]).resolve()
            if srv_dir.resolve() not in f.parents or not f.is_file():
                raise ConfigError(f"fichier « {parts[1]} » introuvable à côté de la config")
        if opt == "comp-lzo":                       # obsolète en 2.6 : équivalent compatible
            out.append("allow-compression asym")
        out.append(s)
    if not remotes:
        raise ConfigError("aucune ligne remote")
    eps = []
    for host, rport, rproto in remotes:
        p = (rproto or proto).lower()
        p = "tcp" if p.startswith("tcp") else "udp"
        rp = rport or port
        if not rp.isdigit():
            raise ConfigError(f"port invalide : {rp}")
        eps.append((host, int(rp), p))
    if not verify:                                  # sans ça, n'importe quel client du même fournisseur
        out.append("remote-cert-tls server")        # pourrait se faire passer pour le serveur
    return "\n".join(out) + "\n", eps, cipher


def wireguard_config(text):
    """Sépare une config wg-quick : (config pour `wg setconf`, adresses, MTU, endpoint (hôte, port))."""
    sec, wg, addrs, mtu, endpoint = None, [], [], 1420, None
    for line in text.splitlines():
        s = line.split("#", 1)[0].strip()
        if not s:
            continue
        if s.startswith("["):
            sec = s.lower()
            wg.append(s)
            continue
        k, _, v = (x.strip() for x in s.partition("="))
        kl = k.lower()
        if sec == "[interface]":
            if kl == "address":
                addrs += [a.strip() for a in v.split(",") if ":" not in a]
            elif kl == "mtu" and v.isdigit():
                mtu = int(v)
            elif kl in ("privatekey", "listenport", "fwmark"):
                wg.append(f"{k} = {v}")
        elif sec == "[peer]":
            if kl == "endpoint":
                m = re.fullmatch(r"\[?([^\]]+?)\]?:(\d+)", v)
                if not m:
                    raise ConfigError("Endpoint invalide")
                endpoint = (m.group(1), int(m.group(2)))
            elif kl == "allowedips":
                wg.append("AllowedIPs = 0.0.0.0/0")
            elif kl in ("publickey", "presharedkey", "persistentkeepalive"):
                wg.append(f"{k} = {v}")
    if not (addrs and endpoint):
        raise ConfigError("Address ou Endpoint manquant")
    if not any(l.lower().startswith("persistentkeepalive") for l in wg):
        wg.append("PersistentKeepalive = 25")
    return "\n".join(wg) + "\n", addrs, mtu, endpoint


class Engine:
    def __init__(self, net, events):
        self.net = net
        self.events = events                  # file d'événements pour la surveillance (journal)
        self.db = learn.db()
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.proc = None
        self.stop_flag = threading.Event()
        self.tag = None                       # raison de fin posée par l'appelant
        self.bad = {}                         # clé → horodatage d'échec
        self.cur = None                       # tentative en cours {key, pid, sid, srv, account, mode, why, start}
        self.up = None                        # horodatage de connexion établie
        self.iface = None
        self.sid = None                       # session en base
        self.problem = ""                     # pourquoi on ne peut pas se connecter (à afficher)
        self.auth_error = ""
        self.log = deque(maxlen=200)          # sortie brute OpenVPN (diagnostic)
        self.session_bytes = (0, 0)           # tenu à jour par la surveillance

    # ----------------------------------------------------------- commandes
    def restart(self, reason="manuel"):
        """Nouveau choix de serveur (ou reconnexion en serveur fixe)."""
        with self.lock:
            self.tag = reason
            self.auth_error = ""
            self._kill()
        save_settings(enabled=True)
        self.wake.set()

    def on(self):
        self.auth_error = ""
        save_settings(enabled=True)
        self.wake.set()

    def off(self, reason="arret"):
        save_settings(enabled=False)
        with self.lock:
            self.tag = reason
            self._kill()
        self.wake.set()

    def _kill(self):
        self.stop_flag.set()
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()

    def mark_bad(self, key):
        self.bad[key] = time.time()

    # ----------------------------------------------------------- choix
    def candidates(self, pid, mode):
        srvs = providers.servers(pid)
        if mode.startswith("cc:"):
            srvs = [s for s in srvs if s["cc"] == mode[3:]] or srvs
        return {f"{pid}/{s['id']}": s for s in srvs}

    def choose(self, st):
        pid, mode = st["provider"], st["mode"]
        cand = self.candidates(pid, mode)
        if not cand:
            return None, None, ""
        if mode.startswith("srv:"):
            key = f"{pid}/{mode[4:]}"
            if key in cand:
                return key, cand[key], "serveur fixe"
            return None, None, ""
        now = time.time()
        bad = {k for k, t in self.bad.items() if t > now - BAD_FOR}
        if mode == "random":
            free = [k for k in cand if k not in bad] or list(cand)
            key = free[int.from_bytes(os.urandom(4), "big") % len(free)]
            return key, cand[key], "hasard"
        try:
            key, why = learn.pick(self.db, f"{pid}/", list(cand), bad, st["max_ping"])
        except Exception as e:                    # l'apprentissage ne doit jamais bloquer
            free = [k for k in cand if k not in bad] or list(cand)
            key, why = free[0], f"hasard (apprentissage indisponible : {e})"
        if mode.startswith("cc:"):
            why += f" · pays {mode[3:]}"
        return key, cand[key], why

    def account_for(self, st, srv):
        if not providers.needs_auth(st["provider"], srv):
            return None, ""
        accs = [a for a in accounts() if a["provider"] == st["provider"]]
        if not accs:
            return None, f"Ajoute un compte {providers.BY_ID[st['provider']]['name']} pour te connecter."
        a = next((x for x in accs if x["id"] == st["account"]), accs[0])
        if a["id"] != st["account"]:
            save_settings(account=a["id"])
        return a, ""

    # ----------------------------------------------------------- boucle
    def loop(self):
        while True:
            try:
                self.step()
            except Exception as e:                # la boucle ne doit jamais mourir
                self.problem = f"erreur interne : {e}"
                self.events.put(("error", self.problem))
                time.sleep(5)

    def step(self):
        st = settings()
        if not st["enabled"]:
            self.problem = ""
            self.wake.wait(5)
            self.wake.clear()
            return
        if not st["provider"] or st["provider"] not in providers.BY_ID:
            self.problem = "Choisis un fournisseur."
            self.wake.wait(5); self.wake.clear()
            return
        key, srv, why = self.choose(st)
        if not srv:
            self.problem = ("Aucun serveur : mets à jour la liste." if providers.BY_ID[st["provider"]]["kind"] == "download"
                            else "Aucun serveur : importe tes fichiers de configuration.")
            self.wake.wait(5); self.wake.clear()
            return
        acc, problem = self.account_for(st, srv)
        if problem:
            self.problem = problem
            self.wake.wait(5); self.wake.clear()
            return
        self.problem = ""
        with self.lock:                           # une raison posée avant cette tentative ne la concerne pas
            self.tag = None
            self.stop_flag.clear()
        self.wake.clear()
        self.cur = {"key": key, "pid": st["provider"], "srv": srv, "account": acc["id"] if acc else None,
                    "user": acc["user"] if acc else "", "mode": st["mode"], "why": why, "start": int(time.time())}
        cur = self.db.execute("INSERT OR IGNORE INTO sessions(server, account, start, mode, pick) VALUES(?,?,?,?,?)",
                              (key, self.cur["account"], self.cur["start"], st["mode"], why))
        self.db.execute("UPDATE sessions SET end=?, reason='inconnu' WHERE end IS NULL AND id<>?",
                        (int(time.time()), cur.lastrowid))
        self.db.commit()
        self.sid = cur.lastrowid
        self.auth_failed = False
        self.ever_up = False
        name = f"{srv['cc'] + ' ' if srv['cc'] else ''}{srv['city'] or srv['id']}"
        self.events.put(("info", f"connexion à {name} · {why}"))
        try:
            if srv["type"] == "wireguard":
                self.run_wireguard(st["provider"], srv)
            else:
                self.run_openvpn(st["provider"], srv, acc)
        except ConfigError as e:
            self.log.append(f"config refusée : {e}")
            self.events.put(("error", f"{name} : config refusée ({e})"))
            self.mark_bad(key)
        finally:
            self.up = None
            self.iface = None
            self.net.set_endpoints([])
        self.end_session(name)
        if not self.stop_flag.is_set():
            time.sleep(3)                         # pas de boucle folle si tout échoue

    def end_session(self, name):
        with self.lock:
            tag, self.tag = self.tag, None
        reason = tag or ("auth" if self.auth_failed and self.cur["account"] else
                         "coupure" if self.ever_up else "echec")     # refus sans compte : problème du serveur
        rx, tx = self.session_bytes
        self.db.execute("UPDATE sessions SET end=?, reason=?, rx=?, tx=? WHERE id=? AND end IS NULL",
                        (int(time.time()), reason, rx, tx, self.sid))
        self.db.commit()
        key, account = self.cur["key"], self.cur["account"]
        self.sid = None
        self.session_bytes = (0, 0)
        if reason == "auth":
            self.on_auth_failed(key, account, name)
        elif reason in ("echec", "coupure"):
            self.mark_bad(key)
            self.events.put(("warn", f"{name} : {'connexion impossible' if reason == 'echec' else 'tunnel tombé'}, "
                                     "autre serveur"))

    def on_auth_failed(self, key, account, name):
        self.mark_bad(key)
        since = time.time() - 900
        rows = self.db.execute("SELECT DISTINCT server FROM sessions WHERE account=? AND reason='auth' AND start>? "
                               "AND start > COALESCE((SELECT MAX(start) FROM sessions WHERE account=? AND up IS NOT NULL), 0)",
                               (account, since, account)).fetchall()
        accs = accounts()
        user = next((a["user"] for a in accs if a["id"] == account), "?")
        if len(rows) < AUTH_ACCOUNT_FAILS:
            self.events.put(("warn", f"{name} refuse le compte {user}, autre serveur"))
            return
        tried = {r[0] for r in self.db.execute(
            "SELECT DISTINCT account FROM sessions WHERE reason='auth' AND start>? AND account IS NOT NULL", (since,))}
        st = settings()
        others = sorted((a for a in accs if a["id"] not in tried),
                        key=lambda a: a["provider"] != st["provider"])     # même fournisseur d'abord
        if others:
            o = others[0]
            switch = o["provider"] != st["provider"]
            self.events.put(("error", f"identifiants refusés par {len(rows)} serveurs pour {user}, passage à "
                                      f"{o['user']}" + (f" ({providers.BY_ID[o['provider']]['name']})" if switch else "")))
            save_settings(account=o["id"], provider=o["provider"], **({"mode": "smart"} if switch else {}))
        else:
            self.auth_error = f"Identifiants refusés ({user}) par {len(rows)} serveurs. Vérifie le compte."
            self.events.put(("error", self.auth_error))
            save_settings(enabled=False)

    def set_up(self, iface):
        self.up = int(time.time())
        self.iface = iface
        self.ever_up = True
        self.auth_error = ""
        self.net.tunnel_up(iface)
        self.db.execute("UPDATE sessions SET up=? WHERE id=?", (self.up, self.sid))
        self.db.commit()

    # ----------------------------------------------------------- OpenVPN
    def run_openvpn(self, pid, srv, acc):
        f = providers.path(pid) / srv["file"]
        cfg, remotes, cipher = openvpn_config(f.parent, f.read_text(errors="replace"))
        eps = []
        for host, port, proto in remotes:
            eps += [(ip, proto, port) for ip in self.net.resolve(host)[:4]]
        if not eps:
            self.log.append(f"impossible de résoudre {', '.join(h for h, _, _ in remotes)}")
            return
        eps = list(dict.fromkeys(eps))[:8]
        RUN.mkdir(parents=True, exist_ok=True)
        (RUN / "openvpn.conf").write_text(cfg + "".join(f"remote {ip} {port} {proto}\n" for ip, proto, port in eps))
        cmd = ["openvpn", "--config", str(RUN / "openvpn.conf"), "--cd", str(f.parent),
               "--dev", "tun0", "--dev-type", "tun", "--script-security", "1",
               "--redirect-gateway", "def1", "--pull-filter", "ignore", "redirect-gateway",
               "--pull-filter", "ignore", "block-outside-dns", "--pull-filter", "ignore", "route-ipv6",
               "--pull-filter", "ignore", "ifconfig-ipv6", "--pull-filter", "ignore", "dhcp-option",
               "--data-ciphers", DATA_CIPHERS + (f":{cipher}" if cipher and cipher.upper() not in DATA_CIPHERS else ""),
               "--data-ciphers-fallback", cipher or "AES-256-CBC", "--allow-compression", "asym",
               "--connect-retry-max", "2", "--server-poll-timeout", "10", "--hand-window", "25", "--ping", "10", "--ping-exit", "60", "--auth-retry", "none", "--verb", "3"]
        if acc:
            auth = RUN / "auth"
            fd = os.open(auth, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(f"{acc['user']}\n{acc['pass']}\n")
            cmd += ["--auth-user-pass", str(auth), "--auth-nocache"]
        self.net.set_endpoints(eps)
        self.log.append(f"--- {srv['id']} ({', '.join(f'{i}:{p}/{x}' for i, x, p in eps)})")
        with self.lock:
            if self.stop_flag.is_set():
                return
            self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        for line in self.proc.stdout:
            line = line.rstrip()
            self.log.append(line)
            if "Initialization Sequence Completed" in line:
                self.set_up("tun0")
            elif "AUTH_FAILED" in line:
                self.auth_failed = True
        self.proc.wait()
        try:
            (RUN / "auth").unlink()
        except OSError:
            pass

    # ----------------------------------------------------------- WireGuard
    def run_wireguard(self, pid, srv):
        f = providers.path(pid) / srv["file"]
        wg, addrs, mtu, (host, port) = wireguard_config(f.read_text(errors="replace"))
        ips = self.net.resolve(host)
        if not ips:
            self.log.append(f"impossible de résoudre {host}")
            return
        ep = ips[0]
        wg = re.sub(r"(?im)^(\[peer\])$", rf"\1\nEndpoint = {ep}:{port}", wg, count=1)
        RUN.mkdir(parents=True, exist_ok=True)
        conf = RUN / "wg.conf"
        fd = os.open(conf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(wg)
        self.net.set_endpoints([(ep, "udp", port)])
        self.log.append(f"--- {srv['id']} (WireGuard {ep}:{port})")
        sh("ip", "link", "del", "wg0", check=False)
        try:
            try:
                sh("ip", "link", "add", "wg0", "type", "wireguard")
            except RuntimeError as e:
                raise ConfigError("module WireGuard absent du noyau de la machine hôte") from e
            sh("wg", "setconf", "wg0", str(conf))
            conf.unlink()
            for a in addrs:
                sh("ip", "addr", "add", a, "dev", "wg0")
            sh("ip", "link", "set", "wg0", "mtu", str(mtu), "up")
            sh("ip", "route", "replace", f"{ep}/32", "via", self.net.gw, "dev", self.net.dev)
            sh("ip", "route", "replace", "0.0.0.0/1", "dev", "wg0")
            sh("ip", "route", "replace", "128.0.0.0/1", "dev", "wg0")
            t0 = time.time()
            while not self.stop_flag.is_set():
                hs = handshake()
                now = time.time()
                if not self.up:
                    if hs and hs >= t0 - 5:
                        self.set_up("wg0")
                        self.log.append("handshake WireGuard OK")
                    elif now - t0 > 20:
                        self.log.append("pas de handshake WireGuard en 20 s")
                        return
                elif hs and now - hs > 180:
                    self.log.append("plus de handshake depuis 3 min")
                    return
                self.stop_flag.wait(1)
        finally:
            sh("ip", "link", "del", "wg0", check=False)
            sh("ip", "route", "del", f"{ep}/32", check=False)
            try:
                conf.unlink()
            except OSError:
                pass


def handshake():
    out = sh("wg", "show", "wg0", "latest-handshakes", check=False).split()
    ts = [int(x) for x in out[1::2] if x.isdigit()]
    return max(ts) if ts and max(ts) > 0 else None
