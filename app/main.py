"""Hydra VPN : client VPN multi-fournisseur et multi-compte avec page web, apprentissage et coupe-circuit.

Un seul processus :
- Net     : coupe-circuit nftables et routage (net.py) ;
- Engine  : choix du serveur et connexion OpenVPN / WireGuard (engine.py) ;
- Monitor : chaque seconde le débit du tunnel, un ping par le tunnel toutes les 5 s, un test de vitesse toutes
            les 20 min ; tout est enregistré pour l'apprentissage, et en mode intelligent / hasard / pays il
            change seul de serveur si la qualité est mauvaise ;
- proxys  : SOCKS5 (socks.py) et HTTP (tinyproxy) pour faire passer le PC ou d'autres applis par le tunnel ;
- page web et API JSON.
"""
import base64
import hmac
import json
import os
import queue
import re
import statistics
import subprocess
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
import engine  # noqa: E402
import learn  # noqa: E402
import providers  # noqa: E402
import socks  # noqa: E402
from engine import accounts, save_accounts, save_settings, settings  # noqa: E402
import net  # noqa: E402
from net import Net  # noqa: E402

PORT = int(os.environ.get("HYDRA_PORT", "8080"))
SOCKS_PORT = int(os.environ.get("HYDRA_SOCKS_PORT", "1080"))
HTTP_PROXY_PORT = int(os.environ.get("HYDRA_HTTP_PORT", "8888"))
PASSWORD = os.environ.get("HYDRA_PASSWORD", "")
# PC entier : page réservée à ce PC. Conteneur : Docker publie le port (127.0.0.1 dans docker-compose.yml).
LISTEN = os.environ.get("HYDRA_LISTEN", "127.0.0.1" if net.HOST else "0.0.0.0")
DNS = [x for x in re.split(r"[ ,]+", os.environ.get("HYDRA_DNS", "")) if x] or None
PING_EVERY, PING_WINDOW = 5, 6            # 6 pings = 30 s d'observation
PING_STREAK = 3                 # serveurs écartés d'affilée pour le ping avant de garder le suivant
SPEED_EVERY = 20 * 60
GRACE = 20                                # secondes après connexion avant de juger
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=30000000"
MAX_IMPORT = 40 * 2**20

NET = Net()
EVENTS = queue.Queue()
ENG = None


def iface_bytes(iface):
    try:
        s = Path(f"/sys/class/net/{iface}/statistics")
        return int((s / "rx_bytes").read_text()), int((s / "tx_bytes").read_text())
    except (OSError, TypeError):
        return None


def srv_name(srv):
    return f"{srv['cc'] + ' ' if srv.get('cc') else ''}{srv.get('city') or srv['id']}"


class Monitor:
    def __init__(self):
        self.lock = threading.Lock()
        self.events = deque(maxlen=60)
        self.db = None
        self.updating = {}                # fournisseur → message en cours
        self.reset(None)

    def reset(self, up):
        self.up = up
        self.rx = deque(maxlen=120)
        self.tx = deque(maxlen=120)
        self.pings = deque(maxlen=60)
        self.refresh_try = {}
        self.ping_streak = (None, 0)    # (fournisseur, serveurs écartés d'affilée pour le ping)
        self.last_bytes = None
        self.first_bytes = None
        self.last_ping = 0
        self.info = {}
        self.speed = None
        self.speed_running = False
        self.speed_due = time.time() + 15 if up else 0
        self.slow_strikes = 0
        self.want_switch = None
        self.pending_speed = None
        self.minute = {"t": time.time(), "pings": [], "bytes": None, "sid": None}

    def event(self, kind, text):
        with self.lock:
            self.events.appendleft({"t": int(time.time()), "kind": kind, "text": text})

    # --- mesures -----------------------------------------------------------
    def fetch_info(self, up, iface):
        try:
            out = subprocess.run(["curl", "-fsS", "--max-time", "8", "--interface", iface, "https://ipinfo.io/json"],
                                 capture_output=True, text=True, timeout=10).stdout
            j = json.loads(out)
            if self.up == up:
                self.info = {k: j.get(k, "") for k in ("ip", "city", "region", "country", "org")}
        except Exception:
            pass

    def ping(self, iface):
        p = subprocess.run(["ping", "-I", iface, "-c1", "-W2", "-n", "1.1.1.1"], capture_output=True, text=True)
        m = re.search(r"time=([\d.]+)", p.stdout)
        return float(m.group(1)) if m else None

    def speedtest(self, up, sid, iface):
        self.speed_running = True
        try:
            out = subprocess.run(["curl", "-sS", "-o", "/dev/null", "--max-time", "15", "--interface", iface,
                                  "-w", "%{speed_download}", SPEED_URL], capture_output=True, text=True,
                                 timeout=20).stdout
            mbps = round(float(out or 0) * 8 / 1e6, 1)
        except Exception:
            mbps = 0.0
        finally:
            self.speed_running = False
        if self.up != up:
            return
        self.speed = {"mbps": mbps, "at": int(time.time())}
        self.speed_due = time.time() + SPEED_EVERY
        self.pending_speed = (sid, int(time.time()), mbps)
        s = settings()
        if mbps < s["min_mbps"]:
            self.slow_strikes += 1
            if self.slow_strikes == 1:    # un seul test lent peut être un hasard : on refait vite
                self.speed_due = time.time() + 20
            else:
                self.want_switch = ("debit", f"débit {mbps} Mbit/s < {s['min_mbps']}")
        else:
            self.slow_strikes = 0

    def start_speedtest(self):
        if self.up and not self.speed_running and ENG.iface:
            threading.Thread(target=self.speedtest, args=(self.up, ENG.sid, ENG.iface), daemon=True).start()

    # --- décisions ----------------------------------------------------------
    def switch(self, code, why):
        s = settings()
        cur = ENG.cur or {}
        name = srv_name(cur["srv"]) if cur.get("srv") else "?"
        if not s["auto"] or s["mode"].startswith("srv:"):
            self.event("warn", f"{name} : qualité mauvaise ({why}), bascule auto désactivée")
            self.speed_due = time.time() + SPEED_EVERY
            self.slow_strikes = 0
            return
        ENG.mark_bad(cur.get("key"))
        self.event("switch", f"{name} écarté ({why}), bascule vers un autre serveur")
        ENG.restart(code)

    def auto_refresh(self, pid):
        """Listes qui vieillissent vite (VPN Gate) ou certificat à renouveler (Riseup) : mises à jour toutes seules."""
        days = providers.BY_ID.get(pid or "", {}).get("refresh_days")
        if not days or time.time() - self.refresh_try.get(pid, 0) < 3600:
            return
        if time.time() - providers.version(pid) > days * 86400:
            self.refresh_try[pid] = time.time()
            start_update(pid)

    def check_quality(self):
        if self.speed_running or time.time() - self.up < GRACE:
            return
        recent = list(self.pings)[-PING_WINDOW:]
        if len(recent) < PING_WINDOW:
            return
        lost = sum(p is None for p in recent)
        ok = [p for p in recent if p is not None]
        max_ping = settings()["max_ping"]
        if lost * 2 >= PING_WINDOW:
            self.switch("perte", f"{lost}/{PING_WINDOW} pings perdus")
        else:
            med = statistics.median(ok)
            pid, n = self.ping_streak
            cur = ENG.cur or {}
            if pid != cur.get("pid"):
                pid, n = cur.get("pid"), 0
            if med <= max_ping:
                n = 0
            elif n < PING_STREAK:
                n += 1
                self.switch("ping", f"ping médian {med:.0f} ms > {max_ping}")
            elif n == PING_STREAK:          # tous loin (ex. VPN Gate en Asie) : on garde plutôt que tourner en rond
                n += 1
                self.event("warn", f"{PING_STREAK} serveurs d'affilée au-dessus de {max_ping} ms : celui-ci est gardé. "
                                   "Monte le « ping max » si c'est normal pour ce fournisseur")
            self.ping_streak = (pid, n)

    def flush_minute(self, force=False):
        m = self.minute
        now = time.time()
        if m["sid"] is None or (not force and now - m["t"] < 60):
            return
        b = iface_bytes(ENG.iface)
        pings = [p for p in m["pings"] if p is not None]
        if m["pings"] or (b and m["bytes"]):
            self.db.execute("INSERT INTO minutes(session, t, ping, loss, n, rx, tx) VALUES(?,?,?,?,?,?,?)",
                            (m["sid"], int(m["t"]), statistics.median(pings) if pings else None,
                             len(m["pings"]) - len(pings), len(m["pings"]),
                             (b[0] - m["bytes"][0]) if b and m["bytes"] else 0,
                             (b[1] - m["bytes"][1]) if b and m["bytes"] else 0))
            self.db.commit()
        self.minute = {"t": now, "pings": [], "bytes": b, "sid": ENG.sid if ENG.up else None}

    def loop(self):
        self.db = learn.db()
        last_purge = 0
        while True:
            try:
                self.tick()
                if time.time() - last_purge > 86400:
                    learn.purge(self.db)
                    self.db.commit()
                    last_purge = time.time()
            except Exception as e:      # la surveillance ne doit jamais mourir
                self.event("error", f"surveillance : {e}")
            time.sleep(1)

    def tick(self):
        while True:
            try:
                self.event(*EVENTS.get_nowait())
            except queue.Empty:
                break
        st = settings()
        NET.set_direct(not st["enabled"] and st["killswitch"] == "between")
        if int(time.time()) % 5 == 0:
            NET.ensure_dns()
        self.auto_refresh(st["provider"])
        if self.pending_speed:
            sid, t, mbps = self.pending_speed
            self.pending_speed = None
            if sid:
                self.db.execute("INSERT INTO speeds(session, t, mbps) VALUES(?,?,?)", (sid, t, mbps))
                self.db.commit()
        if self.want_switch:
            code, why = self.want_switch
            self.want_switch = None
            self.switch(code, why)
            return

        up, iface = ENG.up, ENG.iface
        if up != self.up:
            self.flush_minute(force=True)
            self.reset(up)
            if up:
                cur = ENG.cur
                self.first_bytes = iface_bytes(iface)
                self.minute.update(bytes=self.first_bytes, sid=ENG.sid)
                self.event("ok", f"connecté à {srv_name(cur['srv'])}"
                                 + (f" ({providers.BY_ID[cur['pid']]['name']})" if cur else ""))
                threading.Thread(target=self.fetch_info, args=(up, iface), daemon=True).start()
        if not up:
            return
        b, now = iface_bytes(iface), time.time()
        if b and self.first_bytes:
            ENG.session_bytes = (b[0] - self.first_bytes[0], b[1] - self.first_bytes[1])
        if b and self.last_bytes:
            dt = now - self.last_bytes[2]
            self.rx.append(round((b[0] - self.last_bytes[0]) * 8 / dt / 1e6, 4))
            self.tx.append(round((b[1] - self.last_bytes[1]) * 8 / dt / 1e6, 4))
        if b:
            self.last_bytes = (*b, now)
        if now - self.last_ping >= PING_EVERY and not self.speed_running:
            self.last_ping = now
            p = self.ping(iface)
            self.pings.append(p)
            self.minute["pings"].append(p)
            self.check_quality()
        self.flush_minute()
        if self.speed_due and now >= self.speed_due:
            self.start_speedtest()

    def status(self):
        st = settings()
        state = ("connected" if ENG.up else "auth_failed" if ENG.auth_error
                 else "setup" if ENG.problem and st["enabled"] else "connecting" if st["enabled"] else "off")
        recent = list(self.pings)[-PING_WINDOW:]
        cur = ENG.cur if st["enabled"] else None
        acc = next((a for a in accounts() if a["id"] == st["account"]), None)
        with self.lock:
            events = list(self.events)
        sb = ENG.session_bytes if ENG.up else None
        return {
            "state": state, "error": ENG.auth_error or ENG.problem,
            "provider": st["provider"], "mode": st["mode"], "account": acc["user"] if acc else None,
            "server": cur["srv"] if cur else None, "server_provider": cur["pid"] if cur else None,
            "pick": cur["why"] if cur else "", "since": self.up, "iface": ENG.iface,
            "info": self.info, "session_bytes": sb,
            "rx": list(self.rx), "tx": list(self.tx), "pings": list(self.pings),
            "loss": sum(p is None for p in recent), "window": len(recent),
            "speed": self.speed, "speed_running": self.speed_running,
            "settings": {k: st[k] for k in ("auto", "max_ping", "min_mbps", "killswitch")},
            "direct": bool(NET.direct), "blocked": NET.blocked(), "events": events,
            "ports": {"web": PORT, "socks": SOCKS_PORT, "http": HTTP_PROXY_PORT}, "host": net.HOST, "dns": NET.dns,
            "servers_ver": providers.version(st["provider"]) if st["provider"] else 0,
            "updating": self.updating,
        }


MON = Monitor()


# ------------------------------------------------------------------ actions

def start_update(pid):
    if pid in MON.updating:
        return

    def run():
        MON.updating[pid] = "téléchargement de la liste…"
        try:
            n = providers.update(pid)
            MON.event("info", f"{providers.BY_ID[pid]['name']} : liste à jour, {n} serveurs")
            ENG.wake.set()
        except Exception as e:
            MON.event("error", f"{providers.BY_ID[pid]['name']} : mise à jour impossible ({e})")
        finally:
            MON.updating.pop(pid, None)
    threading.Thread(target=run, daemon=True).start()


def valid_mode(pid, mode):
    if mode in ("smart", "random"):
        return True
    if re.fullmatch(r"cc:[A-Z]{2}", mode):
        return any(s["cc"] == mode[3:] for s in providers.servers(pid))
    if mode.startswith("srv:"):
        return any(s["id"] == mode[4:] for s in providers.servers(pid))
    return False


def act(a, body):
    """Exécute une action de l'interface ; renvoie (ok, message)."""
    st = settings()
    pid = body.get("id") if isinstance(body.get("id"), str) else None
    if a in ("provider", "update", "import", "clear") and pid not in providers.BY_ID:
        return False, "fournisseur inconnu"

    if a == "provider":
        if pid == st["provider"]:
            return True, "Déjà sélectionné"
        acc = next((x for x in accounts() if x["provider"] == pid), None)
        save_settings(provider=pid, mode="smart", account=acc["id"] if acc else None)
        if providers.BY_ID[pid]["kind"] == "download" and not providers.servers(pid):
            start_update(pid)
        if st["enabled"]:
            ENG.restart("manuel")
        return True, f"{providers.BY_ID[pid]['name']} sélectionné"
    if a == "use":
        mode = str(body.get("mode", ""))
        if not st["provider"] or not valid_mode(st["provider"], mode):
            return False, "choix invalide"
        save_settings(mode=mode)
        ENG.restart("manuel")
        MON.event("info", f"choix : {mode}")
        return True, "Connexion…"
    if a == "next":
        ENG.restart("manuel")
        MON.event("info", "reconnexion demandée")
        return True, "Reconnexion…"
    if a == "on":
        ENG.on()
        MON.event("info", "connexion demandée")
        return True, "Connexion…"
    if a == "off":
        ENG.off()
        MON.event("info", "déconnecté")
        return True, "Déconnecté"
    if a == "speedtest":
        MON.start_speedtest()
        return True, "Test de vitesse lancé"
    if a == "settings":
        try:
            kw = {}
            if "auto" in body:
                kw["auto"] = bool(body["auto"])
            if "max_ping" in body:
                kw["max_ping"] = max(20, min(2000, int(body["max_ping"])))
            if "min_mbps" in body:
                kw["min_mbps"] = max(0, min(10000, float(body["min_mbps"])))
            if body.get("killswitch") in ("between", "always"):
                kw["killswitch"] = body["killswitch"]
        except (TypeError, ValueError):
            return False, "valeurs invalides"
        save_settings(**kw)
        return True, "Réglages enregistrés"
    if a == "update":
        start_update(pid)
        return True, "Mise à jour lancée"
    if a == "import":
        files = body.get("files")
        if not isinstance(files, list) or not files:
            return False, "aucun fichier"
        try:
            ups = [(str(f["name"]), base64.b64decode(f["data"], validate=True)) for f in files]
            n = providers.import_files(pid, ups)
        except Exception as e:
            return False, f"import impossible : {e}"
        if not n:
            return False, "aucune config OpenVPN (.ovpn) ou WireGuard (.conf) reconnue"
        ENG.wake.set()
        MON.event("info", f"{providers.BY_ID[pid]['name']} : {n} serveur{'s' if n > 1 else ''} importé{'s' if n > 1 else ''}")
        return True, f"{n} serveur{'s' if n > 1 else ''} ajouté{'s' if n > 1 else ''}"
    if a == "clear":
        providers.clear(pid)
        if pid == st["provider"] and st["enabled"]:
            ENG.restart("manuel")
        return True, "Liste vidée"
    if a == "account_add":
        p, user, pw = body.get("provider"), str(body.get("user", "")).strip(), str(body.get("pass", ""))
        if p not in providers.BY_ID or not user or not pw or "\n" in user + pw or len(user + pw) > 512:
            return False, "compte invalide"
        accs = accounts()
        acc = {"id": engine.new_account_id(), "provider": p, "user": user, "pass": pw}
        save_accounts(accs + [acc])
        save_settings(provider=p, account=acc["id"], **({"mode": "smart"} if p != st["provider"] else {}))
        if providers.BY_ID[p]["kind"] == "download" and not providers.servers(p):
            start_update(p)
        ENG.restart("manuel")
        return True, f"Compte {user} enregistré, connexion…"
    if a == "account_use":
        acc = next((x for x in accounts() if x["id"] == body.get("aid")), None)
        if not acc:
            return False, "compte inconnu"
        save_settings(provider=acc["provider"], account=acc["id"],
                      **({"mode": "smart"} if acc["provider"] != st["provider"] else {}))
        ENG.restart("manuel")
        return True, "Compte changé, reconnexion…"
    if a == "account_del":
        accs = accounts()
        rest = [x for x in accs if x["id"] != body.get("aid")]
        if len(rest) == len(accs):
            return False, "compte inconnu"
        save_accounts(rest)
        if st["account"] == body.get("aid"):
            nxt = next((x for x in rest if x["provider"] == st["provider"]), None)
            save_settings(account=nxt["id"] if nxt else None)
        return True, "Compte supprimé"
    return False, "requête invalide"


def providers_json():
    st = settings()
    accs = accounts()
    out = []
    for p in providers.CATALOG:
        srvs = providers.servers(p["id"])
        out.append({**{k: p.get(k) for k in ("id", "name", "kind", "help", "docs")},
                    "servers": len(srvs), "countries": len({s["cc"] for s in srvs if s["cc"]}),
                    "wireguard": sum(s["type"] == "wireguard" for s in srvs),
                    "version": providers.version(p["id"]), "active": p["id"] == st["provider"],
                    "updating": MON.updating.get(p["id"])})
    return {"providers": out, "accounts": [{"id": a["id"], "provider": a["provider"], "user": a["user"],
                                            "active": a["id"] == st["account"]} for a in accs]}


def stats_json():
    st = settings()
    if not st["provider"]:
        return {}
    c = learn.db()
    try:
        out = learn.stats(c, f"{st['provider']}/", st["max_ping"])
    finally:
        c.close()
    known = {s["id"] for s in providers.servers(st["provider"])}
    out["untested"] = len(known - set(out["servers"]))
    return out


# ------------------------------------------------------------------ HTTP

class H(BaseHTTPRequestHandler):
    def send(self, code, body, ctype="application/json"):
        b = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def authorized(self):
        if not PASSWORD:
            return True
        h = self.headers.get("Authorization", "")
        try:
            _, pw = base64.b64decode(h[6:]).decode().split(":", 1) if h.startswith("Basic ") else ("", "")
        except Exception:
            pw = ""
        if hmac.compare_digest(pw.encode(), PASSWORD.encode()):
            return True
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Hydra VPN"')
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False

    def do_GET(self):
        if not self.authorized():
            return
        u = urlsplit(self.path)
        if u.path == "/":
            self.send(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
        elif u.path == "/api/status":
            self.send(200, json.dumps(MON.status()))
        elif u.path == "/api/providers":
            self.send(200, json.dumps(providers_json()))
        elif u.path == "/api/servers":
            pid = parse_qs(u.query).get("p", [""])[0]
            self.send(200, json.dumps(providers.servers(pid) if pid in providers.BY_ID else []))
        elif u.path == "/api/stats":
            self.send(200, json.dumps(stats_json()))
        elif u.path == "/api/log":
            self.send(200, "\n".join(ENG.log), "text/plain; charset=utf-8")
        else:
            self.send(404, '{"error":"introuvable"}')

    def do_POST(self):
        if not self.authorized():
            return
        # Anti-CSRF : JSON obligatoire (impossible en formulaire inter-sites sans pré-vol) + même origine.
        origin = self.headers.get("Origin")
        if (origin and urlsplit(origin).netloc != self.headers.get("Host")) \
                or not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return self.send(403, '{"error":"refusé"}')
        m = re.fullmatch(r"/api/(\w+)", self.path)
        if not m:
            return self.send(404, '{"error":"introuvable"}')
        limit = MAX_IMPORT if m.group(1) == "import" else 8192
        n = int(self.headers.get("Content-Length") or 0)
        if n > limit:
            return self.send(413, '{"ok":false,"msg":"trop volumineux"}')
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
            assert isinstance(body, dict)
        except Exception:
            return self.send(400, '{"error":"JSON invalide"}')
        ok, msg = act(m.group(1), body)
        self.send(200 if ok else 400, json.dumps({"ok": ok, "msg": msg}))

    def log_message(self, *a):
        pass


def http_proxy():
    """tinyproxy (proxy HTTP/HTTPS), relancé s'il s'arrête."""
    conf = Path("/run/hydra-vpn/tinyproxy.conf")
    conf.parent.mkdir(parents=True, exist_ok=True)
    conf.write_text(f"Port {HTTP_PROXY_PORT}\nListen 0.0.0.0\nTimeout 600\nMaxClients 200\nDisableViaHeader Yes\n"
                    "LogLevel Error\n")
    while True:
        subprocess.run(["tinyproxy", "-d", "-c", str(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(3)


def main():
    global ENG
    if sys.argv[1:] == ["--cleanup"]:            # ExecStopPost du service : remet le réseau du PC comme avant
        net.cleanup()
        return
    providers.ROOT.mkdir(parents=True, exist_ok=True)
    NET.setup(DNS)
    providers.GATE = (NET.allow_fetch, NET.close_fetch)
    ENG = engine.Engine(NET, EVENTS)
    MON.event("info", "Hydra VPN démarré")
    st = settings()
    if st["provider"] and providers.BY_ID.get(st["provider"], {}).get("kind") == "download" \
            and not providers.servers(st["provider"]):
        start_update(st["provider"])
    threading.Thread(target=ENG.loop, daemon=True).start()
    threading.Thread(target=MON.loop, daemon=True).start()
    if not net.HOST:                         # sur le PC tout passe déjà par le tunnel : pas besoin de proxys
        threading.Thread(target=http_proxy, daemon=True).start()
        threading.Thread(target=socks.serve, args=("0.0.0.0", SOCKS_PORT), daemon=True).start()
    ThreadingHTTPServer((LISTEN, PORT), H).serve_forever()


if __name__ == "__main__":
    main()
