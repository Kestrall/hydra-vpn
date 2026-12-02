"""Mémoire et apprentissage des serveurs (SQLite, stdlib uniquement).

Enregistre chaque tentative de connexion (session), un résumé par minute (ping médian, pertes, octets)
et chaque test de vitesse. En tire une note par serveur et choisit le prochain serveur :
- 80-90 % du temps parmi les meilleurs (tirage pondéré par la note, pour ne pas s'enfermer sur un seul) ;
- le reste du temps, découverte d'un serveur jamais ou peu testé, pour continuer à apprendre.
Les mesures récentes comptent plus (demi-vie 14 jours) : un serveur qui se dégrade perd sa place.

Un serveur est identifié par « fournisseur/serveur » (ex. nordvpn/fr1267) : chaque fournisseur a ses notes.
"""
import random
import sqlite3
import time

from providers import DATA

DB = DATA / "stats.db"
HALF_LIFE = 14 * 86400
WINDOW = 60 * 86400                        # au-delà, les mesures ne comptent plus pour la note
KEEP_MINUTES = 180 * 86400                 # rétention du détail minute
BAD = {"ping", "perte", "debit", "echec", "coupure", "auth"}   # fins de session comptées comme échec
NEUTRAL = {"manuel", "arret", "inconnu", "maj"}
BLOCKS = ["nuit (0-6 h)", "matin (6-12 h)", "après-midi (12-18 h)", "soir (18-24 h)"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions(id INTEGER PRIMARY KEY, server TEXT NOT NULL, account TEXT, start INT NOT NULL,
  up INT, end INT, reason TEXT, mode TEXT, pick TEXT, rx INT DEFAULT 0, tx INT DEFAULT 0, UNIQUE(server, start));
CREATE TABLE IF NOT EXISTS minutes(session INT NOT NULL, t INT NOT NULL, ping REAL, loss INT, n INT, rx INT, tx INT);
CREATE TABLE IF NOT EXISTS speeds(session INT NOT NULL, t INT NOT NULL, mbps REAL NOT NULL);
CREATE INDEX IF NOT EXISTS i_sess ON sessions(server, start);
CREATE INDEX IF NOT EXISTS i_min ON minutes(session);
CREATE INDEX IF NOT EXISTS i_spd ON speeds(session);
"""


def db():
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB, timeout=10, check_same_thread=False)
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript(SCHEMA)
    return c


def block(t):
    return time.localtime(t).tm_hour // 6


# ------------------------------------------------------------------ note par serveur

def scores(c, prefix, max_ping, now=None):
    """Note 0-100 par serveur du fournisseur `prefix` (« nordvpn/ ») + détails. Serveur sans mesure : absent."""
    now = now or time.time()
    since = now - WINDOW
    w = lambda t: 0.5 ** ((now - t) / HALF_LIFE)
    cur_block = block(now)
    like = prefix + "%"
    out = {}
    new = lambda: {"ok": 0.0, "tot": 0.0, "n": 0, "fails": 0, "sp": [], "pg": [], "last": 0}

    for server, start, up, end, reason in c.execute(
            "SELECT server, start, up, end, reason FROM sessions WHERE start > ? AND reason IS NOT NULL "
            "AND server LIKE ?", (since, like)):
        d = out.setdefault(server, new())
        d["last"] = max(d["last"], start)
        if up and end and end - up > 3600:          # a tenu plus d'une heure : réussite, quelle que soit la fin
            reason = "inconnu"
        if reason in NEUTRAL and up:
            d["ok"] += w(start); d["tot"] += w(start); d["n"] += 1
        elif reason in BAD:
            d["tot"] += w(start); d["n"] += 1; d["fails"] += 1
    # session en cours (sans fin) : compte comme réussite si établie
    for server, start in c.execute("SELECT server, start FROM sessions WHERE end IS NULL AND up IS NOT NULL "
                                   "AND server LIKE ?", (like,)):
        d = out.setdefault(server, new())
        d["ok"] += w(start); d["tot"] += w(start); d["n"] += 1; d["last"] = max(d["last"], start)

    for server, t, mbps in c.execute(
            "SELECT s.server, p.t, p.mbps FROM speeds p JOIN sessions s ON s.id=p.session "
            "WHERE p.t > ? AND s.server LIKE ?", (since, like)):
        if server in out:
            out[server]["sp"].append((t, mbps))
    for server, t, ping in c.execute(
            "SELECT s.server, m.t, m.ping FROM minutes m JOIN sessions s ON s.id=m.session "
            "WHERE m.t > ? AND m.ping IS NOT NULL AND s.server LIKE ?", (since, like)):
        if server in out:
            out[server]["pg"].append((t, ping))

    def wmean(pairs):
        tw = sum(w(t) for t, _ in pairs)
        return sum(w(t) * v for t, v in pairs) / tw if tw else None

    best_speed = max([wmean(d["sp"]) or 0 for d in out.values()] + [50])
    res = {}
    for server, d in out.items():
        if d["n"] == 0:                       # jamais réellement testé : pas de note
            continue
        speed = wmean(d["sp"])
        here = [(t, v) for t, v in d["sp"] if block(t) == cur_block]
        speed_now = wmean(here) if len(here) >= 3 else speed      # l'heure compte si assez de mesures
        ping = wmean(d["pg"])
        rel = (d["ok"] + 1) / (d["tot"] + 2)                      # prior : 1 succès, 1 échec
        sp = min(1.0, speed_now / best_speed) if speed_now is not None else 0.5
        pg = max(0.0, min(1.0, (max_ping - ping) / (max_ping - 20))) if ping is not None else 0.5
        res[server] = {"score": round(100 * rel * (0.6 * sp + 0.4 * pg), 1), "reliability": round(rel * 100),
                       "speed": round(speed, 1) if speed is not None else None,
                       "speed_now": round(speed_now, 1) if speed_now is not None else None,
                       "ping": round(ping) if ping is not None else None, "sessions": d["n"], "fails": d["fails"],
                       "tests": len(d["sp"]), "last": d["last"]}
    return res


def pick(c, prefix, candidates, bad, max_ping):
    """Choisit parmi `candidates` (clés « fournisseur/serveur »). Renvoie (clé, raison lisible)."""
    cand = [s for s in candidates if s not in bad] or list(candidates)
    sc = scores(c, prefix, max_ping)
    known = sorted((s for s in cand if s in sc and sc[s]["sessions"] >= 2), key=lambda s: -sc[s]["score"])
    fresh = [s for s in cand if s not in sc or sc[s]["sessions"] < 2]
    explore = 0.2 if fresh else 0.1
    if not known or random.random() < explore:
        if fresh:
            return random.choice(fresh), "découverte (serveur encore peu testé)"
        s = min(cand, key=lambda x: sc.get(x, {}).get("last", 0))   # revisite le plus ancien
        return s, "revisite (pas essayé depuis longtemps)"
    top = known[:5]
    s = random.choices(top, weights=[max(sc[x]["score"], 1) ** 2 for x in top])[0]
    return s, f"favori n°{top.index(s) + 1} (note {sc[s]['score']:.0f}/100)"


# ------------------------------------------------------------------ statistiques / motifs

def eta2(groups):
    """Part de la variance expliquée par le regroupement (0-1). groups : {clé: [valeurs]}."""
    vals = [v for g in groups.values() for v in g]
    if len(vals) < 2:
        return None
    m = sum(vals) / len(vals)
    tot = sum((v - m) ** 2 for v in vals)
    if tot == 0:
        return None
    between = sum(len(g) * (sum(g) / len(g) - m) ** 2 for g in groups.values() if g)
    return between / tot


def stats(c, prefix, max_ping):
    like = prefix + "%"
    sc = scores(c, prefix, max_ping)
    rows = c.execute("SELECT s.server, p.t, p.mbps FROM speeds p JOIN sessions s ON s.id=p.session "
                     "WHERE s.server LIKE ?", (like,)).fetchall()
    by_srv, by_blk = {}, {}
    for server, t, mbps in rows:
        by_srv.setdefault(server, []).append(mbps)
        by_blk.setdefault(block(t), []).append(mbps)
    # effet heure à serveur constant : écarts au débit moyen de chaque serveur
    srv_mean = {s: sum(v) / len(v) for s, v in by_srv.items()}
    resid_blk = {}
    for server, t, mbps in rows:
        resid_blk.setdefault(block(t), []).append(mbps - srv_mean[server])
    e_srv, e_blk = eta2(by_srv), eta2(resid_blk)
    verdict = None
    if len(rows) >= 20 and len(by_srv) >= 3 and e_srv is not None:
        hour = e_blk or 0
        rnd = max(0.0, 1 - e_srv - hour * (1 - e_srv))
        verdict = {"server": round(e_srv * 100), "hour": round(hour * (1 - e_srv) * 100), "random": round(rnd * 100)}
    tot = c.execute("SELECT COUNT(*), MIN(start), SUM(rx), SUM(tx) FROM sessions WHERE server LIKE ?",
                    (like,)).fetchone()
    blocks = [{"label": BLOCKS[b], "mbps": round(sum(v) / len(v), 1), "n": len(v)} for b, v in sorted(by_blk.items())]
    return {"servers": {k[len(prefix):]: v for k, v in sc.items()}, "verdict": verdict, "tests": len(rows),
            "sessions": tot[0], "since": tot[1], "rx": tot[2] or 0, "tx": tot[3] or 0, "blocks": blocks}


def purge(c):
    c.execute("DELETE FROM minutes WHERE t < ?", (time.time() - KEEP_MINUTES,))
