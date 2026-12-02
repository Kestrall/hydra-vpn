"""Fournisseurs VPN : catalogue (providers.json), listes de serveurs téléchargées ou importées.

Chaque fournisseur a son dossier /data/providers/<id>/ :
  servers.json   [{"id", "cc", "city", "file", "type"}]   (file relatif au dossier, type openvpn|wireguard)
  files/         configs officielles (téléchargement) ou un sous-dossier par import
"""
import io
import json
import os
import re
import shutil
import socket
import ssl
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).parent
DATA = Path(os.environ.get("HYDRA_DATA", "/data"))
ROOT = DATA / "providers"
CATALOG = json.loads((HERE / "providers.json").read_text())
BY_ID = {p["id"]: p for p in CATALOG}

MAX_DOWNLOAD = 150 * 2**20         # NordVPN : ~66 Mo
MAX_EXTRACT = 120 * 2**20
MAX_FILE = 256 * 2**10             # une config ou un certificat
EXTRA = re.compile(r"\.(crt|pem|key|txt)$", re.I)

ISO_FILE = Path("/usr/share/iso-codes/json/iso_3166-1.json")     # paquet iso-codes
ALIAS = {"uk": "gb"}


def _key(name):
    """'Hong Kong, SAR China' → 'hongkong' : minuscules, sans accents ni ponctuation, avant la virgule."""
    return re.sub(r"[^a-z]", "", name.split(",")[0].lower())


def _names():
    names = {}
    try:
        for c in json.loads(ISO_FILE.read_text())["3166-1"]:
            for k in ("name", "common_name", "official_name"):
                if c.get(k):
                    names.setdefault(_key(c[k]), c["alpha_2"].lower())
    except (OSError, ValueError, KeyError):
        pass
    # formes courtes vues dans les fichiers des fournisseurs
    names.update({"usa": "us", "unitedstates": "us", "uk": "gb", "england": "gb", "unitedkingdom": "gb", "uae": "ae",
                  "czech": "cz", "czechrepublic": "cz", "russia": "ru", "southkorea": "kr", "northkorea": "kp",
                  "vietnam": "vn", "macau": "mo", "macao": "mo", "hongkong": "hk", "taiwan": "tw", "moldova": "md",
                  "turkey": "tr", "iran": "ir", "syria": "sy", "laos": "la", "bolivia": "bo", "venezuela": "ve",
                  "tanzania": "tz", "kosovo": "xk", "netherlands": "nl", "holland": "nl"})
    return names


NAMES = _names()
ISO = set(NAMES.values()) | {"xk"}


def country_code(name):
    """Nom de pays anglais → code ISO majuscule ('' si inconnu)."""
    return NAMES.get(_key(name or ""), "").upper()


GENERIC = {"openvpn", "client", "config", "vpn", "wg0", "wireguard", "profile"}


def path(pid):
    if pid not in BY_ID:
        raise ValueError("fournisseur inconnu")
    return ROOT / pid


_cache = {}


def servers(pid):
    f = path(pid) / "servers.json"
    try:
        mt = f.stat().st_mtime
    except OSError:
        return []
    if _cache.get(pid, (None,))[0] != mt:
        _cache[pid] = (mt, json.loads(f.read_text()))
    return _cache[pid][1]


def version(pid):
    try:
        return int((path(pid) / "servers.json").stat().st_mtime)
    except (OSError, ValueError):
        return 0


def locate(name):
    """Pays et ville à partir d'un nom de serveur : 'us_new_york' → ('US', 'New York'),
    'germany-dus1' → ('DE', 'DUS #1'), 'fr1267' → ('FR', '#1267'). Pays inconnu → ('', nom)."""
    t = [x for x in re.split(r"[-_. ]+", name.lower()) if x]
    cc = num = ""
    rest = t
    for n in range(min(4, len(t)), 0, -1):
        head = "".join(t[:n])
        base = re.sub(r"\d+$", "", head)
        if base in NAMES:
            cc, rest, num = NAMES[base], t[n:], head[len(base):]
            break
    else:
        m = re.fullmatch(r"([a-z]{2})(\d*)", t[0]) if t else None
        if not (m and m.group(1) in ISO | set(ALIAS)):
            return "", name
        cc, rest, num = m.group(1), t[1:], m.group(2)
    city = " ".join(w.upper() if len(w) <= 3 and w.isalpha() and w not in ("via",) else w.capitalize() for w in rest)
    if num:
        city = (city + " " if city else "") + "#" + num
    return ALIAS.get(cc, cc).upper(), city


def kind_of(text):
    if "[Interface]" in text and re.search(r"(?im)^\s*PrivateKey\s*=", text):
        return "wireguard"
    if re.search(r"(?m)^\s*remote\s+\S+", text):
        return "openvpn"
    return None


def needs_auth(pid, srv):
    if srv.get("type") != "openvpn":
        return False
    try:
        return bool(re.search(r"(?m)^\s*auth-user-pass\b", (path(pid) / srv["file"]).read_text(errors="replace")))
    except OSError:
        return False


def _write_index(pid, items):
    d = path(pid)
    items.sort(key=lambda s: (s["cc"] or "~", s["city"], s["id"]))
    tmp = d / "servers.json.tmp"
    tmp.write_text(json.dumps(items, ensure_ascii=False))
    tmp.replace(d / "servers.json")


def _safe_members(z):
    """Entrées d'un zip lisibles sans risque : fichiers seuls, tailles bornées."""
    total = 0
    for info in z.infolist():
        if info.is_dir() or info.file_size > MAX_FILE:
            continue
        total += info.file_size
        if total > MAX_EXTRACT:
            raise ValueError("archive trop volumineuse")
        yield info


# Ouvre le coupe-circuit pour un nom d'hôte le temps d'un téléchargement : (allow(host) → jeton, close(jeton)).
# Branché par main.py sur le réseau ; None hors service (tests).
GATE = None


_PINNED = {}                                     # hôte → IP déjà résolues par le réseau (DNS système bloqué)
_getaddrinfo = socket.getaddrinfo


def _pinned_getaddrinfo(host, port, *a, **kw):
    ips = _PINNED.get(host)
    if ips:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ips]
    return _getaddrinfo(host, port, *a, **kw)


socket.getaddrinfo = _pinned_getaddrinfo


def _open_gate(host):
    ips = GATE[0](host) if GATE and host else []
    if ips:
        _PINNED[host] = ips
    return host, ips


def _close_gate(tok):
    host, ips = tok
    _PINNED.pop(host, None)
    GATE[1](ips)


class _Redirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, opened):
        self.opened = opened

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if GATE:                                     # la redirection (GitHub → codeload…) mène à un autre hôte
            self.opened.append(_open_gate(urllib.parse.urlsplit(newurl).hostname))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch(url, limit=MAX_DOWNLOAD):
    opened = []
    if GATE:
        opened.append(_open_gate(urllib.parse.urlsplit(url).hostname))
    try:
        opener = urllib.request.build_opener(_Redirect(opened))
        req = urllib.request.Request(url, headers={"User-Agent": "hydra-vpn"})
        buf = io.BytesIO()
        with opener.open(req, timeout=60) as r:
            while chunk := r.read(1 << 20):
                buf.write(chunk)
                if buf.tell() > limit:
                    raise ValueError("téléchargement trop gros")
        return buf.getvalue()
    finally:
        for tok in opened:
            _close_gate(tok)


def _from_zip(p, new):
    """Configs d'un zip officiel : celles qui correspondent à `match`, plus les certificats (à n'importe quelle profondeur,
    référencés par leur seul nom depuis les configs)."""
    rx = re.compile(p["match"])
    items, seen = [], set()
    with zipfile.ZipFile(io.BytesIO(_fetch(p["url"]))) as z:
        for info in _safe_members(z):
            base = Path(info.filename).name
            m = rx.match(info.filename)
            if m:
                sid = _slug(m.group("id"))
                if sid in seen:
                    continue
                seen.add(sid)
                g = m.groupdict()
                cc, city = locate(sid)
                if g.get("cc"):
                    cc = ALIAS.get(g["cc"].lower(), g["cc"].lower()).upper()
                    if g.get("city"):
                        city = " ".join(g["city"].replace("-", " ").replace("_", " ").split())
                        city = city.upper() if len(city) <= 3 else city
                (new / f"{sid}.ovpn").write_bytes(z.read(info))
                items.append({"id": sid, "cc": cc, "city": city, "file": f"files/{sid}.ovpn", "type": "openvpn"})
            elif EXTRA.search(base) and not (new / base).exists():
                (new / base).write_bytes(z.read(info))
    meta = p.get("meta")
    if meta:                                     # pays et ville donnés à part par le fournisseur (JSON)
        try:
            rows = json.loads(_fetch(meta["url"], 20 * 2**20))
            for k in meta.get("list", "").split("."):
                rows = rows[k] if k else rows
            info = {str(r[meta["key"]]).split(".")[0].lower(): r for r in rows}
            for it in items:
                r = info.get(it["id"])
                if r:
                    it["cc"] = country_code(r.get(meta["country"], "")) or it["cc"]
                    it["city"] = r.get(meta["city"]) or it["city"]
            # serveurs trop récents pour le JSON : même préfixe de ville (ams-087 → ams-…) que les autres
            by_prefix = {it["id"].split("-")[0]: it for it in items if it["cc"]}
            for it in items:
                ref = by_prefix.get(it["id"].split("-")[0])
                if not it["cc"] and ref:
                    it["cc"], it["city"] = ref["cc"], ref["city"]
        except Exception:
            pass                                 # les serveurs restent utilisables, sans drapeau
    return items


def _from_vpngate(p, new):
    """VPN Gate (université de Tsukuba) : CSV public, une config OpenVPN en base64 par serveur bénévole."""
    import base64
    import csv
    text = _fetch(p["url"], 20 * 2**20).decode("utf-8", "replace")
    lines = [l for l in text.splitlines() if l and not l.startswith("*")]
    items = []
    for row in csv.DictReader(io.StringIO("\n".join(lines).lstrip("#"))):
        try:
            cfg = base64.b64decode(row["OpenVPN_ConfigData_Base64"], validate=True)
        except Exception:
            continue
        if not cfg or len(cfg) > MAX_FILE or kind_of(cfg.decode("utf-8", "replace")) != "openvpn":
            continue
        sid = _slug(row.get("HostName", ""))
        if not sid or any(i["id"] == sid for i in items):
            continue
        (new / f"{sid}.ovpn").write_bytes(cfg)
        speed = row.get("Speed", "")
        city = f"≈ {int(speed) / 1e6:.0f} Mbit/s" if speed.isdigit() else sid
        items.append({"id": sid, "cc": (row.get("CountryShort") or "").upper()[:2], "city": city,
                      "file": f"files/{sid}.ovpn", "type": "openvpn"})
    return items


def _from_riseup(p, new):
    """Riseup VPN (association Riseup, LEAP) : gratuit, sans compte. Liste des passerelles + certificat client anonyme
    (valable environ un mois : la liste est renouvelée avant, voir « refresh_days »)."""
    import hashlib
    ca = _fetch(p["ca"], 64 * 2**10).decode()
    der = ssl.PEM_cert_to_DER_cert(ca)
    if hashlib.sha256(der).hexdigest() != p["ca_sha256"]:
        raise ValueError("certificat de Riseup inattendu : mise à jour refusée")
    eip = json.loads(_fetch(p["url"], 2**20))
    cert = _fetch(p["cert"], 64 * 2**10).decode()
    key = re.search(r"-----BEGIN (?:RSA )?PRIVATE KEY-----.+?-----END (?:RSA )?PRIVATE KEY-----", cert, re.S)
    crt = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", cert, re.S)
    if not (key and crt):
        raise ValueError("certificat client Riseup illisible")
    o = eip.get("openvpn_configuration", {})
    locs = eip.get("locations", {})
    items = []
    for g in eip.get("gateways", []):
        ovpn = next((t for t in g.get("capabilities", {}).get("transport", []) if t.get("type") == "openvpn"), None)
        ip = g.get("ip_address", "")
        if not ovpn or not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip):
            continue
        sid = _slug(g.get("host", ip).split(".")[0])
        remotes = [f"remote {ip} {port} {proto}\n" for proto, port in (("udp", "1194"), ("tcp", "80"))
                   if proto in ovpn.get("protocols", []) and port in ovpn.get("ports", [])]
        if not remotes:
            continue
        cfg = ("client\ndev tun\nnobind\npersist-key\ntls-client\nremote-cert-tls server\n" + "".join(remotes)
               + "".join(f"{k} {o[k]}\n" for k in ("cipher", "auth", "tls-cipher", "tls-version-min") if o.get(k))
               + f"<ca>\n{ca.strip()}\n</ca>\n<cert>\n{crt.group(0)}\n</cert>\n<key>\n{key.group(0)}\n</key>\n")
        f = new / f"{sid}.ovpn"
        f.write_text(cfg)
        f.chmod(0o600)
        loc = locs.get(g.get("location", ""), {})
        items.append({"id": sid, "cc": loc.get("country_code", "").upper(), "city": loc.get("name", g.get("location", "")),
                      "file": f"files/{sid}.ovpn", "type": "openvpn"})
    return items


FORMATS = {"vpngate": _from_vpngate, "riseup": _from_riseup}


def update(pid):
    """Télécharge la liste officielle et remplace l'ancienne. Renvoie le nombre de serveurs."""
    p = BY_ID[pid]
    if p["kind"] != "download":
        raise ValueError("ce fournisseur s'importe à la main")
    d = path(pid)
    d.mkdir(parents=True, exist_ok=True)
    new = Path(tempfile.mkdtemp(dir=d, prefix="files."))
    try:
        items = FORMATS.get(p.get("format"), _from_zip)(p, new)
        if len(items) < p.get("min", 5):
            raise ValueError(f"liste suspecte ({len(items)} serveurs) : le format du fournisseur a peut-être changé")
    except Exception:
        shutil.rmtree(new, ignore_errors=True)
        raise
    old = d / "files"
    trash = d / f"old.{int(time.time())}"
    if old.exists():
        old.rename(trash)
    new.rename(old)
    _write_index(pid, items)
    shutil.rmtree(trash, ignore_errors=True)
    return len(items)


def _slug(s):
    return re.sub(r"[^a-z0-9-]+", "-", s.lower()).strip("-")[:48] or "serveur"


def import_files(pid, uploads):
    """uploads : [(nom, octets)] de .ovpn, .conf ou .zip. Chaque envoi va dans son propre sous-dossier
    (les certificats d'un zip CyberGhost portent tous le même nom). Renvoie le nombre de serveurs ajoutés."""
    if BY_ID[pid]["kind"] != "import":
        raise ValueError("ce fournisseur se met à jour par téléchargement")
    d = path(pid)
    (d / "files").mkdir(parents=True, exist_ok=True)
    items = list(servers(pid))
    ids = {s["id"] for s in items}
    added = 0
    for name, blob in uploads:
        group = {}                                        # nom de fichier → octets
        if name.lower().endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(blob)) as z:
                for info in _safe_members(z):
                    base = Path(info.filename).name
                    if base and not base.startswith("."):
                        group[base] = z.read(info)
        elif len(blob) <= MAX_FILE:
            group[Path(name).name] = blob
        configs = {}
        for base, data in group.items():
            if base.lower().endswith((".ovpn", ".conf")):
                text = data.decode("utf-8", "replace")
                k = kind_of(text)
                if k:
                    configs[base] = k
        if not configs:
            continue
        folder = d / "files" / f"{_slug(Path(name).stem)}-{int(time.time() * 1000) % 10**8}"
        folder.mkdir()
        for base, data in group.items():
            if base.lower().endswith((".ovpn", ".conf")) and base not in configs:
                continue
            if base.lower().endswith((".ovpn", ".conf")) or EXTRA.search(base):
                f = folder / _slug_file(base)
                f.write_bytes(data)
                f.chmod(0o600)                            # clés WireGuard / clés client
        for base, k in configs.items():
            stem = Path(base).stem
            if stem.lower() in GENERIC or len(configs) == 1 and len(stem) < 3:
                stem = Path(name).stem
            sid = base_id = _slug(stem)
            i = 2
            while sid in ids:
                sid, i = f"{base_id}-{i}", i + 1
            ids.add(sid)
            cc, city = locate(re.sub(r"\.(protonvpn|udp|tcp|net|com).*$", "", stem.lower()))
            items.append({"id": sid, "cc": cc, "city": city or stem,
                          "file": str((folder / _slug_file(base)).relative_to(d)), "type": k})
            added += 1
    if added:
        _write_index(pid, items)
    return added


def _slug_file(base):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", base).lstrip(".") or "fichier"


def clear(pid):
    d = path(pid)
    for x in ("files", "servers.json"):
        p = d / x
        if p.is_dir():
            shutil.rmtree(p, ignore_errors=True)
        elif p.exists():
            p.unlink()
    _cache.pop(pid, None)
