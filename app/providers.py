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
import tempfile
import time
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

ISO = set("""ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bv bw by
bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg eh er es et fi fj fk fm fo fr ga gb
gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki
km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz
na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si
sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug um us uy uz va vc ve vg vi vn
vu wf ws ye yt za zm zw""".split())
ALIAS = {"uk": "gb"}
# noms anglais (sans espaces) utilisés dans les fichiers FastestVPN et PIA
NAMES = {n.replace(" ", ""): cc for n, cc in (l.rsplit(" ", 1) for l in """albania al|algeria dz|andorra ad|argentina ar
|armenia am|australia au|austria at|bahamas bs|bangladesh bd|belgium be|bolivia bo|bosnia and herzegovina ba|brazil br
|bulgaria bg|cambodia kh|canada ca|chile cl|china cn|colombia co|costa rica cr|croatia hr|cyprus cy|czech republic cz
|czechia cz|denmark dk|ecuador ec|egypt eg|estonia ee|finland fi|france fr|georgia ge|germany de|greece gr|greenland gl
|guatemala gt|hong kong hk|hungary hu|iceland is|india in|indonesia id|ireland ie|isle of man im|israel il|italy it
|japan jp|kazakhstan kz|latvia lv|liechtenstein li|lithuania lt|luxembourg lu|macao mo|malaysia my|malta mt|mexico mx
|moldova md|monaco mc|mongolia mn|montenegro me|morocco ma|nepal np|netherlands nl|new zealand nz|nigeria ng
|north macedonia mk|norway no|panama pa|peru pe|philippines ph|poland pl|portugal pt|qatar qa|romania ro|russia ru
|saudi arabia sa|serbia rs|singapore sg|slovakia sk|slovenia si|south africa za|south korea kr|spain es|sri lanka lk
|sweden se|switzerland ch|taiwan tw|thailand th|turkey tr|ukraine ua|united arab emirates ae|united kingdom gb|uk gb
|united states us|usa us|uruguay uy|venezuela ve|vietnam vn""".replace("\n", "").split("|"))}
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


def update(pid):
    """Télécharge la liste officielle (zip de configs) et remplace l'ancienne. Renvoie le nombre de serveurs."""
    p = BY_ID[pid]
    if p["kind"] != "download":
        raise ValueError("ce fournisseur s'importe à la main")
    req = urllib.request.Request(p["url"], headers={"User-Agent": "hydra-vpn"})
    buf = io.BytesIO()
    with urllib.request.urlopen(req, timeout=60) as r:
        while chunk := r.read(1 << 20):
            buf.write(chunk)
            if buf.tell() > MAX_DOWNLOAD:
                raise ValueError("téléchargement trop gros")
    rx = re.compile(p["match"])
    d = path(pid)
    d.mkdir(parents=True, exist_ok=True)
    new = Path(tempfile.mkdtemp(dir=d, prefix="files."))
    items, seen = [], set()
    with zipfile.ZipFile(buf) as z:
        for info in _safe_members(z):
            base = Path(info.filename).name
            m = rx.match(info.filename)
            if m:
                sid = m.group("id").lower()
                if sid in seen:
                    continue
                seen.add(sid)
                g = m.groupdict()
                cc, city = locate(sid)
                if g.get("cc"):
                    cc = ALIAS.get(g["cc"].lower(), g["cc"].lower()).upper()
                    city = g["city"].replace("-", " ").strip() if g.get("city") else city
                    if g.get("city") and len(city) <= 3:
                        city = city.upper()
                (new / f"{sid}.ovpn").write_bytes(z.read(info))
                items.append({"id": sid, "cc": cc, "city": city, "file": f"files/{sid}.ovpn", "type": "openvpn"})
            elif EXTRA.search(base) and "/" not in info.filename.strip("/"):
                (new / base).write_bytes(z.read(info))
    if len(items) < 5:
        shutil.rmtree(new, ignore_errors=True)
        raise ValueError(f"liste suspecte ({len(items)} serveurs) : le format du fournisseur a peut-être changé")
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
