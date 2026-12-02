# Taupe

*Creuse ton tunnel, chez n’importe quel VPN.*

Un client VPN **pour n'importe quel fournisseur**, piloté par une page web, qui tourne dans un conteneur Docker.
On choisit son fournisseur dans un menu, on ajoute un ou plusieurs comptes, et Taupe s'occupe du reste :
il choisit le serveur, apprend lesquels sont bons, change seul de serveur quand la qualité baisse, et ne laisse
**jamais** rien sortir hors du tunnel pendant une coupure.

## Installation

Il faut Docker (Docker Desktop sur Windows et macOS, Docker Engine sur Linux).

```sh
git clone <ce dépôt> taupe
cd taupe
docker compose up -d
```

Ouvre ensuite **http://localhost:8080**, choisis ton fournisseur, puis ajoute ton compte.

## Fournisseurs

| Fournisseur | Liste des serveurs | Identifiants à saisir |
|---|---|---|
| FastestVPN | téléchargée automatiquement | ceux de ton compte |
| NordVPN | téléchargée automatiquement (7 000+ serveurs) | **identifiants de service** (Nord Account → configuration manuelle), pas ton email |
| Surfshark | téléchargée automatiquement | **identifiants de service** de la configuration manuelle |
| Private Internet Access | téléchargée automatiquement | identifiant p1234567 et mot de passe |
| IPVanish | téléchargée automatiquement | ceux de ton compte |
| Proton VPN | fichiers .ovpn ou .conf à importer | identifiants OpenVPN / IKEv2 (pas ton login) ; aucun pour WireGuard |
| CyberGhost | zip « Configurer un appareil » à importer | identifiant et mot de passe générés pour l'appareil |
| Mullvad | zip WireGuard à importer | aucun |
| Autre | n'importe quels .ovpn / .conf, seuls ou en zip | si les fichiers le demandent |

La page du fournisseur indique où trouver les identifiants. On peut enregistrer **plusieurs comptes, chez plusieurs
fournisseurs**. Si un compte est refusé par 3 serveurs différents, Taupe passe au compte suivant, du même
fournisseur d'abord, puis d'un autre.

Pour ajouter un fournisseur qui publie un zip de configs, il suffit d'une entrée dans `app/providers.json`
(adresse du zip et expression régulière qui repère les fichiers UDP).

## Faire passer son trafic par le VPN

Le VPN tourne dans le conteneur. Rien ne change sur le PC tant qu'on n'utilise pas l'un de ces moyens :

- **Proxy SOCKS5** `127.0.0.1:1080` : navigateur, client torrent… Active « DNS via le proxy » (socks5h).
- **Proxy HTTP/HTTPS** `127.0.0.1:8888` : réglages proxy du système ou du navigateur, `https_proxy=…`.
- **Autres conteneurs** : `network_mode: "container:taupe"`, ou `network_mode: "service:taupe"` dans ce
  même `docker-compose.yml`. Tout leur trafic passe par le tunnel, coupe-circuit compris.

## Ce que fait Taupe

- **Modes** : 🧠 intelligent (par défaut), 🎲 hasard pur, un pays, ou un serveur fixe.
- **Apprentissage** (SQLite, `data/stats.db`) : chaque connexion et sa raison de fin, le ping et les octets
  minute par minute, et des tests de vitesse. Chaque serveur reçoit une note sur 100 (fiabilité × débit et ping),
  où les mesures récentes comptent plus. En mode intelligent, la connexion se fait 80 à 90 % du temps parmi le
  top 5, et le reste du temps sur un serveur à découvrir.
- **Bascule automatique** : ping médian trop haut sur 30 s, au moins 50 % de pertes, ou deux tests de vitesse
  sous le seuil. Le serveur est alors écarté 30 min et un autre est choisi.
- **Coupe-circuit** (nftables, dans le conteneur) : seul le serveur VPN en cours est joignable hors tunnel.
  - « Entre serveurs » (par défaut) : rien ne sort pendant une panne ou une bascule ; si tu coupes le VPN
    toi-même, les proxys sortent en direct.
  - « Toujours » : jamais de sortie directe.
- **DNS** : les proxys résolvent par le tunnel (1.1.1.1 et 9.9.9.9, réglables avec `TAUPE_DNS`). Seule
  l'adresse du serveur VPN est cherchée hors tunnel, avant la connexion.
- **IPv6** est coupé dans le conteneur, donc aucune fuite par là.
- **OpenVPN et WireGuard**. Les configs importées sont nettoyées : directives qui lancent des scripts,
  fichiers hors du dossier, réglages qui casseraient le routage.

## Réglages (variables d'environnement)

| Variable | Défaut | Rôle |
|---|---|---|
| `TAUPE_PASSWORD` | vide | mot de passe de la page (identifiant libre). **Conseillé** si tu ouvres les ports au réseau local |
| `TAUPE_DNS` | `1.1.1.1 9.9.9.9` | DNS utilisés par le tunnel |
| `TZ` | `Europe/Paris` | fuseau, pour les statistiques par moment de la journée |

Par défaut, les ports ne sont ouverts qu'à ce PC (`127.0.0.1`). Pour partager les proxys avec le réseau local,
remplace `127.0.0.1:` par `0.0.0.0:` dans `docker-compose.yml` **et** mets un mot de passe.

## Données

Tout est dans `./data` : `accounts.json` (identifiants, lisibles par root uniquement), `settings.json`,
les listes de serveurs et `stats.db`. Pour repartir de zéro : `docker compose down`, puis supprime `data/`.

## Limites

- WireGuard a besoin du module noyau `wireguard` sur la machine hôte. Il est présent sur les noyaux Linux récents
  et dans Docker Desktop.
- Le proxy SOCKS5 gère CONNECT (TCP), pas l'UDP.
- Fournisseurs à import manuel : pense à réimporter si le fournisseur change ses serveurs.
