<div align="center">

<img src="docs/logo.svg" width="96" alt="Hydra VPN">

# Hydra VPN

**Une tête tombe, une autre se connecte.**<br>
Un seul tableau de bord pour **n'importe quel VPN** : NordVPN, Surfshark, ExpressVPN, Proton, Mullvad, CyberGhost, PIA, IPVanish… **25 fournisseurs**, dont deux **gratuits sans compte**.
Il apprend quels serveurs sont les meilleurs, change seul de serveur quand ça rame, et ne laisse **jamais** rien fuiter.

[![Licence MIT](https://img.shields.io/badge/licence-MIT-22d3ee)](LICENSE)
[![Docker](https://img.shields.io/badge/docker-compose%20up-2496ED?logo=docker&logoColor=white)](#-installation)
[![Python](https://img.shields.io/badge/python-3.12%20·%200%20dépendance-3776AB?logo=python&logoColor=white)](app)
[![OpenVPN](https://img.shields.io/badge/OpenVPN-2.6-EA7E20?logo=openvpn&logoColor=white)](#-fournisseurs)
[![WireGuard](https://img.shields.io/badge/WireGuard-oui-88171A?logo=wireguard&logoColor=white)](#-fournisseurs)
[![Fournisseurs](https://img.shields.io/badge/fournisseurs-25%20+%20le%20tien-7c5cff)](#-fournisseurs)
[![Plateformes](https://img.shields.io/badge/Linux%20·%20macOS%20·%20Windows-444?logo=linux&logoColor=white)](#-installation)
[![Étoiles](https://img.shields.io/github/stars/Kestrall/hydra-vpn?style=social)](https://github.com/Kestrall/hydra-vpn/stargazers)

<img src="docs/demo.gif" width="800" alt="Démo de Hydra VPN">

<sub>Captures réalisées avec des données de démonstration.</sub>

</div>

---

## ✨ Pourquoi Hydra VPN

| | |
|---|---|
| 🐉 **Multi-fournisseur** | 25 fournisseurs, 11 700+ serveurs téléchargés tout seuls. On change de fournisseur d'un clic. |
| 🆓 **Gratuit pour essayer** | Riseup VPN et VPN Gate intégrés : de vrais VPN sans compte, pour tester Hydra en 30 secondes. |
| 👥 **Multi-compte** | Un compte refusé ? Hydra passe au suivant, puis à un autre fournisseur. |
| 🧠 **Mode intelligent** | Chaque connexion est notée (fiabilité, débit, ping). Les meilleurs serveurs reviennent en priorité, et Hydra continue d'en découvrir de nouveaux. |
| 🔀 **Bascule automatique** | Ping trop haut, pertes, débit en chute : le serveur est écarté et un autre prend le relais. |
| 💻 **Tout le PC** | Sous Linux, toute la machine passe par le VPN, sans proxy. Le réseau local reste joignable. |
| 🛡️ **Coupe-circuit** | Pendant une panne ou un changement de serveur, **rien** ne sort par ta vraie connexion. DNS compris, IPv6 coupé. |
| 📊 **En direct** | Ping, débit, tests de vitesse, et des stats qui montrent si la vitesse dépend du serveur, de l'heure ou du hasard. |
| 🧦 **Proxys intégrés** | SOCKS5 et HTTP pour ton navigateur, ou branche d'autres conteneurs Docker dessus. |
| 🪶 **Léger** | Une image Alpine, du Python sans dépendance, aucun compte à créer, aucune télémétrie. |

## 🚀 Installation

### 🐧 Linux : tout le PC passe par le VPN

```sh
git clone https://github.com/Kestrall/hydra-vpn.git
cd hydra-vpn
sudo ./install.sh
```

Ouvre **http://localhost:8080**, choisis ton fournisseur, ajoute ton compte : navigateur, applis, jeux, terminal,
tout sort par le VPN, sans proxy à régler. Le réseau local (box, NAS, imprimante) reste joignable.<br>
Pas encore d'abonnement ? Choisis **Riseup VPN** ou **VPN Gate** (gratuits) puis clique sur **Connecter**.

Hydra tourne en service systemd (Debian, Ubuntu, Fedora, Arch, openSUSE…). À l'arrêt, ou même après un plantage,
le PC est remis exactement comme avant : coupe-circuit retiré, DNS d'origine.

```sh
sudo systemctl stop hydra-vpn      # arrêter (sudo systemctl start hydra-vpn pour relancer)
journalctl -u hydra-vpn -f         # journal
sudo ./install.sh --uninstall      # désinstaller (tes données restent dans /var/lib/hydra-vpn)
```

### 🐳 Docker (Windows, macOS, serveur) : mode proxy

Docker Desktop tourne dans une machine virtuelle : il ne peut pas faire passer tout le PC par le VPN. Hydra y fournit
des proxys pour le navigateur et les autres applis (voir plus bas).

```sh
git clone https://github.com/Kestrall/hydra-vpn.git
cd hydra-vpn
docker compose up -d
```

## 🌍 Fournisseurs

**25 fournisseurs** prêts à l'emploi, plus tous les autres par import de fichiers.

### ⬇️ Liste des serveurs téléchargée automatiquement

Chacun a été validé jusqu'à l'authentification (config, chiffrement, certificat du serveur), les deux gratuits par une vraie connexion.

| Fournisseur | Serveurs | Identifiants à saisir |
|---|---:|---|
| **NordVPN** | 7 287 · 156 pays | les *service credentials* (configuration manuelle), **pas** ton email |
| **IPVanish** | 3 599 · 112 pays | ceux de ton compte |
| **Private Internet Access** | 166 · 91 pays | identifiant p1234567 et mot de passe |
| **PrivadoVPN** | 164 · 48 pays | ceux de ton compte (offre gratuite comprise) |
| **Surfshark** | 142 · 100 pays | les identifiants de service de la configuration manuelle |
| **PrivateVPN** | 99 · 61 pays | ceux de ton compte |
| **VyprVPN** | 73 · 64 pays | ceux de ton compte |
| **FastestVPN** | 52 · 36 pays | ceux de ton compte |
| **TorGuard** | 52 · 42 pays | identifiants VPN de l'espace client |
| **Cryptostorm** | 37 · 23 pays | ton token (mot de passe libre) |
| **Riseup VPN** 🆓 | 16 · Paris, Amsterdam, Montréal, États-Unis | **aucun** : gratuit, sans compte |
| **VPN Gate** 🆓 | ~100 serveurs bénévoles | **aucun** : gratuit, sans compte |

> 🆓 **Riseup VPN** est le VPN de l'association Riseup, qui vit de dons et ne garde pas de journaux : serveurs proches,
> bon ping, certificat d'accès anonyme renouvelé tout seul.
>
> 🆓 **VPN Gate** est un réseau de serveurs bénévoles recensés par l'université de Tsukuba. Il est idéal pour essayer
> Hydra en 1 clic, mais chaque serveur est tenu par un inconnu : ne l'utilise pas pour des données sensibles.

### 📂 Import de tes fichiers (.ovpn, .conf WireGuard ou .zip)

La page explique, pour chacun, où récupérer les fichiers et les identifiants.

| | | |
|---|---|---|
| **Proton VPN** (offre gratuite comprise) | **ExpressVPN** | **CyberGhost** |
| **Mullvad** (WireGuard) | **Windscribe** | **AirVPN** |
| **IVPN** | **PureVPN** | **HMA (HideMyAss)** |
| **hide.me** | **Perfect Privacy** | **VPN Unlimited** |
| **OVPN** | **N'importe quel autre** | |

**Ajouter un fournisseur** : si le fournisseur publie un zip de configs OpenVPN, il suffit d'ajouter une entrée
dans [`app/providers.json`](app/providers.json) (adresse du zip et expression régulière des fichiers).
Les PR sont les bienvenues !

## 📸 Captures

<p align="center">
  <img src="docs/dashboard.png" width="800" alt="Tableau de bord"><br><br>
  <img src="docs/fournisseurs.png" width="800" alt="Choix du fournisseur"><br><br>
  <img src="docs/serveurs.png" width="800" alt="Serveurs et automatismes"><br><br>
  <img src="docs/apprentissage.png" width="800" alt="Apprentissage"><br><br>
  <img src="docs/comptes-proxys.png" width="800" alt="Comptes et proxys">
</p>

## 🔌 Faire passer son trafic par le VPN

**Linux (install.sh)** : rien à faire, tout le PC passe par le tunnel.

**Docker** : le VPN tourne **dans le conteneur**, ton PC n'est pas modifié. Trois façons de passer par le tunnel :

| Moyen | Adresse | Pour quoi |
|---|---|---|
| Proxy SOCKS5 | `127.0.0.1:1080` | navigateur, client torrent… (active « DNS via le proxy » / socks5h) |
| Proxy HTTP/HTTPS | `127.0.0.1:8888` | réglages proxy du système, `https_proxy=http://127.0.0.1:8888` |
| Réseau Docker | `network_mode: "container:hydra-vpn"` | n'importe quel conteneur : tout son trafic passe par le tunnel |

## 🧠 Comment ça marche

- **Note par serveur** = fiabilité × (60 % débit + 40 % ping). Les mesures récentes pèsent plus (demi-vie de 14 jours),
  et le débit du moment de la journée compte dès qu'il y a assez de mesures.
- **Choix** : 80 à 90 % du temps parmi le top 5, par tirage pondéré, le reste en découverte. Hydra ne s'enferme jamais sur un seul serveur.
- **Fins de session** étiquetées (échec, coupure, ping, perte, débit, identifiants refusés, manuel) : un changement
  de serveur demandé par toi ne pénalise pas le serveur.
- **Coupe-circuit** en nftables : hors du tunnel, seuls le serveur VPN en cours et le réseau local sont joignables
  (les DNS de la box sont bloqués : les noms passent par le tunnel). IPv6 public coupé. En Docker, les réponses à la
  page et aux proxys repartent par le réseau Docker grâce à un marquage de connexion.
- **Serveurs tous lointains** (VPN Gate depuis l'Europe…) : après 3 serveurs écartés d'affilée pour le ping, Hydra
  garde le suivant au lieu de tourner en rond.
- **Configs importées nettoyées** : les directives qui lancent des scripts, lisent des fichiers hors du dossier ou
  cassent le routage sont retirées.

## ⚙️ Réglages

| Variable | Défaut | Rôle |
|---|---|---|
| `HYDRA_PASSWORD` | vide | mot de passe de la page (identifiant libre). **Conseillé** si tu ouvres les ports au réseau local |
| `HYDRA_DNS` | `1.1.1.1 9.9.9.9` | DNS utilisés à travers le tunnel. Une adresse du réseau local (Pi-hole…) est acceptée, mais ses requêtes ne passent alors pas par le VPN |
| `HYDRA_PORT` | `8080` | port de la page |
| `TZ` | `Europe/Paris` | fuseau des statistiques par moment de la journée |

Linux : ces variables se règlent avec `sudo systemctl edit hydra-vpn` (lignes `Environment=`), tes données sont dans
`/var/lib/hydra-vpn`. La page n'est ouverte qu'à ce PC.

Docker : par défaut, les ports ne sont ouverts qu'à ce PC (`127.0.0.1`). Pour partager les proxys avec le réseau local, remplace
`127.0.0.1:` par `0.0.0.0:` dans `docker-compose.yml` **et** mets un mot de passe.

En Docker, tes données restent dans `./data` : comptes (fichier lisible par root uniquement), réglages, listes de serveurs, apprentissage.

## ❓ FAQ

<details><summary><b>« AUTH_FAILED » avec NordVPN ou Surfshark ?</b></summary>
Ils demandent des identifiants de <b>service</b>, différents de ton email et de ton mot de passe. La page indique où les trouver.
</details>
<details><summary><b>Ça change l'IP de tout mon PC ?</b></summary>
Sous Linux avec <code>install.sh</code>, oui : toute la machine. Avec Docker (Windows, macOS), non : seulement ce qui passe par les proxys ou les conteneurs branchés.
</details>
<details><summary><b>Et pour Windows et macOS, sans proxy ?</b></summary>
C'est prévu : une version native est en préparation. En attendant, Docker et les proxys.
</details>
<details><summary><b>WireGuard ne démarre pas ?</b></summary>
Il faut le module noyau <code>wireguard</code> sur la machine hôte. Il est présent sur les noyaux Linux récents et dans Docker Desktop.
</details>
<details><summary><b>Mes identifiants partent-ils quelque part ?</b></summary>
Non. Ils restent dans <code>./data</code> et ne sont envoyés qu'au serveur VPN de ton fournisseur. Il n'y a aucune télémétrie.
</details>

## 🇬🇧 In English

Hydra VPN is a self-hosted web dashboard that drives **any VPN provider**: 25 built in (NordVPN, Surfshark, ExpressVPN, Proton, Mullvad, CyberGhost,
PIA, IPVanish, TorGuard, VyprVPN, PrivadoVPN…), two free no-account ones (Riseup VPN, VPN Gate), or your own `.ovpn` / WireGuard files, from a single Docker container. It handles several accounts across providers,
learns which servers perform best, fails over automatically, and enforces a strict nftables kill switch. On Linux,
`sudo ./install.sh` routes the whole PC through the VPN (systemd service, LAN stays reachable). Elsewhere,
`docker compose up -d`, open `http://localhost:8080`, then route apps through the built-in SOCKS5 (`:1080`) or HTTP (`:8888`) proxy,
or use `network_mode: "container:hydra-vpn"`. The UI is in French for now; translations are welcome.

## ⚖️ Licence

[MIT](LICENSE). Hydra VPN n'est affilié à aucun fournisseur de VPN : les noms cités appartiennent à leurs propriétaires.
Il te faut un abonnement chez le fournisseur de ton choix. Utilise-le dans le respect de ses conditions et des lois de ton pays.
