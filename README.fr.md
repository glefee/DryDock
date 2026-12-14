# Drydock

*[English version](README.md)*

**Conformité et gestion des vulnérabilités pour les parcs Linux : sans agent, par SSH, auto-hébergé.**

Drydock évalue vos machines face à un référentiel de sécurité comme l'ANSSI BP-028, repère les vulnérabilités qui comptent et les corrige avec le code Ansible qu'il vous montre d'abord.
Il n'a besoin d'aucun agent : un compte SSH dédié et quelques règles sudo limitées à trois scripts audités suffisent.

![Le tableau de bord, vue direction : verdict, indicateurs, évolution de la conformité et des CVE, machines les plus exposées, fins de support et CVE prioritaires](docs/fr/modules/ROOT/images/dashboard-direction.png)

## Pourquoi Drydock

- **Une seule console pour les questions que se posent vraiment un responsable informatique, un DSI ou un RSSI.** Le parc est-il conforme ? Quelles failles sont exploitées en ce moment, et sur quelles machines ? Que faut-il redémarrer ? Qu'est-ce qui n'est plus maintenu ?
- **Rien à installer sur les machines, hormis OpenSCAP.** Pas d'agent à déployer, à mettre à jour ni à qui faire confiance. Drydock ne se connecte jamais en `root`.
- **Chaque correctif se lit avant de s'exécuter.** Une remédiation applique exactement le playbook affiché à l'écran, identifié par son empreinte SHA-256.
- **Conçu pour être audité.** Drydock évalue sa propre machine hôte et publie son modèle de menaces. Son journal d'audit révèle toute altération.

## Drydock n'est pas un SIEM

Un SIEM (Splunk, Elastic, Wazuh, QRadar…) avale les journaux des machines et y cherche les traces d'une attaque. Il sert à voir ce qui se passe, au moment où ça se passe.

Drydock ne lit aucun journal. Il regarde comment les machines sont configurées et ce qui est installé dessus, et il pose des questions plus terre à terre. Ce serveur respecte-t-il le guide de l'ANSSI ? A-t-il un paquet avec une faille déjà exploitée ? Sa version de Rocky est-elle encore maintenue ? Attend-il un redémarrage depuis trois semaines ? Ensuite, il aide à corriger, et il vérifie que ça ne revient pas.

L'un ne remplace pas l'autre. Drydock enverra d'ailleurs ses événements au SIEM : c'est prévu, en syslog et au format OCSF.

## Pourquoi pas un outil qui existe déjà

Chaque morceau du problème a déjà de bons outils. Greenbone ou Nessus trouvent les failles, mais la correction se fait ailleurs. Ansible applique très bien une configuration, sans dire si vous êtes conforme ni depuis quand vous ne l'êtes plus. OpenSCAP mesure la conformité, mais seul, il le fait une machine à la fois. Les plateformes à agent font beaucoup, à condition d'installer un agent partout, de le tenir à jour et de lui faire confiance.

Drydock recolle ces morceaux, sans rien ajouter sur les machines :

- il mesure avec les référentiels officiels (ANSSI BP-028, CIS, STIG) grâce à OpenSCAP, souvent déjà présent ;
- il commence par les failles vraiment exploitées (CISA KEV, EPSS), pas par les plus gros scores CVSS ;
- il corrige avec le code Ansible du référentiel, que vous lisez avant : c'est exactement celui-là qui s'exécute ;
- personne ne décide seul d'une exception : une dérogation ou un risque accepté demande un deuxième avis ;
- il passe par SSH, avec un compte sans privilèges et quelques règles sudo, jamais en root.

Et il tourne chez vous, sans cloud ni licence par machine : c'est un logiciel libre, sous AGPL.

## Fonctionnalités

| Domaine | Ce que fait Drydock |
|---|---|
| **Tableau de bord** | Vue direction pour la DSI et le RSSI, vue technique pour l'exploitation. Chacun compose ses tableaux à partir de cartes (indicateur, courbe, barres, anneau, tableau, carte de chaleur), personnels ou partagés, sur un catalogue de requêtes en lecture seule. |
| **Inventaire** | Enregistrement manuel, scan réseau d'une plage d'adresses, synchronisation depuis des inventaires Ansible, NetBox, OpenNebula et FreeIPA. Groupes et étiquettes. Machines jointes à travers un bastion SSH. |
| **Conformité** | Évaluation OpenSCAP avec tout flux de données SCAP (ANSSI BP-028, CIS, STIG…). Évaluations planifiées, historique des rapports et dérive (régressions et corrections) par machine. Rapports PDF générés par le serveur. |
| **Dérogations** | Chaque dérogation exige une justification, une date d'échéance et l'approbation d'une seconde personne. Le tableau de bord affiche le score mesuré et le score avec dérogations. |
| **Remédiation** | Applique les correctifs Ansible du référentiel, par règle, par machine ou par groupe, après une simulation qui montre les différences. Fenêtres de maintenance au choix, et instantané libvirt avant l'application. Les correctifs locaux sont relus par un second administrateur. |
| **Logiciels** | Paquets, services systemd, conteneurs Docker et Podman et paquets contenus dans leurs images. Recherche de logiciels sur tout le parc. |
| **Vulnérabilités** | CVE non corrigées par machine et par image, priorisées avec CISA KEV, EPSS et CVSS. Acceptation du risque, elle aussi validée par une seconde personne. Mises à jour lancées depuis la console. |
| **Cycle de vie** | Fin de support de chaque version de système, redémarrages en attente, noyaux pas encore chargés. |
| **Alertes** | Courriel et webhooks quand une nouvelle CVE touche le parc, et récapitulatif hebdomadaire. |
| **Accès** | Connexion OpenID Connect (Keycloak, Entra ID, Authentik…), ou comptes internes avec second facteur obligatoire ; changements d'authentification à quatre yeux. Trois rôles : administrateur, opérateur et lecteur. Jetons d'API à portée limitée. |
| **Intégration** | API REST décrite en OpenAPI, ligne de commande `drydock`, métriques Prometheus. |
| **Interface** | Français et anglais, thèmes jour et nuit, palette de commandes (Ctrl K) et documentation intégrée. |

## La sécurité dès la conception

Drydock détient les clés de tout un parc : sa propre sécurité passe en premier.

- **Moindre privilège sur les machines.** Chaque règle sudo nomme ses arguments et passe les règles sudo de l'ANSSI. Il y a deux profils distincts : un audit en lecture seule, et une remédiation activée seulement là où elle est voulue. Voir [Accès SSH et sudo](docs/fr/modules/ROOT/pages/security/sudo.adoc).
- **Pas de clé permanente sur les machines, si on le souhaite.** Drydock signe pour chaque connexion un certificat SSH valable cinq minutes, jamais pour `root`, que `sshd` trace dans son journal.
- **Principe des quatre yeux** pour les dérogations, les acceptations de risque et les correctifs locaux, et authentification récente exigée avant toute modification d'une machine.
- **Serveur durci.**
  - L'image de conteneur ne contient que le binaire, sans shell, et tourne sous un utilisateur non privilégié.
  - Les secrets sont chiffrés au repos.
  - L'interface est une application statique, sous une CSP stricte.
- **Chaîne d'approvisionnement.**
  - Chaque version est livrée avec ses SBOM CycloneDX.
  - Les binaires et les images sont signés avec Sigstore.
  - `govulncheck` et `npm audit` tournent à chaque modification.
  - `make image-scan` contrôle l'image avec `trivy`.
- Le [modèle de menaces](docs/fr/modules/ROOT/pages/security/threat-model.adoc) et l'[auto-audit](docs/fr/modules/ROOT/pages/operations/self-audit.adoc) font partie de la documentation.

## Architecture

```mermaid
flowchart LR
    user([Navigateur / CLI]) -- HTTPS, OIDC --> proxy[Mandataire inverse TLS]
    proxy --> drydock[Drydock<br/>serveur Go + interface Vue]
    drydock --> db[(PostgreSQL)]
    drydock -- SSH + scripts sous sudo restreint --> fleet[Machines Linux<br/>OpenSCAP, Ansible]
    drydock -- HTTPS --> feeds[Flux publics<br/>OSV, KEV, EPSS, CVE.org, endoflife.date]
    idp[Fournisseur d'identité] -. OIDC .- drydock
```

Un seul binaire Go sert l'API, l'interface web et la documentation.
PostgreSQL conserve l'inventaire, les rapports et le journal d'audit.

## Installer

Drydock est livré sous forme d'image de conteneur, lancée avec Docker Compose ou Podman Compose derrière un mandataire inverse TLS.
Comptez une heure, configuration du fournisseur d'identité comprise.

Suivez le [guide d'installation](docs/fr/modules/ROOT/pages/operations/install.adoc). Préparez ensuite chaque machine avec la page [Accès SSH et sudo](docs/fr/modules/ROOT/pages/security/sudo.adoc), à l'aide des scripts et des règles sudo de [`deploy/machine`](deploy/machine).

## Développer

Prérequis : Go, Node.js 22.18 ou plus récent, Podman ou Docker, GNU Make.

```console
$ make db-up      # PostgreSQL local
$ make devidp     # fournisseur d'identité de développement, dans un second terminal
$ make run        # construit l'interface et le serveur, sur http://127.0.0.1:8443
```

| Commande | Rôle |
|---|---|
| `make check` | formatage, linters, tests unitaires Go et web, recherche de vulnérabilités, code généré |
| `make test-db` | tests qui demandent PostgreSQL |
| `make e2e` | tests de bout en bout Playwright |
| `make sudoers-test` | règles sudo vérifiées avec le vrai sudo, dans des conteneurs |
| `make docs` | sites de documentation, en français et en anglais |
| `make help` | toutes les cibles |

Commencez par le [guide du développeur](docs/fr/modules/dev/pages/getting-started.adoc) et les [conventions](docs/fr/modules/dev/pages/conventions.adoc).

## Documentation

La documentation utilisateur, exploitation et développement est écrite avec Antora, en [français](docs/fr) et en [anglais](docs/en). Drydock la sert aussi lui-même, sous `/docs`.

## Sécurité

Signalez les vulnérabilités en privé, comme décrit dans [SECURITY.fr.md](SECURITY.fr.md).

## Licence

Drydock est un logiciel libre, publié sous la [licence publique générale GNU Affero, version 3](LICENSE) uniquement (`AGPL-3.0-only`).
Chacun peut l'utiliser, l'étudier, le modifier et le redistribuer.
Quiconque distribue une version modifiée, ou la met à disposition d'utilisateurs à travers un réseau, doit leur en offrir le code source complet, sous la même licence.
