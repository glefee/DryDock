# Drydock

*[English version](README.md)*

[![CI](https://github.com/glefee/DryDock/actions/workflows/ci.yml/badge.svg)](https://github.com/glefee/DryDock/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/glefee/DryDock/badge)](https://scorecard.dev/viewer/?uri=github.com/glefee/DryDock)

Un outil libre pour suivre la sécurité d'un parc de serveurs Linux : conformité, vulnérabilités, mises à jour.

Drydock se connecte aux machines en SSH, sans agent et jamais en root. Il les évalue avec OpenSCAP par rapport à un référentiel comme le guide BP-028 de l'ANSSI, relève les paquets installés et les croise avec les failles connues. Quand il faut corriger, il propose le code Ansible du référentiel : vous le lisez, et c'est ce code-là qui s'exécute.

Il est partagé sous licence libre (AGPL), dans l'idée d'être utile à d'autres équipes qui gèrent beaucoup de serveurs avec peu de temps. Les retours, les questions et les contributions sont les bienvenus.

![Le tableau de bord, vue direction : verdict, indicateurs, évolution de la conformité et des CVE, machines les plus exposées, fins de support et CVE prioritaires](docs/fr/modules/ROOT/images/dashboard-direction.png)

## Ce que Drydock aide à savoir

- quelles machines s'écartent du référentiel, et depuis quand ;
- quelles failles touchent le parc, en commençant par celles qui sont déjà exploitées (catalogue KEV de la CISA, score EPSS) ;
- quelles versions de système ne sont plus maintenues ;
- quelles machines attendent un redémarrage.

Il aide aussi à corriger : mises à jour, correctifs du référentiel après une simulation, et dérogations justifiées, validées par une deuxième personne.

## Ce que Drydock ne fait pas

- Ce n'est pas un SIEM. Il ne collecte pas de journaux et ne détecte pas d'attaque en cours : il travaille en amont, sur l'état des machines. Si vous avez un SIEM, les deux se complètent, et l'envoi des événements de Drydock vers un SIEM (syslog, OCSF) est prévu.
- Il ne cherche pas les services exposés depuis le réseau : il regarde ce qui est installé et configuré, de l'intérieur.
- Il ne gère que Linux : ni Windows, ni équipements réseau.
- Il n'évalue pas en continu : les évaluations se lancent à la demande ou selon un planning.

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

## La sécurité de Drydock

Drydock a accès à tout un parc, alors sa propre sécurité a été traitée avec soin.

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

La documentation utilisateur, exploitation et développement est écrite avec Antora, en [français](docs/fr) et en [anglais](docs/en). Drydock la sert aussi lui-même, sous `/docs`, et elle est en ligne sur https://glefee.github.io/DryDock/ pour la dernière version.

## Sécurité

Signalez les vulnérabilités en privé, comme décrit dans [SECURITY.fr.md](SECURITY.fr.md).

## Licence

Drydock est un logiciel libre, publié sous la [licence publique générale GNU Affero, version 3](LICENSE) uniquement (`AGPL-3.0-only`).
Chacun peut l'utiliser, l'étudier, le modifier et le redistribuer.
Quiconque distribue une version modifiée, ou la met à disposition d'utilisateurs à travers un réseau, doit leur en offrir le code source complet, sous la même licence.
