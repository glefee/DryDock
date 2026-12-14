# Drydock

*[Version française](README.fr.md)*

**Compliance and vulnerability management for Linux fleets: agentless, over SSH, self-hosted.**

Drydock evaluates your machines against a security baseline such as ANSSI BP-028, finds the vulnerabilities that matter, and fixes them with the Ansible code it shows you first.
It needs no agent: a dedicated SSH account and a few sudo rules restricted to three audited scripts are enough.

![The dashboard, executive view: verdict, indicators, compliance and CVE trends, most exposed machines, ends of support and priority CVEs](docs/en/modules/ROOT/images/dashboard-direction.png)

## Why Drydock

- **One console for the questions an IT manager or a CISO actually asks.** Is the fleet compliant? Which flaws are exploited right now, and on which machines? What must be rebooted? What is no longer supported?
- **Nothing to install on the machines beyond OpenSCAP.** There is no agent to deploy, update or trust. The machines are never reached as `root`.
- **Every fix is readable before it runs.** A remediation applies the exact playbook shown on screen, identified by its SHA-256 fingerprint.
- **Built to be audited.** Drydock evaluates its own host and has a published threat model. It also keeps a tamper-evident audit log.

## Drydock is not a SIEM

A SIEM (Splunk, Elastic, Wazuh, QRadar…) swallows the logs of your machines and looks in them for traces of an attack. It shows you what is happening, while it happens.

Drydock reads no logs. It looks at how the machines are configured and at what is installed on them, and it asks more down-to-earth questions. Does this server follow the ANSSI guide? Does it run a package with a flaw that is already exploited? Is its Rocky release still maintained? Has it been waiting three weeks for a reboot? Then it helps you fix it, and checks that it does not come back.

One does not replace the other. Drydock will in fact send its events to your SIEM: syslog and OCSF output is planned.

## Why not a tool that already exists

Each piece of the problem already has good tools. Greenbone or Nessus find the flaws, but fixing them happens somewhere else. Ansible applies a configuration very well, without telling you whether you are compliant, or since when you are not. OpenSCAP measures compliance, but on its own, one machine at a time. Agent-based platforms do a lot, as long as you install an agent everywhere, keep it up to date and trust it.

Drydock puts those pieces back together, without adding anything to the machines:

- it measures against official baselines (ANSSI BP-028, CIS, STIG) with OpenSCAP, which is often already there;
- it starts with the flaws that are actually exploited (CISA KEV, EPSS), not with the highest CVSS scores;
- it fixes with the Ansible code of the baseline, which you read first: that exact code is what runs;
- nobody decides an exception alone: a waiver or an accepted risk needs a second opinion;
- it goes through SSH, with an unprivileged account and a few sudo rules, never as root.

And it runs on your premises, with no cloud and no per-machine licence: it is free software, under the AGPL.

## Features

| Area | What Drydock does |
|---|---|
| **Dashboard** | An executive view for IT and security leadership, an operations view for the teams. Anyone builds dashboards from cards (indicator, line, bars, donut, table, heatmap), private or shared, on a catalogue of read-only queries. |
| **Inventory** | Manual registration, network scan of an IP range, synchronisation from Ansible inventories, NetBox, OpenNebula and FreeIPA. Groups and tags. Machines reached through an SSH bastion. |
| **Compliance** | OpenSCAP evaluation against any SCAP data stream (ANSSI BP-028, CIS, STIG…). Scheduled runs, report history and drift (regressions and fixes) per machine. Server-side PDF reports. |
| **Waivers** | Each waiver needs a justification, an expiry date and approval by a second person. The dashboard shows the measured score and the score with waivers. |
| **Remediation** | Runs the Ansible fixes of the baseline, per rule, per machine or per group, after a dry run that shows the diff. Optional maintenance windows, and a libvirt snapshot before applying. Local fixes are reviewed by a second administrator. |
| **Software** | Packages, systemd services, Docker and Podman containers and the packages inside their images. Software search across the fleet. |
| **Vulnerabilities** | Unpatched CVEs per machine and per image, prioritised with CISA KEV, EPSS and CVSS. Risk acceptance, also with a second person. Updates launched from the console. |
| **Lifecycle** | End of support of each OS release, pending reboots, kernels waiting to be loaded. |
| **Alerts** | Email and webhooks when a new CVE hits the fleet, and a weekly digest. |
| **Access** | OpenID Connect sign-in (Keycloak, Entra ID, Authentik…), or local accounts with a required second factor; four-eyes changes of the authentication. Three roles: administrator, operator and viewer. Scoped API tokens. |
| **Integration** | REST API described in OpenAPI, `drydock` command line, Prometheus metrics. |
| **Interface** | French and English, day and night themes, a command palette (Ctrl K) and the documentation built in. |

## Security by design

Drydock holds the keys to a whole fleet, so its own security comes first.

- **Least privilege on the machines.** Each sudo rule names its arguments and passes the ANSSI rules on sudo. There are two separate profiles: read-only audit, and remediation only where it is wanted. See [SSH access and sudo](docs/en/modules/ROOT/pages/security/sudo.adoc).
- **No permanent key on the machines, if you wish.** For each connection Drydock signs an SSH certificate valid for five minutes, never for `root`, which `sshd` records in its log.
- **Two-person rule** for waivers, risk acceptances and local fixes, and recent re-authentication before any change on a machine.
- **Hardened server.**
  - The container image holds only the binary, with no shell, and runs as an unprivileged user.
  - Secrets are encrypted at rest.
  - The interface is a static app behind a strict CSP.
- **Supply chain.**
  - Every release ships CycloneDX SBOMs.
  - Binaries and images are signed with Sigstore.
  - `govulncheck` and `npm audit` run on every change.
  - `make image-scan` checks the image with `trivy`.
- The [threat model](docs/en/modules/ROOT/pages/security/threat-model.adoc) and the [self-audit](docs/en/modules/ROOT/pages/operations/self-audit.adoc) are part of the documentation.

## Architecture

```mermaid
flowchart LR
    user([Browser / CLI]) -- HTTPS, OIDC --> proxy[Reverse proxy TLS]
    proxy --> drydock[Drydock<br/>Go server + Vue interface]
    drydock --> db[(PostgreSQL)]
    drydock -- SSH + sudo-restricted scripts --> fleet[Linux machines<br/>OpenSCAP, Ansible]
    drydock -- HTTPS --> feeds[Public feeds<br/>OSV, KEV, EPSS, CVE.org, endoflife.date]
    idp[Identity provider] -. OIDC .- drydock
```

A single Go binary serves the API, the web interface and the documentation.
PostgreSQL holds the inventory, the reports and the audit log.

## Install

Drydock ships as a container image, run with Docker Compose or Podman Compose behind a TLS reverse proxy.
Allow an hour, including the identity provider setup.

Follow the [installation guide](docs/en/modules/ROOT/pages/operations/install.adoc). Then prepare each machine with the [SSH access and sudo](docs/en/modules/ROOT/pages/security/sudo.adoc) page, using the scripts and sudo rules in [`deploy/machine`](deploy/machine).

## Develop

Prerequisites: Go, Node.js 22.18 or later, Podman or Docker, GNU Make.

```console
$ make db-up      # local PostgreSQL
$ make devidp     # development identity provider, in a second terminal
$ make run        # builds the interface and the server on http://127.0.0.1:8443
```

| Command | Purpose |
|---|---|
| `make check` | formatting, linters, Go and web unit tests, vulnerability search, generated code |
| `make test-db` | tests that need PostgreSQL |
| `make e2e` | Playwright end-to-end tests |
| `make sudoers-test` | sudo rules checked with the real sudo, in containers |
| `make docs` | documentation sites, in French and in English |
| `make help` | every target |

Start with the [developer guide](docs/en/modules/dev/pages/getting-started.adoc) and the [conventions](docs/en/modules/dev/pages/conventions.adoc).

## Documentation

The user, operator and developer documentation is written with Antora, in [French](docs/fr) and [English](docs/en). It is also served by Drydock itself under `/docs`.

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

Drydock is free software, released under the [GNU Affero General Public License, version 3](LICENSE) only (`AGPL-3.0-only`).
Anyone may use, study, modify and redistribute it.
Whoever distributes a modified version, or lets users interact with it over a network, must offer them its complete source code under the same license.
