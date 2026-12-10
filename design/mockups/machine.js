// Mock-up of a machine sheet. All data is fictional.

"use strict";

const TODAY = new Date(Date.UTC(2026, 10, 27, 7, 40));

PAGE_MESSAGES = {
  fr: {
    "crumbs": "Inventaire / Production web",
    "head.rescan": "Relancer l'évaluation",
    "head.survey": "Relevé du {date}",
    "head.kernel": "noyau {v}",
    "kpi.score": "Conformité",
    "kpi.scoreCtx": "objectif {target}, {delta} en 30 jours",
    "kpi.failed": "Règles en échec",
    "kpi.failedUnit": "sur {n}",
    "kpi.failedCtx": "{n} corrigeables automatiquement",
    "kpi.cve": "CVE ouvertes",
    "kpi.cveUnit": "dont {n} exploitée",
    "kpi.cveCtx": "correctif disponible pour {n}",
    "kpi.access": "Accès",
    "kpi.accessValue": "SSH",
    "kpi.accessUnit": "clé ed25519",
    "kpi.accessCtx": "profils sudo : audit et remédiation",
    "keys.move": "parcourir les règles",
    "keys.apply": "appliquer",
    "keys.waive": "dérogation",
    "keys.filter": "filtrer",
    "rules.title": "Quelles règles sont en défaut ?",
    "rules.sub": "ANSSI BP-028 renforcé",
    "rules.failed": "En échec",
    "rules.waived": "Dérogées",
    "rules.passed": "Conformes",
    "rules.severity": "Sévérité",
    "rules.rule": "Règle",
    "rules.since": "Depuis",
    "rules.days": "{n} j",
    "rules.note": "{shown} règles affichées sur {total}",
    "rules.passedNote": "{n} règles conformes. Elles ne sont pas listées dans cette maquette.",
    "sev.high": "Haute",
    "sev.medium": "Moyenne",
    "sev.low": "Basse",
    "state.fail": "En échec depuis {n} jours",
    "state.waived": "Dérogée jusqu'au {date}",
    "detail.why": "Pourquoi cette règle",
    "detail.finding": "Constat sur cette machine",
    "detail.fix": "Correctif",
    "detail.copy": "Copier",
    "detail.vars": "Valeurs appliquées à cette machine",
    "detail.none": "Cette règle n'a pas de correctif automatique. La procédure manuelle est décrite dans la documentation de la baseline.",
    "detail.applyOne": "Appliquer sur cette machine",
    "detail.applyGroup": "Appliquer au groupe ({n} machines)",
    "detail.waive": "Demander une dérogation",
    "detail.assurance": "Le code affiché est exactement celui qui sera exécuté. Un instantané de la machine est pris avant l'action, et la règle est réévaluée après.",
    "detail.waiver": "Dérogation",
    "waive.title": "Demander une dérogation",
    "waive.why": "Justification",
    "waive.whyHint": "Obligatoire, {n} caractères au moins. Expliquez pourquoi la règle ne peut pas être appliquée et ce qui compense le risque.",
    "waive.count": "{n} sur {min} caractères",
    "waive.scope": "Portée",
    "waive.scopeOne": "Cette machine",
    "waive.scopeGroup": "Le groupe Production web ({n} machines)",
    "waive.until": "Échéance",
    "waive.untilHint": "Obligatoire, douze mois au plus. La règle repasse en échec à cette date.",
    "waive.ref": "Référence du ticket",
    "waive.refHint": "Facultatif",
    "waive.submit": "Envoyer la demande",
    "waive.cancel": "Annuler",
    "waive.record": "La justification, son auteur et l'échéance sont inscrits au journal d'audit et figurent dans les rapports de conformité.",
    "waive.sent": "Demande enregistrée, en attente de validation par un administrateur.",
    "detail.history": "Douze dernières évaluations",
    "h.p": "conforme",
    "h.f": "en échec",
    "h.w": "dérogée",
    "r.root.title": "La connexion SSH directe de root doit être interdite",
    "r.root.why": "Un compte root joignable par SSH offre une cible unique à la recherche de mot de passe et efface la trace de qui a agi. L'administration passe par un compte nominatif, puis par sudo.",
    "r.minlen.title": "Les mots de passe doivent avoir une longueur minimale",
    "r.minlen.why": "La longueur est le premier facteur de résistance d'un mot de passe à une attaque hors ligne.",
    "r.rpfilter.title": "Le filtrage par chemin inverse doit être actif sur toutes les interfaces",
    "r.rpfilter.why": "Sans ce filtrage, la machine accepte des paquets dont l'adresse source est usurpée.",
    "r.tmp.title": "/tmp doit être monté avec l'option noexec",
    "r.tmp.why": "Interdire l'exécution depuis /tmp bloque une étape courante des attaques : déposer un binaire dans un répertoire ouvert en écriture, puis le lancer.",
    "r.audit.title": "Le journal d'audit doit conserver ses fichiers en rotation",
    "r.audit.why": "Un journal d'audit qui s'arrête ou s'écrase quand il est plein fait perdre les traces nécessaires à une enquête.",
    "r.telnet.title": "Le paquet telnet ne doit pas être installé",
    "r.telnet.why": "telnet transmet les identifiants en clair. Sa seule présence invite à s'en servir.",
    "r.grub.title": "Le chargeur de démarrage doit être protégé par un mot de passe",
    "r.grub.why": "Sans mot de passe, un accès à la console suffit pour démarrer en mode de secours et obtenir les droits root.",
    "r.umask.title": "Le masque de création de fichiers par défaut doit être restrictif",
    "r.umask.why": "Un masque trop large crée des fichiers lisibles par tous les comptes de la machine.",
    "r.nopasswd.title": "sudo ne doit pas dispenser de mot de passe",
    "r.nopasswd.why": "Une règle NOPASSWD permet à quiconque prend le contrôle du compte d'élever ses privilèges sans obstacle.",
    "r.nopasswd.waiver": "Le compte de service drydock utilise NOPASSWD sur ses deux scripts d'enrobage. Risque accepté par le RSSI, à réexaminer à l'échéance.",
    "r.ipv6.title": "IPv6 doit être désactivé s'il n'est pas utilisé",
    "r.ipv6.why": "Une pile réseau active mais non supervisée élargit la surface d'exposition.",
    "r.ipv6.waiver": "IPv6 est requis par le répartiteur de charge de la zone web.",
  },
  en: {
    "crumbs": "Inventory / Web production",
    "head.rescan": "Run the evaluation again",
    "head.survey": "Survey of {date}",
    "head.kernel": "kernel {v}",
    "kpi.score": "Compliance",
    "kpi.scoreCtx": "target {target}, {delta} in 30 days",
    "kpi.failed": "Failed rules",
    "kpi.failedUnit": "of {n}",
    "kpi.failedCtx": "{n} can be fixed automatically",
    "kpi.cve": "Open CVEs",
    "kpi.cveUnit": "{n} exploited",
    "kpi.cveCtx": "a fix exists for {n}",
    "kpi.access": "Access",
    "kpi.accessValue": "SSH",
    "kpi.accessUnit": "ed25519 key",
    "kpi.accessCtx": "sudo profiles: audit and remediation",
    "keys.move": "browse the rules",
    "keys.apply": "apply",
    "keys.waive": "waiver",
    "keys.filter": "filter",
    "rules.title": "Which rules are failing?",
    "rules.sub": "ANSSI BP-028 enhanced",
    "rules.failed": "Failed",
    "rules.waived": "Waived",
    "rules.passed": "Passed",
    "rules.severity": "Severity",
    "rules.rule": "Rule",
    "rules.since": "For",
    "rules.days": "{n} d",
    "rules.note": "{shown} rules shown out of {total}",
    "rules.passedNote": "{n} rules pass. They are not listed in this mock-up.",
    "sev.high": "High",
    "sev.medium": "Medium",
    "sev.low": "Low",
    "state.fail": "Failing for {n} days",
    "state.waived": "Waived until {date}",
    "detail.why": "Why this rule",
    "detail.finding": "Finding on this machine",
    "detail.fix": "Fix",
    "detail.copy": "Copy",
    "detail.vars": "Values applied to this machine",
    "detail.none": "This rule has no automatic fix. The manual procedure is described in the baseline documentation.",
    "detail.applyOne": "Apply to this machine",
    "detail.applyGroup": "Apply to the group ({n} machines)",
    "detail.waive": "Request a waiver",
    "detail.assurance": "The code shown is exactly what will be run. A snapshot of the machine is taken before the action, and the rule is evaluated again afterwards.",
    "detail.waiver": "Waiver",
    "waive.title": "Request a waiver",
    "waive.why": "Justification",
    "waive.whyHint": "Required, at least {n} characters. Explain why the rule cannot be applied and what offsets the risk.",
    "waive.count": "{n} of {min} characters",
    "waive.scope": "Scope",
    "waive.scopeOne": "This machine",
    "waive.scopeGroup": "The Web production group ({n} machines)",
    "waive.until": "Expiry",
    "waive.untilHint": "Required, twelve months at most. The rule fails again on that date.",
    "waive.ref": "Ticket reference",
    "waive.refHint": "Optional",
    "waive.submit": "Send the request",
    "waive.cancel": "Cancel",
    "waive.record": "The justification, its author and the expiry are written to the audit log and appear in the compliance reports.",
    "waive.sent": "Request recorded, awaiting validation by an administrator.",
    "detail.history": "Last twelve evaluations",
    "h.p": "passed",
    "h.f": "failed",
    "h.w": "waived",
    "r.root.title": "Direct SSH login as root must be disabled",
    "r.root.why": "A root account reachable over SSH is a single target for password guessing and erases the record of who acted. Administration goes through a named account, then sudo.",
    "r.minlen.title": "Passwords must have a minimum length",
    "r.minlen.why": "Length is the first factor in a password's resistance to an offline attack.",
    "r.rpfilter.title": "Reverse path filtering must be enabled on all interfaces",
    "r.rpfilter.why": "Without this filtering, the machine accepts packets with a spoofed source address.",
    "r.tmp.title": "/tmp must be mounted with the noexec option",
    "r.tmp.why": "Forbidding execution from /tmp blocks a common attack step: dropping a binary in a world-writable directory, then running it.",
    "r.audit.title": "The audit log must keep its files in rotation",
    "r.audit.why": "An audit log that stops or overwrites itself when full loses the traces an investigation needs.",
    "r.telnet.title": "The telnet package must not be installed",
    "r.telnet.why": "telnet sends credentials in clear text. Its mere presence invites its use.",
    "r.grub.title": "The boot loader must be protected by a password",
    "r.grub.why": "Without a password, console access is enough to boot into rescue mode and obtain root.",
    "r.umask.title": "The default file creation mask must be restrictive",
    "r.umask.why": "A mask that is too wide creates files readable by every account on the machine.",
    "r.nopasswd.title": "sudo must not waive the password",
    "r.nopasswd.why": "A NOPASSWD rule lets anyone who takes over the account escalate privileges unhindered.",
    "r.nopasswd.waiver": "The drydock service account uses NOPASSWD on its two wrapper scripts. Risk accepted by the CISO, to be reviewed at expiry.",
    "r.ipv6.title": "IPv6 must be disabled when unused",
    "r.ipv6.why": "A network stack that is active but unmonitored widens the exposed surface.",
    "r.ipv6.waiver": "IPv6 is required by the load balancer of the web zone.",
  },
};

const RULES = [
  {
    id: "sshd_disable_root_login",
    key: "r.root",
    severity: "high",
    state: "fail",
    days: 2,
    history: "ppppppppppff",
    finding: "/etc/ssh/sshd_config:41\nPermitRootLogin yes",
    ansible: [
      "- name: Disable SSH root login",
      "  ansible.builtin.lineinfile:",
      "    path: /etc/ssh/sshd_config",
      "    regexp: '^\\s*PermitRootLogin\\s+'",
      "    line: PermitRootLogin no",
      "    insertbefore: '^[#\\s]*Match'",
      "    validate: /usr/sbin/sshd -t -f %s",
      "",
      "- name: Reload sshd",
      "  ansible.builtin.service:",
      "    name: sshd",
      "    state: reloaded",
    ],
    bash: [
      "# Disable SSH root login",
      "sed -i -E '/^\\s*PermitRootLogin\\s+/d' /etc/ssh/sshd_config",
      "sed -i '0,/^[#[:space:]]*Match/s//PermitRootLogin no\\n&/' /etc/ssh/sshd_config",
      "/usr/sbin/sshd -t && systemctl reload sshd",
    ],
    vars: [],
  },
  {
    id: "accounts_password_pam_minlen",
    key: "r.minlen",
    severity: "medium",
    state: "fail",
    days: 34,
    history: "ffffffffffff",
    finding: "/etc/security/pwquality.conf:11\nminlen = 9",
    ansible: [
      "- name: Set the minimum password length",
      "  ansible.builtin.lineinfile:",
      "    path: /etc/security/pwquality.conf",
      "    regexp: '^#?\\s*minlen'",
      "    line: minlen = 18",
    ],
    vars: [["var_password_pam_minlen", "18"]],
  },
  {
    id: "sysctl_net_ipv4_conf_all_rp_filter",
    key: "r.rpfilter",
    severity: "medium",
    state: "fail",
    days: 34,
    history: "ffffffffffff",
    finding: "net.ipv4.conf.all.rp_filter = 0",
    ansible: [
      "- name: Enable reverse path filtering on all interfaces",
      "  ansible.posix.sysctl:",
      "    name: net.ipv4.conf.all.rp_filter",
      "    value: '1'",
      "    sysctl_set: true",
      "    state: present",
      "    reload: true",
    ],
    vars: [["sysctl_net_ipv4_conf_all_rp_filter_value", "1"]],
  },
  {
    id: "mount_option_tmp_noexec",
    key: "r.tmp",
    severity: "medium",
    state: "fail",
    days: 34,
    history: "ffffffffffff",
    finding: "/etc/fstab:9\n/dev/mapper/vg0-tmp  /tmp  xfs  defaults,nodev,nosuid  0 0",
    ansible: [
      "- name: Add noexec to the /tmp mount options",
      "  ansible.posix.mount:",
      "    path: /tmp",
      "    src: /dev/mapper/vg0-tmp",
      "    fstype: xfs",
      "    opts: defaults,nodev,nosuid,noexec",
      "    state: mounted",
    ],
    vars: [],
  },
  {
    id: "auditd_data_retention_max_log_file_action",
    key: "r.audit",
    severity: "medium",
    state: "fail",
    days: 12,
    history: "ppppppppffff",
    finding: "/etc/audit/auditd.conf:19\nmax_log_file_action = ignore",
    ansible: [
      "- name: Rotate the audit log when it reaches its maximum size",
      "  ansible.builtin.lineinfile:",
      "    path: /etc/audit/auditd.conf",
      "    regexp: '^\\s*max_log_file_action\\s*='",
      "    line: max_log_file_action = rotate",
    ],
    vars: [["var_auditd_max_log_file_action", "rotate"]],
  },
  {
    id: "package_telnet_removed",
    key: "r.telnet",
    severity: "low",
    state: "fail",
    days: 5,
    history: "pppppppppfff",
    finding: "telnet-0.17-85.el9.x86_64",
    ansible: [
      "- name: Remove the telnet package",
      "  ansible.builtin.package:",
      "    name: telnet",
      "    state: absent",
    ],
    vars: [],
  },
  {
    id: "grub2_password",
    key: "r.grub",
    severity: "high",
    state: "fail",
    days: 34,
    history: "ffffffffffff",
    finding: "/boot/grub2/user.cfg: no such file",
    ansible: null,
    vars: [],
  },
  {
    id: "accounts_umask_etc_login_defs",
    key: "r.umask",
    severity: "low",
    state: "fail",
    days: 34,
    history: "ffffffffffff",
    finding: "/etc/login.defs:117\nUMASK 022",
    ansible: [
      "- name: Set a restrictive default umask",
      "  ansible.builtin.lineinfile:",
      "    path: /etc/login.defs",
      "    regexp: '^UMASK'",
      "    line: UMASK 077",
    ],
    vars: [["var_accounts_user_umask", "077"]],
  },
  {
    id: "sudo_remove_nopasswd",
    key: "r.nopasswd",
    severity: "medium",
    state: "waived",
    until: Date.UTC(2027, 4, 31),
    history: "wwwwwwwwwwww",
    finding: "/etc/sudoers.d/drydock:2\ndrydock ALL=(root) NOPASSWD: /usr/libexec/drydock/audit",
    ansible: null,
    vars: [],
  },
  {
    id: "sysctl_net_ipv6_conf_all_disable_ipv6",
    key: "r.ipv6",
    severity: "low",
    state: "waived",
    until: Date.UTC(2026, 11, 4),
    history: "ffffffwwwwww",
    finding: "net.ipv6.conf.all.disable_ipv6 = 0",
    ansible: null,
    vars: [],
  },
];

const SEVERITY_LEVEL = { high: "critical", medium: "serious", low: "warning" };
const HISTORY_LEVEL = { p: "good", f: "critical", w: "warning" };
const COUNTS = { fail: 23, waived: 4, pass: 241 };

const WAIVER_MIN_CHARS = 40;
const WAIVER_MAX_DAYS = 365;

const view = { filter: "fail", selected: RULES[0].id, lang: "ansible", waiver: null };

function visibleRules() {
  return RULES.filter((rule) => rule.state === view.filter);
}

function renderHead(f) {
  $("crumbs").textContent = t("crumbs");
  $("facts").replaceChildren(
    el("span", null, "Rocky Linux 9.4"),
    el("span", { class: "mono" }, "10.20.4.17"),
    el("span", null, t("head.kernel", { v: "5.14.0-427.42.1" })),
    ...["prod", "web", "nginx", "docker"].map((tag) => el("span", { class: "tag" }, tag)),
  );
  $("survey").textContent = t("head.survey", { date: f.long.format(TODAY) });

  const items = [
    {
      label: "kpi.score",
      value: f.score.format(91.4),
      unit: "%",
      ctx: t("kpi.scoreCtx", { target: f.percent0.format(0.9), delta: `${f.signed.format(1.2)} ${t("pts")}` }),
      level: "good",
    },
    { label: "kpi.failed", value: f.int.format(COUNTS.fail), unit: t("kpi.failedUnit", { n: 268 }), ctx: t("kpi.failedCtx", { n: 19 }), level: "serious" },
    { label: "kpi.cve", value: f.int.format(14), unit: t("kpi.cveUnit", { n: 1 }), ctx: t("kpi.cveCtx", { n: 12 }), level: "critical" },
    { label: "kpi.access", value: t("kpi.accessValue"), unit: t("kpi.accessUnit"), ctx: t("kpi.accessCtx"), level: "good" },
  ];
  $("kpis").replaceChildren(
    ...items.map((item) =>
      el(
        "div",
        { class: "kpi" },
        el("span", { class: "kpi-head" }, status(item.level, ""), el("span", { class: "label" }, t(item.label))),
        el("span", { class: "kpi-value" }, item.value, el("small", null, item.unit)),
        el("span", { class: "kpi-context" }, item.ctx),
      ),
    ),
  );

  const key = (keys, label) => el("span", null, ...keys.flatMap((k) => [el("kbd", null, k), " "]), t(label));
  $("keys").replaceChildren(key(["J", "K"], "keys.move"), key(["A"], "keys.apply"), key(["D"], "keys.waive"), key(["/"], "keys.filter"));
}

function renderRules(f) {
  $("filters").replaceChildren(
    ...[["fail", "rules.failed"], ["waived", "rules.waived"], ["pass", "rules.passed"]].map(([value, label]) =>
      el(
        "button",
        { type: "button", "data-filter": value, "aria-pressed": String(view.filter === value) },
        t(label),
        el("b", null, f.int.format(COUNTS[value])),
      ),
    ),
  );

  const rules = visibleRules();
  if (rules.length === 0) {
    $("rules").replaceChildren();
    $("rules-note").textContent = t("rules.passedNote", { n: f.int.format(COUNTS.pass) });
    return;
  }

  $("rules").replaceChildren(
    el(
      "thead",
      null,
      el(
        "tr",
        null,
        el("th", { class: "label" }, t("rules.severity")),
        el("th", { class: "label" }, t("rules.rule")),
        el("th", { class: "label end optional" }, view.filter === "fail" ? t("rules.since") : ""),
      ),
    ),
    el(
      "tbody",
      null,
      ...rules.map((rule) =>
        el(
          "tr",
          { tabindex: "0", "data-rule": rule.id, "aria-selected": String(rule.id === view.selected) },
          el("td", null, status(SEVERITY_LEVEL[rule.severity], t(`sev.${rule.severity}`))),
          el("td", null, t(`${rule.key}.title`), el("span", { class: "rule-id" }, rule.id)),
          el(
            "td",
            { class: "end num optional" },
            rule.state === "fail" ? t("rules.days", { n: f.int.format(rule.days) }) : f.short.format(rule.until),
          ),
        ),
      ),
    ),
  );
  $("rules-note").textContent = t("rules.note", { shown: rules.length, total: f.int.format(COUNTS[view.filter]) });
}

function highlight(line) {
  if (line.trimStart().startsWith("#")) return [el("span", { class: "c" }, line)];
  const match = line.match(/^(\s*(?:- )?)([\w.]+:)(.*)$/);
  if (!match) return [el("span", { class: "v" }, line)];
  return [match[1], el("span", { class: "k" }, match[2]), el("span", { class: "v" }, match[3])];
}

function waiverForm() {
  const iso = (time) => new Date(time).toISOString().slice(0, 10);
  const why = el("textarea", { id: "waive-why", rows: "4", required: "", minlength: String(WAIVER_MIN_CHARS), "aria-describedby": "waive-why-hint waive-count" });
  const count = el("span", { id: "waive-count", class: "num" });
  const until = el("input", {
    id: "waive-until",
    type: "date",
    required: "",
    min: iso(TODAY.getTime() + DAY),
    max: iso(TODAY.getTime() + WAIVER_MAX_DAYS * DAY),
    "aria-describedby": "waive-until-hint",
  });
  const submit = el("button", { class: "action primary", type: "submit", disabled: "" }, t("waive.submit"));

  const check = () => {
    const length = why.value.trim().length;
    count.textContent = t("waive.count", { n: length, min: WAIVER_MIN_CHARS });
    submit.disabled = length < WAIVER_MIN_CHARS || !until.checkValidity();
  };
  why.addEventListener("input", check);
  until.addEventListener("input", check);
  check();

  const form = el(
    "form",
    { class: "waiver", novalidate: "" },
    el("h3", { class: "detail-sub" }, t("waive.title")),
    el(
      "div",
      { class: "field" },
      el("label", { for: "waive-why", class: "label" }, t("waive.why")),
      why,
      el("div", { class: "hint" }, el("span", { id: "waive-why-hint" }, t("waive.whyHint", { n: WAIVER_MIN_CHARS })), count),
    ),
    el(
      "fieldset",
      { class: "field" },
      el("legend", { class: "label" }, t("waive.scope")),
      el("label", { class: "choice" }, el("input", { type: "radio", name: "scope", checked: "" }), t("waive.scopeOne")),
      el("label", { class: "choice" }, el("input", { type: "radio", name: "scope" }), t("waive.scopeGroup", { n: 96 })),
    ),
    el(
      "div",
      { class: "field-row" },
      el(
        "div",
        { class: "field" },
        el("label", { for: "waive-until", class: "label" }, t("waive.until")),
        until,
        el("div", { class: "hint" }, el("span", { id: "waive-until-hint" }, t("waive.untilHint"))),
      ),
      el(
        "div",
        { class: "field" },
        el("label", { for: "waive-ref", class: "label" }, t("waive.ref")),
        el("input", { id: "waive-ref", type: "text", autocomplete: "off" }),
        el("div", { class: "hint" }, el("span", null, t("waive.refHint"))),
      ),
    ),
    el("div", { class: "actions" }, submit, el("button", { class: "action", type: "button", "data-waive": "" }, t("waive.cancel"))),
    el("p", { class: "assurance" }, t("waive.record")),
  );
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (submit.disabled) return;
    view.waiver = "sent";
    render();
  });
  return form;
}

function renderDetail(f) {
  const rule = RULES.find((item) => item.id === view.selected && item.state === view.filter);
  if (!rule) {
    $("detail").replaceChildren();
    return;
  }
  const lang = view.lang === "bash" && rule.bash ? "bash" : "ansible";
  const lines = rule[lang];

  const nodes = [
    el(
      "div",
      { class: "detail-meta" },
      el("span", { class: "zone-ref" }, "D2"),
      status(SEVERITY_LEVEL[rule.severity], t(`sev.${rule.severity}`)),
      el("span", { class: "mono" }, rule.id),
      el(
        "strong",
        null,
        rule.state === "fail" ? t("state.fail", { n: f.int.format(rule.days) }) : t("state.waived", { date: f.day.format(rule.until) }),
      ),
    ),
    el("h2", { class: "detail-title" }, t(`${rule.key}.title`)),
    el("h3", { class: "label" }, t("detail.why")),
    el("p", null, t(`${rule.key}.why`)),
    el("h3", { class: "label" }, t("detail.finding")),
    el("pre", { class: "evidence" }, rule.finding),
  ];

  if (rule.state === "waived") {
    nodes.push(el("h3", { class: "label" }, t("detail.waiver")), el("p", null, t(`${rule.key}.waiver`)));
  } else {
    nodes.push(el("h3", { class: "label" }, t("detail.fix")));
    if (lines) {
      nodes.push(
        el(
          "div",
          { class: "codeblock" },
          el(
            "div",
            { class: "codebar" },
            el(
              "div",
              { class: "seg", role: "group" },
              el("button", { type: "button", "data-lang": "ansible", "aria-pressed": String(lang === "ansible") }, "Ansible"),
              el(
                "button",
                { type: "button", "data-lang": "bash", "aria-pressed": String(lang === "bash"), ...(rule.bash ? {} : { disabled: "" }) },
                "Bash",
              ),
            ),
            el("button", { class: "copy", type: "button" }, t("detail.copy")),
          ),
          el("pre", { class: "code" }, ...lines.map((line) => el("span", null, ...(lang === "ansible" ? highlight(line) : [line])))),
        ),
      );
      if (rule.vars.length > 0) {
        nodes.push(
          el("h3", { class: "label" }, t("detail.vars")),
          el("dl", { class: "vars" }, ...rule.vars.flatMap(([name, value]) => [el("dt", null, name), el("dd", null, value)])),
        );
      }
    } else {
      nodes.push(el("p", null, t("detail.none")));
    }
    if (view.waiver === "form") {
      nodes.push(waiverForm());
    } else if (view.waiver === "sent") {
      nodes.push(el("p", { class: "notice", role: "status" }, status("good", t("waive.sent"))));
    } else {
      nodes.push(
        el(
          "div",
          { class: "actions" },
          el("button", { class: "action primary", type: "button", ...(lines ? {} : { disabled: "" }) }, t("detail.applyOne")),
          el("button", { class: "action", type: "button", ...(lines ? {} : { disabled: "" }) }, t("detail.applyGroup", { n: 96 })),
          el("button", { class: "action", type: "button", "data-waive": "form" }, t("detail.waive")),
        ),
      );
      if (lines) nodes.push(el("p", { class: "assurance" }, t("detail.assurance")));
    }
  }

  const seen = [...new Set(rule.history)];
  nodes.push(
    el("h3", { class: "label" }, t("detail.history")),
    el("div", { class: "history", role: "img", "aria-label": t("detail.history") }, ...[...rule.history].map((h) => status(HISTORY_LEVEL[h], ""))),
    el("div", { class: "history-legend" }, ...seen.map((h) => status(HISTORY_LEVEL[h], t(`h.${h}`)))),
  );

  $("detail").replaceChildren(...nodes);
}

function render() {
  const f = fmt();
  renderHead(f);
  renderRules(f);
  renderDetail(f);
}

function select(id, focus) {
  view.selected = id;
  view.waiver = null;
  render();
  if (focus) document.querySelector(`[data-rule="${id}"]`)?.focus();
}

$("filters").addEventListener("click", (event) => {
  const button = event.target.closest("button[data-filter]");
  if (!button) return;
  view.filter = button.dataset.filter;
  view.selected = visibleRules()[0]?.id;
  view.waiver = null;
  render();
});

$("rules").addEventListener("click", (event) => {
  const row = event.target.closest("tr[data-rule]");
  if (row) select(row.dataset.rule, true);
});

function openWaiver() {
  view.waiver = "form";
  render();
  $("waive-why")?.focus();
}

$("detail").addEventListener("click", (event) => {
  const waive = event.target.closest("button[data-waive]");
  if (waive) {
    if (waive.dataset.waive === "form") openWaiver();
    else {
      view.waiver = null;
      render();
    }
    return;
  }
  const button = event.target.closest("button[data-lang]");
  if (!button) return;
  view.lang = button.dataset.lang;
  render();
});

document.addEventListener("keydown", (event) => {
  if (event.target.closest("input, select, textarea") || event.ctrlKey || event.metaKey || event.altKey) return;
  if (event.key === "d" && view.filter === "fail" && view.waiver !== "form") {
    event.preventDefault();
    openWaiver();
    return;
  }
  const step = { j: 1, ArrowDown: 1, k: -1, ArrowUp: -1 }[event.key];
  if (!step) return;
  const rules = visibleRules();
  const index = rules.findIndex((rule) => rule.id === view.selected);
  const next = rules[Math.min(rules.length - 1, Math.max(0, index + step))];
  if (!next) return;
  event.preventDefault();
  select(next.id, true);
});

start("inventory", render);
