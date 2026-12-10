package pdfreport

import "fmt"

type text struct {
	kind, docTitle, footer, page, pageOf                   string
	machine, system, groups, baseline, profile             string
	evaluated, generated, by                               string
	failedBy, passed, failed, waived, other, scoreHint     string
	rawScore                                               string
	failuresTitle, noFailure, waiversTitle, othersTitle    string
	severityTitle, rule, change, regression, justification string
	approvedBy, expires, outcome                           string
	verdict                                                func(failed, total int) string
	drift                                                  func(regressions, fixed int) string
	count                                                  func(n int) string
	severity, outcomes                                     map[string]string
}

func plural(n int, zero, one, other string) string {
	switch n {
	case 0:
		return zero
	case 1:
		return one
	}
	return fmt.Sprintf(other, n)
}

var texts = map[string]text{
	"fr": {
		kind: "Rapport de conformité", docTitle: "Rapport de conformité — %s",
		footer: "Rapport %s · édité par Drydock", page: "Page %d", pageOf: "Page %d sur %d",
		machine: "Machine", system: "Système", groups: "Groupes", baseline: "Référentiel", profile: "Profil",
		evaluated: "Évaluée le", generated: "Édité le", by: "%s, par %s",
		failedBy: "%d de sévérité %s", passed: "Conformes", failed: "En échec", waived: "Dérogées", other: "Autres",
		scoreHint:     "Le score est celui que calcule OpenSCAP (modèle XCCDF par défaut). Les règles non applicables ou non vérifiées n’y comptent pas. Une règle dérogée compte comme conforme.",
		rawScore:      "Score OpenSCAP sans les dérogations : %s.",
		failuresTitle: "Quelles règles sont en échec ?", noFailure: "Aucune règle en échec.",
		waiversTitle: "Quelles règles sont dérogées, et pourquoi ?", othersTitle: "Et les autres règles ?",
		severityTitle: "Sévérité", rule: "Règle", change: "Évolution", regression: "Régression",
		justification: "Justification", approvedBy: "Approuvée par", expires: "Échéance", outcome: "Résultat",
		verdict: func(failed, total int) string {
			return plural(failed, "Aucune règle en échec", "1 règle en échec", "%d règles en échec") + fmt.Sprintf(" sur %d", total)
		},
		drift: func(regressions, fixed int) string {
			return "Depuis le rapport précédent : " + plural(regressions, "aucune régression", "1 régression", "%d régressions") +
				", " + plural(fixed, "aucune correction", "1 correction", "%d corrections") + "."
		},
		count:    func(n int) string { return plural(n, "Aucune règle", "1 règle", "%d règles") },
		severity: map[string]string{"high": "haute", "medium": "moyenne", "low": "basse", "info": "information", "unknown": "inconnue"},
		outcomes: map[string]string{
			"pass": "Conforme", "fail": "En échec", "error": "Erreur", "unknown": "Inconnu", "notapplicable": "Non applicable",
			"notchecked": "Non vérifiée", "notselected": "Non retenue", "informational": "Information", "fixed": "Corrigée",
		},
	},
	"en": {
		kind: "Compliance report", docTitle: "Compliance report — %s",
		footer: "Report %s · issued by Drydock", page: "Page %d", pageOf: "Page %d of %d",
		machine: "Machine", system: "System", groups: "Groups", baseline: "Baseline", profile: "Profile",
		evaluated: "Evaluated on", generated: "Issued on", by: "%s, by %s",
		failedBy: "%d of %s severity", passed: "Passed", failed: "Failed", waived: "Waived", other: "Other",
		scoreHint:     "The score is the one OpenSCAP computes (default XCCDF model). Rules that are not applicable or not checked do not count. A waived rule counts as passed.",
		rawScore:      "OpenSCAP score without the waivers: %s.",
		failuresTitle: "Which rules fail?", noFailure: "No failed rule.",
		waiversTitle: "Which rules are waived, and why?", othersTitle: "What about the other rules?",
		severityTitle: "Severity", rule: "Rule", change: "Change", regression: "Regression",
		justification: "Justification", approvedBy: "Approved by", expires: "Expires", outcome: "Outcome",
		verdict: func(failed, total int) string {
			return plural(failed, "No failed rule", "1 failed rule", "%d failed rules") + fmt.Sprintf(" out of %d", total)
		},
		drift: func(regressions, fixed int) string {
			return "Since the previous report: " + plural(regressions, "no regression", "1 regression", "%d regressions") +
				", " + plural(fixed, "no fix", "1 fix", "%d fixes") + "."
		},
		count:    func(n int) string { return plural(n, "No rule", "1 rule", "%d rules") },
		severity: map[string]string{"high": "high", "medium": "medium", "low": "low", "info": "information", "unknown": "unknown"},
		outcomes: map[string]string{
			"pass": "Passed", "fail": "Failed", "error": "Error", "unknown": "Unknown", "notapplicable": "Not applicable",
			"notchecked": "Not checked", "notselected": "Not selected", "informational": "Information", "fixed": "Fixed",
		},
	},
}
