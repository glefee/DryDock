'use strict'

// Labels of the theme, selected by site.keys.lang.
const MESSAGES = {
  fr: {
    'lang.tag': 'fr-FR',
    'lang.other': 'en',
    'nav.aria': 'Sections',
    'nav.dashboard': 'Tableau de bord',
    'nav.urgent': 'Urgences',
    'nav.compliance': 'Conformité',
    'nav.vulns': 'Vulnérabilités',
    'nav.lifecycle': 'Cycle de vie',
    'nav.inventory': 'Inventaire',
    'nav.activity': 'Activité',
    'nav.docs': 'Documentation',
    'search.open': 'Rechercher dans la documentation',
    'search.placeholder': 'Un mot, un nom de page, une variable…',
    'search.hint': 'Les pages qui contiennent tous les mots cherchés, par section. Entrée ouvre la première.',
    'search.none': 'Aucune page ne contient ces mots.',
    'search.failed': 'L’index de recherche n’a pas pu être lu.',
    'search.close': 'Fermer',
    'tools.lang': 'Langue',
    'tools.theme': 'Thème',
    'tools.light': 'Jour',
    'tools.dark': 'Nuit',
    'tools.density': 'Densité',
    'tools.comfortable': 'Aéré',
    'tools.compact': 'Dense',
    'docs.contents': 'Sommaire de la documentation',
    'docs.notfound': 'Page introuvable',
    'docs.notfoundText': 'Cette adresse ne correspond à aucune page de la documentation.',
    'docs.home': 'Revenir à l’accueil de la documentation',
  },
  en: {
    'lang.tag': 'en-GB',
    'lang.other': 'fr',
    'nav.aria': 'Sections',
    'nav.dashboard': 'Dashboard',
    'nav.urgent': 'Urgent',
    'nav.compliance': 'Compliance',
    'nav.vulns': 'Vulnerabilities',
    'nav.lifecycle': 'Lifecycle',
    'nav.inventory': 'Inventory',
    'nav.activity': 'Activity',
    'nav.docs': 'Documentation',
    'search.open': 'Search the documentation',
    'search.placeholder': 'A word, a page name, a variable…',
    'search.hint': 'The pages that contain every word searched, by section. Enter opens the first one.',
    'search.none': 'No page contains these words.',
    'search.failed': 'The search index could not be read.',
    'search.close': 'Close',
    'tools.lang': 'Language',
    'tools.theme': 'Theme',
    'tools.light': 'Day',
    'tools.dark': 'Night',
    'tools.density': 'Density',
    'tools.comfortable': 'Roomy',
    'tools.compact': 'Dense',
    'docs.contents': 'Documentation contents',
    'docs.notfound': 'Page not found',
    'docs.notfoundText': 'This address does not match any page of the documentation.',
    'docs.home': 'Back to the documentation home',
  },
}

module.exports = (key, { data: { root } }) => {
  const lang = root.site.keys.lang
  const text = MESSAGES[lang]?.[key]
  if (text === undefined) throw new Error(`documentation theme: no "${key}" message for language "${lang}"`)
  return text
}
