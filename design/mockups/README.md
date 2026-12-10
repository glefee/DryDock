# Mock-ups

Static mock-ups used to settle the visual direction of the Drydock web UI before it is built. They contain fictional data only and no build step: open the HTML file in a browser.

| File | Screen |
|---|---|
| `machine.html` | Machine sheet: OpenSCAP rules and their Ansible fix |
| `dashboard.html` | Configurable dashboard: default board for a CIO or CISO, and card editor (`?state=edit`) |
| `auth.html` | Authentication settings: methods, roles by group, sessions; LDAP editor, a change awaiting a second administrator, internal accounts, sign-in page (`?state=overview\|ldap\|pending\|solo\|local\|login`) |
| `mail.html` | Mail settings: SMTP service with presets, required test send, a change awaiting a second administrator, settings from the environment (`?state=edit\|tested\|pending\|env`) |

A mock-up can be opened in a given state with query parameters:

```
machine.html?lang=en&theme=dark&density=compact
```

`shell.js` renders the title block shared by every screen and provides the message catalogue and the locale-aware formatters.

`tokens.css` holds the design tokens (colour, type, spacing) as they were when the direction was approved. The living copy is `web/src/styles/tokens.css`.

## Fonts

The typefaces in `fonts/` are distributed under the SIL Open Font License 1.1; the licence texts sit next to them.

| Typeface | Source |
|---|---|
| Archivo | https://github.com/Omnibus-Type/Archivo |
| JetBrains Mono | https://github.com/JetBrains/JetBrainsMono |
