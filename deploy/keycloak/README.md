# Keycloak test realm

`drydock-realm.json` is a template for a Keycloak realm used to test Drydock
against a real identity provider. `make keycloak-up` fills in the client
secret and the test password from `.env.dev`, then imports it.

| User | Groups | Drydock role |
|---|---|---|
| alice | drydock-admins | administrator |
| oscar | drydock-operators | operator |
| victor | drydock-viewers | viewer |
| paul | drydock-operators, drydock-viewers | operator (highest wins) |
| nora | accounting | none, sign-in refused |

`make keycloak-info` prints the addresses and the generated passwords.

This realm is for development only: plain HTTP, known user names, one shared
password.
