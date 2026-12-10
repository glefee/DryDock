# Compromised passwords

`passwords.txt.gz` lists, in lower case, the passwords of 14 to 128 characters
found in three lists of SecLists (MIT licence, see `LICENSE`):
`Pwdb_top-1000000.txt`, `xato-net-10-million-passwords-1000000.txt` and
`100k-most-used-passwords-NCSC.txt`, from
https://github.com/danielmiessler/SecLists/tree/master/Passwords/Common-Credentials.

Shorter passwords are refused for their length, so only longer ones are kept.
