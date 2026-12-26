# Web Key Directory

- With `-pgp-public-key`, SoloMail publishes an OpenPGP public key through Web Key Directory ([draft-koch-openpgp-webkey-service](https://datatracker.ietf.org/doc/draft-koch-openpgp-webkey-service/)), so a mail client finds the key from an address. Without the flag, the listener serves the MTA-STS policy alone.
- The file holds the key in binary form, as `gpg --export <address>` writes it. SoloMail refuses an armored key and a secret key at its start, and it reads the file only then.
- The listener of `-mta-sts-listen` serves the key and the `policy` file of the advanced method, under `/.well-known/openpgpkey/<domain>/` (see [MTA-STS](mta-sts.md)). The flag therefore takes `-mta-sts-listen`.
- The web server that proxies `mta-sts.<domain>` to the listener takes `openpgpkey.<domain>` as one more name (see [MTA-STS](mta-sts.md)).
- SoloMail answers every hash of a local part with the same file. A mail client takes from it only a user ID that holds the address it asked for.
