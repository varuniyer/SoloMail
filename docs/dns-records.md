# DNS records

`solomail dns` writes the DNS records of a mail server to [deSEC](https://desec.io), the one DNS provider that SoloMail speaks with, and creates the deSEC token of the server. You run it on your own machine, which needs no access to the server:

```
openssl pkey -in dkim-key.pem -pubout -out dkim-public-key.pem
solomail dns -hostname mail.example.org -domains example.org,example.net -address 192.0.2.1 \
    -spf 'v=spf1 include:spf.example.com -all' -dkim-selector selector -dkim-public-key dkim-public-key.pem
```

- The command asks for a deSEC token that may manage tokens, which you create in deSEC's web interface. It reads the token from the terminal with the echo off, and it stops when its standard input is something other than a terminal. The token stays in the command's memory and leaves it only in the `Authorization` header of a request to deSEC. A signal turns the echo on again. At Ctrl-Z the command gives the terminal its settings back before it stops, and when the shell continues it, it turns the echo off and prompts again.
- For each domain of `-domains`, the command writes seven RRsets. The MX record names `-hostname`. The SPF record is `-spf`, which names the servers of the relay. The DKIM record under `-dkim-selector` holds the key of `-dkim-public-key`, an Ed25519 or an RSA key. The `_mta-sts` TXT record carries the policy's id (see [MTA-STS](mta-sts.md)), so the command takes `-mta-sts-mode` and `-mta-sts-max-age` with the values that the server takes. The A and AAAA records of `mta-sts.<domain>` hold the addresses of `-address`, and the CAA record of that name admits the `http-01` and `tls-alpn-01` validation methods of the certificate authority that `-certificate-authority-domain` names, which starts at `letsencrypt.org`.
- With `-pgp-public-key`, which takes the file that the server takes (see [Web Key Directory](web-key-directory.md)), the command also writes the A, AAAA, and CAA records of `openpgpkey.<domain>` for the first domain of `-domains`, with the values of those of `mta-sts.<domain>`. Without the flag it leaves the records of that name as they are, so you delete them yourself when you stop publishing the key.
- The CAA record of `-hostname` admits the `dns-01` validation method of that authority alone. The address records of `-hostname` are yours to write.
- A domain's own TXT RRset keeps each record other than an SPF record, so the verification records of other services stay. The command owns every other RRset that it writes, and it deletes the A or the AAAA RRset of `mta-sts.<domain>` when `-address` holds no address of that family. Each RRset gets a TTL of 3600 seconds, the smallest that deSEC takes.
- The command reads the account's zones once and the RRsets of each zone once, and it writes only an RRset that differs from the one that deSEC holds. A second run with the same flags sends deSEC only requests that read.
- The writes go through a token of their own, named `solomail dns`, which the command creates for a run that has something to write. The token first gets a default policy that forbids every write, because deSEC lets a token without policies write every RRset, and then one policy for each RRset of the run. deSEC ends the token's validity four hours after its creation. The command deletes the token when it ends, also after SIGINT, SIGTERM, and SIGHUP, in a request that has 90 seconds of its own. Each run begins by deleting every token of that name, which a killed run can leave.
- The server's token is named `solomail <hostname>`. Its policies let it write two RRsets alone, the TXT RRset of `_acme-challenge.<hostname>` and the TLSA RRset of `_25._tcp.<hostname>`, and deSEC takes it only from the addresses of `-address`. The command keeps a token of that name whose addresses and policies are these. It replaces any other, and it prints the new token's secret as the one line of its standard output, once, because deSEC keeps only a hash of it.
- The secret reaches the server through a pipe, so no command line and no environment holds it. This command stores it on the server when the run printed one and leaves the file alone when the run kept the token:

```
solomail dns ... | ssh mail.example.org 'umask 077 && cat > desec-token.new && test -s desec-token.new && mv desec-token.new desec-token'
```

- To get a new secret, delete the token `solomail <hostname>` in deSEC's web interface and run the command again.
- The command waits as long as the `Retry-After` header of a 429 answer says, up to an hour, and then sends the request again. It reads the first 500 tokens and the first 500 RRsets of a zone, which is where deSEC's answers begin to come in pages, and deSEC answers a larger zone with an error.
- `-desec-api` names the URL of another installation of deSEC's software in place of `https://desec.io/api/v1`.
- The command builds for Linux on arm64 and amd64, where the saved signal action of PBKDF2-passwords' terminal_linux.go has the kernel's layout, and for macOS, whose terminal settings its terminal_darwin.go names. On Linux the command stops under SIGTSTP at Ctrl-Z, and on macOS it stops under SIGSTOP.
