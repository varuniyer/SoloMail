# MTA-STS

- solomail writes the MTA-STS policy (RFC 8461) of the domains that it receives mail for. The policy names `-hostname` as the one MX host, `-mta-sts-mode` sets its mode, which starts at `enforce`, and `-mta-sts-max-age` sets its `max_age` in seconds, which starts at 604800, one week.
- With `-mta-sts-listen`, solomail serves the policy over plain HTTP on that address at `/.well-known/mta-sts.txt`, under each host name. The address is one of loopback, such as `127.0.0.1:8480`, and a web server on the same machine holds the certificate of `mta-sts.<domain>` and proxies that name to the listener. In a Caddyfile, the site is `mta-sts.example.org { reverse_proxy 127.0.0.1:8480 }`. The flag starts empty, and solomail then serves no policy.
