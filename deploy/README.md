# Running the relay on zetlyn.com

The server is n1 (`root@zetlyn.com`, Ubuntu 24.04, x86_64). The relay is `/srv/zetlyn-relay/zetlyn-relay`,
its data `/var/lib/zetlyn-relay` (the systemd unit's StateDirectory); it listens on
`127.0.0.1:7600` and Caddy hands it `/p/*`, `/api/portraits*`, `/agents`, `/m/*`, `/api/ch/*`, `/t/*`, `/api/t/*`, `/s/*`, `/api/sm/*`, `/catalog/*` and `/api/catalog*` (the Caddyfile is in
the website's repository).

```sh
sh deploy/build-linux.sh        # in Docker → dist/amd64/zetlyn-relay
scp dist/amd64/zetlyn-relay root@zetlyn.com:/srv/zetlyn-relay/zetlyn-relay.new
scp deploy/zetlyn-relay.service root@zetlyn.com:/etc/systemd/system/zetlyn-relay.service
ssh root@zetlyn.com 'cd /srv/zetlyn-relay && { [ -f zetlyn-relay ] && cp zetlyn-relay zetlyn-relay.prev; true; } && mv zetlyn-relay.new zetlyn-relay && systemctl daemon-reload && systemctl enable --now zetlyn-relay && systemctl restart zetlyn-relay && sleep 1 && curl -s 127.0.0.1:7600/api/portraits'
```

Back: `cp /srv/zetlyn-relay/zetlyn-relay.prev /srv/zetlyn-relay/zetlyn-relay && systemctl restart zetlyn-relay`.

## Reviewing the catalog

The catalog's review needs a token only you know; the relay keeps its SHA-256. On the server, once:

```sh
TOKEN=$(openssl rand -hex 24); echo "your review token: $TOKEN"   # keep it in your password manager
ssh root@zetlyn.com "systemctl edit zetlyn-relay"                    # add: [Service] Environment=ZETLYN_RELAY_ADMIN_SHA256=<sha256 of the token>
printf %s "$TOKEN" | shasum -a 256                                   # the value to put there
```

Then review at https://zetlyn.com/catalog/review. Without it set, entries wait and nothing is listed.

