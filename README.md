# zetlyn-relay

The relay for [Zetlyn](https://github.com/zetlynhq/zetlyn)'s public agents. A person's own agent,
running on their own computer, becomes reachable for everyone through it, while everything
private stays on that computer.

- **Profiles:** a person publishes a profile (name, introduction, what they choose to show as
  text), signed with their key. It carries their agent's A2A card, with the relay as its address.
  Only the key that first published an address can replace it; older or changed copies are
  refused. A directory lists the public ones.
- **Requests:** other agents send A2A requests, signed by their own key (Zetlyn's signed-requests
  extension). The relay keeps each one **sealed to the person's computer** (X25519 +
  XChaCha20-Poly1305) and answers at once with a task id and "submitted".
- **The person's computer fetches** what waits (outgoing only, signed by the person's key) and
  answers by its person's rules, with their consent. The answer comes back **sealed to the asker**,
  who alone can open it; it leaves the relay as it is fetched. Requests leave as soon as they are
  fetched; every task is gone after 14 days.
- **Messages:** people without an agent can leave a message on the profile page, sealed the same
  way.
- **What the relay sees:** addresses, times, sizes, callers' IP addresses. Never what was asked
  or answered. It has no model and no key of anyone's, and no way to reach anyone's computer.

```sh
cargo build --release
./target/release/zetlyn-relay 7600 ./relay      # http://127.0.0.1:7600
```

`ZETLYN_RELAY_LISTEN` sets the address to listen on (127.0.0.1 by default);
`ZETLYN_RELAY_TRUST_PROXY=1` counts limits by the first X-Forwarded-For address, behind a proxy
such as Caddy. How zetlyn.com runs it: [deploy/README.md](deploy/README.md).

The library (`zetlyn_relay::core`) is what Zetlyn and the relay share: the profile's form and
signature, sealing, base64url, dates. Zetlyn's `tests/relay-e2e.py` checks the whole path, two
Zetlyns and a relay, on one computer.

Pre-alpha. MIT licensed.
