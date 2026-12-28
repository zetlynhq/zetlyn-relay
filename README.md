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
- **Visitors without an agent** ask on the profile page: its script makes their browser a small
  agent (Ed25519 and X25519 keys from WebCrypto), the question goes as a signed request, and the
  answer comes back sealed to that browser (X25519 + AES-256-GCM, which browsers open with
  WebCrypto). Browsers without that crypto can leave a plain message, sealed the same way.
- **Your devices' channel** (`src/devices.rs`): a phone you paired reaches your Zetlyn through the
  relay, end to end encrypted. Zetlyn sets its channel, signed: the key to seal to, how long
  messages wait (*live*: two minutes; *keep*: seven days), the devices it paired, a pairing it waits
  for. Pairing: Zetlyn's QR code carries a token for the relay (one pairing, ten minutes, only its
  hash is kept) and a secret only Zetlyn checks, so the relay cannot pair a device of its own. A
  paired device sends sealed and signed; Zetlyn fetches and answers sealed to that device; fetched,
  messages leave the relay. Notifications carry no content: an empty Web Push, signed with the
  relay's VAPID key (`vapid.key`, made once), only to known push services. `tests/devices.py` uses
  and attacks it 33 ways. **The phone's page** is `/m/` (`src/phone.html`, `phone.js`, `phone-sw.js`):
  it makes the phone's keys and a passkey, pairs, shows Today, the week and Ahead, asks the passkey
  before every decision, and switches on notifications; served under a strict content policy.
- **Finding a time** (`src/meet.rs`, Zetlyn's MILESTONE M3 3.1): a person's Zetlyn leaves an
  invitation sealed with a key that lives only in the link's fragment (`/t/#<id>.<key>`), which
  browsers never send; the invitee's browser opens it, and seals the answer to a key only the
  inviter's Zetlyn holds (X25519 + AES-256-GCM); the agreed time is sealed with the link's key
  again. Only the inviter's Zetlyn (a token, only its hash kept) takes the answers, sets the outcome
  or withdraws. Limits: 20 invitations and 60 answers a day per caller, 60 answers waiting per
  invitation, 8 / 4 KB, gone after at most 60 days. **The page** is `/t/` (`src/meet.html`,
  `meet.js`), under the same strict content policy, with one quiet line about Zetlyn.
- **Shared matters** (`src/shared.rs`, Zetlyn's MILESTONE M3 3.2): one log of changes per matter,
  sealed with a key that lives only in the matter's link (`/s/#<id>.<key>`); every member (a browser
  with the link, or a Zetlyn that joined) holds a full copy and adds changes, each signed inside by
  its author. The relay keeps sealed bytes and numbers them; only the maker's Zetlyn (a token, only
  its hash kept) deletes the matter. Limits: 8 KB a change, 5,000 a matter, 20 new matters and 600
  changes a day per caller; gone 400 days after the last change. Documents are sealed in the member's
  browser or Zetlyn and kept as sealed bytes under a random name: 10 MB each, 50 MB a matter, 40 a
  day per caller. **The page** is `/s/`
  (`src/shared.html`, `shared.js`).
- **A domain that proves who it is** (Zetlyn's MILESTONE M5): a profile may name its owner's website;
  the relay checks at publish that `https://<domain>/.well-known/zetlyn-agent.txt` names the
  profile's key (4 KB at most, no redirects) and shows ✓ the domain in the directory.
- **Ready starts and block apps to find** (`src/catalog.rs`, Zetlyn's MILESTONE M5): entries signed
  by their author's key wait until the founder approves them (`/catalog/review`, with a token whose
  SHA-256 alone the relay knows: `ZETLYN_RELAY_ADMIN_SHA256`; unset, nothing is approved); listed
  ones are searchable at `/api/catalog`. 8 MB an entry, 10 a day per caller. No payments.
- **Limits:** new profiles 10 a day per caller and 100,000 in all; reserved addresses (zetlyn,
  admin, …); 30 requests a day per caller and per asker for one profile, 200 waiting at most; a
  signed request counts once; owner requests are kept on disk, so none can be replayed after a
  restart; requests and messages above 32 / 16 KB are refused before they are read.
  `tests/attack.py` attacks a relay on this computer 26 ways; all must be refused.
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
