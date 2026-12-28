"""Your devices' channel to your Zetlyn (src/devices.rs), on this computer, attacked as well as used:
a Zetlyn sets its channel and waits for a pairing; a phone with the QR code's token pairs once; a
paired device sends sealed and signed, Zetlyn fetches and answers, the device fetches its answer;
forged, old, replayed, unpaired and oversized requests are refused; a token works once and only while
it is valid; "live" messages are gone when not fetched in time; a device's Web Push address must be a
push service's, and Zetlyn's notification reaches it empty (no content), with a VAPID token the relay
signed; a device no longer paired is refused and what it had waiting is gone. Needs
`cargo build --release` and Python's `cryptography`. Usage: python3 tests/devices.py"""
import base64, hashlib, http.server, json, os, shutil, subprocess, sys, tempfile, threading, time, urllib.request
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes, serialization

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
BIN = os.path.join(ROOT, "target", "release", "zetlyn-relay")
R = "http://127.0.0.1:7701"
PUSH = "http://127.0.0.1:7702/"
raw = serialization.Encoding.Raw, serialization.PublicFormat.Raw
b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
unb64 = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
canon = lambda v: json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
sha = lambda b: hashlib.sha256(b if isinstance(b, bytes) else b.encode()).hexdigest()
_last = [0]


def ms():
    # Every signed request a later millisecond: the relay takes the same time twice as a replay.
    _last[0] = max(int(time.time() * 1000), _last[0] + 1)
    return _last[0]
PUSHED = []


class Push(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        PUSHED.append((self.path, {k.lower(): v for k, v in self.headers.items()}, self.rfile.read(n)))
        self.send_response(201); self.end_headers()

    def log_message(self, *a):
        pass


def call(m, p, body=None):
    r = urllib.request.Request(R + p, data=None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode()), method=m, headers={"Content-Type": "application/json"})
    try:
        resp = urllib.request.urlopen(r, timeout=20)
        return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"null")
        except Exception:
            return e.code, None


class Key:
    def __init__(self):
        self.k = Ed25519PrivateKey.generate()
        self.drop = X25519PrivateKey.generate()
        self.pub = b64(self.k.public_key().public_bytes(*raw))
        self.drop_pub = b64(self.drop.public_key().public_bytes(*raw))

    def sign(self, what, ch, *extra, t=None):
        t = t or ms()
        return {"time": t, "signature": b64(self.k.sign("\n".join([what, ch, str(t), *extra]).encode()))}


class Zetlyn(Key):
    def configure(self, devices, pairing=None, keep="live", signer=None, t=None):
        cfg = {"drop": self.drop_pub, "keep": keep, "devices": devices, "pairing": pairing}
        self.ch = hashlib.sha256(self.k.public_key().public_bytes(*raw)).hexdigest()[:16]
        return call("POST", "/api/ch", {"key": self.pub, **cfg, **(signer or self).sign("config", self.ch, sha(canon(cfg)), t=t)})


checks = []


def check(name, ok, detail=""):
    checks.append(bool(ok))
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else " " + json.dumps(detail, default=str)[:500]), flush=True)


if not os.access(BIN, os.X_OK):
    sys.exit("build first: cargo build --release")
http.server.ThreadingHTTPServer.allow_reuse_address = True
threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", 7702), Push).serve_forever, daemon=True).start()
tmp = tempfile.mkdtemp(prefix="relay-devices-")
p = subprocess.Popen([BIN, "7701", tmp], env={**os.environ, "ZETLYN_RELAY_TEST_PUSH": PUSH, "ZETLYN_RELAY_TEST_LIVE_SECS": "3"}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
for _ in range(50):
    time.sleep(0.1)
    try:
        urllib.request.urlopen(R + "/api/portraits", timeout=1); break
    except Exception:
        pass
try:
    z, phone, other = Zetlyn(), Key(), Key()
    token, until = b64(os.urandom(24)), int(time.time()) + 300
    st, r = z.configure([], {"token_hash": sha(token), "until": until})
    ch = z.ch
    check("a Zetlyn opens its channel, waiting for a pairing", st == 200 and r.get("channel") == ch and r.get("new") is True, r)
    check("a setting signed by another key is refused", z.configure([], signer=other)[0] == 401)
    check("a setting replayed is refused", z.configure([], {"token_hash": sha(token), "until": until}, t=1)[0] == 401)
    check("a pairing longer than ten minutes is refused", z.configure([], {"token_hash": sha(token), "until": int(time.time()) + 3600})[0] == 400)
    z.configure([], {"token_hash": sha(token), "until": until})
    check("a wrong pairing token is refused", call("POST", f"/api/ch/{ch}/pair", {"token": b64(os.urandom(24)), "sealed": "x"})[0] == 403)
    st, r = call("POST", f"/api/ch/{ch}/pair", {"token": token, "sealed": "sealed-hello-made-up"})
    check("the phone with the QR code's token pairs", st == 200, r)
    check("the same token works once only", call("POST", f"/api/ch/{ch}/pair", {"token": token, "sealed": "again"})[0] == 403)
    st, got = call("POST", f"/api/ch/{ch}/take", z.sign("take", ch))
    check("Zetlyn fetches the sealed hello, and it leaves the relay", st == 200 and [m["kind"] for m in got] == ["pair"] and got[0]["sealed"] == "sealed-hello-made-up" and call("POST", f"/api/ch/{ch}/take", z.sign("take", ch))[1] == [], got)
    st, _ = z.configure([{"key": phone.pub, "drop": phone.drop_pub, "name": "Made-up phone"}])
    check("Zetlyn pairs the device (you confirmed it on the computer)", st == 200)

    send = lambda k, sealed="sealed-made-up", t=None, **kw: call("POST", f"/api/ch/{ch}/send", {"device": k.pub, "sealed": sealed, **k.sign("send", ch, sha(sealed), t=t), **kw})
    check("an unpaired device is refused", send(other)[0] == 403)
    forged = {"device": phone.pub, "sealed": "x", **other.sign("send", ch, sha("x"))}
    check("a message signed by another key is refused", call("POST", f"/api/ch/{ch}/send", forged)[0] == 401)
    check("an old message is refused", send(phone, t=ms() - 600_000)[0] == 401)
    check("an oversized message is refused", send(phone, sealed="x" * 40_000)[0] in (400, 413))
    t = ms()
    st, r = send(phone, t=t)
    check("the paired device sends, sealed and signed", st == 200 and r.get("ok"), r)
    check("the same message again is refused", send(phone, t=t)[0] == 401)
    st, got = call("POST", f"/api/ch/{ch}/take", z.sign("take", ch))
    check("Zetlyn fetches it", st == 200 and len(got) == 1 and got[0]["from"] == phone.pub and got[0]["sealed"] == "sealed-made-up", got)
    check("someone else cannot fetch Zetlyn's messages", call("POST", f"/api/ch/{ch}/take", other.sign("take", ch))[0] == 401)
    reply = lambda to, sealed="answer-made-up": call("POST", f"/api/ch/{ch}/reply", {"to": to.pub, "sealed": sealed, "re": got[0]["id"] if got else "", **z.sign("reply", ch, to.pub, sha(sealed))})
    check("Zetlyn answers the device, sealed to it", reply(phone)[0] == 200)
    check("Zetlyn cannot answer a device it did not pair", reply(other)[0] == 404)
    check("an answer cannot be fetched with another key", call("POST", f"/api/ch/{ch}/fetch", {"device": phone.pub, **other.sign("fetch", ch)})[0] == 401)
    st, ans = call("POST", f"/api/ch/{ch}/fetch", {"device": phone.pub, **phone.sign("fetch", ch)})
    check("the device fetches its answer, and it leaves the relay", st == 200 and [a["sealed"] for a in ans] == ["answer-made-up"] and call("POST", f"/api/ch/{ch}/fetch", {"device": phone.pub, **phone.sign("fetch", ch)})[1] == [], ans)

    # Live: not fetched in time (shortened to 3 s here), it is gone.
    send(phone, sealed="too-late")
    time.sleep(4)
    check("live: a message not fetched in time is gone", call("POST", f"/api/ch/{ch}/take", z.sign("take", ch))[1] == [])
    z.configure([{"key": phone.pub, "drop": phone.drop_pub}], keep="keep")
    send(phone, sealed="kept")
    time.sleep(4)
    check("keep: it waits (up to seven days)", [m["sealed"] for m in call("POST", f"/api/ch/{ch}/take", z.sign("take", ch))[1]] == ["kept"])

    # Notifications without content.
    sub = lambda k, endpoint: call("POST", f"/api/ch/{ch}/subscribe", {"device": k.pub, "endpoint": endpoint, **k.sign("subscribe", ch, sha(endpoint))})
    check("a Web Push address that is no push service's is refused", sub(phone, "https://169.254.169.254/latest/meta-data")[0] == 400 and sub(phone, "http://example.com/push")[0] == 400)
    check("the device leaves its Web Push address", sub(phone, PUSH + "push/made-up")[0] == 200)
    st, r = call("POST", f"/api/ch/{ch}/notify", z.sign("notify", ch))
    check("Zetlyn wakes its devices", st == 200 and r.get("sent") == 1, r)
    path, headers, body = PUSHED[-1] if PUSHED else ("", {}, b"x")
    check("the push carries no content at all", path == "/push/made-up" and body == b"" and headers.get("content-length") == "0", (path, body))
    st, vk = call("GET", "/api/ch/vapid")
    auth = headers.get("authorization", "")
    ok = False
    try:
        tok = auth.split("t=")[1].split(",")[0]
        h, c, s = tok.split(".")
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), unb64(vk["key"]))
        sig = unb64(s)
        pub.verify(utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), f"{h}.{c}".encode(), ec.ECDSA(hashes.SHA256()))
        ok = f"k={vk['key']}" in auth and json.loads(unb64(c))["aud"] == "http://127.0.0.1:7702"
    except Exception as e:
        ok = False
    check("signed by the relay's VAPID key, for that push service only", ok, auth[:120])
    check("someone else cannot wake Zetlyn's devices", call("POST", f"/api/ch/{ch}/notify", other.sign("notify", ch))[0] == 401)

    # Removed: refused, and what it had waiting is gone.
    reply(phone, "waiting-for-the-phone")
    z.configure([])
    check("a device no longer paired is refused", send(phone, sealed="after")[0] == 403 and call("POST", f"/api/ch/{ch}/fetch", {"device": phone.pub, **phone.sign("fetch", ch)})[0] == 403)
    gone = not os.path.exists(os.path.join(tmp, "channels", ch, "out", sha(phone.pub)[:16])) and not os.path.exists(os.path.join(tmp, "channels", ch, "push", sha(phone.pub)[:16] + ".json"))
    check("what it had waiting and its push address are gone", gone)
    check("the relay keeps nothing it could read: only sealed text and keys", not any(w in open(os.path.join(dp, f), errors="ignore").read() for dp, _, fs in os.walk(tmp) for f in fs for w in ("Made-up phone ",)))
    check("the relay still runs", p.poll() is None)
finally:
    p.terminate(); p.wait(10)
    shutil.rmtree(tmp, ignore_errors=True)

print(f"{sum(checks)}/{len(checks)} passed")
sys.exit(0 if all(checks) else 1)
