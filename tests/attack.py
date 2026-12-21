"""Attacks the relay on this computer, the way someone on the internet could: unsigned, forged, old
and replayed requests, floods beyond the limits, oversized bodies, path tricks, other people's
tasks, profile spam and reserved addresses, an owner request replayed after a restart. Each must be
refused, and the relay must keep running. Needs `cargo build --release` and Python's
`cryptography`. Usage: python3 tests/attack.py"""
import base64, json, os, shutil, subprocess, sys, tempfile, time, urllib.request
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
BIN = os.path.join(ROOT, "target", "release", "zetlyn-relay")
R = "http://127.0.0.1:7700"
raw = serialization.Encoding.Raw, serialization.PublicFormat.Raw
b64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
canon = lambda v: json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def http(m, p, body=None, headers=None, raw_body=None, t=20):
    data = raw_body if raw_body is not None else (None if body is None else json.dumps(body).encode())
    r = urllib.request.Request(R + p, data=data, method=m, headers={"Content-Type": "application/json", **(headers or {})})
    try:
        resp = urllib.request.urlopen(r, timeout=t)
        txt = resp.read().decode()
        return resp.status, (json.loads(txt) if txt.strip().startswith(("{", "[")) else txt)
    except urllib.error.HTTPError as e:
        txt = e.read().decode(errors="replace")
        try:
            return e.code, json.loads(txt)
        except Exception:
            return e.code, txt


class Owner:
    def __init__(self, handle):
        self.k = Ed25519PrivateKey.generate()
        self.drop = X25519PrivateKey.generate()
        self.handle = handle

    def profile(self, at=None):
        snap = {"v": 1, "handle": self.handle, "name": "Test", "intro": "Made up.", "audience": "public", "entries": [], "published_at": at or int(time.time()),
                "key": b64(self.k.public_key().public_bytes(*raw)), "drop_key": b64(self.drop.public_key().public_bytes(*raw)), "card": {"name": "Test"}}
        return {"snapshot": snap, "signature": b64(self.k.sign(canon(snap)))}

    def signed(self, what, t=None):
        t = t or int(time.time() * 1000)
        return {"time": t, "signature": b64(self.k.sign(f"{what}\n{self.handle}\n{t}".encode()))}


class Agent:
    def __init__(self):
        self.k = Ed25519PrivateKey.generate()

    def call(self, handle, method, params, t=None, sig=None, body=None):
        body = body or json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        t = str(t or int(time.time()))
        s = sig or b64(self.k.sign(f"{t}\n{body}".encode()))
        h = {"X-Zetlyn-Agent-Key": b64(self.k.public_key().public_bytes(*raw)), "X-Zetlyn-Agent-Time": t, "X-Zetlyn-Agent-Signature": s}
        return http("POST", f"/p/{handle}/a2a", headers=h, raw_body=body.encode()), (t, s, body)


def ask(text="hello", **kw):
    return {"message": {"role": "ROLE_USER", "messageId": "m" + str(time.time_ns()), "parts": [{"text": text}]}, "metadata": {"zetlyn_reply_key": ""}, **kw}


def start(folder):
    p = subprocess.Popen([BIN, "7700", folder], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    for _ in range(50):
        time.sleep(0.1)
        try:
            urllib.request.urlopen(R + "/api/portraits", timeout=1)
            return p
        except Exception:
            pass
    sys.exit("the relay did not start")


if not os.access(BIN, os.X_OK):
    sys.exit("build first: cargo build --release")
tmp = tempfile.mkdtemp(prefix="relay-attack-")
relay = start(tmp)
res = []
check = lambda name, ok: res.append((name, bool(ok)))
alive = lambda: http("GET", "/api/portraits")[0] == 200
try:
    alex = Owner("alex-example")
    check("a valid profile is published", http("POST", "/api/portraits", alex.profile())[0] == 200)
    sam = Agent()
    # Requests.
    (st, b), _ = (http("POST", "/p/alex-example/a2a", {"jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": ask()}), None)
    check("an unsigned request is refused", "error" in b)
    (st, b), _ = sam.call("alex-example", "SendMessage", ask(), sig=b64(b"x" * 64))
    check("a forged signature is refused", "error" in b)
    (st, b), _ = sam.call("alex-example", "SendMessage", ask(), t=int(time.time()) - 900)
    check("an old request is refused", "error" in b)
    (st, b), (t, s, body) = sam.call("alex-example", "SendMessage", ask("first"))
    task = (b.get("result") or {}).get("task", {}).get("id")
    check("a valid request becomes a task", bool(task))
    (st, b), _ = sam.call("alex-example", "SendMessage", None, t=t, sig=s, body=body)
    check("the same request again is refused", "error" in b and "already" in json.dumps(b))
    n = sum("result" in sam.call("alex-example", "SendMessage", ask(f"flood {i}"))[0][1] for i in range(35))
    check("a flood stops at 30 a day (one was asked before)", n == 29)
    big = "x" * 40_000
    (st, b), _ = sam.call("alex-example", "SendMessage", ask(big))
    check("an oversized request is refused before it is read", st == 413)
    check("an oversized message is refused", http("POST", "/p/alex-example/message", {"from": "x", "text": "y" * 20_000})[0] == 413)
    # Tasks of others, path tricks.
    eve = Agent()
    (st, b), _ = eve.call("alex-example", "GetTask", {"id": task})
    check("someone else's task is refused", "error" in b)
    (st, b), _ = sam.call("alex-example", "GetTask", {"id": "rt-../../portraits/alex-example"})
    check("a task id with a path is refused", "error" in b)
    check("a handle with a path finds nothing", http("GET", "/p/..%2F..%2Fportraits%2Falex-example/.well-known/agent-card.json")[0] in (400, 404))
    check("a profile with a path as its address is refused", http("POST", "/api/portraits", Owner("../evil").profile())[0] == 400)
    # Owner requests.
    check("a forged owner request is refused", http("POST", "/api/portraits/alex-example/tasks/take", {"time": int(time.time() * 1000), "signature": b64(b"y" * 64)})[0] == 401)
    take = alex.signed("take-tasks")
    st, got = http("POST", "/api/portraits/alex-example/tasks/take", take)
    check("the owner takes the requests, sealed", st == 200 and len(got) == 30 and all("first" not in t["sealed"] for t in got))
    check("the same owner request again is refused", http("POST", "/api/portraits/alex-example/tasks/take", take)[0] == 401)
    relay.terminate(); relay.wait(10); relay = start(tmp)
    check("… also after a restart", http("POST", "/api/portraits/alex-example/tasks/take", take)[0] == 401)
    check("an answer for someone else's profile is refused", http("POST", "/api/portraits/alex-example/tasks/answer", {"id": task, "state": "TASK_STATE_COMPLETED", "sealed": "x", **Owner("alex-example").signed("answer")})[0] == 401)
    # Profiles.
    check("another key cannot take the address", http("POST", "/api/portraits", Owner("alex-example").profile())[0] == 409)
    check("a reserved address is refused", http("POST", "/api/portraits", Owner("zetlyn").profile())[0] == 409)
    made = [http("POST", "/api/portraits", Owner(f"spam-{i:02d}").profile())[0] for i in range(12)]
    # (the restart above started the day's count afresh: ten new profiles, then no more)
    check("profile spam stops at 10 new a day", made.count(200) == 10 and made.count(429) == 2)
    check("a malformed profile is refused", http("POST", "/api/portraits", raw_body=b'{"snapshot": [1,2,3]}')[0] in (400, 422))
    check("a changed profile is refused", (lambda e: (e["snapshot"].update({"intro": "changed"}), http("POST", "/api/portraits", e)[0])[1])(alex.profile(int(time.time()) + 5)) == 400)
    # Messages.
    sent = [http("POST", "/p/alex-example/message", {"from": "x", "text": f"hi {i}"})[0] for i in range(7)]
    check("messages stop at 5 a day from one caller", sent.count(200) == 5)
    t0 = time.time(); st, _ = http("GET", "/api/portraits?q=" + "a" * 5000)
    check("a huge search is answered quickly", st in (200, 414) and time.time() - t0 < 2)
    check("the relay still runs", alive())
finally:
    relay.terminate()
    shutil.rmtree(tmp, ignore_errors=True)

failed = [n for n, ok in res if not ok]
for n, ok in res:
    print(("ok   " if ok else "FAIL ") + n)
print(f"{len(res) - len(failed)}/{len(res)} held")
sys.exit(1 if failed else 0)
