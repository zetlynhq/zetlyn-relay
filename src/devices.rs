//! Your devices' channel to your Zetlyn (Zetlyn's MILESTONE.md M0 0.5, decided 2026-12-28): a phone
//! you paired reaches your Zetlyn through the relay, end to end encrypted; the relay keeps what
//! passes sealed, sees who talks to whom, when and how much, never what.
//!
//! - **A channel per Zetlyn**, named by its key (`ch` = the first 16 hex digits of the key's SHA-256).
//!   Zetlyn alone sets it, signed: the key to seal to, how long messages wait (`live`: two minutes,
//!   `keep`: seven days), the devices it paired, and a pairing it is waiting for.
//! - **Pairing:** Zetlyn shows a QR code with a token for the relay and a secret for itself. The relay
//!   takes one pairing request with that token (only the token's hash is set, for ten minutes) and
//!   passes it on sealed; the secret, which proves the phone saw the code, only Zetlyn can check.
//!   The relay cannot pair a device of its own.
//! - **A device sends** sealed to Zetlyn, signed with its key, which must be paired; **Zetlyn fetches**
//!   (signed) and **answers** sealed to that device, which fetches its answers (signed). Fetched, a
//!   message leaves the relay.
//! - **Notifications without content:** a device leaves its Web Push address; Zetlyn asks the relay to
//!   wake its devices, and the relay sends an empty push (no payload; signed with the relay's VAPID
//!   key), which the page shows as "Zetlyn: something is waiting".
//!
//! Folder: `channels/<ch>/config.json`, `channels/<ch>/in/<id>.json`, `channels/<ch>/out/<device>/<id>.json`,
//! `channels/<ch>/push/<device>.json`; `vapid.key`.

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router,
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::core as portrait;

/// How long a message waits to be fetched: `live` and `keep`.
const LIVE_SECS: i64 = 120;
const KEEP_SECS: i64 = 7 * 86_400;
/// Devices one Zetlyn may pair, messages waiting for one side, sizes.
const MAX_DEVICES: usize = 10;
const MAX_WAITING: usize = 200;
const IN_BYTES: usize = 32 * 1024;
const OUT_BYTES: usize = 64 * 1024;
/// How long a pairing waits for its phone.
const PAIR_SECS: i64 = 600;
/// Channels the relay keeps at most; new ones a caller may open per day.
const MAX_CHANNELS: usize = 100_000;
const OPEN_PER_DAY: u32 = 10;

struct Channels {
    dir: PathBuf,
    /// (who, what) → (day, count).
    counts: Mutex<HashMap<(String, &'static str), (i64, u32)>>,
    /// Last signed time (ms) per (what, signer): a request is never taken twice.
    last: Mutex<HashMap<(String, String), i64>>,
    write: Mutex<()>,
    vapid: p256::ecdsa::SigningKey,
    http: reqwest::Client,
}

type S = State<Arc<Channels>>;

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}

fn sha(s: &[u8]) -> String {
    hex::encode(Sha256::digest(s))
}

/// A channel's name from its Zetlyn's key.
pub fn channel_of(key_b64: &str) -> Option<String> {
    let k = portrait::unb64(key_b64).filter(|k| k.len() == 32)?;
    Some(sha(&k)[..16].to_string())
}

/// A device's short name in folders.
fn dev(key: &str) -> String {
    sha(key.as_bytes())[..16].to_string()
}

fn random_id() -> String {
    use std::io::Read;
    let mut b = [0u8; 12];
    let _ = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b));
    hex::encode(b)
}

fn ch_ok(ch: &str) -> bool {
    ch.len() == 16 && ch.chars().all(|c| c.is_ascii_hexdigit())
}

impl Channels {
    fn dir(&self, ch: &str) -> PathBuf {
        self.dir.join("channels").join(ch)
    }
    fn config(&self, ch: &str) -> Option<Value> {
        if !ch_ok(ch) {
            return None;
        }
        std::fs::read(self.dir(ch).join("config.json")).ok().and_then(|b| serde_json::from_slice(&b).ok())
    }
    fn save(&self, path: &std::path::Path, v: &Value) -> bool {
        let _ = std::fs::create_dir_all(path.parent().unwrap());
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, v.to_string()).and_then(|_| std::fs::rename(&tmp, path)).is_ok()
    }
    fn wait_secs(cfg: &Value) -> i64 {
        if cfg["keep"] == "keep" {
            return KEEP_SECS;
        }
        // Tests may shorten "live" (tests/devices.py), never lengthen it.
        std::env::var("ZETLYN_RELAY_TEST_LIVE_SECS").ok().and_then(|v| v.parse::<i64>().ok()).filter(|v| *v > 0 && *v < LIVE_SECS).unwrap_or(LIVE_SECS)
    }
    /// The messages in a folder, oldest first; those waited too long are removed on the way.
    fn waiting(&self, folder: &std::path::Path, secs: i64) -> Vec<(PathBuf, Value)> {
        let mut out = vec![];
        for e in std::fs::read_dir(folder).into_iter().flatten().flatten() {
            let Some(m) = std::fs::read(e.path()).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { continue };
            if now() - m["at"].as_i64().unwrap_or(0) > secs {
                let _ = std::fs::remove_file(e.path());
                continue;
            }
            out.push((e.path(), m));
        }
        out.sort_by_key(|(_, m)| m["at"].as_i64().unwrap_or(0));
        out
    }
    fn allow(&self, who: &str, what: &'static str, per_day: u32) -> bool {
        let day = now() / 86_400;
        let mut c = self.counts.lock().unwrap();
        c.retain(|_, (d, _)| *d == day);
        if c.len() >= 200_000 && !c.contains_key(&(who.to_string(), what)) {
            return false;
        }
        let e = c.entry((who.to_string(), what)).or_insert((day, 0));
        e.1 += 1;
        e.1 <= per_day
    }
    /// A signed request: fresh (5 minutes, `time` in ms), newer than the last of its kind by this
    /// signer, signed over `<what>\n<ch>\n<time>` and the extra lines.
    fn signed(&self, what: &str, ch: &str, key: &str, b: &Value, extra: &[&str]) -> Result<(), Response> {
        let t = b["time"].as_i64().unwrap_or(0);
        if (now() * 1000 - t).abs() > 300_000 {
            return Err(err(StatusCode::UNAUTHORIZED, "too old"));
        }
        let mut msg = format!("{what}\n{ch}\n{t}");
        for x in extra {
            msg.push('\n');
            msg.push_str(x);
        }
        portrait::verify_sig(key, msg.as_bytes(), b["signature"].as_str().unwrap_or("")).map_err(|_| err(StatusCode::UNAUTHORIZED, "not signed by that key"))?;
        let mut last = self.last.lock().unwrap();
        let k = (format!("{what}:{ch}"), key.to_string());
        if last.get(&k).is_some_and(|l| *l >= t) {
            return Err(err(StatusCode::UNAUTHORIZED, "seen before"));
        }
        last.insert(k, t);
        last.retain(|_, lt| now() * 1000 - *lt < 600_000);
        Ok(())
    }
    fn paired(cfg: &Value, device: &str) -> bool {
        cfg["devices"].as_array().into_iter().flatten().any(|d| d["key"] == device)
    }
}

fn who(a: &SocketAddr, h: &HeaderMap) -> String {
    if std::env::var("ZETLYN_RELAY_TRUST_PROXY").as_deref() == Ok("1") {
        if let Some(f) = h.get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|v| v.split(',').next()) {
            return f.trim().to_string();
        }
    }
    a.ip().to_string()
}

/// Zetlyn sets its channel: the key to seal to, how long messages wait, its devices, a pairing it
/// waits for. Signed by its key over the whole setting; the first one opens the channel.
async fn configure(State(s): S, ConnectInfo(a): ConnectInfo<SocketAddr>, h: HeaderMap, Json(b): Json<Value>) -> Response {
    let key = b["key"].as_str().unwrap_or("");
    let Some(ch) = channel_of(key) else { return err(StatusCode::BAD_REQUEST, "a Zetlyn's key (Ed25519, base64url)") };
    let devices: Vec<Value> = b["devices"].as_array().cloned().unwrap_or_default();
    let keep = b["keep"].as_str().unwrap_or("live");
    let drop = b["drop"].as_str().unwrap_or("");
    let pairing = &b["pairing"];
    if !matches!(keep, "live" | "keep")
        || portrait::unb64(drop).is_none_or(|d| d.len() != 32)
        || devices.len() > MAX_DEVICES
        || devices.iter().any(|d| portrait::unb64(d["key"].as_str().unwrap_or("")).is_none_or(|k| k.len() != 32) || portrait::unb64(d["drop"].as_str().unwrap_or("")).is_none())
        || !(pairing.is_null() || (pairing["token_hash"].as_str().is_some_and(|t| t.len() == 64) && pairing["until"].as_i64().is_some_and(|u| u > now() && u <= now() + PAIR_SECS)))
    {
        return err(StatusCode::BAD_REQUEST, "a channel's setting: drop, keep (live or keep), at most 10 devices, a pairing of at most ten minutes");
    }
    let cfg = json!({ "drop": drop, "keep": keep, "devices": devices, "pairing": pairing });
    if let Err(r) = s.signed("config", &ch, key, &b, &[&sha(&portrait::canonical(&cfg))]) {
        return r;
    }
    let _g = s.write.lock().unwrap();
    let new = s.config(&ch).is_none();
    if new {
        let n = std::fs::read_dir(s.dir.join("channels")).map(|d| d.count()).unwrap_or(0);
        if n >= MAX_CHANNELS || !s.allow(&who(&a, &h), "open", OPEN_PER_DAY) {
            return err(StatusCode::TOO_MANY_REQUESTS, "no new channel now");
        }
    }
    // What belonged to devices no longer paired leaves with them.
    if let Some(old) = s.config(&ch) {
        for d in old["devices"].as_array().into_iter().flatten() {
            let k = d["key"].as_str().unwrap_or("");
            if !Channels::paired(&cfg, k) {
                let _ = std::fs::remove_dir_all(s.dir(&ch).join("out").join(dev(k)));
                let _ = std::fs::remove_file(s.dir(&ch).join("push").join(format!("{}.json", dev(k))));
            }
        }
    }
    let mut stored = cfg.clone();
    stored["key"] = json!(key);
    stored["at"] = json!(now());
    if !s.save(&s.dir(&ch).join("config.json"), &stored) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "could not keep it");
    }
    Json(json!({ "ok": true, "channel": ch, "new": new })).into_response()
}

/// A phone that saw the QR code asks to be paired: the token's hash must be the one the channel
/// waits for, once. Its hello is sealed to Zetlyn, which checks the secret and asks you.
async fn pair(State(s): S, ConnectInfo(a): ConnectInfo<SocketAddr>, h: HeaderMap, Path(ch): Path<String>, Json(b): Json<Value>) -> Response {
    if !s.allow(&who(&a, &h), "pair", 20) {
        return err(StatusCode::TOO_MANY_REQUESTS, "enough pairing attempts for today");
    }
    let _g = s.write.lock().unwrap();
    let Some(mut cfg) = s.config(&ch) else { return err(StatusCode::NOT_FOUND, "no such channel") };
    let token = b["token"].as_str().unwrap_or("");
    let sealed = b["sealed"].as_str().unwrap_or("");
    let waits = cfg["pairing"]["token_hash"].as_str().is_some_and(|t| t == sha(token.as_bytes())) && cfg["pairing"]["until"].as_i64().is_some_and(|u| u >= now());
    if !waits || token.len() < 16 {
        return err(StatusCode::FORBIDDEN, "this pairing code is not (or no longer) valid");
    }
    if sealed.is_empty() || sealed.len() > IN_BYTES {
        return err(StatusCode::BAD_REQUEST, "a sealed hello of up to 32 KB");
    }
    // Once: the next phone with the same code is refused.
    cfg["pairing"] = Value::Null;
    s.save(&s.dir(&ch).join("config.json"), &cfg);
    let m = json!({ "id": random_id(), "kind": "pair", "at": now(), "sealed": sealed });
    s.save(&s.dir(&ch).join("in").join(format!("{}.json", m["id"].as_str().unwrap())), &m);
    Json(json!({ "ok": true })).into_response()
}

/// A paired device sends to its Zetlyn: sealed, signed with its key.
async fn send(State(s): S, Path(ch): Path<String>, Json(b): Json<Value>) -> Response {
    let device = b["device"].as_str().unwrap_or("");
    let sealed = b["sealed"].as_str().unwrap_or("");
    let Some(cfg) = s.config(&ch) else { return err(StatusCode::NOT_FOUND, "no such channel") };
    if !Channels::paired(&cfg, device) {
        return err(StatusCode::FORBIDDEN, "this device is not paired with this Zetlyn");
    }
    if sealed.is_empty() || sealed.len() > IN_BYTES {
        return err(StatusCode::BAD_REQUEST, "a sealed message of up to 32 KB");
    }
    if let Err(r) = s.signed("send", &ch, device, &b, &[&sha(sealed.as_bytes())]) {
        return r;
    }
    if !s.allow(device, "send", 2000) {
        return err(StatusCode::TOO_MANY_REQUESTS, "enough messages for today");
    }
    let _g = s.write.lock().unwrap();
    let folder = s.dir(&ch).join("in");
    if s.waiting(&folder, Channels::wait_secs(&cfg)).len() >= MAX_WAITING {
        return err(StatusCode::TOO_MANY_REQUESTS, "full until your Zetlyn fetches");
    }
    let m = json!({ "id": random_id(), "kind": "message", "from": device, "at": now(), "sealed": sealed });
    s.save(&folder.join(format!("{}.json", m["id"].as_str().unwrap())), &m);
    Json(json!({ "ok": true, "id": m["id"], "waits": Channels::wait_secs(&cfg) })).into_response()
}

/// Zetlyn fetches what waits for it; fetched, it leaves the relay.
async fn take(State(s): S, Path(ch): Path<String>, Json(b): Json<Value>) -> Response {
    let Some(cfg) = s.config(&ch) else { return err(StatusCode::NOT_FOUND, "no such channel") };
    if let Err(r) = s.signed("take", &ch, cfg["key"].as_str().unwrap_or(""), &b, &[]) {
        return r;
    }
    let _g = s.write.lock().unwrap();
    let list = s.waiting(&s.dir(&ch).join("in"), Channels::wait_secs(&cfg));
    for (p, _) in &list {
        let _ = std::fs::remove_file(p);
    }
    Json(Value::Array(list.into_iter().map(|(_, m)| m).collect())).into_response()
}

/// Zetlyn answers a device: sealed to it, signed by Zetlyn.
async fn reply(State(s): S, Path(ch): Path<String>, Json(b): Json<Value>) -> Response {
    let Some(cfg) = s.config(&ch) else { return err(StatusCode::NOT_FOUND, "no such channel") };
    let to = b["to"].as_str().unwrap_or("");
    let sealed = b["sealed"].as_str().unwrap_or("");
    if sealed.is_empty() || sealed.len() > OUT_BYTES {
        return err(StatusCode::BAD_REQUEST, "a sealed answer of up to 64 KB");
    }
    if let Err(r) = s.signed("reply", &ch, cfg["key"].as_str().unwrap_or(""), &b, &[to, &sha(sealed.as_bytes())]) {
        return r;
    }
    if !Channels::paired(&cfg, to) {
        return err(StatusCode::NOT_FOUND, "no such device");
    }
    let _g = s.write.lock().unwrap();
    let folder = s.dir(&ch).join("out").join(dev(to));
    if s.waiting(&folder, Channels::wait_secs(&cfg)).len() >= MAX_WAITING {
        return err(StatusCode::TOO_MANY_REQUESTS, "full until the device fetches");
    }
    let m = json!({ "id": random_id(), "at": now(), "re": b["re"], "sealed": sealed });
    s.save(&folder.join(format!("{}.json", m["id"].as_str().unwrap())), &m);
    Json(json!({ "ok": true })).into_response()
}

/// A device fetches its answers; fetched, they leave the relay.
async fn fetch(State(s): S, Path(ch): Path<String>, Json(b): Json<Value>) -> Response {
    let device = b["device"].as_str().unwrap_or("");
    let Some(cfg) = s.config(&ch) else { return err(StatusCode::NOT_FOUND, "no such channel") };
    if !Channels::paired(&cfg, device) {
        return err(StatusCode::FORBIDDEN, "this device is not paired with this Zetlyn");
    }
    if let Err(r) = s.signed("fetch", &ch, device, &b, &[]) {
        return r;
    }
    let _g = s.write.lock().unwrap();
    let list = s.waiting(&s.dir(&ch).join("out").join(dev(device)), Channels::wait_secs(&cfg));
    for (p, _) in &list {
        let _ = std::fs::remove_file(p);
    }
    Json(Value::Array(list.into_iter().map(|(_, m)| m).collect())).into_response()
}

/// Push services a device's Web Push address may point to (no other address is ever called).
fn push_ok(endpoint: &str) -> bool {
    if let Ok(test) = std::env::var("ZETLYN_RELAY_TEST_PUSH") {
        if !test.is_empty() && endpoint.starts_with(&test) {
            return true;
        }
    }
    let Some(rest) = endpoint.strip_prefix("https://") else { return false };
    let host = rest.split(['/', ':']).next().unwrap_or("");
    host == "fcm.googleapis.com" || host == "updates.push.services.mozilla.com" || host == "web.push.apple.com" || host.ends_with(".push.apple.com") || host.ends_with(".notify.windows.com")
}

/// A device leaves its Web Push address (or none, to stop).
async fn subscribe(State(s): S, Path(ch): Path<String>, Json(b): Json<Value>) -> Response {
    let device = b["device"].as_str().unwrap_or("");
    let endpoint = b["endpoint"].as_str().unwrap_or("");
    let Some(cfg) = s.config(&ch) else { return err(StatusCode::NOT_FOUND, "no such channel") };
    if !Channels::paired(&cfg, device) {
        return err(StatusCode::FORBIDDEN, "this device is not paired with this Zetlyn");
    }
    if !endpoint.is_empty() && (!push_ok(endpoint) || endpoint.len() > 1024) {
        return err(StatusCode::BAD_REQUEST, "a Web Push address of a known push service");
    }
    if let Err(r) = s.signed("subscribe", &ch, device, &b, &[&sha(endpoint.as_bytes())]) {
        return r;
    }
    let f = s.dir(&ch).join("push").join(format!("{}.json", dev(device)));
    if endpoint.is_empty() {
        let _ = std::fs::remove_file(f);
    } else {
        s.save(&f, &json!({ "endpoint": endpoint, "at": now() }));
    }
    Json(json!({ "ok": true })).into_response()
}

/// The relay's VAPID public key (uncompressed P-256, base64url), for a page to subscribe with.
async fn vapid(State(s): S) -> Response {
    let pk = s.vapid.verifying_key().to_encoded_point(false);
    Json(json!({ "key": portrait::b64(pk.as_bytes()) })).into_response()
}

/// A VAPID token for a push service (RFC 8292): ES256 over the service's origin, for twelve hours.
fn vapid_token(key: &p256::ecdsa::SigningKey, endpoint: &str) -> String {
    use p256::ecdsa::signature::Signer;
    let origin = endpoint.splitn(4, '/').take(3).collect::<Vec<_>>().join("/");
    let head = portrait::b64(br#"{"typ":"JWT","alg":"ES256"}"#);
    let claims = portrait::b64(json!({ "aud": origin, "exp": now() + 12 * 3600, "sub": "https://zetlyn.com" }).to_string().as_bytes());
    let sig: p256::ecdsa::Signature = key.sign(format!("{head}.{claims}").as_bytes());
    format!("{head}.{claims}.{}", portrait::b64(&sig.to_bytes()))
}

/// Zetlyn wakes its devices: an empty push to each one that left an address, no content at all.
async fn notify(State(s): S, Path(ch): Path<String>, Json(b): Json<Value>) -> Response {
    let Some(cfg) = s.config(&ch) else { return err(StatusCode::NOT_FOUND, "no such channel") };
    if let Err(r) = s.signed("notify", &ch, cfg["key"].as_str().unwrap_or(""), &b, &[]) {
        return r;
    }
    if !s.allow(&ch, "notify", 50) {
        return err(StatusCode::TOO_MANY_REQUESTS, "enough notifications for today");
    }
    let pk = portrait::b64(s.vapid.verifying_key().to_encoded_point(false).as_bytes());
    let mut sent = 0;
    for d in cfg["devices"].as_array().into_iter().flatten() {
        let k = d["key"].as_str().unwrap_or("");
        let Some(sub) = std::fs::read(s.dir(&ch).join("push").join(format!("{}.json", dev(k)))).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { continue };
        let endpoint = sub["endpoint"].as_str().unwrap_or("");
        if !push_ok(endpoint) {
            continue;
        }
        let r = s
            .http
            .post(endpoint)
            .header("Authorization", format!("vapid t={}, k={pk}", vapid_token(&s.vapid, endpoint)))
            .header("TTL", "86400")
            .header("Urgency", "normal")
            .header("Content-Length", "0")
            .send()
            .await;
        if r.is_ok_and(|r| r.status().is_success()) {
            sent += 1;
        }
    }
    Json(json!({ "ok": true, "sent": sent })).into_response()
}

/// The relay's VAPID key, made once (`vapid.key`, readable by the relay only).
fn vapid_key(dir: &std::path::Path) -> p256::ecdsa::SigningKey {
    let f = dir.join("vapid.key");
    if let Some(k) = std::fs::read_to_string(&f).ok().and_then(|h| hex::decode(h.trim()).ok()).and_then(|b| p256::ecdsa::SigningKey::from_slice(&b).ok()) {
        return k;
    }
    loop {
        use std::io::Read;
        let mut b = [0u8; 32];
        let _ = std::fs::File::open("/dev/urandom").and_then(|mut r| r.read_exact(&mut b));
        if let Ok(k) = p256::ecdsa::SigningKey::from_slice(&b) {
            let _ = std::fs::create_dir_all(dir);
            let _ = std::fs::write(&f, hex::encode(b));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600));
            }
            return k;
        }
    }
}

/// The phone's page (`/m/`), its script, its service worker and manifest: only from here, nothing
/// from elsewhere, never framed, no referrer.
const PHONE_HTML: &str = include_str!("phone.html");
const PHONE_JS: &str = include_str!("phone.js");
const PHONE_SW: &str = include_str!("phone-sw.js");
const PHONE_MANIFEST: &str = r##"{"name":"Zetlyn","short_name":"Zetlyn","start_url":"/m/","scope":"/m/","display":"standalone","background_color":"#f2efe8","theme_color":"#f2efe8"}"##;

fn page(kind: &'static str, body: &'static str) -> Response {
    (
        [
            ("content-type", kind),
            ("cache-control", "no-cache"),
            ("content-security-policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "no-referrer"),
        ],
        body,
    )
        .into_response()
}

pub fn router(dir: PathBuf) -> Router {
    let s = Arc::new(Channels {
        vapid: vapid_key(&dir),
        dir,
        counts: Mutex::default(),
        last: Mutex::default(),
        write: Mutex::default(),
        http: reqwest::Client::builder().timeout(std::time::Duration::from_secs(15)).redirect(reqwest::redirect::Policy::none()).build().unwrap_or_default(),
    });
    Router::new()
        .route("/api/ch", post(configure))
        .route("/api/ch/vapid", get(vapid))
        .route("/api/ch/{ch}/pair", post(pair).layer(axum::extract::DefaultBodyLimit::max(40 * 1024)))
        .route("/api/ch/{ch}/send", post(send).layer(axum::extract::DefaultBodyLimit::max(40 * 1024)))
        .route("/api/ch/{ch}/take", post(take))
        .route("/api/ch/{ch}/reply", post(reply).layer(axum::extract::DefaultBodyLimit::max(80 * 1024)))
        .route("/api/ch/{ch}/fetch", post(fetch))
        .route("/api/ch/{ch}/subscribe", post(subscribe))
        .route("/api/ch/{ch}/notify", post(notify))
        .route("/m", get(|| async { axum::response::Redirect::permanent("/m/") }))
        .route("/favicon.ico", get(|| async { StatusCode::NO_CONTENT }))
        .route("/m/", get(|| async { page("text/html; charset=utf-8", PHONE_HTML) }))
        .route("/m/app.js", get(|| async { page("text/javascript; charset=utf-8", PHONE_JS) }))
        .route("/m/sw.js", get(|| async { page("text/javascript; charset=utf-8", PHONE_SW) }))
        .route("/m/manifest.webmanifest", get(|| async { page("application/manifest+json", PHONE_MANIFEST) }))
        .with_state(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_push_services() {
        assert!(push_ok("https://fcm.googleapis.com/fcm/send/abc"));
        assert!(push_ok("https://web.push.apple.com/QK"));
        assert!(!push_ok("http://fcm.googleapis.com/x"), "https only");
        assert!(!push_ok("https://169.254.169.254/latest"), "no other address");
        assert!(!push_ok("https://fcm.googleapis.com.evil.example/x"));
        assert_eq!(channel_of("short"), None);
    }

    #[test]
    fn a_vapid_token_names_the_service_and_verifies() {
        use p256::ecdsa::signature::Verifier;
        let k = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let t = vapid_token(&k, "https://fcm.googleapis.com/fcm/send/abc");
        let parts: Vec<&str> = t.split('.').collect();
        let claims: Value = serde_json::from_slice(&portrait::unb64(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["aud"], "https://fcm.googleapis.com");
        let sig = p256::ecdsa::Signature::from_slice(&portrait::unb64(parts[2]).unwrap()).unwrap();
        assert!(k.verifying_key().verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig).is_ok());
    }
}
