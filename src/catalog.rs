//! Ready starts and block apps to find (Zetlyn's MILESTONE.md M5, decided 2026-12-28): a list on
//! zetlyn.com, each entry signed by its author's key, listed only after the founder approved it.
//! Installing still asks the person to approve, as with any block app or a ready start from a file.
//! No payments.
//!
//! - **An entry** is `{entry, signature}`: the entry (kind `start` or `block`, name, what it does, the
//!   author's name and Ed25519 key, the content, when) signed in canonical form by that key. The relay
//!   checks the signature and keeps it as it came; whoever installs checks it again.
//! - **Waiting until approved:** new entries wait; the founder approves or refuses with a token whose
//!   SHA-256 alone the relay knows (`ZETLYN_RELAY_ADMIN_SHA256`); without it set, nothing is approved.
//! - **Limits:** 8 MB an entry, 10 a day per caller, 2,000 waiting.
//!
//! Folder: `catalog/pending/<id>.json`, `catalog/listed/<id>.json`.

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::core as portrait;

pub const ENTRY_BYTES: usize = 8 * 1024 * 1024;
const PER_DAY: u32 = 10;
const MAX_PENDING: usize = 2_000;

struct Catalog {
    dir: PathBuf,
    counts: Mutex<HashMap<String, (i64, u32)>>,
    write: Mutex<()>,
}

type S = State<Arc<Catalog>>;

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}

fn who(a: &SocketAddr, h: &HeaderMap) -> String {
    if std::env::var("ZETLYN_RELAY_TRUST_PROXY").as_deref() == Ok("1") {
        if let Some(f) = h.get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|v| v.split(',').next()) {
            return f.trim().to_string();
        }
    }
    a.ip().to_string()
}

/// Whether an entry is well formed and signed by its author's key.
pub fn check_entry(env: &Value) -> Result<(), String> {
    let e = &env["entry"];
    if e["v"] != json!(1) || !matches!(e["kind"].as_str(), Some("start" | "block")) {
        return Err("an entry of version 1, a start or a block".into());
    }
    let name = e["name"].as_str().unwrap_or("").trim();
    if name.chars().count() < 2 || name.chars().count() > 80 || e["about"].as_str().is_none_or(|a| a.chars().count() > 600) || !e["content"].is_object() {
        return Err("a name (2 to 80 characters), what it does (at most 600) and its content".into());
    }
    let key = e["author"]["key"].as_str().unwrap_or("");
    if e["author"]["name"].as_str().is_none_or(|n| n.trim().is_empty() || n.chars().count() > 80) {
        return Err("the author's name".into());
    }
    portrait::verify_sig(key, portrait::canonical_json(e).as_bytes(), env["signature"].as_str().unwrap_or("")).map_err(|_| "the signature does not hold for this entry".to_string())
}

/// An entry's id: from its author and name, so a newer version replaces the older one.
fn id_of(e: &Value) -> String {
    hex::encode(Sha256::digest(format!("{}|{}", e["author"]["key"].as_str().unwrap_or(""), e["name"].as_str().unwrap_or("").trim().to_lowercase()).as_bytes()))[..20].to_string()
}

fn admin_ok(h: &HeaderMap) -> bool {
    let Ok(want) = std::env::var("ZETLYN_RELAY_ADMIN_SHA256") else { return false };
    let got = h.get("x-zetlyn-admin").and_then(|v| v.to_str().ok()).unwrap_or("");
    !want.is_empty() && !got.is_empty() && hex::encode(Sha256::digest(got.as_bytes())) == want.trim().to_lowercase()
}

impl Catalog {
    fn path(&self, part: &str, id: &str) -> PathBuf {
        self.dir.join(part).join(format!("{id}.json"))
    }
    fn read(&self, part: &str, id: &str) -> Option<Value> {
        if id.len() != 20 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        serde_json::from_slice(&std::fs::read(self.path(part, id)).ok()?).ok()
    }
    fn all(&self, part: &str) -> Vec<Value> {
        std::fs::read_dir(self.dir.join(part)).into_iter().flatten().flatten().filter_map(|e| std::fs::read(e.path()).ok()).filter_map(|b| serde_json::from_slice(&b).ok()).collect()
    }
}

/// The list without the contents: what each is, by whom (its key), when approved.
fn summary(v: &Value) -> Value {
    let e = &v["entry"];
    json!({ "id": v["id"], "kind": e["kind"], "name": e["name"], "about": e["about"], "author": e["author"], "published_at": e["published_at"], "approved_at": v["approved_at"], "size": v["size"] })
}

/// An author publishes (or replaces) an entry: it waits until approved.
async fn publish(State(s): S, ConnectInfo(a): ConnectInfo<SocketAddr>, h: HeaderMap, body: axum::body::Bytes) -> Response {
    if body.len() > ENTRY_BYTES {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "an entry of at most 8 MB");
    }
    let Ok(env) = serde_json::from_slice::<Value>(&body) else { return err(StatusCode::BAD_REQUEST, "an entry as JSON") };
    if let Err(e) = check_entry(&env) {
        return err(StatusCode::BAD_REQUEST, &e);
    }
    {
        let day = now() / 86_400;
        let mut c = s.counts.lock().unwrap();
        c.retain(|_, (d, _)| *d == day);
        let e = c.entry(who(&a, &h)).or_insert((day, 0));
        e.1 += 1;
        if e.1 > PER_DAY {
            return err(StatusCode::TOO_MANY_REQUESTS, "enough entries for today");
        }
    }
    let _w = s.write.lock().unwrap();
    if s.all("pending").len() >= MAX_PENDING {
        return err(StatusCode::SERVICE_UNAVAILABLE, "too many entries wait for review");
    }
    let id = id_of(&env["entry"]);
    let kept = json!({ "id": id, "entry": env["entry"], "signature": env["signature"], "received": now(), "size": body.len() });
    let _ = std::fs::create_dir_all(s.dir.join("pending"));
    match std::fs::write(s.path("pending", &id), kept.to_string()) {
        Ok(()) => Json(json!({ "ok": true, "id": id, "state": "waiting for review" })).into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "could not keep it"),
    }
}

#[derive(serde::Deserialize)]
struct Q {
    #[serde(default)]
    q: String,
}

/// What is listed (approved), searchable; without contents.
async fn list(State(s): S, Query(q): Query<Q>) -> Response {
    let words: Vec<String> = q.q.to_lowercase().split_whitespace().map(String::from).collect();
    let mut out: Vec<Value> = s.all("listed").iter().filter(|v| { let hay = format!("{} {} {}", v["entry"]["name"], v["entry"]["about"], v["entry"]["author"]["name"]).to_lowercase(); words.iter().all(|w| hay.contains(w)) }).map(summary).collect();
    out.sort_by(|a, b| b["approved_at"].as_i64().cmp(&a["approved_at"].as_i64()));
    ([("cache-control", "no-store")], Json(json!({ "entries": out }))).into_response()
}

/// One listed entry with its content and signature, to check and install.
async fn one(State(s): S, Path(id): Path<String>) -> Response {
    match s.read("listed", &id) {
        Some(v) => Json(json!({ "id": v["id"], "entry": v["entry"], "signature": v["signature"], "approved_at": v["approved_at"] })).into_response(),
        None => err(StatusCode::NOT_FOUND, "no such entry (or not approved)"),
    }
}

/// For the founder: what waits for review.
async fn pending(State(s): S, h: HeaderMap) -> Response {
    if !admin_ok(&h) {
        return err(StatusCode::FORBIDDEN, "only with the review token");
    }
    Json(json!({ "entries": s.all("pending").iter().map(|v| json!({ "summary": summary(v), "content": v["entry"]["content"] })).collect::<Vec<_>>() })).into_response()
}

/// For the founder: approve (listed) or refuse (gone) an entry that waits.
async fn decide(State(s): S, h: HeaderMap, Path((id, what)): Path<(String, String)>) -> Response {
    if !admin_ok(&h) {
        return err(StatusCode::FORBIDDEN, "only with the review token");
    }
    let _w = s.write.lock().unwrap();
    let Some(mut v) = s.read("pending", &id) else { return err(StatusCode::NOT_FOUND, "no such entry waiting") };
    let _ = std::fs::remove_file(s.path("pending", &id));
    if what == "approve" {
        v["approved_at"] = json!(now());
        let _ = std::fs::create_dir_all(s.dir.join("listed"));
        if std::fs::write(s.path("listed", &id), v.to_string()).is_err() {
            return err(StatusCode::INTERNAL_SERVER_ERROR, "could not keep it");
        }
    } else if what != "refuse" {
        return err(StatusCode::BAD_REQUEST, "approve or refuse");
    }
    Json(json!({ "ok": true })).into_response()
}

/// For the founder: removes a listed entry.
async fn unlist(State(s): S, h: HeaderMap, Path(id): Path<String>) -> Response {
    if !admin_ok(&h) {
        return err(StatusCode::FORBIDDEN, "only with the review token");
    }
    let _w = s.write.lock().unwrap();
    let _ = std::fs::remove_file(s.path("listed", &id));
    Json(json!({ "ok": true })).into_response()
}

const REVIEW_HTML: &str = include_str!("review.html");
const REVIEW_JS: &str = include_str!("review.js");

fn page(ct: &'static str, body: &'static str) -> Response {
    ([("content-type", ct), ("cache-control", "no-cache"), ("content-security-policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"), ("referrer-policy", "no-referrer")], body).into_response()
}

pub fn router(dir: PathBuf) -> Router {
    let _ = std::fs::create_dir_all(&dir);
    let s = Arc::new(Catalog { dir, counts: Mutex::default(), write: Mutex::default() });
    Router::new()
        .route("/api/catalog", get(list).post(publish).layer(axum::extract::DefaultBodyLimit::max(ENTRY_BYTES + 1024)))
        .route("/api/catalog/pending", get(pending))
        .route("/api/catalog/{id}", get(one))
        .route("/api/catalog/{id}/unlist", post(unlist))
        .route("/api/catalog/{id}/{what}", post(decide))
        .route("/catalog/review", get(|| async { page("text/html; charset=utf-8", REVIEW_HTML) }))
        .route("/catalog/review.js", get(|| async { page("text/javascript; charset=utf-8", REVIEW_JS) }))
        .with_state(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;

    #[test]
    fn an_entry_holds_only_with_its_authors_signature() {
        let k = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        let entry = json!({ "v": 1, "kind": "start", "name": "My contracts", "about": "Notice dates", "author": { "name": "Alex", "key": portrait::b64(k.verifying_key().as_bytes()) }, "content": { "zetlyn": "zetlyn ready start" }, "published_at": 1 });
        let sig = portrait::b64(&k.sign(portrait::canonical_json(&entry).as_bytes()).to_bytes());
        let env = json!({ "entry": entry, "signature": sig });
        assert!(check_entry(&env).is_ok());
        let mut changed = env.clone();
        changed["entry"]["content"]["zetlyn"] = json!("something else");
        assert!(check_entry(&changed).is_err(), "a changed content breaks the signature");
        let mut other = env;
        other["entry"]["kind"] = json!("payment");
        assert!(check_entry(&other).is_err());
    }
}
