//! Shared matters in a family (Zetlyn's MILESTONE.md M3 3.2, decided 2026-12-28): one log of changes
//! per matter, sealed with a key that lives only in the matter's link (`/s/#<id>.<key>`), kept here
//! as a sealed mailbox. Every member (a browser with the link, or a Zetlyn that joined) holds a full
//! copy and adds changes; the relay keeps sealed bytes, sees who writes and when, never what.
//!
//! - **Membership is the link:** whoever has it reads and writes (decided: everyone may change
//!   everything; each change is signed inside by its author, which the relay cannot read or forge).
//! - **Only the maker's Zetlyn** deletes the matter, with a token whose hash alone is kept here.
//! - **Limits:** 8 KB a change, 5,000 changes a matter, 20 new matters and 600 changes a day per
//!   caller; a matter is gone 400 days after its last change.
//!
//! - **Documents** (3.2b) are sealed in the member's browser or Zetlyn with the matter's key and kept
//!   here as sealed bytes under a random name; a change in the log says what each is.
//!
//! Folder: `shared/<id>/meta.json`, `shared/<id>/ops/<n>.json`, `shared/<id>/files/<fid>`.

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

const OP_BYTES: usize = 8 * 1024;
const MAX_OPS: u64 = 5_000;
const MAX_MATTERS: usize = 100_000;
const CREATE_PER_DAY: u32 = 20;
const OPS_PER_DAY: u32 = 600;
const KEEP_DAYS: i64 = 400;
/// Documents (3.2b): sealed files of at most 10 MB, 50 MB a matter, 40 a day per caller.
const FILE_BYTES: usize = 10 * 1024 * 1024 + 64;
const MATTER_BYTES: u64 = 50 * 1024 * 1024;
const FILES_PER_DAY: u32 = 40;
/// Changes given at most in one fetch.
const PAGE: u64 = 500;

struct Shared {
    dir: PathBuf,
    counts: Mutex<HashMap<(String, &'static str), (i64, u32)>>,
    write: Mutex<()>,
}

type S = State<Arc<Shared>>;

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}

fn sha(s: &[u8]) -> String {
    hex::encode(Sha256::digest(s))
}

fn id_ok(id: &str) -> bool {
    id.len() == 22 && portrait::unb64(id).is_some_and(|b| b.len() == 16)
}

fn who(a: &SocketAddr, h: &HeaderMap) -> String {
    if std::env::var("ZETLYN_RELAY_TRUST_PROXY").as_deref() == Ok("1") {
        if let Some(f) = h.get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|v| v.split(',').next()) {
            return f.trim().to_string();
        }
    }
    a.ip().to_string()
}

impl Shared {
    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(id)
    }
    fn count(&self, who: &str, what: &'static str, max: u32) -> bool {
        let day = now() / 86_400;
        let mut c = self.counts.lock().unwrap();
        c.retain(|_, (d, _)| *d == day);
        let e = c.entry((who.to_string(), what)).or_insert((day, 0));
        e.1 += 1;
        e.1 <= max
    }
    fn meta(&self, id: &str) -> Option<Value> {
        if !id_ok(id) {
            return None;
        }
        let v: Value = serde_json::from_str(&std::fs::read_to_string(self.path(id).join("meta.json")).ok()?).ok()?;
        if v["touched"].as_i64().unwrap_or(0) + KEEP_DAYS * 86_400 < now() {
            let _ = std::fs::remove_dir_all(self.path(id));
            return None;
        }
        Some(v)
    }
    fn save_meta(&self, id: &str, v: &Value) -> std::io::Result<()> {
        std::fs::create_dir_all(self.path(id).join("ops"))?;
        std::fs::write(self.path(id).join("meta.json"), serde_json::to_vec(v).unwrap_or_default())
    }
}

fn sealed_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && portrait::unb64(s).is_some_and(|b| b.len() >= 28)
}

/// The maker's Zetlyn opens a matter: its id and the hash of its token.
async fn create(State(s): S, ConnectInfo(a): ConnectInfo<SocketAddr>, h: HeaderMap, Json(b): Json<Value>) -> Response {
    let id = b["id"].as_str().unwrap_or("");
    let th = b["token_hash"].as_str().unwrap_or("");
    if !id_ok(id) || th.len() != 64 || !th.bytes().all(|c| c.is_ascii_hexdigit()) {
        return err(StatusCode::BAD_REQUEST, "a matter: id and token_hash");
    }
    if !s.count(&who(&a, &h), "create", CREATE_PER_DAY) {
        return err(StatusCode::TOO_MANY_REQUESTS, "enough new matters for today");
    }
    let _w = s.write.lock().unwrap();
    if s.path(id).exists() {
        return err(StatusCode::CONFLICT, "that id is taken");
    }
    if std::fs::read_dir(&s.dir).map(|d| d.count()).unwrap_or(0) >= MAX_MATTERS {
        return err(StatusCode::SERVICE_UNAVAILABLE, "the relay is full");
    }
    match s.save_meta(id, &json!({ "token_hash": th, "created": now(), "touched": now(), "n": 0 })) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "could not keep it"),
    }
}

/// A member adds a change, sealed with the matter's key. Its number orders the log.
async fn add(State(s): S, ConnectInfo(a): ConnectInfo<SocketAddr>, h: HeaderMap, Path(id): Path<String>, Json(b): Json<Value>) -> Response {
    let sealed = b["sealed"].as_str().unwrap_or("");
    if !sealed_ok(sealed, OP_BYTES) {
        return err(StatusCode::BAD_REQUEST, "a sealed change of at most 8 KB");
    }
    if !s.count(&who(&a, &h), "op", OPS_PER_DAY) {
        return err(StatusCode::TOO_MANY_REQUESTS, "enough changes for today");
    }
    let _w = s.write.lock().unwrap();
    let Some(mut m) = s.meta(&id) else { return err(StatusCode::NOT_FOUND, "no such matter (or it ended)") };
    let n = m["n"].as_u64().unwrap_or(0);
    if n >= MAX_OPS {
        return err(StatusCode::INSUFFICIENT_STORAGE, "this matter is full");
    }
    if std::fs::write(s.path(&id).join("ops").join(format!("{n:08}.json")), json!({ "n": n, "sealed": sealed, "at": now() }).to_string()).is_err() {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "could not keep it");
    }
    m["n"] = json!(n + 1);
    m["touched"] = json!(now());
    let _ = s.save_meta(&id, &m);
    Json(json!({ "ok": true, "n": n })).into_response()
}

/// The changes from number `from` on (at most 500 at a time).
async fn list(State(s): S, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(m) = s.meta(&id) else { return err(StatusCode::NOT_FOUND, "no such matter (or it ended)") };
    let total = m["n"].as_u64().unwrap_or(0);
    let from = q.get("from").and_then(|f| f.parse::<u64>().ok()).unwrap_or(0).min(total);
    let to = (from + PAGE).min(total);
    let ops: Vec<Value> = (from..to).filter_map(|n| std::fs::read_to_string(s.path(&id).join("ops").join(format!("{n:08}.json"))).ok()).filter_map(|t| serde_json::from_str(&t).ok()).collect();
    ([("cache-control", "no-store")], Json(json!({ "ops": ops, "next": to, "total": total }))).into_response()
}

/// The maker's Zetlyn deletes the matter: everything about it leaves the relay.
async fn delete(State(s): S, Path(id): Path<String>, Json(b): Json<Value>) -> Response {
    let _w = s.write.lock().unwrap();
    let Some(m) = s.meta(&id) else { return err(StatusCode::NOT_FOUND, "no such matter (or it ended)") };
    let token = b["token"].as_str().unwrap_or("");
    if token.is_empty() || m["token_hash"].as_str() != Some(sha(token.as_bytes()).as_str()) {
        return err(StatusCode::UNAUTHORIZED, "only the maker's Zetlyn");
    }
    let _ = std::fs::remove_dir_all(s.path(&id));
    Json(json!({ "ok": true })).into_response()
}

fn fid_ok(f: &str) -> bool {
    f.len() == 22 && portrait::unb64(f).is_some_and(|b| b.len() == 16)
}

/// A member leaves a sealed document (IV ‖ AES-256-GCM, as raw bytes); its name is random.
async fn put_file(State(s): S, ConnectInfo(a): ConnectInfo<SocketAddr>, h: HeaderMap, Path(id): Path<String>, body: axum::body::Bytes) -> Response {
    if body.len() < 28 || body.len() > FILE_BYTES {
        return err(StatusCode::BAD_REQUEST, "a sealed document of at most 10 MB");
    }
    if !s.count(&who(&a, &h), "file", FILES_PER_DAY) {
        return err(StatusCode::TOO_MANY_REQUESTS, "enough documents for today");
    }
    let _w = s.write.lock().unwrap();
    let Some(mut m) = s.meta(&id) else { return err(StatusCode::NOT_FOUND, "no such matter (or it ended)") };
    let used = m["bytes"].as_u64().unwrap_or(0);
    if used + body.len() as u64 > MATTER_BYTES {
        return err(StatusCode::INSUFFICIENT_STORAGE, "this matter holds 50 MB of documents at most");
    }
    let mut r = [0u8; 16];
    portrait::random(&mut r);
    let fid = portrait::b64(&r);
    let dir = s.path(&id).join("files");
    if std::fs::create_dir_all(&dir).is_err() || std::fs::write(dir.join(&fid), &body).is_err() {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "could not keep it");
    }
    m["bytes"] = json!(used + body.len() as u64);
    m["touched"] = json!(now());
    let _ = s.save_meta(&id, &m);
    Json(json!({ "ok": true, "file": fid })).into_response()
}

async fn get_file(State(s): S, Path((id, fid)): Path<(String, String)>) -> Response {
    if s.meta(&id).is_none() || !fid_ok(&fid) {
        return err(StatusCode::NOT_FOUND, "no such document");
    }
    match std::fs::read(s.path(&id).join("files").join(&fid)) {
        Ok(b) => ([("content-type", "application/octet-stream"), ("cache-control", "no-store")], b).into_response(),
        Err(_) => err(StatusCode::NOT_FOUND, "no such document"),
    }
}

/// A member removes a document (everyone may change everything): its sealed bytes leave the relay.
async fn delete_file(State(s): S, Path((id, fid)): Path<(String, String)>) -> Response {
    let _w = s.write.lock().unwrap();
    let Some(mut m) = s.meta(&id) else { return err(StatusCode::NOT_FOUND, "no such matter (or it ended)") };
    if !fid_ok(&fid) {
        return err(StatusCode::NOT_FOUND, "no such document");
    }
    let p = s.path(&id).join("files").join(&fid);
    let size = std::fs::metadata(&p).map(|x| x.len()).unwrap_or(0);
    if std::fs::remove_file(&p).is_ok() {
        m["bytes"] = json!(m["bytes"].as_u64().unwrap_or(0).saturating_sub(size));
        let _ = s.save_meta(&id, &m);
    }
    Json(json!({ "ok": true })).into_response()
}

const SHARED_HTML: &str = include_str!("shared.html");
const SHARED_JS: &str = include_str!("shared.js");

fn page(ct: &'static str, body: &'static str) -> Response {
    (
        [
            ("content-type", ct),
            ("cache-control", "no-cache"),
            ("content-security-policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; img-src 'self' data: blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
            ("referrer-policy", "no-referrer"),
            ("x-content-type-options", "nosniff"),
        ],
        body,
    )
        .into_response()
}

pub fn router(dir: PathBuf) -> Router {
    let _ = std::fs::create_dir_all(&dir);
    let s = Arc::new(Shared { dir, counts: Mutex::default(), write: Mutex::default() });
    Router::new()
        .route("/api/sm", post(create))
        .route("/api/sm/{id}/ops", get(list).post(add).layer(axum::extract::DefaultBodyLimit::max(16 * 1024)))
        .route("/api/sm/{id}/delete", post(delete))
        .route("/api/sm/{id}/files", post(put_file).layer(axum::extract::DefaultBodyLimit::max(FILE_BYTES + 1024)))
        .route("/api/sm/{id}/files/{fid}", get(get_file))
        .route("/api/sm/{id}/files/{fid}/delete", post(delete_file))
        .route("/s", get(|| async { axum::response::Redirect::permanent("/s/") }))
        .route("/s/", get(|| async { page("text/html; charset=utf-8", SHARED_HTML) }))
        .route("/s/shared.js", get(|| async { page("text/javascript; charset=utf-8", SHARED_JS) }))
        .with_state(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_sixteen_random_bytes() {
        assert!(id_ok(&portrait::b64(&[1u8; 16])));
        assert!(!id_ok("../shared/../../etc"));
    }
}
