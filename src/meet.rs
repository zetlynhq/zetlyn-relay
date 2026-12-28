//! Finding a time with people who have no Zetlyn (Zetlyn's MILESTONE.md M3 3.1, decided 2026-12-28):
//! a link that a person sends, a small page at `/t/`, answers sealed in the invitee's browser.
//!
//! - **The relay sees nothing readable.** The invitation (title, the inviter's first name, the times)
//!   is sealed with a key that lives only in the link's fragment (`/t/#<id>.<key>`), which browsers
//!   never send; answers are sealed in the browser to a key only the inviter's Zetlyn holds; the
//!   agreed time is sealed with the fragment's key again. The relay keeps sealed bytes, sees who
//!   asks and when, and keeps nothing about the invitee.
//! - **Only the inviter's Zetlyn** takes the answers, sets the outcome or withdraws, with a secret
//!   token whose hash alone the relay keeps.
//! - **Limits:** sizes, answers per invitation, invitations and answers per caller and day; an
//!   invitation is gone after the days it was made for (at most 60).
//!
//! Folder: `meet/<id>/invite.json`, `meet/<id>/answers/<n>.json`.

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

const BLOB_BYTES: usize = 8 * 1024;
const ANSWER_BYTES: usize = 4 * 1024;
const MAX_ANSWERS: usize = 60;
const MAX_DAYS: i64 = 60;
const MAX_INVITES: usize = 200_000;
const CREATE_PER_DAY: u32 = 20;
const ANSWER_PER_DAY: u32 = 60;

struct Meet {
    dir: PathBuf,
    counts: Mutex<HashMap<(String, &'static str), (i64, u32)>>,
    write: Mutex<()>,
}

type S = State<Arc<Meet>>;

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}

fn sha(s: &[u8]) -> String {
    hex::encode(Sha256::digest(s))
}

/// An invitation's id: 16 random bytes, base64url (22 characters).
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

impl Meet {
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
    /// The invitation, if it is there and not expired (an expired one is removed).
    fn load(&self, id: &str) -> Option<Value> {
        if !id_ok(id) {
            return None;
        }
        let v: Value = serde_json::from_str(&std::fs::read_to_string(self.path(id).join("invite.json")).ok()?).ok()?;
        if v["until"].as_i64().unwrap_or(0) < now() {
            let _ = std::fs::remove_dir_all(self.path(id));
            return None;
        }
        Some(v)
    }
    fn owner(&self, id: &str, token: &str) -> Result<Value, Response> {
        let v = self.load(id).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such invitation (or it ended)"))?;
        if token.is_empty() || v["token_hash"].as_str() != Some(sha(token.as_bytes()).as_str()) {
            return Err(err(StatusCode::UNAUTHORIZED, "only the inviter's Zetlyn"));
        }
        Ok(v)
    }
    fn save(&self, id: &str, v: &Value) -> std::io::Result<()> {
        std::fs::create_dir_all(self.path(id))?;
        std::fs::write(self.path(id).join("invite.json"), serde_json::to_vec(v).unwrap_or_default())
    }
}

fn sealed_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && portrait::unb64(s).is_some_and(|b| b.len() >= 28)
}

/// The inviter's Zetlyn leaves an invitation: its id, the hash of its token, the sealed invitation,
/// for how many days.
async fn create(State(s): S, ConnectInfo(a): ConnectInfo<SocketAddr>, h: HeaderMap, Json(b): Json<Value>) -> Response {
    let id = b["id"].as_str().unwrap_or("");
    let th = b["token_hash"].as_str().unwrap_or("");
    let blob = b["blob"].as_str().unwrap_or("");
    let days = b["days"].as_i64().unwrap_or(14);
    if !id_ok(id) || th.len() != 64 || !th.bytes().all(|c| c.is_ascii_hexdigit()) || !sealed_ok(blob, BLOB_BYTES) || !(1..=MAX_DAYS).contains(&days) {
        return err(StatusCode::BAD_REQUEST, "an invitation: id, token_hash, blob (sealed, at most 8 KB), days (1 to 60)");
    }
    if !s.count(&who(&a, &h), "create", CREATE_PER_DAY) {
        return err(StatusCode::TOO_MANY_REQUESTS, "enough invitations for today");
    }
    let _w = s.write.lock().unwrap();
    if s.path(id).exists() {
        return err(StatusCode::CONFLICT, "that id is taken");
    }
    if std::fs::read_dir(&s.dir).map(|d| d.count()).unwrap_or(0) >= MAX_INVITES {
        return err(StatusCode::SERVICE_UNAVAILABLE, "the relay is full");
    }
    let v = json!({ "token_hash": th, "blob": blob, "until": now() + days * 86_400, "outcome": null, "n": 0 });
    match s.save(id, &v) {
        Ok(()) => Json(json!({ "ok": true, "until": v["until"] })).into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "could not keep it"),
    }
}

/// What the page needs: the sealed invitation and, once agreed, the sealed outcome.
async fn get_invite(State(s): S, Path(id): Path<String>) -> Response {
    match s.load(&id) {
        Some(v) => ([("cache-control", "no-store")], Json(json!({ "blob": v["blob"], "outcome": v["outcome"], "until": v["until"] }))).into_response(),
        None => err(StatusCode::NOT_FOUND, "no such invitation (or it ended)"),
    }
}

/// An answer, sealed in the invitee's browser to the inviter's key.
async fn answer(State(s): S, ConnectInfo(a): ConnectInfo<SocketAddr>, h: HeaderMap, Path(id): Path<String>, Json(b): Json<Value>) -> Response {
    let sealed = b["sealed"].as_str().unwrap_or("");
    if !sealed_ok(sealed, ANSWER_BYTES) {
        return err(StatusCode::BAD_REQUEST, "a sealed answer of at most 4 KB");
    }
    if !s.count(&who(&a, &h), "answer", ANSWER_PER_DAY) {
        return err(StatusCode::TOO_MANY_REQUESTS, "enough answers for today");
    }
    let _w = s.write.lock().unwrap();
    let Some(mut v) = s.load(&id) else { return err(StatusCode::NOT_FOUND, "no such invitation (or it ended)") };
    if !v["outcome"].is_null() {
        return err(StatusCode::CONFLICT, "the time is agreed already");
    }
    let dir = s.path(&id).join("answers");
    let waiting = std::fs::read_dir(&dir).map(|d| d.count()).unwrap_or(0);
    let n = v["n"].as_u64().unwrap_or(0);
    if waiting >= MAX_ANSWERS || n >= (MAX_ANSWERS * 4) as u64 {
        return err(StatusCode::TOO_MANY_REQUESTS, "enough answers for this invitation");
    }
    let _ = std::fs::create_dir_all(&dir);
    if std::fs::write(dir.join(format!("{:06}.json", n)), json!({ "sealed": sealed, "at": now() }).to_string()).is_err() {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "could not keep it");
    }
    v["n"] = json!(n + 1);
    let _ = s.save(&id, &v);
    Json(json!({ "ok": true })).into_response()
}

/// The inviter's Zetlyn takes the answers that came; taken, they leave the relay.
async fn take(State(s): S, Path(id): Path<String>, Json(b): Json<Value>) -> Response {
    let _w = s.write.lock().unwrap();
    if let Err(r) = s.owner(&id, b["token"].as_str().unwrap_or("")) {
        return r;
    }
    let dir = s.path(&id).join("answers");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir).into_iter().flatten().flatten().map(|e| e.path()).collect();
    files.sort();
    let answers: Vec<Value> = files.iter().filter_map(|p| std::fs::read_to_string(p).ok()).filter_map(|t| serde_json::from_str(&t).ok()).collect();
    for p in &files {
        let _ = std::fs::remove_file(p);
    }
    Json(json!({ "answers": answers })).into_response()
}

/// The agreed time (sealed with the link's key), or none to open it again.
async fn outcome(State(s): S, Path(id): Path<String>, Json(b): Json<Value>) -> Response {
    let _w = s.write.lock().unwrap();
    let mut v = match s.owner(&id, b["token"].as_str().unwrap_or("")) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let blob = b["blob"].as_str().unwrap_or("");
    if !blob.is_empty() && !sealed_ok(blob, BLOB_BYTES) {
        return err(StatusCode::BAD_REQUEST, "a sealed outcome of at most 8 KB");
    }
    v["outcome"] = if blob.is_empty() { Value::Null } else { json!(blob) };
    match s.save(&id, &v) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "could not keep it"),
    }
}

/// The inviter withdraws the invitation: everything about it leaves the relay.
async fn withdraw(State(s): S, Path(id): Path<String>, Json(b): Json<Value>) -> Response {
    let _w = s.write.lock().unwrap();
    if let Err(r) = s.owner(&id, b["token"].as_str().unwrap_or("")) {
        return r;
    }
    let _ = std::fs::remove_dir_all(s.path(&id));
    Json(json!({ "ok": true })).into_response()
}

const MEET_HTML: &str = include_str!("meet.html");
const MEET_JS: &str = include_str!("meet.js");

fn page(ct: &'static str, body: &'static str) -> Response {
    (
        [
            ("content-type", ct),
            ("cache-control", "no-cache"),
            ("content-security-policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
            ("referrer-policy", "no-referrer"),
            ("x-content-type-options", "nosniff"),
        ],
        body,
    )
        .into_response()
}

pub fn router(dir: PathBuf) -> Router {
    let _ = std::fs::create_dir_all(&dir);
    let s = Arc::new(Meet { dir, counts: Mutex::default(), write: Mutex::default() });
    Router::new()
        .route("/api/t", post(create).layer(axum::extract::DefaultBodyLimit::max(16 * 1024)))
        .route("/api/t/{id}", get(get_invite))
        .route("/api/t/{id}/answer", post(answer).layer(axum::extract::DefaultBodyLimit::max(8 * 1024)))
        .route("/api/t/{id}/take", post(take))
        .route("/api/t/{id}/outcome", post(outcome).layer(axum::extract::DefaultBodyLimit::max(16 * 1024)))
        .route("/api/t/{id}/withdraw", post(withdraw))
        .route("/t", get(|| async { axum::response::Redirect::permanent("/t/") }))
        .route("/t/", get(|| async { page("text/html; charset=utf-8", MEET_HTML) }))
        .route("/t/meet.js", get(|| async { page("text/javascript; charset=utf-8", MEET_JS) }))
        .with_state(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_sixteen_random_bytes() {
        assert!(id_ok(&portrait::b64(&[7u8; 16])));
        assert!(!id_ok("short"));
        assert!(!id_ok("../../etc/passwd/xxxxxx"));
        assert!(!id_ok(&portrait::b64(&[7u8; 17])));
    }

    #[test]
    fn what_is_sealed_with_the_link_key_opens_only_with_it() {
        let k = [9u8; 32];
        let s = portrait::seal_sym(&k, b"Fri 18:00").unwrap();
        assert_eq!(portrait::open_sym(&k, &s).unwrap(), b"Fri 18:00");
        assert!(portrait::open_sym(&[8u8; 32], &s).is_err());
    }
}
