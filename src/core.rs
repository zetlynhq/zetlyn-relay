//! What Zetlyn and the relay (`zetlyn relay`, `zetlyn-relay` on a server) share: the public
//! profile's form and its signature, sealing to a drop key (X25519 + XChaCha20-Poly1305), base64url
//! and dates. Nothing here touches the kernel or this Mac, so the relay builds on its own
//! (`relay/`, for Linux).

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, rand_core::RngCore},
};
use curve25519_dalek::montgomery::MontgomeryPoint;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn drop_public(secret: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*secret).to_bytes()
}

/* ---------- sealing (the message drop) ---------- */

fn box_key(shared: &[u8; 32], epk: &[u8; 32], to: &[u8; 32]) -> XChaCha20Poly1305 {
    let mut h = Sha256::new();
    h.update(b"zetlyn portrait drop v1\0");
    h.update(shared);
    h.update(epk);
    h.update(to);
    let k: [u8; 32] = h.finalize().into();
    XChaCha20Poly1305::new(&k.into())
}

/// Seals a message to a drop key (X25519, base64url): only the holder of its secret opens it.
pub fn seal_to(drop_key: &str, plain: &[u8]) -> Result<String, String> {
    let to: [u8; 32] = unb64(drop_key).and_then(|v| v.try_into().ok()).ok_or("not a drop key")?;
    let mut eph = [0u8; 32];
    OsRng.fill_bytes(&mut eph);
    let epk = MontgomeryPoint::mul_base_clamped(eph).to_bytes();
    let shared = MontgomeryPoint(to).mul_clamped(eph).to_bytes();
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let ct = box_key(&shared, &epk, &to).encrypt(&nonce, plain).map_err(|_| "could not seal")?;
    let mut out = epk.to_vec();
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(b64(&out))
}

pub fn open_with(secret: &[u8; 32], sealed: &str) -> Result<Vec<u8>, String> {
    let b = unb64(sealed).ok_or("not sealed")?;
    if b.len() < 32 + 24 + 16 {
        return Err("too short".into());
    }
    let epk: [u8; 32] = b[..32].try_into().unwrap();
    let shared = MontgomeryPoint(epk).mul_clamped(*secret).to_bytes();
    let to = drop_public(secret);
    box_key(&shared, &epk, &to).decrypt(XNonce::from_slice(&b[32..56]), &b[56..]).map_err(|_| "cannot open (another key, or changed)".to_string())
}

/* ---------- answers for a browser ---------- */

/// A reply key from a browser (a visitor on a profile page, without an agent): X25519 like the
/// others, but sealed with AES-256-GCM, which every browser can open with WebCrypto (XChaCha20
/// it cannot).
/// Random bytes from the operating system (macOS, Linux and Windows alike; not `/dev/urandom`,
/// which Windows does not have).
pub fn random(buf: &mut [u8]) {
    OsRng.fill_bytes(buf);
}

pub const WEB: &str = "web1:";

fn web_key(shared: &[u8; 32], epk: &[u8; 32], to: &[u8; 32]) -> aes_gcm::Aes256Gcm {
    use aes_gcm::KeyInit as _;
    let mut h = Sha256::new();
    h.update(b"zetlyn web answer v1\0");
    h.update(shared);
    h.update(epk);
    h.update(to);
    let k: [u8; 32] = h.finalize().into();
    aes_gcm::Aes256Gcm::new(&k.into())
}

/// Seals to a browser's X25519 key: epk (32) ‖ IV (12) ‖ AES-256-GCM ciphertext and tag, base64url.
pub fn seal_to_web(key: &str, plain: &[u8]) -> Result<String, String> {
    use aes_gcm::aead::Aead as _;
    let to: [u8; 32] = unb64(key).and_then(|v| v.try_into().ok()).ok_or("not a browser key")?;
    let mut eph = [0u8; 32];
    OsRng.fill_bytes(&mut eph);
    let epk = MontgomeryPoint::mul_base_clamped(eph).to_bytes();
    let shared = MontgomeryPoint(to).mul_clamped(eph).to_bytes();
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);
    let ct = web_key(&shared, &epk, &to).encrypt(aes_gcm::Nonce::from_slice(&iv), plain).map_err(|_| "could not seal")?;
    let mut out = epk.to_vec();
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    Ok(b64(&out))
}

/// Opens what was sealed to a browser key (the browser does this itself; here for tests).
pub fn open_web(secret: &[u8; 32], sealed: &str) -> Result<Vec<u8>, String> {
    use aes_gcm::aead::Aead as _;
    let b = unb64(sealed).ok_or("not sealed")?;
    if b.len() < 32 + 12 + 16 {
        return Err("too short".into());
    }
    let epk: [u8; 32] = b[..32].try_into().unwrap();
    let shared = MontgomeryPoint(epk).mul_clamped(*secret).to_bytes();
    web_key(&shared, &epk, &drop_public(secret)).decrypt(aes_gcm::Nonce::from_slice(&b[32..44]), &b[44..]).map_err(|_| "cannot open (another key, or changed)".to_string())
}

/// Sealed with a key both sides hold (the key in an invitation link's fragment, which never reaches
/// the relay): IV (12) ‖ AES-256-GCM ciphertext and tag, base64url. A browser opens it with WebCrypto.
pub fn seal_sym(key: &[u8; 32], plain: &[u8]) -> Result<String, String> {
    use aes_gcm::{KeyInit as _, aead::Aead as _};
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);
    let ct = aes_gcm::Aes256Gcm::new(key.into()).encrypt(aes_gcm::Nonce::from_slice(&iv), plain).map_err(|_| "could not seal")?;
    let mut out = iv.to_vec();
    out.extend_from_slice(&ct);
    Ok(b64(&out))
}

pub fn open_sym(key: &[u8; 32], sealed: &str) -> Result<Vec<u8>, String> {
    use aes_gcm::{KeyInit as _, aead::Aead as _};
    let b = unb64(sealed).ok_or("not sealed")?;
    if b.len() < 12 + 16 {
        return Err("too short".into());
    }
    aes_gcm::Aes256Gcm::new(key.into()).decrypt(aes_gcm::Nonce::from_slice(&b[..12]), &b[12..]).map_err(|_| "cannot open (another key, or changed)".to_string())
}

/// Seals an answer to whatever reply key the asker gave: a browser's (`web1:…`) or an agent's.
pub fn seal(reply_key: &str, plain: &[u8]) -> Result<String, String> {
    match reply_key.strip_prefix(WEB) {
        Some(k) => seal_to_web(k, plain),
        None => seal_to(reply_key, plain),
    }
}

/* ---------- the snapshot ---------- */

/// One piece of a portrait's knowledge.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    /// `about` (a statement), a thing's kind, or `document`.
    pub kind: String,
    pub title: String,
    pub text: String,
}

/// What goes out: everything a portrait knows, as of `published_at`, with the keys that sign it
/// and that messages are sealed to, and its Agent Card (signed here, served as it is).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub v: u32,
    pub handle: String,
    pub name: String,
    pub intro: String,
    /// `public` (listed in the directory) or `link` (only for who has the address).
    pub audience: String,
    pub entries: Vec<Entry>,
    pub published_at: i64,
    pub key: String,
    pub drop_key: String,
    pub card: Value,
    /// A domain that proves who this is (Zetlyn's MILESTONE M5, decided 2026-12-28): its
    /// `/.well-known/zetlyn-agent.txt` names this key. Empty: none (and left out of the signed
    /// form, so profiles without one keep their signatures).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Envelope {
    pub snapshot: Snapshot,
    /// Ed25519 by `snapshot.key` over the snapshot in canonical form.
    pub signature: String,
}

pub const MAX_ENTRIES: usize = 400;
pub const MAX_BYTES: usize = 2 << 20;

pub fn handle_ok(h: &str) -> bool {
    (3..=32).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') && !h.starts_with('-') && !h.ends_with('-')
}

/// The canonical form signatures are made over: JSON without spaces, the keys of every object
/// sorted. Sorted here, not by serde_json's map: a program whose serde_json keeps insertion order
/// (its `preserve_order` feature, switched on by another crate) must still sign and check the same
/// bytes as one that sorts.
pub fn canonical(v: &impl Serialize) -> Vec<u8> {
    serde_json::to_value(v).map(|v| canonical_json(&v).into_bytes()).unwrap_or_default()
}

/// A JSON value in canonical form: no spaces, every object's keys sorted.
pub fn canonical_json(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys.iter().map(|k| format!("{}:{}", serde_json::to_string(k).unwrap_or_default(), canonical_json(&m[k.as_str()]))).collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(canonical_json).collect::<Vec<_>>().join(",")),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

/// Checks an envelope: its form, its size, and that its own key signed it.
pub fn verify(env: &Envelope) -> Result<(), String> {
    let s = &env.snapshot;
    if s.v != 1 {
        return Err("unknown snapshot version".into());
    }
    if !handle_ok(&s.handle) {
        return Err("a handle: 3 to 32 of a–z, 0–9 and -".into());
    }
    if !matches!(s.audience.as_str(), "public" | "link") {
        return Err("audience: public or link".into());
    }
    if s.entries.len() > MAX_ENTRIES || canonical(s).len() > MAX_BYTES {
        return Err("the profile is too large".into());
    }
    verify_sig(&s.key, &canonical(s), &env.signature).map_err(|_| "the signature does not hold".to_string())
}

pub fn verify_sig(key_b64: &str, msg: &[u8], sig_b64: &str) -> Result<(), ()> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let k: [u8; 32] = unb64(key_b64).ok_or(())?.try_into().map_err(|_| ())?;
    let s: [u8; 64] = unb64(sig_b64).ok_or(())?.try_into().map_err(|_| ())?;
    VerifyingKey::from_bytes(&k).map_err(|_| ())?.verify(msg, &Signature::from_bytes(&s)).map_err(|_| ())
}


const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url without padding.
pub fn b64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 4 / 3 + 3);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..(c.len() + 1) {
            out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

pub fn unb64(s: &str) -> Option<Vec<u8>> {
    let mut bits = 0u32;
    let mut n = 0;
    let mut out = vec![];
    for ch in s.bytes().filter(|b| *b != b'=') {
        let v = B64.iter().position(|b| *b == ch).or_else(|| match ch {
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        })? as u32;
        bits = (bits << 6) | v;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    Some(out)
}

pub fn day_string(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_bytes_come_from_the_system() {
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        random(&mut a);
        random(&mut b);
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }

    #[test]
    fn what_is_sealed_opens_only_with_its_key() {
        let secret = [7u8; 32];
        let to = b64(&drop_public(&secret));
        let sealed = seal_to(&to, b"a question").unwrap();
        assert_eq!(open_with(&secret, &sealed).unwrap(), b"a question");
        assert!(open_with(&[8u8; 32], &sealed).is_err());
        let mut b = unb64(&sealed).unwrap();
        let last = b.len() - 1;
        b[last] ^= 1;
        assert!(open_with(&secret, &b64(&b)).is_err(), "a changed one does not open");
    }

    #[test]
    fn a_profile_holds_only_with_its_own_signature() {
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let snapshot = Snapshot { v: 1, handle: "alex-example".into(), name: "Alex".into(), intro: "Hi".into(), audience: "public".into(), entries: vec![], published_at: 1, key: b64(key.verifying_key().as_bytes()), drop_key: String::new(), card: Value::Null, domain: String::new() };
        let signature = b64(&key.sign(&canonical(&snapshot)).to_bytes());
        let mut env = Envelope { snapshot, signature };
        assert!(verify(&env).is_ok());
        env.snapshot.intro = "Hi, I live at Hauptstr. 1".into();
        assert!(verify(&env).is_err());
        assert!(!handle_ok("-x") && !handle_ok("ab") && handle_ok("alex-example"));
    }

    #[test]
    fn the_canonical_form_sorts_keys_itself() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":{"d":[{"z":1,"y":2}],"c":"x"}}"#).unwrap();
        assert_eq!(canonical_json(&a), r#"{"a":{"c":"x","d":[{"y":2,"z":1}]},"b":1}"#);
    }

    #[test]
    fn an_answer_for_a_browser_opens_only_with_its_key() {
        let secret = [9u8; 32];
        let key = format!("{WEB}{}", b64(&drop_public(&secret)));
        let sealed = seal(&key, b"the answer").unwrap();
        assert_eq!(open_web(&secret, &sealed).unwrap(), b"the answer");
        assert!(open_web(&[1u8; 32], &sealed).is_err());
        assert!(open_with(&secret, &sealed).is_err(), "not the agents' scheme");
    }

    #[test]
    fn base64url_and_dates() {
        assert_eq!(unb64(&b64(b"zetlyn relay")).unwrap(), b"zetlyn relay");
        assert_eq!(day_string(20_443), "2025-12-21");
    }
}
