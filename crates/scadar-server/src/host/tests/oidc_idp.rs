//! In-process OpenID Connect provider for directory sign-in tests: HTTPS with a test CA,
//! discovery, a chunked JWKS, and a token endpoint checking PKCE and the client secret.
//! Also ID token signers: ES256 generated, RS256 from a test-only key.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rcgen::{CertificateParams, KeyPair};
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, RSA_PKCS1_SHA256, RsaKeyPair,
    RsaPublicKeyComponents,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConnection, StreamOwned};
use serde_json::{Value, json};
use time::{Duration as TimeDuration, OffsetDateTime};

use crate::config::pct_decode;
use crate::host::web_tls_config;
use crate::http::encode_url;

type BoxResult<T> = Result<T, Box<dyn Error>>;

/// RSA key used only by these tests to sign RS256 ID tokens.
const RSA_TEST_KEY: &str = include_str!("oidc_rsa_test_key.pem");

/// ID token signing key.
pub(crate) enum Signer {
    /// ECDSA P-256.
    Es(EcdsaKeyPair),
    /// RSA 2048.
    Rs(RsaKeyPair),
}

impl Signer {
    /// Fresh ES256 key.
    pub(crate) fn es256() -> BoxResult<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| "ec keygen")?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .map_err(|_| "ec key")?;
        Ok(Self::Es(key))
    }

    /// The test-only RS256 key.
    pub(crate) fn rs256() -> BoxResult<Self> {
        let der = PrivateKeyDer::from_pem_slice(RSA_TEST_KEY.as_bytes())?;
        let key = RsaKeyPair::from_pkcs8(der.secret_der()).map_err(|_| "rsa key")?;
        Ok(Self::Rs(key))
    }

    /// Public JWK under `kid`.
    pub(crate) fn jwk(&self, kid: &str) -> Value {
        match self {
            Self::Es(key) => {
                let point = key.public_key().as_ref();
                let x = point.get(1..33).unwrap_or_default();
                let y = point.get(33..65).unwrap_or_default();
                json!({"kty": "EC", "crv": "P-256", "kid": kid, "use": "sig",
                       "x": encode_url(x), "y": encode_url(y)})
            }
            Self::Rs(key) => {
                let public = RsaPublicKeyComponents::<Vec<u8>>::from(key.public());
                json!({"kty": "RSA", "kid": kid, "alg": "RS256",
                       "n": encode_url(&public.n), "e": encode_url(&public.e)})
            }
        }
    }

    /// Compact JWS of `claims` under `kid`.
    pub(crate) fn sign(&self, kid: &str, claims: &Value) -> BoxResult<String> {
        let alg = match self {
            Self::Es(_) => "ES256",
            Self::Rs(_) => "RS256",
        };
        let header = json!({"alg": alg, "kid": kid, "typ": "JWT"});
        let input = format!(
            "{}.{}",
            encode_url(header.to_string().as_bytes()),
            encode_url(claims.to_string().as_bytes())
        );
        let rng = SystemRandom::new();
        let sig = match self {
            Self::Es(key) => key
                .sign(&rng, input.as_bytes())
                .map_err(|_| "ec sign")?
                .as_ref()
                .to_vec(),
            Self::Rs(key) => {
                let mut sig = vec![0_u8; key.public().modulus_len()];
                key.sign(&RSA_PKCS1_SHA256, &rng, input.as_bytes(), &mut sig)
                    .map_err(|_| "rsa sign")?;
                sig
            }
        };
        Ok(format!("{input}.{}", encode_url(&sig)))
    }
}

/// One authorization the token endpoint will honour once.
pub(crate) struct Grant {
    /// PKCE challenge from the authorization request.
    pub(crate) challenge: String,
    /// ID token to hand out.
    pub(crate) id_token: String,
}

/// Behaviour of the fake provider.
#[derive(Default)]
pub(crate) struct Script {
    /// Published keys.
    pub(crate) keys: Vec<Value>,
    /// Honoured codes.
    pub(crate) grants: BTreeMap<String, Grant>,
    /// Token requests that were refused.
    pub(crate) refused: Vec<String>,
}

/// Self-signed `localhost` certificate and key, PEM; the certificate is also the CA.
pub(crate) fn localhost_cert(
    dir: &Path,
    name: &str,
) -> BoxResult<(PathBuf, PathBuf, CertificateDer<'static>)> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(vec!["localhost".to_owned()])?;
    let now = OffsetDateTime::now_utc();
    params.not_before = now.saturating_sub(TimeDuration::days(1));
    params.not_after = now.saturating_add(TimeDuration::days(30));
    let cert = params.self_signed(&key)?;
    let (cert_path, key_path) = (
        dir.join(format!("{name}.pem")),
        dir.join(format!("{name}.key")),
    );
    fs::write(&cert_path, cert.pem())?;
    fs::write(&key_path, key.serialize_pem())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
    }
    Ok((cert_path, key_path, cert.der().clone()))
}

/// Running fake provider; stops on drop.
pub(crate) struct FakeIdp {
    /// Issuer URL.
    pub(crate) issuer: String,
    /// CA file to trust.
    pub(crate) ca: PathBuf,
    /// Shared behaviour.
    pub(crate) script: Arc<Mutex<Script>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

/// Client secret the fake provider expects.
pub(crate) const CLIENT_SECRET: &str = "idp-client-secret";

impl FakeIdp {
    /// Start on a free loopback port.
    pub(crate) fn start(dir: &Path) -> BoxResult<Self> {
        let (cert, key, der) = localhost_cert(dir, "idp")?;
        let key = PrivateKeyDer::from_pem_file(&key)?;
        let tls = web_tls_config(vec![der], key)?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let issuer = format!("https://localhost:{}", listener.local_addr()?.port());
        let script = Arc::new(Mutex::new(Script::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let (s, st, iss) = (Arc::clone(&script), Arc::clone(&stop), issuer.clone());
        let handle = thread::Builder::new()
            .name("fake-idp".into())
            .spawn(move || {
                while !st.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((sock, _)) => {
                            let _ = serve(sock, &tls, &s, &iss);
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => return,
                    }
                }
            })?;
        Ok(Self {
            issuer,
            ca: cert,
            script,
            stop,
            handle: Some(handle),
        })
    }

    /// Lock the script.
    pub(crate) fn script(&self) -> std::sync::MutexGuard<'_, Script> {
        self.script.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for FakeIdp {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Read a request head and `Content-Length` body.
fn read_request<S: Read>(stream: &mut S) -> BoxResult<(String, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut buf = [0_u8; 4_096];
    loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Err("closed".into());
        }
        raw.extend_from_slice(buf.get(..n).unwrap_or_default());
        if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8(raw.get(..end).unwrap_or_default().to_vec())?;
            let len = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().to_owned())
                })
                .map_or(Ok(0), |v| v.parse::<usize>())?;
            let start = end.saturating_add(4);
            while raw.len() < start.saturating_add(len) {
                let n = stream.read(&mut buf)?;
                if n == 0 {
                    return Err("short body".into());
                }
                raw.extend_from_slice(buf.get(..n).unwrap_or_default());
            }
            let body = raw
                .get(start..start.saturating_add(len))
                .unwrap_or_default()
                .to_vec();
            return Ok((head, body));
        }
    }
}

fn form(body: &[u8]) -> BTreeMap<String, String> {
    String::from_utf8_lossy(body)
        .split('&')
        .filter_map(|p| p.split_once('='))
        .filter_map(|(k, v)| Some((pct_decode(k)?, pct_decode(v)?)))
        .collect()
}

fn token(script: &Arc<Mutex<Script>>, body: &[u8]) -> (u16, Value) {
    let f = form(body);
    let mut s = script.lock().unwrap_or_else(PoisonError::into_inner);
    let field = |k: &str| f.get(k).cloned().unwrap_or_default();
    if field("client_secret") != CLIENT_SECRET || field("client_id") != "scadar" {
        s.refused.push("client".into());
        return (401, json!({"error": "invalid_client"}));
    }
    let Some(grant) = s.grants.remove(&field("code")) else {
        s.refused.push("code".into());
        return (400, json!({"error": "invalid_grant"}));
    };
    let challenge = encode_url(digest(&SHA256, field("code_verifier").as_bytes()).as_ref());
    if challenge != grant.challenge {
        s.refused.push("pkce".into());
        return (400, json!({"error": "invalid_grant"}));
    }
    (
        200,
        json!({"access_token": "at", "token_type": "Bearer", "id_token": grant.id_token}),
    )
}

fn serve(
    sock: TcpStream,
    tls: &Arc<rustls::ServerConfig>,
    script: &Arc<Mutex<Script>>,
    issuer: &str,
) -> BoxResult<()> {
    sock.set_nonblocking(false)?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))?;
    let conn = ServerConnection::new(Arc::clone(tls))?;
    let mut stream = StreamOwned::new(conn, sock);
    let (head, body) = read_request(&mut stream)?;
    let line = head.lines().next().unwrap_or_default().to_owned();
    let (status, json, chunked) = match line.split(' ').take(2).collect::<Vec<_>>().as_slice() {
        ["GET", "/.well-known/openid-configuration"] => (
            200,
            json!({"issuer": issuer,
                   "authorization_endpoint": format!("{issuer}/authorize"),
                   "token_endpoint": format!("{issuer}/token"),
                   "jwks_uri": format!("{issuer}/jwks"),
                   "token_endpoint_auth_methods_supported": ["client_secret_post"],
                   "code_challenge_methods_supported": ["S256"]}),
            false,
        ),
        ["GET", "/jwks"] => {
            let keys = script
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .keys
                .clone();
            (200, json!({ "keys": keys }), true)
        }
        ["POST", "/token"] => {
            let (status, v) = token(script, &body);
            (status, v, false)
        }
        _ => (404, json!({}), false),
    };
    let text = json.to_string();
    let reply = if chunked {
        let (a, b) = text.split_at(text.len() / 2);
        format!(
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
            a.len(),
            b.len()
        )
    } else {
        format!(
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )
    };
    stream.write_all(reply.as_bytes())?;
    stream.conn.send_close_notify();
    stream.flush()?;
    Ok(())
}
