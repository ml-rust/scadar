//! In-process LDAP directory for sign-in tests: `ldaps://` or `ldap://` with StartTLS over
//! a test CA, answering simple bind, subtree search on `uid`, `sAMAccountName`, or `mail`
//! equality, StartTLS, and unbind in BER. Records every user bind and search filter.

use std::error::Error;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::oidc_idp::localhost_cert;
use crate::host::ldap::{
    ENUMERATED, INTEGER, OCTET_STRING, Reader, SEQUENCE, SET, constructed, header, integer, tlv,
};
use crate::host::web_tls_config;

type BoxResult<T> = Result<T, Box<dyn Error>>;

/// DN of the service account the fake directory accepts.
pub(crate) const SERVICE_DN: &str = "cn=svc,dc=plant,dc=example";
/// Password of the service account.
pub(crate) const SERVICE_PASSWORD: &str = "svc-secret";
const STARTTLS_OID: &[u8] = b"1.3.6.1.4.1.1466.20037";

/// One directory user.
#[derive(Debug, Clone)]
pub(crate) struct FakeUser {
    /// `uid` / `sAMAccountName`.
    pub(crate) uid: String,
    /// `mail` values, matched like `uid`.
    pub(crate) mail: Vec<String>,
    /// Entry DN.
    pub(crate) dn: String,
    /// Password.
    pub(crate) password: String,
    /// `memberOf` values.
    pub(crate) groups: Vec<String>,
}

/// What the directory holds and what it saw.
#[derive(Debug, Default)]
pub(crate) struct Script {
    /// Users.
    pub(crate) users: Vec<FakeUser>,
    /// Answer every search entry twice.
    pub(crate) duplicate: bool,
    /// DNs of every non-service bind, in order.
    pub(crate) user_binds: Vec<String>,
    /// Equality assertions `(attribute, value)` of every search filter.
    pub(crate) assertions: Vec<(String, Vec<u8>)>,
    /// Successful service binds.
    pub(crate) service_binds: usize,
    /// Wait before answering each user bind, like a slow directory.
    pub(crate) user_bind_delay: Duration,
}

/// How clients reach the directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// TLS from the first byte.
    Ldaps,
    /// Plain until StartTLS.
    StartTls,
}

/// Running fake directory; stops on drop.
pub(crate) struct FakeLdap {
    /// `ldaps://localhost:<port>` or `ldap://localhost:<port>`.
    pub(crate) url: String,
    /// PEM CA of its certificate.
    pub(crate) ca: PathBuf,
    script: Arc<Mutex<Script>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl FakeLdap {
    /// Start on a free loopback port.
    pub(crate) fn start(dir: &Path, mode: Mode) -> BoxResult<Self> {
        let (cert, key, der) = localhost_cert(dir, "ldap")?;
        let tls = web_tls_config(vec![der], PrivateKeyDer::from_pem_file(&key)?)?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let url = match mode {
            Mode::Ldaps => format!("ldaps://localhost:{port}"),
            Mode::StartTls => format!("ldap://localhost:{port}"),
        };
        let script = Arc::new(Mutex::new(Script::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let (s, st) = (Arc::clone(&script), Arc::clone(&stop));
        let handle = thread::Builder::new()
            .name("fake-ldap".into())
            .spawn(move || {
                while !st.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((sock, _)) => {
                            let _ = serve(sock, mode, &tls, &s);
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => return,
                    }
                }
            })?;
        Ok(Self {
            url,
            ca: cert,
            script,
            stop,
            handle: Some(handle),
        })
    }

    /// Lock the script.
    pub(crate) fn script(&self) -> MutexGuard<'_, Script> {
        self.script.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for FakeLdap {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_message<S: Read>(stream: &mut S) -> BoxResult<Vec<u8>> {
    let mut raw = vec![0_u8; 2];
    stream.read_exact(&mut raw)?;
    let (head, len) = loop {
        if let Some(found) = header(&raw)? {
            break found;
        }
        let mut more = [0_u8; 1];
        stream.read_exact(&mut more)?;
        raw.extend_from_slice(&more);
    };
    let mut rest = vec![0_u8; head.saturating_add(len).saturating_sub(raw.len())];
    stream.read_exact(&mut rest)?;
    raw.extend_from_slice(&rest);
    Ok(raw)
}

fn reply(id: i64, op: &[u8]) -> Vec<u8> {
    constructed(SEQUENCE, &[&integer(INTEGER, id), op]).to_vec()
}

fn result(tag: u8, code: i64) -> Vec<u8> {
    constructed(
        tag,
        &[
            &integer(ENUMERATED, code),
            &tlv(OCTET_STRING, b""),
            &tlv(OCTET_STRING, b""),
        ],
    )
    .to_vec()
}

/// Every equality assertion inside a BER filter.
fn assertions(tag: u8, content: &[u8], out: &mut Vec<(String, Vec<u8>)>) -> BoxResult<()> {
    match tag {
        0xa0..=0xa2 => {
            let mut r = Reader::new(content);
            while !r.is_empty() {
                let (t, c) = r.any()?;
                assertions(t, c, out)?;
            }
        }
        0xa3 => {
            let mut r = Reader::new(content);
            let attr = String::from_utf8(r.expect(OCTET_STRING)?.to_vec())?;
            out.push((attr, r.expect(OCTET_STRING)?.to_vec()));
        }
        _ => {}
    }
    Ok(())
}

fn is_name(attribute: &str) -> bool {
    attribute.eq_ignore_ascii_case("uid") || attribute.eq_ignore_ascii_case("sAMAccountName")
}

/// Values of the requested `attribute` of `user`, if it has it.
fn values<'a>(user: &'a FakeUser, attribute: &str) -> Option<Vec<&'a str>> {
    if is_name(attribute) {
        Some(vec![user.uid.as_str()])
    } else if attribute.eq_ignore_ascii_case("memberOf") {
        Some(user.groups.iter().map(String::as_str).collect())
    } else if attribute.eq_ignore_ascii_case("mail") {
        Some(user.mail.iter().map(String::as_str).collect())
    } else {
        None
    }
}

/// The search result entry of `user` with the `requested` attributes it has.
fn entry_of(user: &FakeUser, requested: &[String]) -> Vec<u8> {
    let mut attrs = Vec::new();
    for name in requested {
        let Some(found) = values(user, name) else {
            continue;
        };
        let mut set = Vec::new();
        for v in found {
            set.extend_from_slice(&tlv(OCTET_STRING, v.as_bytes()));
        }
        let attr = constructed(
            SEQUENCE,
            &[&tlv(OCTET_STRING, name.as_bytes()), &tlv(SET, &set)],
        );
        attrs.extend_from_slice(&attr);
    }
    constructed(
        0x64,
        &[
            &tlv(OCTET_STRING, user.dn.as_bytes()),
            &tlv(SEQUENCE, &attrs),
        ],
    )
    .to_vec()
}

fn search(script: &Mutex<Script>, op: &[u8]) -> BoxResult<Vec<Vec<u8>>> {
    let mut r = Reader::new(op);
    for tag in [OCTET_STRING, ENUMERATED, ENUMERATED, INTEGER, INTEGER, 0x01] {
        r.expect(tag)?;
    }
    let (tag, filter) = r.any()?;
    let mut list = Reader::new(r.expect(SEQUENCE)?);
    let mut requested = Vec::new();
    while !list.is_empty() {
        requested.push(String::from_utf8(list.expect(OCTET_STRING)?.to_vec())?);
    }
    let mut found = Vec::new();
    assertions(tag, filter, &mut found)?;
    let mut s = script.lock().unwrap_or_else(PoisonError::into_inner);
    let wanted: Vec<(String, Vec<u8>)> = found
        .iter()
        .filter(|(a, _)| is_name(a) || a.eq_ignore_ascii_case("mail"))
        .cloned()
        .collect();
    s.assertions.extend(found);
    let copies = if s.duplicate { 2 } else { 1 };
    let mut entries = Vec::new();
    // Like real directories, names match without regard to ASCII case.
    let matches = |u: &&FakeUser| {
        wanted.iter().any(|(a, w)| {
            values(u, a)
                .unwrap_or_default()
                .iter()
                .any(|v| w.eq_ignore_ascii_case(v.as_bytes()))
        })
    };
    for user in s.users.iter().filter(matches) {
        let entry = entry_of(user, &requested);
        for _ in 0..copies {
            entries.push(entry.clone());
        }
    }
    Ok(entries)
}

fn bind(script: &Mutex<Script>, op: &[u8]) -> BoxResult<i64> {
    let mut r = Reader::new(op);
    r.integer(INTEGER)?;
    let dn = String::from_utf8(r.expect(OCTET_STRING)?.to_vec())?;
    let password = String::from_utf8(r.expect(0x80)?.to_vec())?;
    let mut s = script.lock().unwrap_or_else(PoisonError::into_inner);
    if dn == SERVICE_DN {
        if password == SERVICE_PASSWORD {
            s.service_binds = s.service_binds.saturating_add(1);
            return Ok(0);
        }
        return Ok(49);
    }
    s.user_binds.push(dn.clone());
    // An empty password is an unauthenticated bind: real directories answer success.
    let ok = password.is_empty() || s.users.iter().any(|u| u.dn == dn && u.password == password);
    let delay = s.user_bind_delay;
    drop(s);
    thread::sleep(delay);
    Ok(if ok { 0 } else { 49 })
}

/// Answer one request; `None` ends the connection, `Some(true)` asks for StartTLS.
fn answer<S: Read + Write>(
    stream: &mut S,
    script: &Mutex<Script>,
    starttls_ok: bool,
) -> BoxResult<Option<bool>> {
    let raw = read_message(stream)?;
    let mut outer = Reader::new(&raw);
    let mut r = Reader::new(outer.expect(SEQUENCE)?);
    let id = r.integer(INTEGER)?;
    let (tag, op) = r.any()?;
    let mut out = Vec::new();
    let mut upgrade = false;
    match tag {
        0x42 => return Ok(None),
        0x60 => out.push(reply(id, &result(0x61, bind(script, op)?))),
        0x63 => {
            for entry in search(script, op)? {
                out.push(reply(id, &entry));
            }
            out.push(reply(id, &result(0x65, 0)));
        }
        0x77 => {
            let name = Reader::new(op).expect(0x80)?.to_vec();
            upgrade = starttls_ok && name == STARTTLS_OID;
            out.push(reply(id, &result(0x78, if upgrade { 0 } else { 2 })));
        }
        _ => return Ok(None),
    }
    for message in out {
        stream.write_all(&message)?;
    }
    stream.flush()?;
    Ok(Some(upgrade))
}

fn serve_tls(sock: TcpStream, tls: &Arc<ServerConfig>, script: &Mutex<Script>) -> BoxResult<()> {
    let mut stream = StreamOwned::new(ServerConnection::new(Arc::clone(tls))?, sock);
    while answer(&mut stream, script, false)?.is_some() {}
    Ok(())
}

fn serve(
    mut sock: TcpStream,
    mode: Mode,
    tls: &Arc<ServerConfig>,
    script: &Mutex<Script>,
) -> BoxResult<()> {
    sock.set_nonblocking(false)?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))?;
    if mode == Mode::Ldaps {
        return serve_tls(sock, tls, script);
    }
    loop {
        match answer(&mut sock, script, true)? {
            None => return Ok(()),
            Some(true) => return serve_tls(sock, tls, script),
            Some(false) => {}
        }
    }
}
