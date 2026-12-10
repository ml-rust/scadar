//! Operator screen files compiled into the binary: plain HTML, CSS, and ES modules.

/// CSS content type.
pub(super) const CSS: &str = "text/css; charset=utf-8";
/// JavaScript module content type.
pub(super) const JS: &str = "text/javascript; charset=utf-8";

/// One embedded file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Asset {
    /// Name under `/ui/`; `index.html` is served at `/`.
    pub(super) name: &'static str,
    /// Content type.
    pub(super) content_type: &'static str,
    /// File bytes.
    pub(super) body: &'static str,
    /// FNV-1a hash of the body, sent as the strong `ETag`.
    pub(super) hash: u64,
}

/// FNV-1a 64-bit hash, evaluated at compile time.
const fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut rest = bytes;
    while let [first, tail @ ..] = rest {
        hash ^= *first as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        rest = tail;
    }
    hash
}

macro_rules! asset {
    ($name:literal, $ct:expr) => {
        Asset {
            name: $name,
            content_type: $ct,
            body: include_str!(concat!("../../assets/web/", $name)),
            hash: fnv1a(include_str!(concat!("../../assets/web/", $name)).as_bytes()),
        }
    };
}

/// Every embedded file.
pub(super) const ASSETS: [Asset; 13] = [
    asset!("index.html", super::response::HTML),
    asset!("app.css", CSS),
    asset!("mimic.css", CSS),
    asset!("app.js", JS),
    asset!("api.js", JS),
    asset!("dom.js", JS),
    asset!("signin.js", JS),
    asset!("alarms.js", JS),
    asset!("shelve.js", JS),
    asset!("live.js", JS),
    asset!("values.js", JS),
    asset!("mimic.js", JS),
    asset!("faceplate.js", JS),
];

/// The embedded file called `name`.
pub(super) fn find(name: &str) -> Option<&'static Asset> {
    ASSETS.iter().find(|a| a.name == name)
}
