/// Hand-built canonical byte encoder used for every signed or hashed WORM structure.
///
/// Every variable-length field is prefixed with its big-endian `u64` byte length; integers
/// are fixed-width big-endian; optional fields carry a one-byte presence tag. The encoding
/// starts with a NUL-terminated domain tag so messages of different kinds never collide.
#[derive(Debug, Clone)]
pub(crate) struct CanonicalWriter {
    buf: Vec<u8>,
}

impl CanonicalWriter {
    /// Start a canonical message with a domain-separation tag (including its trailing NUL).
    pub(crate) fn new(domain: &[u8]) -> Self {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(domain);
        Self { buf }
    }

    /// Append a length-prefixed byte string.
    pub(crate) fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf
            .extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        self.buf.extend_from_slice(bytes);
        self
    }

    /// Append a length-prefixed UTF-8 string.
    pub(crate) fn str(&mut self, s: &str) -> &mut Self {
        self.bytes(s.as_bytes())
    }

    /// Append an optional length-prefixed UTF-8 string with a presence tag.
    pub(crate) fn opt_str(&mut self, s: Option<&str>) -> &mut Self {
        match s {
            Some(v) => {
                self.buf.push(1);
                self.str(v)
            }
            None => {
                self.buf.push(0);
                self
            }
        }
    }

    /// Append a big-endian `u64`.
    pub(crate) fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Append a big-endian `i64`.
    pub(crate) fn i64(&mut self, v: i64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Return the finished canonical byte string.
    pub(crate) fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }
}
