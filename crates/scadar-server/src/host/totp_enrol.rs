//! TOTP enrolment: a fresh random secret, its `otpauth://` URI for authenticator apps,
//! and writing the secret to a new owner-only file.

use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use zeroize::Zeroizing;

use super::error::HostError;
use super::sessions::os_random;
use super::totp::{DIGITS, NEW_SECRET_BYTES, STEP_MS, base32_encode};

/// Issuer shown by authenticator apps.
pub const TOTP_ISSUER: &str = "scadar";

/// A new TOTP secret for one account; both fields are wiped on drop.
pub struct TotpEnrolment {
    /// Base32 secret without padding, the value of `auth.users.<name>.totp`.
    pub secret: Zeroizing<String>,
    /// `otpauth://totp/` URI to enter or show as a QR code in an authenticator app.
    pub uri: Zeroizing<String>,
}

impl fmt::Debug for TotpEnrolment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpEnrolment { .. }")
    }
}

/// Percent-encode everything but RFC 3986 unreserved characters.
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Draw a 160-bit secret for `user` on node `node`; the URI account is `user@node`.
///
/// # Errors
///
/// [`HostError::Random`] when the operating system random source fails.
pub fn totp_enrolment(user: &str, node: &str) -> Result<TotpEnrolment, HostError> {
    let mut key = Zeroizing::new([0_u8; NEW_SECRET_BYTES]);
    os_random(key.as_mut_slice())?;
    let secret = base32_encode(key.as_slice());
    let label = format!(
        "{}:{}",
        percent_encode(TOTP_ISSUER),
        percent_encode(&format!("{user}@{node}"))
    );
    let uri = Zeroizing::new(format!(
        "otpauth://totp/{label}?secret={}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={}",
        secret.as_str(),
        percent_encode(TOTP_ISSUER),
        STEP_MS / 1_000
    ));
    Ok(TotpEnrolment { secret, uri })
}

/// Write the secret of `enrolment` and a newline to a new file at `path`, mode 0600 on
/// unix; an existing file is never overwritten.
///
/// # Errors
///
/// [`HostError::Io`] when the file exists or cannot be created or written; a file
/// created before a write failure is removed.
pub fn write_totp_secret(path: &Path, enrolment: &TotpEnrolment) -> Result<(), HostError> {
    let io = |source| HostError::Io {
        path: path.display().to_string(),
        source,
    };
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(io)?;
    let mut line = Zeroizing::new(enrolment.secret.as_bytes().to_vec());
    line.push(b'\n');
    let written = file.write_all(&line).and_then(|()| file.sync_all());
    drop(file);
    if let Err(source) = written {
        // Never leave a partial secret file behind; the write error is the one reported.
        let _ = std::fs::remove_file(path);
        return Err(io(source));
    }
    Ok(())
}
