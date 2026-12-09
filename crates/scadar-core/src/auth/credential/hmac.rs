use std::hint::black_box;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{CoreError, CoreResult};

/// Compute a 32-byte RFC 2104 HMAC-SHA256 authentication tag.
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let (mut ipad_state, mut opad_state) = hmac_sha256_key_states(key);
    ipad_state.update(message);
    let inner_digest: Zeroizing<[u8; 32]> = Zeroizing::new(ipad_state.finalize().into());
    opad_state.update(inner_digest.as_slice());
    opad_state.finalize().into()
}

/// Derive a 32-byte key via RFC 8018 PBKDF2-HMAC-SHA256 (`dkLen = 32`).
pub fn derive_pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> CoreResult<[u8; 32]> {
    derive_pbkdf2_zeroizing(password, salt, iterations).map(|derived| *derived)
}

/// [`derive_pbkdf2_hmac_sha256`] with every intermediate and the output wiped on drop.
pub(super) fn derive_pbkdf2_zeroizing(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> CoreResult<Zeroizing<[u8; 32]>> {
    if iterations == 0 {
        return Err(CoreError::InvalidAuthConfig {
            reason: "pbkdf2_iterations must be at least 1".to_owned(),
        });
    }

    let (ipad_base, opad_base) = hmac_sha256_key_states(password);

    let mut inner = ipad_base.clone();
    inner.update(salt);
    inner.update(1_u32.to_be_bytes());
    let inner_digest: Zeroizing<[u8; 32]> = Zeroizing::new(inner.finalize().into());

    let mut outer = opad_base.clone();
    outer.update(inner_digest.as_slice());
    let mut u: Zeroizing<[u8; 32]> = Zeroizing::new(outer.finalize().into());
    let mut derived = u.clone();

    for _ in 1..iterations {
        let mut inner_next = ipad_base.clone();
        inner_next.update(u.as_slice());
        let inner_next_digest: Zeroizing<[u8; 32]> = Zeroizing::new(inner_next.finalize().into());

        let mut outer_next = opad_base.clone();
        outer_next.update(inner_next_digest.as_slice());
        *u = outer_next.finalize().into();

        for (acc, byte) in derived.iter_mut().zip(u.iter()) {
            *acc ^= *byte;
        }
    }

    Ok(derived)
}

/// Compare two 32-byte digests in constant time without early exit.
#[must_use]
pub fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}

fn hmac_sha256_key_states(key: &[u8]) -> (Sha256, Sha256) {
    const BLOCK_LEN: usize = 64;
    let mut key_block = Zeroizing::new([0_u8; BLOCK_LEN]);
    if key.len() > BLOCK_LEN {
        let digest: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(key).into());
        for (dst, src) in key_block.iter_mut().zip(digest.iter()) {
            *dst = *src;
        }
    } else {
        for (dst, src) in key_block.iter_mut().zip(key.iter()) {
            *dst = *src;
        }
    }

    let mut ipad = Zeroizing::new([0x36_u8; BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5c_u8; BLOCK_LEN]);
    for ((in_byte, out_byte), &key_byte) in
        ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter())
    {
        *in_byte ^= key_byte;
        *out_byte ^= key_byte;
    }

    let mut ipad_state = Sha256::new();
    ipad_state.update(ipad.as_slice());

    let mut opad_state = Sha256::new();
    opad_state.update(opad.as_slice());

    (ipad_state, opad_state)
}
