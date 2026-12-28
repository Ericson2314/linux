// SPDX-License-Identifier: GPL-2.0

//! SHA-1.
//!
//! SHA-1 is not collision resistant. This is only for formats and protocols that require it.
//!
//! C header: [`include/crypto/sha1.h`](srctree/include/crypto/sha1.h)

use crate::{
    bindings,
    types::Opaque, //
};

/// The size of a SHA-1 digest in bytes.
pub const DIGEST_SIZE: usize = bindings::SHA1_DIGEST_SIZE as usize;

/// An incremental SHA-1 computation.
///
/// # Invariants
///
/// `self.0` has been initialized by `sha1_init()`.
pub struct Sha1(Opaque<bindings::sha1_ctx>);

// SAFETY: `struct sha1_ctx` is plain data that is not tied to a thread.
unsafe impl Send for Sha1 {}

// SAFETY: There are no methods that access the context through a shared reference.
unsafe impl Sync for Sha1 {}

impl Sha1 {
    /// Starts hashing a new message.
    #[inline]
    pub fn new() -> Self {
        let ctx = Opaque::uninit();
        // SAFETY: `ctx` is valid for writes, and `sha1_init()` does not read it.
        unsafe { bindings::sha1_init(ctx.get()) };
        // INVARIANT: The context was just initialized. It is plain data, so it can be moved.
        Self(ctx)
    }

    /// Adds `data` to the message.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        // SAFETY: By the type invariant the context is initialized, and `data` is valid for reads
        // of `data.len()` bytes.
        unsafe { bindings::sha1_update(self.0.get(), data.as_ptr(), data.len()) };
    }

    /// Ends the message and returns its digest.
    #[inline]
    pub fn finish(self) -> [u8; DIGEST_SIZE] {
        let mut out = [0; DIGEST_SIZE];
        // SAFETY: By the type invariant the context is initialized, and `out` is large enough for
        // a digest.
        unsafe { bindings::sha1_final(self.0.get(), out.as_mut_ptr()) };
        out
    }
}

impl Default for Sha1 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Returns the SHA-1 digest of `data`.
#[inline]
pub fn digest(data: &[u8]) -> [u8; DIGEST_SIZE] {
    let mut ctx = Sha1::new();
    ctx.update(data);
    ctx.finish()
}
