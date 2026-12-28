// SPDX-License-Identifier: GPL-2.0

//! Cryptographic library functions.

#[cfg(CONFIG_CRYPTO_LIB_SHA1 = "y")]
pub mod sha1;
