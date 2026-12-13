# rkdf

<!-- badges: start -->
[![R-CMD-check](https://github.com/bpvgoncalves/rkdf/actions/workflows/R-CMD-check.yaml/badge.svg)](https://github.com/bpvgoncalves/rkdf/actions/workflows/R-CMD-check.yaml)
[![Codecov test coverage](https://codecov.io/gh/bpvgoncalves/rkdf/graph/badge.svg)](https://app.codecov.io/gh/bpvgoncalves/rkdf)
<!-- badges: end -->

**rkdf** is an R package for deriving cryptographic keys, hashing and verifying passwords with Argon2, and working with BIP39 mnemonics. It began as a fork of [pbkdf2](https://github.com/sigfredonin/pbkdf2) and now provides a common result format for PBKDF2, HKDF, and Argon2 key derivation.

| Use case | Functions |
| --- | --- |
| Derive key bytes from a passphrase and salt with PBKDF2 | `rkdf_kdf_pbkdf2()` |
| Derive context-specific key bytes from existing input keying material with HKDF | `rkdf_kdf_hkdf()` |
| Derive key bytes from a password with Argon2id, Argon2i, or Argon2d | `rkdf_kdf_argon2()` |
| Create and verify an encoded Argon2 password hash | `argon2_encode()`, `argon2_verify()` |
| Convert entropy to English BIP39 words, validate the mnemonic checksum, and derive a 64-byte seed | `rkdf_mnemonic_to_words()`, `rkdf_mnemonic_validate()`, `rkdf_mnemonic_to_seed()` |

The package also exports HMAC helpers for SHA-1, SHA-2, and SHA-3, and a BLAKE2B helper for keyed or unkeyed hashing.

## Installation

Install the development version from GitHub:

```r
install.packages("remotes")
remotes::install_github("bpvgoncalves/rkdf")
```

The package declares R 3.5 or later and depends on the R package `openssl`. Installing from source requires an R package build toolchain because rkdf compiles bundled C code.

## Key derivation

The three KDF functions return the derived key alongside the algorithm, parameters, and a timestamp. PBKDF2 stores the key in `$masterkey`. HKDF and Argon2 store it in `$key`. These examples use demonstration inputs.

```r
library(rkdf)

pbkdf2 <- rkdf_kdf_pbkdf2(
  passphrase = "example passphrase",
  salt = openssl::rand_bytes(16),
  dkLen = 32
)

hkdf <- rkdf_kdf_hkdf(
  salt = NULL,
  ikm = openssl::rand_bytes(32),
  info = "example context",
  len = 32,
  hash = "HMAC_SHA256"
)

argon2 <- rkdf_kdf_argon2(
  password = "example passphrase",
  iterations = 3,
  memory = 64,
  threads = 4,
  len = 32
)

stopifnot(length(pbkdf2$masterkey) == 32L, length(hkdf$key) == 32L,
          length(argon2$key) == 32L)
```

To reproduce a derivation, reuse the original input, salt, and algorithm parameters. With Argon2, omitting `nonce` generates a random salt, available in `result$parameters$salt`. The Argon2 `memory` argument is in MiB and defaults to 2048 for both key derivation and password hashing.

## Password hashing and verification

```r
encoded <- argon2_encode(
  password = "example password",
  iterations = 3,
  memory = 64,
  threads = 4
)

stored_hash <- encoded$encoded_hash
stopifnot(argon2_verify(stored_hash, "example password"))
```

The encoded hash includes the salt and cost parameters needed for verification.

## BIP39 mnemonics

```r
words <- rkdf_mnemonic_to_words(raw(16))  # Fixed entropy for this example
stopifnot(rkdf_mnemonic_validate(words))

seed <- rkdf_mnemonic_to_seed(words, passphrase = "TREZOR")$masterkey
stopifnot(length(seed) == 64L)
```

For randomly generated words, pass entropy from `openssl::rand_bytes()`. The function accepts 16, 20, 24, 28, or 32 bytes, yielding 12, 15, 18, 21, or 24 words. Seed derivation currently converts inputs to UTF-8. For passphrases that require BIP39's Unicode NFKD normalization, supply the passphrase already normalized to NFKD.

## Standards and credits

- [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018) documents PBKDF2.
- [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) documents HKDF.
- [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) documents Argon2.
- [BIP39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki) documents mnemonic generation and seed derivation.

[rkdf's package license](LICENSE.md) is MIT. The bundled R bindings from Drew Schmidt's [argon2](https://github.com/wrathematics/argon2) package use BSD 2-Clause. The [Argon2 reference C implementation](https://github.com/P-H-C/phc-winner-argon2) offers CC0 1.0 or Apache 2.0. See the [third-party notices](inst/COPYRIGHTS) for the original MIT-licensed [pbkdf2](https://github.com/sigfredonin/pbkdf2) implementation and the BIP39 English word list, and the [bundled Argon2 license](src/argon2/LICENSE) for the reference code's terms.
