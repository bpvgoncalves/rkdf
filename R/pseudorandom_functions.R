
# HMAC-SHA1 -----------------------------------------------------------------------
#' HMAC-SHA1
#'
#' Pseudorandom function to apply HMAC with SHA1 hash algorithm
#'
#' @param key     HMAC key
#' @param object  object ro be hashed
#' @export
HMAC_SHA1 <- function(key, object) {
  openssl::sha1(object, key)
}

# HMAC-SHA2 -----------------------------------------------------------------------
#' HMAC-SHA2
#'
#' Pseudorandom functions to apply HMAC with SHA2 hash algorithms
#'
#' @param key     HMAC key
#' @param object  object ro be hashed
#' @export
#' @name HMAC_SHA2
HMAC_SHA224 <- function(key, object) {
  openssl::sha2(object, 224, key)
}

#' @rdname HMAC_SHA2
#' @export
HMAC_SHA256 <- function(key, object) {
  openssl::sha2(object, 256, key)
}

#' @rdname HMAC_SHA2
#' @export
HMAC_SHA384 <- function(key, object) {
  openssl::sha2(object, 384, key)
}

#' @rdname HMAC_SHA2
#' @export
HMAC_SHA512 <- function(key, object) {
  openssl::sha2(object, 512, key)
}


# HMAC-SHA3 -----------------------------------------------------------------------
#' HMAC-SHA3
#'
#' Pseudorandom functions to apply HMAC with SHA3 hash algorithms
#'
#' @param key     HMAC key
#' @param object  object ro be hashed
#' @export
#' @name HMAC_SHA3
HMAC_SHA3_224 <- function(key, object) {
  openssl::sha3(object, 224, key)
}

#' @rdname HMAC_SHA3
#' @export
HMAC_SHA3_256 <- function(key, object) {
  openssl::sha3(object, 256, key)
}

#' @rdname HMAC_SHA3
#' @export
HMAC_SHA3_384 <- function(key, object) {
  openssl::sha3(object, 384, key)
}

#' @rdname HMAC_SHA3
#' @export
HMAC_SHA3_512 <- function(key, object) {
  openssl::sha3(object, 512, key)
}

# KEYED-HASH-BLAKE2B -----------------------------------------------------------------------
#' HASH-BLAKE2B
#'
#' Pseudorandom function to apply Keyed Hash with Blake2b algorithm and with up to a 512-bit output.
#'
#' @param key    Hashing Key. Could be \code{NULL} (for no key), a single string, or a raw vector.
#' @param object Input to be hashed. Can be a single string or a raw vector.
#' @param len    Integer indicating the desired length (in bytes) for the output hash.
#' Defaults to 64 (512-bit).
#' @useDynLib rkdf R_blake2b
#' @export
BLAKE2B <- function(key, object, len = 64L)
{
  if (!is.string(object) && !is.raw(object))
    stop("argument 'object' must be a single string or a raw vector", call.=FALSE)
  if (!is.null(key) && !is.string(key) && !is.raw(key))
    stop("argument 'key' must be NULL, a single string, or a raw vector", call.=FALSE)
  if (!check.is.posint(len) || len > 64)
    stop("argument 'len' must be an integer between 1 and 64", call.=FALSE)

  .Call(R_blake2b, object, key, as.integer(len))
}
