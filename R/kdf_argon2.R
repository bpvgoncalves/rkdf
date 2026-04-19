#' @title
#' Argon2 - Key Derivation Function
#'
#' @description
#' Argon2 key derivation function with configurable parameters.
#'
#' This implements the Argon2 key derivation function (i, d or id varieties)
#' with tweakable parameters. By default, it uses the recommended defaults
#' set in chapter 7.4 of RFC 9106 ("Argon2id variant with t=1 and 2 GiB memory
#' (...) is secure against side-channel attacks and maximizes adversarial costs
#' on dedicated brute-force hardware.").
#'
#' @param password    Character string; the input password to derive a key from.
#' @param nonce       Optional salt/nonce. Valid arguments are:
#'                    - NULL (default): generates a random 16-byte nonce
#'                    - Integer: length of random nonce to generate (max 64)
#'                    - Character or raw vector: used directly as nonce
#' @param type        Choice of algorithm; currently supported: "i", "d", "id".
#'                    Defaults to "id".
#' @param iterations  Time cost parameter (t). Integer from 1 to 2^31-1.
#'                    Defaults to 1.
#' @param memory      Memory cost parameter (m) in MiB. Integer from 1 to 2^22-1.
#'                    Defaults to 2048 (2 GiB).
#' @param threads     Parallelism parameter (p). Number of threads to use.
#'                    Defaults to 2.
#' @param len         Desired output length in bytes. Defaults to 32.
#' @param as_raw      Logical; if TRUE (default) returns raw vector,
#'                    if FALSE returns hexadecimal string.
#'
#' @return
#' An object of type `rkdf_result` containing the derived key, parameters, and timestamp.
#'
#' @examples
#' pass <- "myPassw0rd!"
#' # Default parameters (Argon2id with recommended settings)
#' key <- rkdf_kdf_argon2(pass)
#'
#' # To get hexadecimal string instead of raw bytes:
#' key_hex <- rkdf_kdf_argon2(pass, as_raw = FALSE)
#'
#' # Custom parameters
#' key_custom <- rkdf_kdf_argon2(pass, iterations = 4, memory = 1024, threads = 4)
#'
#' @export
#' @useDynLib rkdf R_argon2_hasher
rkdf_kdf_argon2 <- function(password, nonce=NULL, type="id", iterations=1,
                           memory=2048, threads=2, len = 32, as_raw = TRUE) {

  # Parameters checking
  check.is.string(password)
  type <- match.arg(tolower(type), c("i", "d", "id"))
  type <- switch(type, "d" = 0L, "i" = 1L, "id" = 2L)
  check.is.posint(iterations)
  if (iterations > 2^32 - 1)
    stop("argument 'iterations' - t - MUST be an integer number from 1 to 2^(32)-1.")
  check.is.posint(memory)
  if (memory > 2^22 - 1)
    stop("argument 'memory'- m - MUST be between 1 and 2^22-1.")
  check.is.posint(threads)
  if (threads > 2^24 - 1)
    stop("argument 'threads' MUST be an integer value from 1 to 2^(24)-1.")

  if (is.null(nonce)) {
    salt <- BLAKE2B(NULL, openssl::rand_bytes(16), len=16)
  } else if (is.integer(nonce)) {
    if (nonce > 64) {
      warning ("nonce value too big. Will use 64 bytes.")
      nonce <- 64
    }
    salt <- BLAKE2B(NULL, openssl::rand_bytes(16), len=nonce)
  } else if (is.character(nonce)) {
    if(is.hex(nonce)) salt <- char_as_raw(nonce) else salt <- charToRaw(nonce)
  } else if (is.raw(nonce)) {
    salt <- nonce
  } else {
    stop("invalid type for 'nonce' argument. See documentation.")
  }

  hash <- .Call(R_argon2_hasher,
                password,
                salt,
                as.integer(type),
                as.integer(iterations),
                as.integer(1024L*memory),
                as.integer(threads),
                as.integer(len))

  if (!as_raw) {
    hash <- raw_as_char(hash)
    salt <- raw_as_char(salt)
  }

  params <- list(salt = salt,
                 type = switch(as.character(type), "0" = "d", "1" = "i", "2" = "id"),
                 memory = memory,
                 threads = threads,
                 len = len,
                 iter = iterations,
                 prf = "blake2b")
  params <- structure(params, class = c("argon2_parameters", class(params)))

  structure(list(key = hash,
                 algorithm = "argon2",
                 parameters = params,
                 timestamp = strftime(Sys.time(), "%Y-%m-%dT%H:%M:%SZ", tz="UTC")),
            class = c("argon2_result", "rkdf_result"))
}

#' @export
print.argon2_result <- function(x, ...) {
  if (typeof(x$key) == "raw") {
    cat("Argon2 Key: ", raw_as_char(x$key), "\n", sep="")
  } else {
    cat("Argon2 Key: ", x$key, "\n", sep="")
  }
}
