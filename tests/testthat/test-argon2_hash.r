pass <- "The quick brown fox jumps over the lazy dog."
nonce <- "saltsalty"

type <- "i"
known_good <- "d706659da3e9914ba1fa9da93da6a0d22c10a92b7a43c3e8695bde92cd58beb2"
test_that("Argon2_i password raw hash works", {
  hash <- rkdf_kdf_argon2(pass, type=type, iterations=5, memory=2, threads=2)
  expect_true(inherits(hash, "argon2_result"))
  expect_true(inherits(hash$key, "raw"))
  expect_equal(length(hash$key), 32)
  expect_true(hash$algorithm == "argon2")
  expect_true(inherits(hash$parameters, "argon2_parameters"))
  expect_true(inherits(hash$parameters$salt, "raw"))
  expect_equal(hash$parameters$type, "i")
  expect_equal(hash$parameters$memory, 2)
  expect_equal(hash$parameters$threads, 2)
  expect_equal(hash$parameters$len, 32)
  expect_equal(hash$parameters$iter, 5)
  expect_equal(hash$parameters$prf, "blake2b")
  expect_true(inherits(hash$timestamp, "character"))
  hash$timestamp <- NULL
  new_hash <- rkdf_kdf_argon2(pass, hash$parameters$salt, type=type, iterations=5, memory=2, threads=2)
  new_hash$timestamp <- NULL
  expect_identical(hash, new_hash)

  hash <- rkdf_kdf_argon2(pass, nonce, type=type, iterations=5, memory=2, threads=2, len = 32)
  expect_true(inherits(hash, "argon2_result"))
  expect_true(inherits(hash$key, "raw"))
  expect_equal(length(hash$key), 32)
  expect_true(hash$algorithm == "argon2")
  expect_true(inherits(hash$parameters, "argon2_parameters"))
  expect_true(inherits(hash$parameters$salt, "raw"))
  expect_equal(hash$parameters$type, "i")
  expect_equal(hash$parameters$memory, 2)
  expect_equal(hash$parameters$threads, 2)
  expect_equal(hash$parameters$len, 32)
  expect_equal(hash$parameters$iter, 5)
  expect_equal(hash$parameters$prf, "blake2b")
  expect_true(inherits(hash$timestamp, "character"))
  expect_equal(raw_as_char(hash$key), toupper(known_good))

  hash <- rkdf_kdf_argon2(pass, nonce, type=type, iterations=5, memory=2, threads=2, len = 32,
                      as_raw = F)
  expect_true(inherits(hash, "argon2_result"))
  expect_true(inherits(hash$key, "character"))
  expect_true(hash$algorithm == "argon2")
  expect_true(inherits(hash$parameters, "argon2_parameters"))
  expect_true(inherits(hash$parameters$salt, "character"))
  expect_equal(hash$parameters$type, "i")
  expect_equal(hash$parameters$memory, 2)
  expect_equal(hash$parameters$threads, 2)
  expect_equal(hash$parameters$len, 32)
  expect_equal(hash$parameters$iter, 5)
  expect_equal(hash$parameters$prf, "blake2b")
  expect_true(inherits(hash$timestamp, "character"))
  expect_equal(as.character(hash$key), toupper(known_good))
  hash$timestamp <- NULL
  new_hash <- rkdf_kdf_argon2(pass, hash$parameter$salt, type=type, iterations=5, memory=2, threads=2,
                              len = 32, as_raw = F)
  new_hash$timestamp <- NULL
  expect_identical(hash, new_hash)

  hash <- rkdf_kdf_argon2(pass, 16L, type=type, iterations=5, memory=2, threads=2, len = 32)
  expect_true(inherits(hash, "argon2_result"))
  expect_true(inherits(hash$key, "raw"))
  expect_true(hash$algorithm == "argon2")
  expect_true(inherits(hash$parameters, "argon2_parameters"))
  expect_true(inherits(hash$parameters$salt, "raw"))
  expect_equal(length(hash$parameters$salt), 16)
  expect_equal(hash$parameters$type, "i")
  expect_equal(hash$parameters$memory, 2)
  expect_equal(hash$parameters$threads, 2)
  expect_equal(hash$parameters$len, 32)
  expect_equal(hash$parameters$iter, 5)
  expect_equal(hash$parameters$prf, "blake2b")
  expect_true(inherits(hash$timestamp, "character"))
  hash$timestamp <- NULL
  new_hash <- rkdf_kdf_argon2(pass, hash$parameters$salt, type=type, iterations=5, memory=2, threads=2,
                              len = 32)
  new_hash$timestamp <- NULL
  expect_identical(hash, new_hash)
})

type <- "d"
known_good <- "740037b8768f28697956da4fd6b2f7aa26bc3c316d5357a675656a6bf701c9a4"
test_that("Argon2_d password raw hash works", {
  hash <- rkdf_kdf_argon2(pass, type=type, iterations=5, memory=2, threads=2)
  expect_true(inherits(hash, "argon2_result"))
  expect_true(inherits(hash$key, "raw"))
  expect_equal(length(hash$key), 32)
  expect_true(hash$algorithm == "argon2")
  expect_true(inherits(hash$parameters, "argon2_parameters"))
  expect_true(inherits(hash$parameters$salt, "raw"))
  expect_equal(hash$parameters$type, "d")
  expect_equal(hash$parameters$memory, 2)
  expect_equal(hash$parameters$threads, 2)
  expect_equal(hash$parameters$len, 32)
  expect_equal(hash$parameters$iter, 5)
  expect_equal(hash$parameters$prf, "blake2b")
  expect_true(inherits(hash$timestamp, "character"))
  hash$timestamp <- NULL
  new_hash <- rkdf_kdf_argon2(pass, hash$parameters$salt, type=type, iterations=5, memory=2, threads=2)
  new_hash$timestamp <- NULL
  expect_identical(hash, new_hash)

  hash <- rkdf_kdf_argon2(pass, nonce, type=type, iterations=5, memory=2, threads=2, len = 32)
  expect_true(inherits(hash, "argon2_result"))
  expect_true(inherits(hash$key, "raw"))
  expect_equal(length(hash$key), 32)
  expect_true(hash$algorithm == "argon2")
  expect_true(inherits(hash$parameters, "argon2_parameters"))
  expect_true(inherits(hash$parameters$salt, "raw"))
  expect_equal(hash$parameters$type, "d")
  expect_equal(hash$parameters$memory, 2)
  expect_equal(hash$parameters$threads, 2)
  expect_equal(hash$parameters$len, 32)
  expect_equal(hash$parameters$iter, 5)
  expect_equal(hash$parameters$prf, "blake2b")
  expect_true(inherits(hash$timestamp, "character"))
  expect_equal(raw_as_char(hash$key), toupper(known_good))

  hash <- rkdf_kdf_argon2(pass, nonce, type=type, iterations=5, memory=2, threads=2, len = 32,
                          as_raw = F)
  expect_true(inherits(hash, "argon2_result"))
  expect_true(inherits(hash$key, "character"))
  expect_true(hash$algorithm == "argon2")
  expect_true(inherits(hash$parameters, "argon2_parameters"))
  expect_true(inherits(hash$parameters$salt, "character"))
  expect_equal(hash$parameters$type, "d")
  expect_equal(hash$parameters$memory, 2)
  expect_equal(hash$parameters$threads, 2)
  expect_equal(hash$parameters$len, 32)
  expect_equal(hash$parameters$iter, 5)
  expect_equal(hash$parameters$prf, "blake2b")
  expect_true(inherits(hash$timestamp, "character"))
  expect_equal(as.character(hash$key), toupper(known_good))
  hash$timestamp <- NULL
  new_hash <- rkdf_kdf_argon2(pass, hash$parameter$salt, type=type, iterations=5, memory=2, threads=2,
                              len = 32, as_raw = F)
  new_hash$timestamp <- NULL
  expect_identical(hash, new_hash)

  hash <- rkdf_kdf_argon2(pass, 16L, type=type, iterations=5, memory=2, threads=2, len = 32)
  expect_true(inherits(hash, "argon2_result"))
  expect_true(inherits(hash$key, "raw"))
  expect_true(hash$algorithm == "argon2")
  expect_true(inherits(hash$parameters, "argon2_parameters"))
  expect_true(inherits(hash$parameters$salt, "raw"))
  expect_equal(length(hash$parameters$salt), 16)
  expect_equal(hash$parameters$type, "d")
  expect_equal(hash$parameters$memory, 2)
  expect_equal(hash$parameters$threads, 2)
  expect_equal(hash$parameters$len, 32)
  expect_equal(hash$parameters$iter, 5)
  expect_equal(hash$parameters$prf, "blake2b")
  expect_true(inherits(hash$timestamp, "character"))
  hash$timestamp <- NULL
  new_hash <- rkdf_kdf_argon2(pass, hash$parameters$salt, type=type, iterations=5, memory=2, threads=2,
                              len = 32)
  new_hash$timestamp <- NULL
  expect_identical(hash, new_hash)
})

type <- "id"
known_good <- "1ccca784c1aff03bbfe44c4427176b991e00ea9b73571f017ef0a2ce22e69d84"
test_that("Argon2_id password raw hash works", {
  hash <- rkdf_kdf_argon2(pass, type=type, iterations=5, memory=2, threads=2)
  expect_true(inherits(hash, "argon2_result"))
  expect_true(inherits(hash$key, "raw"))
  expect_equal(length(hash$key), 32)
  expect_true(hash$algorithm == "argon2")
  expect_true(inherits(hash$parameters, "argon2_parameters"))
  expect_true(inherits(hash$parameters$salt, "raw"))
  expect_equal(hash$parameters$type, "id")
  expect_equal(hash$parameters$memory, 2)
  expect_equal(hash$parameters$threads, 2)
  expect_equal(hash$parameters$len, 32)
  expect_equal(hash$parameters$iter, 5)
  expect_equal(hash$parameters$prf, "blake2b")
  expect_true(inherits(hash$timestamp, "character"))
  hash$timestamp <- NULL
  new_hash <- rkdf_kdf_argon2(pass, hash$parameters$salt, type=type, iterations=5, memory=2, threads=2)
  new_hash$timestamp <- NULL
  expect_identical(hash, new_hash)

  hash <- rkdf_kdf_argon2(pass, nonce, type=type, iterations=5, memory=2, threads=2, len = 32)
  expect_true(inherits(hash, "argon2_result"))
  expect_true(inherits(hash$key, "raw"))
  expect_equal(length(hash$key), 32)
  expect_true(hash$algorithm == "argon2")
  expect_true(inherits(hash$parameters, "argon2_parameters"))
  expect_true(inherits(hash$parameters$salt, "raw"))
  expect_equal(hash$parameters$type, "id")
  expect_equal(hash$parameters$memory, 2)
  expect_equal(hash$parameters$threads, 2)
  expect_equal(hash$parameters$len, 32)
  expect_equal(hash$parameters$iter, 5)
  expect_equal(hash$parameters$prf, "blake2b")
  expect_true(inherits(hash$timestamp, "character"))
  expect_equal(raw_as_char(hash$key), toupper(known_good))

  hash <- rkdf_kdf_argon2(pass, nonce, type=type, iterations=5, memory=2, threads=2, len = 32,
                          as_raw = F)
  expect_true(inherits(hash, "argon2_result"))
  expect_true(inherits(hash$key, "character"))
  expect_true(hash$algorithm == "argon2")
  expect_true(inherits(hash$parameters, "argon2_parameters"))
  expect_true(inherits(hash$parameters$salt, "character"))
  expect_equal(hash$parameters$type, "id")
  expect_equal(hash$parameters$memory, 2)
  expect_equal(hash$parameters$threads, 2)
  expect_equal(hash$parameters$len, 32)
  expect_equal(hash$parameters$iter, 5)
  expect_equal(hash$parameters$prf, "blake2b")
  expect_true(inherits(hash$timestamp, "character"))
  expect_equal(as.character(hash$key), toupper(known_good))
  hash$timestamp <- NULL
  new_hash <- rkdf_kdf_argon2(pass, hash$parameter$salt, type=type, iterations=5, memory=2, threads=2,
                              len = 32, as_raw = F)
  new_hash$timestamp <- NULL
  expect_identical(hash, new_hash)

  hash <- rkdf_kdf_argon2(pass, 16L, type=type, iterations=5, memory=2, threads=2, len = 32)
  expect_true(inherits(hash, "argon2_result"))
  expect_true(inherits(hash$key, "raw"))
  expect_true(hash$algorithm == "argon2")
  expect_true(inherits(hash$parameters, "argon2_parameters"))
  expect_true(inherits(hash$parameters$salt, "raw"))
  expect_equal(length(hash$parameters$salt), 16)
  expect_equal(hash$parameters$type, "id")
  expect_equal(hash$parameters$memory, 2)
  expect_equal(hash$parameters$threads, 2)
  expect_equal(hash$parameters$len, 32)
  expect_equal(hash$parameters$iter, 5)
  expect_equal(hash$parameters$prf, "blake2b")
  expect_true(inherits(hash$timestamp, "character"))
  hash$timestamp <- NULL
  new_hash <- rkdf_kdf_argon2(pass, hash$parameters$salt, type=type, iterations=5, memory=2, threads=2,
                              len = 32)
  new_hash$timestamp <- NULL
  expect_identical(hash, new_hash)
})

known_good <- "Argon2 Key: BB0B90B8A65A72C50815FD2DFE984DB2"
test_that("Printing works as intended.", {
  hash <- rkdf_kdf_argon2(pass, nonce, type="id", iterations=2, memory=32, threads=4, len=16)

  expect_identical(utils::capture.output(print(hash)), known_good)
  expect_identical(print(hash), print(hash$raw_hash))

  hash <- rkdf_kdf_argon2(pass, nonce, type="id", iterations=2, memory=32, threads=4, len=16, as_raw = F)
  expect_identical(utils::capture.output(print(hash)), known_good)
  expect_identical(print(hash), print(hash$raw_hash))
})

test_that("Wrong parameters' circuit breakers work", {

  expect_error(rkdf_kdf_argon2(pass, type="x", iterations=1, memory=1, threads=1))

  expect_error(rkdf_kdf_argon2(pass, type="i", iterations=-1, memory=8, threads=1))
  expect_error(rkdf_kdf_argon2(pass, type="i", iterations=2^32, memory=8, threads=1))
  expect_error(rkdf_kdf_argon2(pass, type="i", iterations=1, memory=-8, threads=1))
  expect_error(rkdf_kdf_argon2(pass, type="i", iterations=1, memory=2^32, threads=1))
  expect_error(rkdf_kdf_argon2(pass, type="i", iterations=1, memory=8, threads=-1))
  expect_error(rkdf_kdf_argon2(pass, type="i", iterations=1, memory=8, threads=2^25))

  expect_error(rkdf_kdf_argon2(1234, type="i", iterations=1, memory=8, threads=1))
  expect_error(rkdf_kdf_argon2(pass, 1234, type="i", iterations=1, memory=8, threads=1))
  expect_warning(rkdf_kdf_argon2(pass, 1234L, type="i", iterations=1, memory=8, threads=1))
  suppressWarnings({hash64 = rkdf_kdf_argon2(pass, 1234L, type="i", iterations=1, memory=8, threads=1)})
  expect_equal(length(hash64$parameters$salt), 64)

})

test_that("Argon2 key derivation validates and caps generated nonce lengths", {
  expect_error(
    rkdf_kdf_argon2("password", nonce = TRUE, memory = 1, threads = 1),
    "invalid type for 'nonce' argument"
  )
  expect_warning(
    result <- rkdf_kdf_argon2("password", nonce = 65L, memory = 1, threads = 1),
    "Will use 64 bytes"
  )
  expect_type(result$parameters$salt, "raw")
  expect_length(result$parameters$salt, 64L)
})

test_that("Argon2 wrappers report native parameter validation errors", {
  for (argon2 in list(argon2_encode, rkdf_kdf_argon2)) {
    expect_error(
      argon2("password", nonce = raw(7), memory = 1, threads = 1),
      "Salt is too short"
    )
    expect_error(
      argon2("password", nonce = raw(8), memory = 1, threads = 1, len = 3),
      "Output is too short"
    )
  }
})
