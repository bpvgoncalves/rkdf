testlen = 10
key = "itsasecrettoeverybody"
rawkey = charToRaw(key)

test_that("Empty string hashing with 'blake2b'", {
  str = ""

  truth = "786A02F742"
  hash= BLAKE2B(NULL, str)
  test = substr(raw_as_char(hash), 1, testlen)
  expect_identical(test, truth)

  truth = "4D571CE893"
  hash = BLAKE2B(key, str)
  test = substr(raw_as_char(hash), 1, testlen)
  expect_identical(test, truth)

  hash = BLAKE2B(rawkey, str)
  test = substr(raw_as_char(hash), 1, testlen)
  expect_identical(test, truth)
})

test_that("Character string hashing with 'blake2b'", {

  str = "The quick brown fox jumps over the lazy dog"

  truth = "A8ADD4BDDD"
  hash = BLAKE2B(NULL, str)
  test = substr(raw_as_char(hash), 1, testlen)
  expect_identical(test, truth)

  truth = "38F9A5A918"
  hash = BLAKE2B(key, str)
  test = substr(raw_as_char(hash), 1, testlen)
  expect_identical(test, truth)

  hash = BLAKE2B(rawkey, str)
  test = substr(raw_as_char(hash), 1, testlen)
  expect_identical(test, truth)
})

test_that("Raw vector hashing with 'blake2b'", {
  str = charToRaw("letters")

  truth = "CA121F037B"
  hash = BLAKE2B(NULL, str)
  test = substr(raw_as_char(hash), 1, testlen)
  expect_identical(test, truth)

  truth = "C61E3D64CF"
  hash = BLAKE2B(key, str)
  test = substr(raw_as_char(hash), 1, testlen)
  expect_identical(test, truth)

  hash = BLAKE2B(rawkey, str)
  test = substr(raw_as_char(hash), 1, testlen)
  expect_identical(test, truth)
})

test_that("Hashing with arbitrary length output", {

  hash = BLAKE2B(NULL, "Hello", len=8)
  expect_identical(raw_as_char(hash, upper = FALSE),
                   "3c5c8a1fdb206886")

  hash = BLAKE2B(NULL, "Hello", len=16)
  expect_identical(raw_as_char(hash, upper = FALSE),
                   "ad10196e1159e75dd6be7d03f75be04f")

  hash = BLAKE2B("key", "Hello", len=32)
  expect_identical(raw_as_char(hash, upper = FALSE),
                   "e029c6d76a8512d336da1e80a123081f5cdd9fb5fb3f8123f8498a54b3504f0b")

  hash = BLAKE2B(charToRaw("key"), "Hello", len=48)
  expect_identical(raw_as_char(hash, upper = FALSE),
                   "b04b69e6542ee59a4cde6c832cf82de1b8a6db98abb8f0c91b58d9e7dd16353340dd1af4eb3a4b651666d9cd400956ca")

})

test_that("error thrown on wrong parameter type", {

  expect_error(BLAKE2B(rawkey, 8888L))
  expect_error(BLAKE2B("abcd", key=123))
  expect_error(BLAKE2B("abcd", key=raw(65)))
  expect_error(BLAKE2B(NULL, "abcd", len = "ten"))
  expect_error(BLAKE2B(NULL, "abcd", len = -1))
  expect_error(BLAKE2B(NULL, "abcd", len = 128))
  expect_error(BLAKE2B("abcd", key=raw(49), len = 32))

})
