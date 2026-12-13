test_that("helpers work", {

  expect_silent(check_string_or_raw("abc", "x"))
  expect_silent(check_string_or_raw(raw(5), "x"))
  expect_silent(check_string_or_raw(NULL, "x", TRUE))
  expect_error(check_string_or_raw(1, "x"))
  expect_error(check_string_or_raw(c("a", "b"), "x"))
  expect_error(check_string_or_raw(NULL, "x"))
  expect_error(check_string_or_raw(NA, "x", TRUE))
  expect_error(check_string_or_raw("fran\xE7ais", "x"))

  expect_equal(makeStringRaw("A"), charToRaw("A"))
  expect_equal(makeStringRaw(NULL), raw(0))
  expect_error(makeStringRaw(NA))

  expect_error(name_to_oid("invalid_name"))
  expect_error(name_to_oid(111), "must be a single string")
  expect_error(name_to_oid(NULL), "must be a single string")
  expect_error(name_to_oid(c(123, 456)), "must be a single string")

  expect_error(short_to_name("Not Short"), "Unknown short name")
  expect_error(short_to_name(111), "must be a single string")
  expect_error(short_to_name(NULL), "must be a single string")
  expect_error(short_to_name(c(123, 456)), "must be a single string")

  expect_equal(oid_to_name("2.16.840.1.101.3.4.2.13"), "HMAC_SHA3_224")
  expect_error(oid_to_name("1.2.3.4.5.6.7.8.9.0"))
  expect_error(oid_to_name(111), "must be a single string")
  expect_error(oid_to_name(NULL), "must be a single string")
  expect_error(oid_to_name(c(123, 456)), "must be a single string")

  expect_equal(oid_to_len("2.16.840.1.101.3.4.2.13"), 28L)
  expect_error(oid_to_len("1.2.3.4.5.6.7.8.9.0"), "Unknown OID")
  expect_error(oid_to_len(111), "must be a single string")
  expect_error(oid_to_len(NULL), "must be a single string")
  expect_error(oid_to_len(c(123, 456)), "must be a single string")

  expect_error(uintToRaw(-1), "must be positive")
  expect_error(uintToRaw(1.5), "is not an integer")

  expect_null(.normalized(NULL))
  expect_equal(.normalized("lowercase"), "LOWERCASE")

})


x = charToRaw("asdfZ")
truth = utils::capture.output(print(x))
truth = substr(truth, 5, nchar(truth))

test_that("'raw_as_char()' produces the right output when spaces are expected", {

  test = raw_as_char(x, upper=FALSE, spaces=TRUE)
  expect_identical(test, truth)

  test = raw_as_char(x, upper=TRUE, spaces=TRUE)
  expect_identical(test, toupper(truth))
})

test_that("'raw_as_char()' produces the right output when spaces are not expected", {

  truth = paste0(unlist(strsplit(truth, split=" ")), collapse="")
  test = raw_as_char(x, upper=FALSE, spaces=FALSE)
  expect_identical(test, truth)

  test = raw_as_char(x, upper=TRUE, spaces=FALSE)
  expect_identical(test, toupper(truth))
})

test_that("'raw_as_char()' throws error on wrong parameter", {

  expect_error(raw_as_char("not_a_raw_object", upper=TRUE, spaces=FALSE))
  expect_error(raw_as_char(x, upper="TRUE", spaces=FALSE))
  expect_error(raw_as_char(x, upper=TRUE, spaces=NA))

})

hex_string_1a <- "029a6d228fff880096"
hex_string_1b <- "02 9a 6d 22 8f ff 88 00 96"
hex_string_2a <- "029A6D228FFF880096"
hex_string_2b <- "02 9A 6D 22 8F FF 88 00 96"
known_good <- as.raw(c(2, 154, 109, 34, 143, 255, 136, 0, 150))

test_that("'char_as_raw()' correctly parses hex string as raw vector", {

  r_1a <- char_as_raw(hex_string_1a)
  expect_true(is.raw(r_1a))
  expect_equal(length(r_1a), 9)
  expect_identical(r_1a, known_good)

  r_1b <- char_as_raw(hex_string_1b)
  expect_true(is.raw(r_1b))
  expect_equal(length(r_1b), 9)
  expect_identical(r_1b, known_good)

  r_2a <- char_as_raw(hex_string_2a)
  expect_true(is.raw(r_2a))
  expect_equal(length(r_2a), 9)
  expect_identical(r_2a, known_good)

  r_2b <- char_as_raw(hex_string_2b)
  expect_true(is.raw(r_2b))
  expect_equal(length(r_2b), 9)
  expect_identical(r_2b, known_good)
})

test_that ("'char_as_raw()' throws error on wrong parameter", {

  expect_error(char_as_raw(123456))
  expect_error(char_as_raw(NULL))

  expect_error(char_as_raw("029a6d228fff880096a"))

  expect_error(char_as_raw("029a6d228fgg880096"))
})

test_that("check.is.string.or.null ", {
  expect_true(check.is.string.or.null("aaa"))
  expect_true(check.is.string.or.null(NULL))
  expect_error(check.is.string.or.null(1234))
  expect_error(check.is.string.or.null(NA))
})

test_that("is.hex", {
  expect_true(is.hex("00010203FCFDFEFF"))
  expect_true(is.hex("00 01 02 03 FC FD FE FF"))

  expect_false(is.hex("00010203FCFDFEFF0"))
  expect_false(is.hex("00 01 02 03 FC FD FE FF 0"))
  expect_false(is.hex("00010203FCFDFEFG"))
  expect_false(is.hex(TRUE))
  expect_false(is.hex(FALSE))
  expect_false(is.hex(1234))
  expect_false(is.hex(NULL))
  expect_false(is.hex(NA))
})

