
#' makeStringRaw
#' Convert a string to raw bytes.
#' @keywords internal
makeStringRaw <- function(x) {

  if (is.null(x))
    return(raw(0))

  if (is.raw(x))
    return(x)

  if (is.character(x)) {

    # Must be scalar character
    if (length(x) != 1L || is.na(x))
      stop("makeStringRaw(): character input must be length-1 and non-NA")

    # Normalize and ensure valid UTF-8
    utf8 <- enc2utf8(x)
    if (!validUTF8(utf8))
      stop("makeStringRaw(): invalid UTF-8 input")
    return(charToRaw(utf8))
  }

  stop("makeStringRaw(): unexpected type (internal error)")
}



#' uintToRaw
#'
#' Convert an unsigned integer from R numeric to its big-endian binary form.
#' Used to convert the index argument of the f function into the required
#' 4-byte vector to append to the salt.
#'
#' @param num     the number, which must be positive with no fractional part
#' @param minLen  the minimum number of bytes in the result (default: 4)
#'
#' @keywords internal
#'
uintToRaw <- function(num, minLen=4) {
  if(0 > num) stop(paste(num, "must be positive."))
  if(0 != num %% 1) stop(paste(num, "is not an integer."))
  raw <- raw()
  rem <- num
  repeat {
    lo <- rem %% 256
    rem <- rem %/% 256
    raw <- c(as.raw(lo), raw)
    if (rem == 0 && minLen <= length(raw)) break
  }
  return(raw)
}


#' @keywords internal
# Normalize an identifier for case-insensitive comparison (friendly/short names)
.normalized <- function(x) {
  if (is.null(x)) return(NULL)
  toupper(as.character(x))
}


#' @keywords internal
name_to_oid <- function(name) {

  if (!is.character(name) || length(name) != 1L)
    rkdf_stop("name_to_oid(): 'name' must be a single string")

  if (name %in% algorithm_list$frdly_name) {
    matches <- which(.normalized(algorithm_list$frdly_name) == .normalized(name))
  } else {
    matches <- which(.normalized(algorithm_list$short_name) == .normalized(name))
  }

  if (length(matches) == 0L)
    rkdf_stop(sprintf("Unknown name: %s", name))

  if (length(matches) > 1L)
    rkdf_stop(sprintf("Ambiguous name: %s", name))

  as.character(algorithm_list$oid[matches])
}


#' @keywords internal
oid_to_name <- function(oid) {

  if (!is.character(oid) || length(oid) != 1L)
    rkdf_stop("oid_to_name(): 'oid' must be a single string")

  matches <- which(algorithm_list$oid == oid)
  if (length(matches) == 0L)
    rkdf_stop(sprintf("Unknown OID: %s", oid))
  if (length(matches) > 1L)
    rkdf_stop(sprintf("Ambiguous OID: %s", oid))

  as.character(algorithm_list$frdly_name[matches])
}


#' @keywords internal
oid_to_len <- function(oid) {

  if (!is.character(oid) || length(oid) != 1L)
    rkdf_stop("oid_to_name(): 'oid' must be a single string")

  matches <- which(algorithm_list$oid == oid)
  if (length(matches) == 0L)
    rkdf_stop(sprintf("Unknown OID: %s", oid))
  if (length(matches) > 1L)
    rkdf_stop(sprintf("Ambiguous OID: %s", oid))

  as.integer(algorithm_list$len[matches])
}


#' @keywords internal
short_to_name <- function(short) {

  if (!is.character(short) || length(short) != 1L)
    rkdf_stop(sprintf("short_to_name(): 'short' must be a single string"))

  matches <- which(.normalized(algorithm_list$short_name) == .normalized(short))
  if (length(matches) == 0L)
    rkdf_stop(sprintf("Unknown short name: %s", short))
  if (length(matches) > 1L)
    rkdf_stop(sprintf("Ambiguous short name: %s", short))

  as.character(algorithm_list$frdly_name[matches])
}


rkdf_stop <- function(err_msg, add_msg = NULL) {

  msg <- paste("\n\u274c", err_msg)
  if (!is.null(add_msg) && length(add_msg) == 1)
    msg <- paste(msg, "\n\U0001f4a1", add_msg)

  stop(msg, call. = FALSE)
}


#' @keywords internal
ck_fail <- function(value, name, msg) {
  rkdf_stop(sprintf("Invalid parameter `%s`: %s", name, deparse(value)),
            msg)
}


#' @keywords internal
check_positive_integer <- function(x, name) {

  if (length(x) != 1L || !is.numeric(x))
    ck_fail(x, name, "Must be a scalar integer.")

  if (!is.finite(x) || x <= 0 || x != as.integer(x))
    ck_fail(x, name, "Must be a strictly positive integer.")

  invisible()
}



#' @keywords internal
check_string_or_raw <- function(x, name, allow_null = FALSE) {

  if (is.null(x)) {
    if (allow_null) return(invisible())
    ck_fail(x, name, "Must not be NULL.")
  }

  if (is.raw(x))
    return(invisible())

  if (is.character(x)) {
    if (length(x) != 1L)
      ck_fail(x, name, "Character input must be of length 1.")
    if (!validUTF8(x))
      ck_fail(x, name, "Character input must be valid UTF-8.")
    return(invisible())
  }

  msg <- "Must be raw or character."
  if (allow_null)
    msg <- "Must be NULL, raw or character."
  ck_fail(x, name, msg)
}


#' @keywords internal
check_hmac_func <- function(x, name) {

  if (!is.character(x) || length(x) != 1L)
    ck_fail(x, name, "Must be a single character string.")

  # uppercase normalization outside, but basic sanity check here
  if (!nzchar(x))
    ck_fail(x, name, "Must not be empty string.")

  val <- as.character(x)
  # exact OID match or case-insensitive friendly or short name match
  if (val %in% as.character(algorithm_list$oid) ||
      .normalized(val) %in% .normalized(algorithm_list$frdly_name) ||
      .normalized(val) %in% .normalized(algorithm_list$short_name)) {
    return(invisible())
  }

  invisible()
}


#' Convert the literal bytes of a raw (unsigned char*) to a
#' string representation.  This is different from R's
#' \code{rawToChar()}.
#'
#' @param raw    A raw vector.
#' @param upper  Should hex digits A-F be given in uppercase?
#' @param spaces Should the str use spaces?
#'
#' @return       A character string.
#'
#' @keywords internal
raw_as_char <- function(raw, upper=TRUE, spaces=FALSE)
{
  if (!is.raw(raw))
    stop("argument 'raw' must be of raw type")

  check.is.flag(upper)
  check.is.flag(spaces)

  if (spaces) sep <- " " else sep <- ""
  ret <- paste(raw, collapse = sep)
  if (upper) ret <- toupper(ret)

  return(ret)
}


#' Convert an hexadecimal encoded string to raw vector. This is different from R's
#' \code{charToRaw()}.
#'
#' @param string  A string of hex encoded values.
#'
#' @return        A raw vector.
#'
#' @keywords internal
char_as_raw <- function(string)
{
  if (!is.string(string))
    stop("argument 'string' must be of character type")

  if (!is.hex(string))
    stop("argument 'string' has invalid hex characters or lenght")

  string <- strsplit(gsub('(.{2})', '\\1 ', gsub(" ", "", string, fixed = TRUE)), " ", fixed=TRUE)[[1]]
  return(as.raw(strtoi(string, 16L)))
}


is.badval <- function(x)
{
  is.na(x) || is.nan(x) || is.infinite(x)
}

is.annoying <- function(x)
{
  length(x) != 1 || is.badval(x)
}

is.string <- function(x)
{
  is.character(x) && !is.annoying(x)
}

is.inty <- function(x)
{
  abs(x - round(x)) < 1e-10
}

is.zero <- function(x)
{
  abs(x) < 1e-10
}

is.negative <- function(x)
{
  x < 0
}

is.hex <- function(x)
{
  if(!is.string(x)) {
    return(FALSE)
  } else {
    x <- gsub(" ", "", x, fixed = TRUE) # eliminate potential spaces to eval len
    return((nchar(x) %% 2 == 0) && (!grepl("[^0-9A-Fa-f]", x)))
  }
}


check.is.posint <- function(x)
{
  if (!is.numeric(x) || is.annoying(x) || !is.inty(x) || is.negative(x) || is.zero(x))
  {
    nm <- deparse(substitute(x))
    stop(paste0("argument '", nm, "' must be a positive integer"), call.=FALSE)
  }

  invisible(TRUE)
}

check.is.flag <- function(x)
{
  if (!is.logical(x) || is.annoying(x))
  {
    nm <- deparse(substitute(x))
    stop(paste0("argument '", nm, "' must be TRUE or FALSE"), call.=FALSE)
  }

  invisible(TRUE)
}

check.is.string <- function(x)
{
  if (!is.string(x))
  {
    nm <- deparse(substitute(x))
    stop(paste0("argument '", nm, "' must be a single string"), call.=FALSE)
  }

  invisible(TRUE)
}

check.is.string.or.null <- function(x)
{
  if (!is.null(x) && !is.string(x))
  {
    nm <- deparse(substitute(x))
    stop(paste0("argument '", nm, "' must be a single string or NULL"), call.=FALSE)
  }

  invisible(TRUE)
}
