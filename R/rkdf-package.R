
#' @section Acknowledgments:
#' The original PBKDF2 implementation was developed by
#' Sigfredo Ismael Nin Colón and is included under the terms
#' of the MIT License (2022). The R package structure, additional
#' functionality, and tests were developed by Bruno Gonçalves (2025).
NULL

#'
#' @name rkdf-package
#'
#' @useDynLib rkdf R_argon2_hash R_argon2_verify R_gen_nonce R_blake2b
#'
#' @keywords package
"_PACKAGE"
