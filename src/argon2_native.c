/* Automatically generated. Do not edit by hand. */

#include <R.h>
#include <Rinternals.h>
#include <R_ext/Rdynload.h>
#include <stdlib.h>

extern SEXP R_argon2_hasher(SEXP pass_, SEXP nonce_, SEXP type, SEXP iterations, SEXP space, SEXP nthreads, SEXP len);
extern SEXP R_argon2_encoder(SEXP pass_, SEXP nonce_, SEXP type, SEXP iterations, SEXP space, SEXP nthreads, SEXP len);
extern SEXP R_argon2_verifier(SEXP hash_, SEXP pass_);
extern SEXP R_blake2b(SEXP in_, SEXP key_, SEXP len_);

static const R_CallMethodDef CallEntries[] = {
  {"R_argon2_hasher", (DL_FUNC) &R_argon2_hasher, 7},
  {"R_argon2_encoder", (DL_FUNC) &R_argon2_encoder, 7},
  {"R_argon2_verifier", (DL_FUNC) &R_argon2_verifier, 2},
  {"R_blake2b", (DL_FUNC) &R_blake2b, 3},
  {NULL, NULL, 0}
};

void R_init_argon2(DllInfo *dll)
{
  R_registerRoutines(dll, NULL, CallEntries, NULL, NULL);
  R_useDynamicSymbols(dll, FALSE);
}
