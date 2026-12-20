#!/usr/bin/env bash
# Cross-checks mldsa-verify against OpenSSL 3.5+ (native ML-DSA), both ways:
#
#   A. OpenSSL generates ML-DSA-65 keys and signs; the crate must accept each
#      signature, and must reject it after one bit of the signature, message or
#      public key is flipped. A signature made under a non-empty context string
#      must be rejected, because the crate verifies with the empty context.
#   B. The crate signs (seeded key); `openssl pkeyutl -verify` must accept, and
#      must reject a flipped bit in signature, message or key, or a non-empty
#      context. OpenSSL is also given the same 32-byte seed and must derive the
#      same public key as the crate.
#
# Only ML-DSA-65 is checked: it is the only parameter set the crate implements.
#
# Encodings: the crate takes the raw 1952-byte public key and the raw 3309-byte
# signature. OpenSSL exchanges public keys as SubjectPublicKeyInfo DER, which is
# a fixed 22-byte header followed by the raw key; this script strips the header
# (checking it first) for A and prepends it for B. Signatures are raw in both.
#
# Usage: OPENSSL=/path/to/openssl scripts/openssl-interop.sh
set -euo pipefail

OPENSSL=${OPENSSL:-openssl}
ALG=ML-DSA-65
PK_LEN=1952
SIG_LEN=3309
# SPKI DER for ML-DSA-65: SEQUENCE(0x7b2){ SEQUENCE{ OID 2.16.840.1.101.3.4.3.18 },
# BIT STRING(0x7a1, 0 unused bits) } — then the raw public key.
SPKI_HEADER=308207b2300b0609608648016503040312038207a100

"$OPENSSL" version
ver=$("$OPENSSL" version | awk '{print $2}')
IFS=. read -r major minor _ <<<"$ver"
if [ "$major" -lt 3 ] || { [ "$major" -eq 3 ] && [ "${minor%%[!0-9]*}" -lt 5 ]; }; then
  echo "need OpenSSL 3.5 or later, found $ver" >&2; exit 2
fi

cargo build --example openssl_interop -j 4
HELPER=$PWD/target/debug/examples/openssl_interop
[ -x "$HELPER" ] || HELPER=$PWD/target/debug/examples/openssl_interop.exe

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
cd "$W"

fail() { echo "FAIL: $*" >&2; exit 1; }
hex() { od -An -v -tx1 "$1" | tr -d ' \n'; }
unhex() { local h=$1 i; for ((i = 0; i < ${#h}; i += 2)); do printf "\\x${h:i:2}"; done; }
size() { wc -c <"$1" | tr -d ' '; }
accept() { "$HELPER" verify "$1" "$2" "$3" || fail "crate rejected: $4"; }
reject() { ! "$HELPER" verify "$1" "$2" "$3" || fail "crate accepted: $4"; }

# Messages: empty, short, 1 KiB, 1 MiB, and all 256 byte values.
: >m_empty
printf 'a' >m_short
"$OPENSSL" rand 1024 >m_1k
"$OPENSSL" rand 1048576 >m_1m
for i in $(seq 0 255); do printf "\\x$(printf %02x "$i")"; done >m_bytes
MSGS="m_short m_1k m_1m m_bytes"
# OpenSSL 3.5's pkeyutl cannot sign or verify a zero-length input ("Could not
# allocate 0 bytes for oneshot sign/verify buffer"); later releases can. The
# empty message is cross-checked only where the OpenSSL in use supports it.
"$OPENSSL" genpkey -algorithm $ALG -out probe.key
if "$OPENSSL" pkeyutl -sign -inkey probe.key -rawin -in m_empty -out probe.sig 2>/dev/null; then
  MSGS="m_empty $MSGS"
else
  echo "note: this OpenSSL cannot sign an empty input; the empty message is not cross-checked"
fi

ossl_sign() { # key msg out [extra pkeyopts...]
  local key=$1 msg=$2 out=$3; shift 3
  "$OPENSSL" pkeyutl -sign -inkey "$key" -rawin -in "$msg" -out "$out" "$@"
}
ossl_verify() { # pubkey.pem msg sig [extra pkeyopts...]
  local key=$1 msg=$2 sig=$3; shift 3
  "$OPENSSL" pkeyutl -verify -pubin -inkey "$key" -rawin -in "$msg" -sigfile "$sig" "$@" >/dev/null 2>&1
}

echo "== A: OpenSSL signs, crate verifies =="
for k in 1 2 3; do
  "$OPENSSL" genpkey -algorithm $ALG -out "a$k.key"
  "$OPENSSL" pkey -in "a$k.key" -pubout -outform DER -out "a$k.spki"
  [ "$(hex <(head -c 22 "a$k.spki"))" = "$SPKI_HEADER" ] || fail "unexpected SPKI header"
  [ "$(size "a$k.spki")" = $((22 + PK_LEN)) ] || fail "unexpected SPKI length"
  tail -c $PK_LEN "a$k.spki" >"a$k.pk"
  for m in $MSGS; do
    for mode in randomized deterministic; do
      opts=(); [ $mode = deterministic ] && opts=(-pkeyopt deterministic:1)
      ossl_sign "a$k.key" "$m" sig "${opts[@]}"
      [ "$(size sig)" = $SIG_LEN ] || fail "OpenSSL signature length"
      accept "a$k.pk" "$m" sig "A key$k $m $mode"
      "$HELPER" flip sig 0 bad; reject "a$k.pk" "$m" bad "A flipped sig bit 0"
      "$HELPER" flip sig $((SIG_LEN * 4)) bad; reject "a$k.pk" "$m" bad "A flipped sig bit mid"
      "$HELPER" flip sig $((SIG_LEN * 8 - 1)) bad; reject "a$k.pk" "$m" bad "A flipped sig bit last"
      "$HELPER" flip "a$k.pk" 0 badpk; reject badpk "$m" sig "A flipped key bit 0"
      "$HELPER" flip "a$k.pk" $((PK_LEN * 4)) badpk; reject badpk "$m" sig "A flipped key bit mid"
      "$HELPER" flip "a$k.pk" $((PK_LEN * 8 - 1)) badpk; reject badpk "$m" sig "A flipped key bit last"
      if [ -s "$m" ]; then
        "$HELPER" flip "$m" 0 badm; reject "a$k.pk" badm sig "A flipped msg bit 0"
        "$HELPER" flip "$m" $(($(size "$m") * 8 - 1)) badm; reject "a$k.pk" badm sig "A flipped msg bit last"
      else
        reject "a$k.pk" m_short sig "A empty-message signature on another message"
      fi
    done
  done
  # Non-empty context: valid for OpenSSL with that context, refused by the crate.
  ossl_sign "a$k.key" m_short ctxsig -pkeyopt context-string:hello
  "$OPENSSL" pkey -in "a$k.key" -pubout -out "a$k.pem"
  ossl_verify "a$k.pem" m_short ctxsig -pkeyopt context-string:hello || fail "OpenSSL rejects its own context signature"
  reject "a$k.pk" m_short ctxsig "A signature made under a non-empty context"
done

echo "== B: crate signs, OpenSSL verifies =="
for k in 1 2 3; do
  "$OPENSSL" rand 32 >"b$k.seed"
  "$HELPER" pk-from-seed "b$k.seed" "b$k.pk"
  [ "$(size "b$k.pk")" = $PK_LEN ] || fail "crate public key length"
  # Raw -> SPKI DER -> PEM, the reverse of the conversion in A.
  { unhex "$SPKI_HEADER"; cat "b$k.pk"; } >"b$k.spki"
  "$OPENSSL" pkey -pubin -inform DER -in "b$k.spki" -out "b$k.pem" || fail "OpenSSL cannot parse the SPKI built from the crate key"
  # OpenSSL derives the same public key from the same seed.
  "$OPENSSL" genpkey -algorithm $ALG -pkeyopt "hexseed:$(hex "b$k.seed")" -out "b$k.key"
  "$OPENSSL" pkey -in "b$k.key" -pubout -outform DER | cmp - "b$k.spki" || fail "public key from seed differs between crate and OpenSSL"
  for m in $MSGS; do
    "$HELPER" sign "b$k.seed" "$m" sig
    [ "$(size sig)" = $SIG_LEN ] || fail "crate signature length"
    ossl_verify "b$k.pem" "$m" sig || fail "OpenSSL rejected crate signature (key$k $m)"
    ossl_verify "b$k.pem" "$m" sig -pkeyopt context-string:hello && fail "OpenSSL accepted crate signature under a context"
    "$HELPER" flip sig 0 bad; ossl_verify "b$k.pem" "$m" bad && fail "OpenSSL accepted flipped sig bit 0"
    "$HELPER" flip sig $((SIG_LEN * 4)) bad; ossl_verify "b$k.pem" "$m" bad && fail "OpenSSL accepted flipped sig bit mid"
    "$HELPER" flip sig $((SIG_LEN * 8 - 1)) bad; ossl_verify "b$k.pem" "$m" bad && fail "OpenSSL accepted flipped sig bit last"
    "$HELPER" flip "b$k.pk" $((PK_LEN * 4)) badpk
    { head -c 22 "b$k.spki"; cat badpk; } >badspki
    "$OPENSSL" pkey -pubin -inform DER -in badspki -out badpk.pem 2>/dev/null &&
      { ossl_verify badpk.pem "$m" sig && fail "OpenSSL accepted flipped key bit"; }
    if [ -s "$m" ]; then
      "$HELPER" flip "$m" 0 badm; ossl_verify "b$k.pem" badm sig && fail "OpenSSL accepted flipped msg bit"
    fi
  done
done

echo "OK: crate and OpenSSL agree on $ALG in both directions"
