//! Command-line helper for `scripts/openssl-interop.sh`, which checks this
//! crate against OpenSSL 3.5+ in both directions. It is not part of the
//! library and is used only by that script (and the CI job that runs it).
//!
//! Every file is raw bytes: seeds are 32 bytes, public keys are the raw
//! 1952-byte FIPS 204 encoding, signatures the raw 3309-byte encoding.
//!
//! ```text
//! openssl_interop pk-from-seed <seed> <pk-out>
//! openssl_interop sign <seed> <msg> <sig-out>      (pure ML-DSA-65, empty context)
//! openssl_interop verify <pk> <msg> <sig>          (exit 0 = valid, 1 = invalid)
//! openssl_interop flip <in> <bit-index> <out>      (copy with one bit inverted)
//! ```

use mldsa_verify::{public_key_from_seed, sign, verify, SEED_LEN};
use std::{env, fs, process::exit};

fn read(path: &str) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|e| {
        eprintln!("read {path}: {e}");
        exit(2)
    })
}

fn write(path: &str, bytes: &[u8]) {
    fs::write(path, bytes).unwrap_or_else(|e| {
        eprintln!("write {path}: {e}");
        exit(2)
    });
}

fn seed(path: &str) -> [u8; SEED_LEN] {
    read(path).try_into().unwrap_or_else(|_| {
        eprintln!("seed must be {SEED_LEN} bytes");
        exit(2)
    })
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["pk-from-seed", s, out] => write(out, &public_key_from_seed(&seed(s))),
        ["sign", s, msg, out] => {
            let sig = sign(&seed(s), &read(msg)).expect("OS randomness");
            write(out, &sig);
        }
        ["verify", pk, msg, sig] => {
            exit(if verify(&read(pk), &read(msg), &read(sig)) {
                0
            } else {
                1
            });
        }
        ["flip", input, bit, out] => {
            let mut b = read(input);
            let bit: usize = bit.parse().expect("bit index");
            b[bit / 8] ^= 1 << (bit % 8);
            write(out, &b);
        }
        _ => {
            eprintln!("usage: see the header of examples/openssl_interop.rs");
            exit(2)
        }
    }
}
