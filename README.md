# defuse-rs

Rust support for the password-based ciphertext format of
[defuse/php-encryption](https://github.com/defuse/php-encryption) version 2.

Use it when a Rust program must read or write data that a PHP program encrypts
with `Crypto::encryptWithPassword`, for example the authorization codes and
refresh tokens of `league/oauth2-server` (and so Laravel Passport) when the
encryption key is a string.

```toml
[dependencies]
defuse-rs = { git = "https://github.com/lavluda/defuse-rs", tag = "v0.1.0" }
```

```rust
let ciphertext = defuse::encrypt(b"secret message", b"password");
let plaintext = defuse::decrypt(&ciphertext, b"password").unwrap();
assert_eq!(plaintext, b"secret message");
```

`decrypt` returns `WrongKeyOrModified` for a wrong password and for a malformed
or changed ciphertext.

## Format

Hexadecimal text of `DE F5 02 00 | salt (32) | IV (16) | ciphertext | HMAC (32)`.
PBKDF2-SHA256 (100,000 rounds) over the SHA-256 of the password gives a key that
HKDF-SHA256 splits into an AES-256-CTR key and an HMAC-SHA256 key.

## Not supported

- Defuse `Key` objects (`Crypto::encrypt` and `Crypto::decrypt`)
- Raw binary output
- File encryption

This is not an official defuse project and it has had no security audit. For new
data that no PHP program must read, use a normal Rust encryption crate.

There is also a [Go version](https://github.com/lavluda/defuse).
