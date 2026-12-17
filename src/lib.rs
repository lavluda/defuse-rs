#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

use aes::Aes256;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

const HEADER: [u8; 4] = [0xDE, 0xF5, 0x02, 0x00];
const SALT_SIZE: usize = 32;
const IV_SIZE: usize = 16;
const MAC_SIZE: usize = 32;
const PBKDF2_ITERATIONS: u32 = 100_000;
const ENCRYPTION_INFO: &[u8] = b"DefusePHP|V2|KeyForEncryption";
const AUTHENTICATION_INFO: &[u8] = b"DefusePHP|V2|KeyForAuthentication";

type HmacSha256 = Hmac<Sha256>;

/// The password is wrong, or the ciphertext is malformed or was changed. The cases look the same on purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the ciphertext is malformed or was modified, or the password is wrong")]
pub struct WrongKeyOrModified;

fn mac(key: &[u8]) -> HmacSha256 {
    <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC takes a key of any size")
}

/// `hash_pbkdf2('sha256', $password, $salt, 100000, 32, true)`. One block is enough for 32 bytes.
fn pbkdf2(password: &[u8], salt: &[u8]) -> [u8; 32] {
    let keyed = mac(password);

    let mut first = keyed.clone();
    first.update(salt);
    first.update(&1u32.to_be_bytes());
    let mut block: [u8; 32] = first.finalize().into_bytes().into();
    let mut round = block;

    for _ in 1..PBKDF2_ITERATIONS {
        let mut next = keyed.clone();
        next.update(&round);
        round = next.finalize().into_bytes().into();
        for (out, byte) in block.iter_mut().zip(round) {
            *out ^= byte;
        }
    }

    block
}

/// `Core::HKDF('sha256', $key, 32, $info, $salt)`: extract, then one expand block.
fn hkdf(key: &[u8], info: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut extract = mac(salt);
    extract.update(key);
    let pseudo_random_key = extract.finalize().into_bytes();

    let mut expand = mac(&pseudo_random_key);
    expand.update(info);
    expand.update(&[1]);

    expand.finalize().into_bytes().into()
}

/// `KeyOrPassword::deriveKeys` for a password: the authentication key and the encryption key.
fn derive_keys(password: &[u8], salt: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prehash = Sha256::digest(password);
    let prekey = pbkdf2(&prehash, salt);

    (
        hkdf(&prekey, AUTHENTICATION_INFO, salt),
        hkdf(&prekey, ENCRYPTION_INFO, salt),
    )
}

fn apply_ctr(key: &[u8; 32], iv: &[u8], data: &mut [u8]) {
    let mut cipher =
        Ctr128BE::<Aes256>::new_from_slices(key, iv).expect("key and IV have the cipher sizes");
    cipher.apply_keystream(data);
}

/// `Crypto::encryptWithPassword`: hexadecimal text with a fresh random salt and IV.
///
/// # Panics
///
/// Panics when the operating system cannot provide random bytes.
#[must_use]
pub fn encrypt(plaintext: &[u8], password: &[u8]) -> String {
    let mut salt = [0u8; SALT_SIZE];
    let mut iv = [0u8; IV_SIZE];
    getrandom::fill(&mut salt).expect("the operating system provides random bytes");
    getrandom::fill(&mut iv).expect("the operating system provides random bytes");
    let (authentication_key, encryption_key) = derive_keys(password, &salt);

    let mut body = plaintext.to_vec();
    apply_ctr(&encryption_key, &iv, &mut body);

    let mut message =
        Vec::with_capacity(HEADER.len() + SALT_SIZE + IV_SIZE + body.len() + MAC_SIZE);
    message.extend_from_slice(&HEADER);
    message.extend_from_slice(&salt);
    message.extend_from_slice(&iv);
    message.extend_from_slice(&body);

    let mut authenticator = mac(&authentication_key);
    authenticator.update(&message);
    message.extend_from_slice(&authenticator.finalize().into_bytes());

    hex::encode(message)
}

/// `Crypto::decryptWithPassword`. The result is bytes, because a PHP string can hold any bytes.
///
/// # Errors
///
/// Returns [`WrongKeyOrModified`] for a wrong password and for a malformed or changed ciphertext.
pub fn decrypt(ciphertext: &str, password: &[u8]) -> Result<Vec<u8>, WrongKeyOrModified> {
    let bytes = hex::decode(ciphertext).map_err(|_| WrongKeyOrModified)?;
    if bytes.len() < HEADER.len() + SALT_SIZE + IV_SIZE + MAC_SIZE
        || bytes[..HEADER.len()] != HEADER
    {
        return Err(WrongKeyOrModified);
    }

    let (message, tag) = bytes.split_at(bytes.len() - MAC_SIZE);
    let salt = &message[HEADER.len()..HEADER.len() + SALT_SIZE];
    let iv = &message[HEADER.len() + SALT_SIZE..HEADER.len() + SALT_SIZE + IV_SIZE];
    let body = &message[HEADER.len() + SALT_SIZE + IV_SIZE..];

    let (authentication_key, encryption_key) = derive_keys(password, salt);
    let mut authenticator = mac(&authentication_key);
    authenticator.update(message);
    authenticator
        .verify_slice(tag)
        .map_err(|_| WrongKeyOrModified)?;

    let mut plain = body.to_vec();
    apply_ctr(&encryption_key, iv, &mut plain);

    Ok(plain)
}
