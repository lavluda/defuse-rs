//! The fixture comes from PHP `defuse/php-encryption` 2.4 with a throwaway password.

use defuse::{WrongKeyOrModified, decrypt, encrypt};

const PASSWORD: &[u8] = b"0123456789abcdef0123456789abcdef";
const PHP_CIPHERTEXT: &str = "def502006a981d84aa327bfda78843d114fa04f96813d2b26b8b30cf20e41cc3b045438ecd5ab0ddb68edd667d0f836b1aaf92d249c2db4e6a4db498e9cf7565577d81964b02c4b65dbb45fc4ce19b55a0cf37a140ddf9eb4873ab2bfc70d2f264562c3d1219a0ddb5dd525a423cba6e2632f8";

#[test]
fn a_php_ciphertext_decrypts() {
    assert_eq!(
        decrypt(PHP_CIPHERTEXT, PASSWORD).unwrap(),
        br#"{"client_id":"5","user_id":"7"}"#
    );
}

#[test]
fn a_ciphertext_round_trips_and_is_random() {
    let first = encrypt("héllo".as_bytes(), PASSWORD);
    let second = encrypt("héllo".as_bytes(), PASSWORD);

    assert_ne!(first, second);
    assert_eq!(decrypt(&first, PASSWORD).unwrap(), "héllo".as_bytes());
    assert!(first.starts_with("def50200"));
}

#[test]
fn a_wrong_key_or_a_changed_byte_is_refused() {
    assert_eq!(
        decrypt(PHP_CIPHERTEXT, b"another key").unwrap_err(),
        WrongKeyOrModified
    );

    let mut changed = PHP_CIPHERTEXT.to_owned();
    changed.replace_range(100..101, if &changed[100..101] == "0" { "1" } else { "0" });
    assert_eq!(decrypt(&changed, PASSWORD).unwrap_err(), WrongKeyOrModified);

    for garbage in ["", "zz", "def50200"] {
        assert_eq!(decrypt(garbage, PASSWORD).unwrap_err(), WrongKeyOrModified);
    }
}

#[test]
fn empty_and_binary_plaintexts_round_trip() {
    for plain in [&b""[..], &[0, 255, 254, 10]] {
        assert_eq!(decrypt(&encrypt(plain, PASSWORD), PASSWORD).unwrap(), plain);
    }
}
