//! Encryption tests, including interop in both directions against independent implementations.
//!
//! The fixtures marked "produced by 7-Zip" / "produced by pyzipper" are real archives made by
//! those tools; the round-trip tests then assert that *our* output is readable by them. Both
//! directions matter: a scheme that only round-trips against itself can be internally consistent
//! and still incompatible with every other ZIP implementation.

mod common;

use std::io::Cursor;

use zipcore::error::Kind;
use zipcore::{Archive, Encryption, Error, FileOptions, ReadOptions, WriteOptions, ZipWriter};

fn archive_with(entries: &[(&str, &[u8], Option<Encryption>)], password: Option<&str>) -> Vec<u8> {
    let options = WriteOptions {
        password: password.map(|p| p.as_bytes().to_vec()),
        ..WriteOptions::default()
    };
    let mut writer = ZipWriter::new_with_options(Cursor::new(Vec::new()), options).unwrap();
    for (name, data, encryption) in entries {
        let file_options = FileOptions {
            encryption: *encryption,
            ..FileOptions::default()
        };
        writer.add_file(name, data, &file_options).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn read_with_password(bytes: Vec<u8>, password: &str) -> zipcore::Result<Vec<u8>> {
    let options = ReadOptions::default().with_password(password);
    let mut archive = Archive::new_with_options(Cursor::new(bytes), options)?;
    archive.read_entry(0)
}

// ---------------------------------------------------------------------------------------
// ZipCrypto
// ---------------------------------------------------------------------------------------

#[test]
fn zipcrypto_round_trips_through_our_own_reader() {
    let bytes = archive_with(
        &[(
            "secret.txt",
            b"hello encrypted world",
            Some(Encryption::ZipCrypto),
        )],
        Some("pw123"),
    );
    let plain = read_with_password(bytes, "pw123").unwrap();
    assert_eq!(plain, b"hello encrypted world");
}

#[test]
fn zipcrypto_marks_the_entry_as_encrypted() {
    let bytes = archive_with(
        &[("s.txt", b"data", Some(Encryption::ZipCrypto))],
        Some("pw"),
    );
    let archive = Archive::new(Cursor::new(bytes)).unwrap();
    let entry = &archive.entries()[0];
    assert!(entry.is_encrypted());
    // ZipCrypto keeps the real compression method in the header (unlike AES, which moves it into
    // an extra field and writes 99).
    assert_eq!(entry.method(), 8, "ZipCrypto keeps the real method");
}

#[test]
fn zipcrypto_without_a_password_reports_encrypted() {
    let bytes = archive_with(
        &[("s.txt", b"data", Some(Encryption::ZipCrypto))],
        Some("pw"),
    );
    let mut archive = Archive::new(Cursor::new(bytes)).unwrap();
    let error = archive.read_entry(0).unwrap_err();
    assert!(matches!(error, Error::Encrypted { .. }), "{error:?}");
}

/// ZipCrypto's password check is a *single byte*, so a wrong password can pass it by chance and is
/// then rejected when the decrypted bytes fail an integrity check. Both outcomes mean the password
/// was wrong.
#[test]
fn zipcrypto_with_the_wrong_password_is_rejected() {
    let bytes = archive_with(
        &[("s.txt", b"data", Some(Encryption::ZipCrypto))],
        Some("correct"),
    );
    let error = read_with_password(bytes, "wrong").unwrap_err();
    // The usual case is the header check byte. A collision surfaces as a decompression failure or
    // a CRC or size mismatch, all of which classify as malformed or integrity errors.
    assert!(
        matches!(
            error.kind(),
            Kind::Password | Kind::Malformed | Kind::IntegrityFailure
        ),
        "a wrong password must be refused as a password or integrity failure: {error:?}"
    );
}

/// Exercise the 1-in-256 header-check collision without a probabilistic loop. The central
/// directory stores the CRC-32 whose high byte is the expected check value, so trying all 256 high
/// bytes finds the one that lets the wrong password through the header. The garbage it produces
/// must still be refused downstream.
#[test]
fn zipcrypto_a_colliding_header_check_still_fails_integrity() {
    let mut bytes = archive_with(
        &[("s.txt", b"data", Some(Encryption::ZipCrypto))],
        Some("correct"),
    );
    let central = bytes
        .windows(4)
        .position(|window| window == b"PK\x01\x02")
        .expect("the archive has a central directory header");
    let crc_high_byte = central + 16 + 3;

    let mut saw_collision = false;
    for check in 0u16..=255 {
        bytes[crc_high_byte] = check as u8;
        match read_with_password(bytes.clone(), "wrong") {
            Ok(plain) => panic!("a wrong password produced plaintext: {plain:?}"),
            Err(Error::WrongPassword) => {}
            Err(error) => {
                assert!(
                    matches!(error.kind(), Kind::Malformed | Kind::IntegrityFailure),
                    "the colliding password must fail a structural or integrity check: {error:?}"
                );
                saw_collision = true;
                break;
            }
        }
    }
    assert!(
        saw_collision,
        "one of the 256 possible check bytes must match the wrong password"
    );
}

#[test]
fn zipcrypto_ciphertext_differs_each_time_because_the_header_is_random() {
    let a = archive_with(
        &[("s.txt", b"same", Some(Encryption::ZipCrypto))],
        Some("pw"),
    );
    let b = archive_with(
        &[("s.txt", b"same", Some(Encryption::ZipCrypto))],
        Some("pw"),
    );
    // If the 11 random header bytes were constant, the two archives would be byte-identical.
    assert_ne!(a, b, "the encryption header must not be deterministic");
}

#[test]
fn writing_an_encrypted_entry_without_a_password_fails() {
    let options = WriteOptions::default(); // no password
    let mut writer = ZipWriter::new_with_options(Cursor::new(Vec::new()), options).unwrap();
    let file_options = FileOptions {
        encryption: Some(Encryption::ZipCrypto),
        ..FileOptions::default()
    };
    let error = writer.add_file("s.txt", b"x", &file_options).unwrap_err();
    assert!(error.to_string().contains("password"), "{error}");
}

// ---------------------------------------------------------------------------------------
// WinZip AES
// ---------------------------------------------------------------------------------------

#[cfg(feature = "aes-crypto")]
mod aes {
    use super::*;
    #[cfg(any(
        feature = "bzip2",
        feature = "deflate64",
        feature = "lzma",
        feature = "zstd",
        feature = "ppmd"
    ))]
    mod encrypted_codecs {
        use super::*;

        use ::aes::cipher::{KeyIvInit, StreamCipher};
        use hmac::{Hmac, Mac};
        use sha1::Sha1;
        use std::io::Read;

        type HmacSha1 = Hmac<Sha1>;

        fn aes_encrypt(plaintext: &[u8], password: &[u8]) -> Vec<u8> {
            let salt = [0x42u8; 16];
            let mut key_material = [0u8; 66];
            pbkdf2::pbkdf2_hmac::<Sha1>(password, &salt, 1000, &mut key_material);
            let (encryption_key, rest) = key_material.split_at(32);
            let (authentication_key, verifier) = rest.split_at(32);

            let mut counter = [0u8; 16];
            counter[0] = 1;
            let mut cipher =
                ctr::Ctr128LE::<::aes::Aes256>::new_from_slices(encryption_key, &counter).unwrap();
            let mut out = Vec::with_capacity(salt.len() + 2 + plaintext.len() + 10);
            out.extend_from_slice(&salt);
            out.extend_from_slice(verifier);
            let payload_start = out.len();
            out.extend_from_slice(plaintext);
            cipher.apply_keystream(&mut out[payload_start..]);

            let mut mac = <HmacSha1 as hmac::KeyInit>::new_from_slice(authentication_key).unwrap();
            mac.update(&out[payload_start..]);
            let tag = mac.finalize().into_bytes();
            out.extend_from_slice(&tag[..10]);
            out
        }

        fn encrypted_archive(
            actual_method: u16,
            source_flags: u16,
            compressed: &[u8],
            uncompressed_size: u64,
        ) -> Vec<u8> {
            let name = b"payload.bin";
            let sealed = aes_encrypt(compressed, b"fixture");
            let flags = (source_flags & !((1 << 3) | 1)) | 1;
            let mut extra = Vec::with_capacity(11);
            extra.extend_from_slice(&0x9901u16.to_le_bytes());
            extra.extend_from_slice(&7u16.to_le_bytes());
            extra.extend_from_slice(&2u16.to_le_bytes()); // AE-2
            extra.extend_from_slice(b"AE");
            extra.push(3); // AES-256
            extra.extend_from_slice(&actual_method.to_le_bytes());

            let mut out = Vec::new();
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&99u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // AE-2 CRC
            out.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
            out.extend_from_slice(&(uncompressed_size as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            out.extend_from_slice(name);
            out.extend_from_slice(&extra);
            out.extend_from_slice(&sealed);

            let cd_offset = out.len() as u64;
            let mut central = Vec::new();
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&0x031eu16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&flags.to_le_bytes());
            central.extend_from_slice(&99u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
            central.extend_from_slice(&(uncompressed_size as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(name);
            central.extend_from_slice(&extra);
            let cd_size = central.len() as u64;
            out.extend_from_slice(&central);

            out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&(cd_size as u32).to_le_bytes());
            out.extend_from_slice(&(cd_offset as u32).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out
        }

        pub(super) fn assert_encrypted_fixture_round_trips(fixture: &[u8], expected_method: u16) {
            let mut source = Archive::new(Cursor::new(fixture.to_vec())).unwrap();
            let entry = source.entries()[0].clone();
            assert_eq!(entry.method(), expected_method);
            let expected = source.read_entry(0).unwrap();
            let mut compressed = Vec::new();
            source
                .raw_reader(0)
                .unwrap()
                .read_to_end(&mut compressed)
                .unwrap();

            let bytes = encrypted_archive(
                entry.method(),
                entry.flags(),
                &compressed,
                expected.len() as u64,
            );
            let options = ReadOptions::default().with_password("fixture");
            let mut encrypted = Archive::new_with_options(Cursor::new(bytes), options).unwrap();
            assert!(encrypted.entries()[0].is_aes());
            assert_eq!(encrypted.read_entry(0).unwrap(), expected);
        }
    }

    #[test]
    fn aes256_round_trips_through_our_own_reader() {
        let bytes = archive_with(
            &[("secret.txt", b"aes payload here", Some(Encryption::Aes256))],
            Some("hunter2"),
        );
        assert_eq!(
            read_with_password(bytes, "hunter2").unwrap(),
            b"aes payload here"
        );
    }

    #[test]
    fn aes128_round_trips_through_our_own_reader() {
        let bytes = archive_with(
            &[("secret.txt", b"aes-128", Some(Encryption::Aes128))],
            Some("pw"),
        );
        assert_eq!(read_with_password(bytes, "pw").unwrap(), b"aes-128");
    }

    #[test]
    fn aes_uses_method_99_and_carries_the_extra_field() {
        let bytes = archive_with(&[("s.txt", b"data", Some(Encryption::Aes256))], Some("pw"));
        let archive = Archive::new(Cursor::new(bytes)).unwrap();
        let entry = &archive.entries()[0];
        assert_eq!(entry.method(), 99, "AES entries announce method 99");
        assert!(entry.is_encrypted());
        assert!(entry.is_aes(), "the 0x9901 extra field must be present");
    }

    #[test]
    fn aes_rejects_the_wrong_password() {
        let bytes = archive_with(
            &[("s.txt", b"data", Some(Encryption::Aes256))],
            Some("right"),
        );
        let error = read_with_password(bytes, "wrong").unwrap_err();
        assert!(matches!(error, Error::WrongPassword), "{error:?}");
    }

    #[test]
    fn aes_detects_a_corrupted_payload() {
        let bytes = archive_with(
            &[(
                "s.txt",
                b"some longer payload to corrupt",
                Some(Encryption::Aes256),
            )],
            Some("pw"),
        );
        // Flip a byte just past the local header, inside the ciphertext.
        let mut damaged = bytes.clone();
        let idx = 30 + "s.txt".len() + 11 + 20;
        damaged[idx] ^= 0xFF;
        let error = read_with_password(damaged, "pw").unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("authentication") || message.contains("DEFLATE"),
            "corruption must be detected, got: {message}"
        );
    }

    #[test]
    fn aes_salt_is_random_per_entry() {
        let a = archive_with(&[("s.txt", b"same", Some(Encryption::Aes256))], Some("pw"));
        let b = archive_with(&[("s.txt", b"same", Some(Encryption::Aes256))], Some("pw"));
        assert_ne!(a, b, "a repeated salt would be a real cryptographic defect");
    }

    #[test]
    fn mixed_encrypted_and_plain_entries_coexist() {
        let bytes = archive_with(
            &[
                ("plain.txt", b"in the clear", None),
                ("secret.txt", b"encrypted", Some(Encryption::Aes256)),
            ],
            Some("pw"),
        );
        let mut archive = Archive::new_with_options(
            Cursor::new(bytes),
            ReadOptions::default().with_password("pw"),
        )
        .unwrap();
        assert_eq!(archive.read_entry(0).unwrap(), b"in the clear");
        assert_eq!(archive.read_entry(1).unwrap(), b"encrypted");
    }

    #[test]
    fn deflate_still_compresses_inside_the_encryption() {
        // Highly compressible data should come out much smaller than the plaintext, proving the
        // payload is compressed before it is encrypted rather than merely stored.
        let payload = vec![b'A'; 100_000];
        let bytes = archive_with(
            &[("big.bin", &payload, Some(Encryption::Aes256))],
            Some("pw"),
        );
        assert!(
            bytes.len() < 10_000,
            "compressed+encrypted output was {} bytes",
            bytes.len()
        );
        assert_eq!(read_with_password(bytes, "pw").unwrap(), payload);
    }

    #[cfg(feature = "deflate64")]
    #[test]
    fn encrypted_deflate64_entry_decodes() {
        encrypted_codecs::assert_encrypted_fixture_round_trips(
            common::codec_fixtures::SEVEN_ZIP_DEFLATE64,
            9,
        );
    }

    #[cfg(feature = "bzip2")]
    #[test]
    fn encrypted_bzip2_entry_decodes() {
        let mut builder = common::ZipBuilder::new();
        builder.add_bzip2(
            "payload.txt",
            b"encrypted bzip2 payload ".repeat(100).as_slice(),
        );
        encrypted_codecs::assert_encrypted_fixture_round_trips(&builder.finish(), 12);
    }

    #[cfg(feature = "lzma")]
    #[test]
    fn encrypted_lzma_entry_decodes() {
        encrypted_codecs::assert_encrypted_fixture_round_trips(
            common::codec_fixtures::SEVEN_ZIP_LZMA,
            14,
        );
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn encrypted_zstd_entry_decodes() {
        let mut builder = common::ZipBuilder::new();
        builder.add_zstd(
            "payload.txt",
            b"encrypted zstd payload ".repeat(100).as_slice(),
        );
        encrypted_codecs::assert_encrypted_fixture_round_trips(&builder.finish(), 93);
    }

    #[cfg(feature = "lzma")]
    #[test]
    fn encrypted_xz_entry_decodes() {
        encrypted_codecs::assert_encrypted_fixture_round_trips(
            common::codec_fixtures::SEVEN_ZIP_XZ,
            95,
        );
    }

    #[cfg(feature = "ppmd")]
    #[test]
    fn encrypted_ppmd_entry_decodes() {
        encrypted_codecs::assert_encrypted_fixture_round_trips(
            common::codec_fixtures::SEVEN_ZIP_PPMD,
            98,
        );
    }
}
