//! Encrypt and decrypt Ansible Vault files
//!
//! This library provides methods to encrypt and decrypt ansible vault data, in the 1.1 and 1.2
//! (vault-id) formats.
//! It exposes seven methods:
//! * encrypt : Encrypt the input to a string without header `$ANSIBLE_VAULT;1.1;AES256` nor indentation,
//! * encrypt_vault : Encrypt the input, and format like ansible (with header and 80 chars lines),
//! * encrypt_vault_with_id : Like `encrypt_vault`, in 1.2 format with a vault-id label
//! * encrypt_vault_from_file : Encrypt the given file (wrapper for `encrypt_vault`)
//! * decrypt : Decrypt a message string without header nor indentation
//! * decrypt_vault : Decrypt a vault input (with header and optionally indentation)
//! * decrypt_vault_from_file : Decrypt an ansible vault from file (wrapper for `decrypt_vault`)
//!
//! ## Usage
//! Simple usage
//!
//! ```rust
//! use ansible_vault::{encrypt_vault, decrypt_vault, ExposeSecret, SecretString};
//! let lipsum = "Lorem ipsum dolor…";
//! let password = SecretString::from("5Up€rs3creT");
//! let encoded = encrypt_vault(lipsum.as_bytes(), &password).unwrap();
//! let decoded = decrypt_vault(encoded.as_bytes(), &password).unwrap();
//! let decoded_str = std::str::from_utf8(decoded.expose_secret()).unwrap();
//! assert_eq!(lipsum, decoded_str);
//! ```
//!
//! ## Secrets
//! Passwords are passed as [`SecretString`], and decrypted data is returned as a [`SecretBox`].
//! Both, and the keys derived from the password, are zeroized when dropped. Use
//! [`ExposeSecret::expose_secret`] to read them. These are re-exported from the `secrecy` crate.
mod errors;

pub use crate::errors::VaultError;
use crate::errors::*;
use block_padding::{Padding, Pkcs7};
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, KeyInit, Mac};
use pbkdf2::pbkdf2_hmac;
use secrecy::ExposeSecretMut;
use secrecy::zeroize::Zeroizing;
pub use secrecy::{ExposeSecret, SecretBox, SecretString};
use sha2::Sha256;
use std::fs::File;
use std::io::{BufRead, Read};
use std::path::Path;

const VAULT_1_1_PREFIX: &str = "$ANSIBLE_VAULT;1.1;AES256";
const AES_BLOCK_SIZE: usize = 16; // size in bytes
const KEY_SIZE: usize = 32;

type HmacSha256 = Hmac<Sha256>;
type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

/// Verify vault data with derived key2 and hmac authentication
fn verify_vault(key: &[u8], ciphertext: &[u8], crypted_hmac: &[u8]) -> Result<()> {
    let mut hmac = HmacSha256::new_from_slice(key)?;
    hmac.update(ciphertext);
    Ok(hmac.verify_slice(crypted_hmac)?)
}

/// Derive the key material (cipher key, hmac key and iv) from the given key and salt
fn derive_keys(key: &SecretString, salt: &[u8]) -> SecretBox<[u8]> {
    let buffer = vec![0u8; 2 * KEY_SIZE + AES_BLOCK_SIZE].into_boxed_slice();
    let mut derived = SecretBox::new(buffer);
    let password = key.expose_secret().as_bytes();
    pbkdf2_hmac::<Sha256>(password, salt, 10000, derived.expose_secret_mut());
    derived
}

/// Split derived key material into cipher key, hmac key and iv
fn split_keys(derived: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let (key1, rest) = derived.split_at(KEY_SIZE);
    let (key2, iv) = rest.split_at(KEY_SIZE);
    (key1, key2, iv)
}

/// Decrypt ansible-vault payload (without header, no indentation nor carriage returns)
///
/// # Arguments
/// * `input` : a data reader (&[u8], file, etc…) to the vault payload
/// * `key` : the key to use decrypt
///
/// # Example
/// ```rust
///  # use ansible_vault::{decrypt, ExposeSecret, SecretString};
///  let lipsum = "33666638363066623664653234386231616339646438303933633830376132633330353032393364\
///                3363373531316565663539326661393165323030383934380a366133633066623963303665303238\
///                34633364626339313035633763313034366538363537306265316532663531363632383333353737\
///                3863616362363731660a666161623033666331663937626433313432616266393830376431393665\
///                3965";
///  let decoded = decrypt(lipsum.as_bytes(), &SecretString::from("hush")).unwrap();
///  assert_eq!(decoded.expose_secret(), b"lipsum");
/// ```
pub fn decrypt<T: Read>(mut input: T, key: &SecretString) -> Result<SecretBox<[u8]>> {
    // read payload
    let mut payload = String::new();
    input.read_to_string(&mut payload)?;
    let unhex_payload = String::from_utf8(hex::decode(&payload)?)?;

    // extract salt, hmac and crypted data
    let mut lines = unhex_payload.lines();
    let salt = hex::decode(
        lines
            .next()
            .ok_or_else(|| VaultError::from_kind(ErrorKind::InvalidFormat))?,
    )?;
    let hmac_verify = hex::decode(
        lines
            .next()
            .ok_or_else(|| VaultError::from_kind(ErrorKind::InvalidFormat))?,
    )?;
    // decrypted in place, so zeroized on drop (also on errors)
    let mut data = Zeroizing::new(hex::decode(
        lines
            .next()
            .ok_or_else(|| VaultError::from_kind(ErrorKind::InvalidFormat))?,
    )?);

    // check data integrity
    let derived = derive_keys(key, salt.as_slice());
    let (key1, key2, iv) = split_keys(derived.expose_secret());
    verify_vault(key2, &data, &hmac_verify)?;

    // decrypt message
    let mut cipher = Aes256Ctr::new_from_slices(key1, iv)?;
    cipher.apply_keystream(&mut data);
    // Pkcs7 only works on a single block (and panics above 255 bytes), so unpad the last one
    let tail = data
        .len()
        .checked_sub(AES_BLOCK_SIZE)
        .ok_or_else(|| VaultError::from_kind(ErrorKind::InvalidFormat))?;
    let n = tail + Pkcs7::raw_unpad(&data[tail..])?.len();

    // copy into an exact size box: shrinking the Vec could reallocate and leave a copy behind
    Ok(SecretBox::new(Box::from(&data[..n])))
}

/// Decrypt an ansible vault formated stream
///
/// Expects a `$ANSIBLE_VAULT;1.1;AES256` or `$ANSIBLE_VAULT;1.2;AES256;<vault-id>` header (the
/// vault-id is ignored). Payload lines of any length or any indentation will do
/// ```text
/// $ANSIBLE_VAULT;1.1;AES256
///       33666638363066623664653234386231616339646438303933633830376132633330353032393364
///       3363373531316565663539326661393165323030383934380a366133633066623963303665303238
///       34633364626339313035633763313034366538363537306265316532663531363632383333353737
///       3863616362363731660a666161623033666331663937626433313432616266393830376431393665
///       3965
///```
/// # Arguments:
/// * `input`: a stream of encrypted message with ansible-vault header
/// * `key`: the key to decrypt the message
pub fn decrypt_vault<T: Read>(input: T, key: &SecretString) -> Result<SecretBox<[u8]>> {
    let mut lines = std::io::BufReader::new(input).lines();
    let first: String = lines
        .next()
        .ok_or_else(|| VaultError::from_kind(ErrorKind::NotAVault))??;

    // Same rules as Ansible: 1.2 adds a vault-id label, which is not authenticated and ignored here
    let header: Vec<&str> = first.trim().split(';').map(str::trim).collect();
    if !matches!(
        header.as_slice(),
        ["$ANSIBLE_VAULT", "1.1" | "1.2", "AES256", ..]
    ) {
        return Err(VaultError::from_kind(ErrorKind::NotAVault));
    }

    let payload = lines
        .map(|line| line.map(|s| s.trim().to_owned()))
        .collect::<std::io::Result<Vec<String>>>()?
        .join("");

    decrypt(payload.as_bytes(), key)
}

/// Decrypt an ansible vault file using a key.
///
/// A wrapper for decrypt_vault method.
///
/// # Arguments:
/// * `path`: the path to the encrypted vault file (&str, PathBuf, etc…)
/// * `key`: the key to decrypt the file
///
pub fn decrypt_vault_from_file<P: AsRef<Path>>(
    path: P,
    key: &SecretString,
) -> Result<SecretBox<[u8]>> {
    let f = File::open(path)?;
    decrypt_vault(f, key)
}

/// Encrypt a message to an ansible vault formated string
///
/// The output will be formatted with the ansible_vault header (1.1) and 80 chars lines, without
/// indentation.
/// ```text
/// $ANSIBLE_VAULT;1.1;AES256
/// 33666638363066623664653234386231616339646438303933633830376132633330353032393364
/// 3363373531316565663539326661393165323030383934380a366133633066623963303665303238
/// 34633364626339313035633763313034366538363537306265316532663531363632383333353737
/// 3863616362363731660a666161623033666331663937626433313432616266393830376431393665
/// 3965
///```
/// # Arguments:
/// * `input`: a stream to the data to encrypt
/// * `key`: the key to encrypt the message
pub fn encrypt_vault<T: Read>(input: T, key: &SecretString) -> Result<String> {
    encrypt_vault_with_header(input, key, VAULT_1_1_PREFIX)
}

/// Encrypt a message to an ansible vault 1.2 formated string, labeled with a vault-id
///
/// Like `ansible-vault --vault-id`: the header becomes `$ANSIBLE_VAULT;1.2;AES256;<vault_id>`.
/// As in Ansible, an empty or `default` vault-id produces a 1.1 vault (see `encrypt_vault`).
/// The vault-id is only a label for picking the right password; it is not encrypted nor
/// authenticated.
///
/// # Arguments:
/// * `input`: a stream to the data to encrypt
/// * `key`: the key to encrypt the message
/// * `vault_id`: the label, which may not contain `;` or line breaks
///
/// # Example
/// ```rust
///  # use ansible_vault::{encrypt_vault_with_id, decrypt_vault, ExposeSecret, SecretString};
///  let password = SecretString::from("hush");
///  let encoded = encrypt_vault_with_id("lipsum".as_bytes(), &password, "dev").unwrap();
///  assert!(encoded.starts_with("$ANSIBLE_VAULT;1.2;AES256;dev\n"));
///  let decoded = decrypt_vault(encoded.as_bytes(), &password).unwrap();
///  assert_eq!(decoded.expose_secret(), b"lipsum");
/// ```
pub fn encrypt_vault_with_id<T: Read>(
    input: T,
    key: &SecretString,
    vault_id: &str,
) -> Result<String> {
    if vault_id.is_empty() || vault_id == "default" {
        return encrypt_vault(input, key);
    }
    if vault_id.contains([';', '\n', '\r']) {
        return Err(VaultError::from_string(
            "Vault id may not contain ';' or line breaks",
        ));
    }

    let header = format!("$ANSIBLE_VAULT;1.2;AES256;{vault_id}");
    encrypt_vault_with_header(input, key, &header)
}

fn encrypt_vault_with_header<T: Read>(
    input: T,
    key: &SecretString,
    header: &str,
) -> Result<String> {
    let line_length = 80;
    let ciphertext = encrypt(input, key)?;
    let mut buffer = Vec::new();
    for chunk in ciphertext.into_bytes().chunks(line_length) {
        let mut line = [chunk, "\n".as_bytes()].concat();
        buffer.append(&mut line);
    }

    let vault_text = format!("{}\n{}", header, String::from_utf8(buffer)?);

    Ok(vault_text)
}

/// Encrypt message to string without formatting (no header, no carriage returns)
///
/// # Arguments
/// * `input` : a data reader (&[u8], file, etc…) to the message
/// * `key` : the key to use encrypt
///
/// # Example
/// ```rust
///  # use ansible_vault::{encrypt, SecretString};
///  let lipsum = "Lorem ipsum dolor";
///  let encoded = encrypt(lipsum.as_bytes(), &SecretString::from("hush")).unwrap();
/// ```
pub fn encrypt<T: Read>(input: T, key: &SecretString) -> Result<String> {
    let mut data = read_secret(input)?;
    pad(&mut data);

    seal(&mut data, key, &rand::random::<[u8; 32]>())
}

/// Read all input into a buffer that is zeroized on drop
///
/// Growing a Vec frees the old allocation without zeroizing it, so grow into a new zeroizing
/// buffer instead. Room is kept for the padding, so `pad` won't reallocate either.
fn read_secret<T: Read>(mut input: T) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::with_capacity(AES_BLOCK_SIZE));
    let mut chunk = Zeroizing::new([0u8; 4096]);
    loop {
        let n = match input.read(chunk.as_mut_slice()) {
            Ok(0) => return Ok(data),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        let needed = data.len() + n + AES_BLOCK_SIZE;
        if needed > data.capacity() {
            let mut grown = Zeroizing::new(Vec::with_capacity(needed.max(2 * data.capacity())));
            grown.extend_from_slice(&data);
            data = grown;
        }
        data.extend_from_slice(&chunk[..n]);
    }
}

/// Pkcs7 pad data to a multiple of the AES block size
fn pad(data: &mut Vec<u8>) {
    let pos = data.len();
    data.resize(pos - pos % AES_BLOCK_SIZE + AES_BLOCK_SIZE, 0);
    let last_block = data.len() - AES_BLOCK_SIZE;
    Pkcs7::raw_pad(&mut data[last_block..], pos % AES_BLOCK_SIZE);
}

/// Encrypt and authenticate already padded data in place, and format it as a vault payload
fn seal(data: &mut [u8], key: &SecretString, salt: &[u8]) -> Result<String> {
    // Derive cryptographic keys
    let derived = derive_keys(key, salt);
    let (key1, key2, iv) = split_keys(derived.expose_secret());

    // Encrypt data
    let mut cipher = Aes256Ctr::new_from_slices(key1, iv)?;
    cipher.apply_keystream(data);

    // Message authentication
    let mut mac = HmacSha256::new_from_slice(key2)?;
    mac.update(data);
    let b_hmac = mac.finalize().into_bytes();

    // Format data
    let ciphertext = format!(
        "{}\n{}\n{}",
        hex::encode(salt),
        hex::encode(b_hmac),
        hex::encode(data)
    );

    Ok(hex::encode(ciphertext))
}

/// Encrypt a file to an ansible_vault string
///
/// A wrapper for encrypt_vault method.
///
/// # Arguments:
/// * `path`: the path to the file to encrypt
/// * `key`: the key to encrypt the file
///
pub fn encrypt_vault_from_file<P: AsRef<Path>>(path: P, key: &SecretString) -> Result<String> {
    let f = File::open(path)?;
    encrypt_vault(f, key)
}

#[cfg(test)]
mod tests {
    use crate::errors::{ErrorKind, VaultError};
    use crate::{ExposeSecret, SecretString};
    use std::fs;

    const LIPSUM_PATH: &str = "./test/lipsum.txt";
    const LIPSUM_VAULT_PATH: &str = "./test/lipsum.vault";
    fn secret() -> SecretString {
        SecretString::from("shibboleet")
    }
    // Generated by ansible-vault 2.19 (with ANSIBLE_VAULT_ENCRYPT_SALT for the 1.1 one)
    const ANSIBLE_1_1_PATH: &str = "./test/lipsum-ansible.vault";
    const ANSIBLE_1_1_SALT: &[u8] = b"ansible-vault-rs-fixed-salt";
    const ANSIBLE_1_2_PATH: &str = "./test/lipsum-1.2.vault";

    #[test]
    fn test_wrong_password() {
        let result =
            crate::decrypt_vault_from_file(LIPSUM_VAULT_PATH, &SecretString::from("p@$$w0rd"))
                .unwrap_err();
        assert_eq!(result, VaultError::from_kind(ErrorKind::IncorrectSecret));
    }

    #[test]
    fn test_decrypt() {
        let decoded = crate::decrypt_vault_from_file(LIPSUM_VAULT_PATH, &secret()).unwrap();
        assert_eq!(decoded.expose_secret(), fs::read(LIPSUM_PATH).unwrap());
    }

    #[test]
    fn test_encrypt() {
        let encoded = crate::encrypt_vault_from_file(LIPSUM_PATH, &secret()).unwrap();
        let decoded = crate::decrypt_vault(encoded.as_bytes(), &secret()).unwrap();
        assert_eq!(decoded.expose_secret(), fs::read(LIPSUM_PATH).unwrap());
    }

    fn kind<T: std::fmt::Debug>(result: crate::Result<T>) -> ErrorKind {
        result.unwrap_err().kind
    }

    #[test]
    fn test_roundtrip_lengths() {
        // around the block size, above 255 bytes (Pkcs7 panics on blocks that large) and
        // around the read chunk size
        for len in [0, 1, 15, 16, 17, 32, 300, 4095, 4096, 4097, 10000] {
            let input: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let encoded = crate::encrypt(input.as_slice(), &secret()).unwrap();
            let decoded = crate::decrypt(encoded.as_bytes(), &secret()).unwrap();
            assert_eq!(decoded.expose_secret(), input, "length {len}");
        }
    }

    #[test]
    fn test_encrypt_vault_format() {
        let encoded = crate::encrypt_vault(vec![0u8; 500].as_slice(), &secret()).unwrap();
        let mut lines = encoded.lines();
        assert_eq!(lines.next(), Some(crate::VAULT_1_1_PREFIX));
        for line in lines {
            assert!(!line.is_empty() && line.len() <= 80);
            assert!(line.bytes().all(|b| b.is_ascii_hexdigit()));
        }
    }

    #[test]
    fn test_decrypt_indented_crlf() {
        let vault = fs::read_to_string(LIPSUM_VAULT_PATH).unwrap();
        let reindented = vault
            .lines()
            .map(|l| l.trim().to_string())
            .collect::<Vec<_>>()
            .join("\r\n");
        let decoded = crate::decrypt_vault(reindented.as_bytes(), &secret()).unwrap();
        assert_eq!(decoded.expose_secret(), fs::read(LIPSUM_PATH).unwrap());
    }

    #[test]
    fn test_not_a_vault() {
        assert_eq!(
            kind(crate::decrypt_vault(&b""[..], &secret())),
            ErrorKind::NotAVault
        );
        let lipsum = fs::read(LIPSUM_PATH).unwrap();
        assert_eq!(
            kind(crate::decrypt_vault(lipsum.as_slice(), &secret())),
            ErrorKind::NotAVault
        );
    }

    #[test]
    fn test_invalid_format() {
        assert_eq!(
            kind(crate::decrypt(&b"zz"[..], &secret())),
            ErrorKind::InvalidFormat
        );
        // valid hex, but fewer than three lines inside
        let two_lines = hex::encode("00\n00");
        assert_eq!(
            kind(crate::decrypt(two_lines.as_bytes(), &secret())),
            ErrorKind::InvalidFormat
        );
    }

    #[test]
    fn test_authentic_but_malformed_ciphertext() {
        let salt = [7u8; 32];
        // correct HMAC, so these get past verification and fail on unpadding
        for data in [vec![], vec![1, 2, 3], vec![0u8; 16], vec![17u8; 16]] {
            let payload = crate::seal(&mut data.clone(), &secret(), &salt).unwrap();
            let result = crate::decrypt(payload.as_bytes(), &secret());
            assert_eq!(kind(result), ErrorKind::InvalidFormat, "data {data:?}");
        }
    }

    #[test]
    fn test_tampered_ciphertext() {
        let mut encoded = crate::encrypt_vault(&b"secret"[..], &secret()).unwrap();
        // flip a hex digit in the last payload line (the ciphertext)
        let i = encoded.trim_end().len() - 1;
        let flipped = if &encoded[i..=i] == "0" { "1" } else { "0" };
        encoded.replace_range(i..=i, flipped);
        let result = crate::decrypt_vault(encoded.as_bytes(), &secret());
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_ansible_vaults() {
        let reference = fs::read(LIPSUM_PATH).unwrap();
        for path in [ANSIBLE_1_1_PATH, ANSIBLE_1_2_PATH] {
            let decoded = crate::decrypt_vault_from_file(path, &secret()).unwrap();
            assert_eq!(decoded.expose_secret(), reference, "{path}");
        }
    }

    #[test]
    fn test_encrypt_matches_ansible() {
        let vault = fs::read_to_string(ANSIBLE_1_1_PATH).unwrap();
        let ansible_payload: String = vault.lines().skip(1).collect();
        let mut lipsum = fs::read(LIPSUM_PATH).unwrap();
        crate::pad(&mut lipsum);
        let payload = crate::seal(&mut lipsum, &secret(), ANSIBLE_1_1_SALT).unwrap();
        assert_eq!(payload, ansible_payload);
    }

    #[test]
    fn test_header_variants() {
        let vault = fs::read_to_string(ANSIBLE_1_1_PATH).unwrap();
        let payload = vault.split_once('\n').unwrap().1;
        let reference = fs::read(LIPSUM_PATH).unwrap();
        for header in [
            "$ANSIBLE_VAULT;1.1;AES256  ",
            "$ANSIBLE_VAULT;1.2;AES256;any-label",
            "$ANSIBLE_VAULT; 1.2 ;AES256",
        ] {
            let input = format!("{header}\n{payload}");
            let decoded = crate::decrypt_vault(input.as_bytes(), &secret()).unwrap();
            assert_eq!(decoded.expose_secret(), reference, "{header}");
        }
        for header in [
            "$ANSIBLE_VAULT;1.0;AES",
            "$ANSIBLE_VAULT;2.0;AES256",
            "$ANSIBLE_VAULT;1.1;AES128",
            "$ANSIBLE_VAULT",
            "ANSIBLE_VAULT;1.1;AES256",
        ] {
            let input = format!("{header}\n{payload}");
            let result = crate::decrypt_vault(input.as_bytes(), &secret());
            assert_eq!(kind(result), ErrorKind::NotAVault, "{header}");
        }
    }

    #[test]
    fn test_encrypt_vault_with_id() {
        let lipsum = fs::read(LIPSUM_PATH).unwrap();
        let encoded = crate::encrypt_vault_with_id(lipsum.as_slice(), &secret(), "dev").unwrap();
        assert_eq!(
            encoded.lines().next(),
            Some("$ANSIBLE_VAULT;1.2;AES256;dev")
        );
        let decoded = crate::decrypt_vault(encoded.as_bytes(), &secret()).unwrap();
        assert_eq!(decoded.expose_secret(), lipsum);

        for vault_id in ["", "default"] {
            let encoded = crate::encrypt_vault_with_id(&b"x"[..], &secret(), vault_id).unwrap();
            assert_eq!(encoded.lines().next(), Some(crate::VAULT_1_1_PREFIX));
        }
        for vault_id in ["a;b", "a\nb", "a\r"] {
            let result = crate::encrypt_vault_with_id(&b"x"[..], &secret(), vault_id);
            assert_eq!(kind(result), ErrorKind::Error, "{vault_id:?}");
        }
    }

    #[test]
    fn test_read_secret_capacity() {
        for len in [0, 1, 4096, 4097, 10000] {
            let input = vec![1u8; len];
            let mut data = crate::read_secret(input.as_slice()).unwrap();
            assert_eq!(*data, input);
            // room for the padding, so padding never reallocates (leaving an unzeroized copy)
            assert!(
                data.capacity() >= len + crate::AES_BLOCK_SIZE,
                "length {len}"
            );
            let ptr = data.as_ptr();
            crate::pad(&mut data);
            assert_eq!(data.as_ptr(), ptr, "length {len}");
        }
    }
}
