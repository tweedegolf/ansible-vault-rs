# ansible-vault

```toml
[dependencies]
ansible-vault = "0.3.0"
```

Encrypt and decrypt Ansible Vault files

This library provides methods to encrypt and decrypt ansible vault data, in the 1.1 and 1.2
(vault-id) formats.
It exposes seven methods:
* encrypt : Encrypt the input to a string without header `$ANSIBLE_VAULT;1.1;AES256` nor indentation,
* encrypt_vault : Encrypt the input, and format like ansible (with header and 80 chars lines),
* encrypt_vault_with_id : Like `encrypt_vault`, in 1.2 format with a vault-id label
* encrypt_vault_from_file : Encrypt the given file (wrapper for `encrypt_vault`)
* decrypt : Decrypt a message string without header nor indentation
* decrypt_vault : Decrypt a vault input (with header and optionally indentation)
* decrypt_vault_from_file : Decrypt an ansible vault from file (wrapper for `decrypt_vault`)

### Usage
Simple usage

```rust
use ansible_vault::{encrypt_vault, decrypt_vault, ExposeSecret, SecretString};
let lipsum = "Lorem ipsum dolor…";
let password = SecretString::from("5Up€rs3creT");
let encoded = encrypt_vault(lipsum.as_bytes(), &password).unwrap();
let decoded = decrypt_vault(encoded.as_bytes(), &password).unwrap();
let decoded_str = std::str::from_utf8(decoded.expose_secret()).unwrap();
assert_eq!(lipsum, decoded_str);
```

### Secrets
Passwords are passed as `SecretString`, and decrypted data is returned as a `SecretBox`.
Both, and the keys derived from the password, are zeroized when dropped. Use
`ExposeSecret::expose_secret` to read them. These are re-exported from the `secrecy` crate.

License: MIT
