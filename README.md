# SecureVault

A small Flutter password manager. Version 2 is a security-focused rewrite of
the storage layer: the vault is now encrypted with a key derived from the
master password, and the master password itself is never stored.

| Login | Vault | Add entry |
|---|---|---|
| ![Login](screenshots/login.png) | ![Vault](screenshots/home.png) | ![Add entry](screenshots/add.png) |

The screenshots were taken with v1. v2 keeps the same screens.

## Features

- Master password protected vault, stored as a single AES-256-GCM blob.
- Key derivation with Argon2id (m = 19 MiB, t = 2, p = 1, 16-byte random salt).
- Entries with title, username, password and category; search and category filter.
- Password strength indicator and random password generator (`Random.secure`, 20 characters).
- Minimum master password length of 8 characters for new vaults.
- Increasing delay after 3 consecutive wrong master passwords.
- Automatic lock when the app goes to the background (`AppLifecycleState.paused`).
- Copied values are cleared from the clipboard after 30 seconds.
- Automatic migration of v1 data to the v2 format.

## Setup

Requirements: Flutter with a Dart SDK matching `pubspec.yaml` (`^3.10.7`).

```sh
flutter pub get
flutter run          # pick a device
flutter analyze
flutter test
```

## Architecture

```
lib/
  main.dart                     UI only (screens, widgets)
  crypto/
    vault_crypto.dart           Argon2id KDF, AES-256-GCM seal/open, v2 envelope format
    legacy_v1.dart              read-only v1 decoder, used once for migration
  services/
    vault_service.dart          vault state, create/unlock/save/lock, v1 -> v2 migration
    login_throttle.dart         persisted failure counter and delay
    clipboard_guard.dart        copy + clear after 30 s
    key_value_store.dart        storage interface over flutter_secure_storage
test/
  vault_crypto_test.dart        round trip, wrong password, nonce uniqueness, tampering
  vault_service_test.dart       create/unlock, v1 -> v2 migration, throttle, fail-closed save
  app_lock_test.dart            lock on pause, clipboard clearing
```

### Key derivation and encryption flow

```
 master password            salt (16 B, CSPRNG, stored)
        |                          |
        +-----------+--------------+
                    v
        Argon2id (m=19456 KiB, t=2, p=1)      background isolate on native platforms
                    |
                    v
            256-bit vault key                 held in memory only while unlocked
                    |
 vault JSON ------->+<------ nonce (12 B, fresh CSPRNG value per encryption)
 {"entries":[...]}  |
                    v
              AES-256-GCM
                    |
                    v
   ciphertext + 128-bit tag  --->  flutter_secure_storage key "vault_v2"
```

Unlocking reverses the flow. If the GCM tag does not verify, the password is
treated as wrong and nothing is returned. There is no stored password hash or
password copy; a successful authenticated decryption is the only check.

### Stored format (v2)

```json
{
  "format": "securevault",
  "version": 2,
  "kdf": { "alg": "argon2id", "m": 19456, "t": 2, "p": 1, "salt": "<base64>" },
  "cipher": "aes-256-gcm",
  "nonce": "<base64, 12 bytes>",
  "ciphertext": "<base64>",
  "tag": "<base64, 16 bytes>"
}
```

The KDF parameters are stored with the data, so they can be raised later
without breaking existing vaults. On load, parameters outside sane bounds,
unknown versions, wrong nonce/tag/salt lengths and malformed base64 are
rejected. The same derived key is reused for every save of a session, each
time with a new random 96-bit nonce.

### Migration from v1

On launch the app checks storage. If only v1 data exists (`master_password`
key present), the first unlock:

1. Decrypts the stored v1 master password with the v1 key and IV and compares
   it with the input in constant time. A mismatch is a wrong password.
2. Decrypts every v1 entry. Any decryption or parsing error aborts the
   migration and leaves the v1 data untouched.
3. Derives a new Argon2id key with a new salt and writes the whole vault as a
   v2 blob.
4. Reads the v2 blob back and decrypts it.
5. Only then deletes the v1 key, IV, encrypted master password and entry list.

If the app stops between steps 3 and 5, the next v2 unlock deletes the v1
leftovers. Existing v1 master passwords shorter than 8 characters still work
for unlocking; the 8-character minimum applies to new vaults.

### Fail-closed behaviour

All crypto errors throw a `VaultCryptoException` subclass
(`WrongPasswordException`, `VaultFormatException`, `LockedOutException`).
No code path returns plaintext or ciphertext as a fallback. The UI shows an
error and keeps the vault locked. Saving while locked throws.

## Threat model

### What v2 protects against

- **Copy of the app's stored data** (device backup, file extraction, stolen
  storage dump): the vault is AES-256-GCM encrypted under a key derived from
  the master password. Titles, usernames, passwords and categories are all
  inside the encrypted blob. An attacker must guess the master password, and
  every guess costs one Argon2id evaluation.
- **Tampering with stored data**: any change to ciphertext, nonce or tag makes
  GCM authentication fail, and the vault does not open.
- **Repeated guessing through the app UI**: after 3 consecutive failures each
  attempt is delayed (5 s, doubling, capped at 5 minutes). The counter is
  persisted across restarts.
- **Someone picking up an unlocked phone after the app was backgrounded**: the
  vault locks on `paused` and the session key is destroyed.
- **Passwords lingering on the clipboard**: cleared after 30 s if unchanged.

### What it does not protect against

- **Weak master passwords.** Argon2id slows offline guessing; it does not make
  a short or common password safe.
- **Offline attacks ignore the delay.** The login throttle only applies to the
  app UI. An attacker with the stored blob runs Argon2id directly. The
  throttle counter is also stored on the device and can be reset by an
  attacker with write access to it.
- **Rooted / jailbroken or otherwise compromised devices.** Malware with
  enough privileges can read app memory while the vault is unlocked, hook the
  UI, or capture the master password as it is typed.
- **Keyloggers and malicious keyboards.** The master password is typed into a
  normal text field.
- **Screen recording, screenshots and the app switcher thumbnail.** v2 does
  not set `FLAG_SECURE` or blur the app on `inactive`; it only locks on `paused`.
- **Memory remanence.** `lock()` zeroes the key bytes held by `SecretKeyData`,
  but Dart strings are immutable and garbage-collected: the master password,
  decrypted entries and intermediate copies (for example the key bytes passed
  back from the KDF isolate) may remain in memory until overwritten.
- **Clipboard history.** Keyboard or OS clipboard managers may keep their own
  copy. The 30 s timer also does not run if the OS kills the app.
- **Telling a wrong password from corrupted data.** GCM cannot distinguish the
  two; both are reported as a wrong password.
- **Data loss.** There is no export or backup feature; forgetting the master
  password means the vault cannot be recovered.

## Security review of v1

v1 (commit `9fe671b` and earlier) had the following issues. Each is fixed in v2
as described.

| # | Severity | v1 issue | v2 fix |
|---|---|---|---|
| 1 | Critical | `AES(key)` in the `encrypt` package defaults to `AESMode.sic` (CTR). One fixed IV was reused for every encryption, so the same keystream encrypted every value. XOR of two ciphertexts leaks the XOR of the plaintexts, and there was no integrity check. | AES-256-GCM with a fresh random 12-byte nonce per encryption, stored with the ciphertext. GCM tag authenticates the data. |
| 2 | Critical | The AES key was generated with `Random.secure()` and stored in `flutter_secure_storage`, independent of the master password. Anyone who could read secure storage could decrypt all entries without the master password; the master password was only a UI gate. | Key derived from the master password with Argon2id and a random salt. No key is stored. |
| 3 | High | The master password was stored encrypted (with the key from #2, so recoverable) and checked with a plain `==`. | The master password is not stored in any form. Verification is successful GCM decryption. During migration the v1 copy is compared in constant time, then deleted. |
| 4 | High | Fail-open: `encryptText` returned the plaintext if the key was missing, and `decryptText` returned the input ciphertext on any error. | Every crypto failure throws; no fallback value is returned. |
| 5 | Medium | Title and username were stored in clear; only the password field was encrypted. | The whole vault JSON is encrypted as one blob. |
| 6 | Medium | Master password minimum length was 4 characters and wrong attempts were unlimited. | Minimum 8 characters for new vaults; persisted, increasing delay after 3 failures. |
| 7 | Low | No auto-lock when the app went to the background; copied passwords stayed on the clipboard. | Lock and key destruction on `AppLifecycleState.paused`; clipboard cleared after 30 s. |

## Testing

`flutter test` runs 17 unit and widget tests. They cover the cases above:
encrypt/decrypt round trip, rejection of a wrong password, different nonces
for two encryptions, rejection of modified ciphertext/tag/nonce, malformed
blobs, v1 -> v2 migration (including wrong password and corrupted v1 data),
the throttle delay, saving while locked, locking on pause and clipboard
clearing. Tests use reduced Argon2id parameters for speed; one test checks
that the production defaults are the OWASP values.

### Manual migration test

The v1 -> v2 upgrade was also checked by hand on an Android emulator
(Pixel 6, API 34, debug build). v1 was installed from commit `9fe671b`, a
4-character master password was set and a few entries were added. The v2
build was then installed over it without uninstalling, so the app data was
kept. On v2:

- the app asked for the existing master password instead of creating a new vault;
- a wrong password was rejected, and the 4-character v1 password was accepted;
- all entries (title, username, password, category) matched the v1 data;
- an entry added after migration survived logout and unlock;
- the vault locked after going to the home screen and returning;
- a copied password was gone from the clipboard after 30 s;
- after 3 wrong passwords, the next attempt was refused with a wait message.

The deletion of the v1 key, IV and master password from storage is covered
by the unit tests only; it was not inspected on the emulator. The app has not
been tested on a physical device or on iOS.

## Author

**Kaan Alabalık**
- GitHub: [@kaanalabalik](https://github.com/kaanalabalik)
- LinkedIn: [Kaan Alabalık](https://www.linkedin.com/in/kaan-alabalik-180222365/)

## License

This project is licensed under the MIT License.
