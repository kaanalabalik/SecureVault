import 'dart:convert';

import 'package:cryptography/cryptography.dart';

import '../crypto/legacy_v1.dart';
import '../crypto/vault_crypto.dart';
import 'key_value_store.dart';
import 'login_throttle.dart';

typedef VaultEntry = Map<String, String>;

enum VaultState { empty, legacyV1, v2 }

/// Too many wrong attempts; the caller must wait [remaining].
class LockedOutException extends VaultCryptoException {
  LockedOutException(this.remaining)
      : super('Too many attempts. Try again in ${remaining.inSeconds + 1} s.');
  final Duration remaining;
}

/// Owns the derived key while the vault is unlocked. The master password
/// itself is never stored; a successful GCM decryption is the only check.
class VaultService {
  VaultService(this._store, {KdfParams Function()? newKdfParams})
      : _newKdf = newKdfParams ?? KdfParams.generate,
        throttle = LoginThrottle(_store);

  final KeyValueStore _store;
  final KdfParams Function() _newKdf;
  final LoginThrottle throttle;

  static const minPasswordLength = 8;
  static const v2Key = 'vault_v2';

  // Keys written by v1. Deleted after a successful migration.
  static const v1KeyKey = 'encryption_key';
  static const v1IvKey = 'encryption_iv';
  static const v1MasterKey = 'master_password';
  static const v1EntriesKey = 'saved_passwords';
  static const _v1Keys = [v1KeyKey, v1IvKey, v1MasterKey, v1EntriesKey];

  SecretKeyData? _key;
  KdfParams? _kdf;

  bool get isUnlocked => _key != null;

  Future<VaultState> state() async {
    if (await _store.read(v2Key) != null) return VaultState.v2;
    // v1 only counts as a vault once a master password was set; v1 created
    // the key and IV on first launch, before the user chose a password.
    if (await _store.read(v1MasterKey) != null) return VaultState.legacyV1;
    return VaultState.empty;
  }

  /// Creates a new empty vault. Only allowed when no vault exists.
  Future<List<VaultEntry>> create(String password) async {
    if (password.length < minPasswordLength) {
      throw const VaultCryptoException(
          'Master password must be at least $minPasswordLength characters.');
    }
    if (await state() != VaultState.empty) {
      throw const VaultCryptoException('A vault already exists.');
    }
    final kdf = _newKdf();
    final key = await VaultCrypto.deriveKey(password, kdf);
    await _store.write(v2Key, await VaultCrypto.seal(_payload([]), key, kdf));
    await _deleteV1();
    _setSession(key, kdf);
    return [];
  }

  /// Unlocks the vault, migrating v1 data on the way if needed.
  Future<List<VaultEntry>> unlock(String password) async {
    final wait = await throttle.remaining();
    if (wait > Duration.zero) throw LockedOutException(wait);
    try {
      final entries = switch (await state()) {
        VaultState.v2 => await _unlockV2(password),
        VaultState.legacyV1 => await _migrateV1(password),
        VaultState.empty => throw const VaultCryptoException('No vault exists yet.'),
      };
      await throttle.reset();
      return entries;
    } on WrongPasswordException {
      await throttle.recordFailure();
      rethrow;
    }
  }

  /// Re-encrypts the whole vault with a fresh nonce.
  Future<void> save(List<VaultEntry> entries) async {
    final key = _key, kdf = _kdf;
    if (key == null || kdf == null) {
      throw const VaultCryptoException('Vault is locked.');
    }
    await _store.write(v2Key, await VaultCrypto.seal(_payload(entries), key, kdf));
  }

  /// Zeroes the key bytes held by this object and forgets the session.
  /// Dart cannot guarantee that no other copy remains in memory.
  void lock() {
    _key?.destroy();
    _key = null;
    _kdf = null;
  }

  Future<List<VaultEntry>> _unlockV2(String password) async {
    final env = VaultEnvelope.decode((await _store.read(v2Key))!);
    final key = await VaultCrypto.deriveKey(password, env.kdf);
    final List<VaultEntry> entries;
    try {
      entries = _entries(await VaultCrypto.open(env, key));
    } catch (_) {
      key.destroy();
      rethrow;
    }
    // Leftovers from a migration interrupted after the v2 write.
    await _deleteV1();
    _setSession(key, env.kdf);
    return entries;
  }

  Future<List<VaultEntry>> _migrateV1(String password) async {
    final keyB64 = await _store.read(v1KeyKey);
    final ivB64 = await _store.read(v1IvKey);
    final masterEnc = await _store.read(v1MasterKey);
    if (keyB64 == null || ivB64 == null || masterEnc == null) {
      throw const VaultFormatException('v1 data is incomplete; cannot migrate.');
    }
    final v1 = LegacyV1Decryptor(keyB64, ivB64);

    // v1 had no other way to check the password than comparing it with the
    // stored (decryptable) copy.
    if (!_constantTimeEquals(utf8.encode(v1.decrypt(masterEnc)), utf8.encode(password))) {
      throw const WrongPasswordException();
    }

    final entries = <VaultEntry>[];
    final raw = await _store.read(v1EntriesKey);
    if (raw != null) {
      try {
        for (final item in jsonDecode(raw) as List<dynamic>) {
          final m = item as Map<String, dynamic>;
          entries.add({
            'title': m['title'] as String,
            'username': m['username'] as String,
            'password': v1.decrypt(m['password'] as String),
            'category': m['category'] as String,
          });
        }
      } on VaultCryptoException {
        rethrow;
      } catch (_) {
        throw const VaultFormatException('v1 entry list is malformed.');
      }
    }

    final kdf = _newKdf();
    final key = await VaultCrypto.deriveKey(password, kdf);
    try {
      await _store.write(v2Key, await VaultCrypto.seal(_payload(entries), key, kdf));
      // Only delete v1 data once the v2 copy is confirmed readable.
      final check = _entries(
          await VaultCrypto.open(VaultEnvelope.decode((await _store.read(v2Key))!), key));
      if (check.length != entries.length) {
        throw const VaultCryptoException('Migration check failed; v1 data kept.');
      }
    } catch (_) {
      key.destroy();
      rethrow;
    }
    await _deleteV1();
    _setSession(key, kdf);
    return entries;
  }

  void _setSession(SecretKeyData key, KdfParams kdf) {
    lock();
    _key = key;
    _kdf = kdf;
  }

  Future<void> _deleteV1() async {
    for (final k in _v1Keys) {
      await _store.delete(k);
    }
  }

  static Map<String, dynamic> _payload(List<VaultEntry> entries) => {'entries': entries};

  static List<VaultEntry> _entries(Map<String, dynamic> payload) {
    try {
      return [
        for (final e in payload['entries'] as List<dynamic>)
          Map<String, String>.from(e as Map<String, dynamic>),
      ];
    } catch (_) {
      throw const VaultFormatException('Vault content is malformed.');
    }
  }

  static bool _constantTimeEquals(List<int> a, List<int> b) {
    var diff = a.length ^ b.length;
    for (var i = 0; i < a.length && i < b.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }
}
