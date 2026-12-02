import 'dart:convert';
import 'dart:math';

import 'package:encrypt/encrypt.dart' as encrypt;
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault/crypto/vault_crypto.dart';
import 'package:secure_vault/services/key_value_store.dart';
import 'package:secure_vault/services/login_throttle.dart';
import 'package:secure_vault/services/vault_service.dart';

class MemoryStore implements KeyValueStore {
  final Map<String, String> data = {};

  @override
  Future<String?> read(String key) async => data[key];

  @override
  Future<void> write(String key, String value) async => data[key] = value;

  @override
  Future<void> delete(String key) async => data.remove(key);
}

VaultService serviceFor(MemoryStore store) => VaultService(store,
    newKdfParams: () => KdfParams.generate(memoryKiB: 256, iterations: 1));

/// Writes data exactly as v1 (lib/main.dart before v2) did: one random key
/// and IV, AES(key) defaults, master password stored encrypted, only the
/// password field of each entry encrypted.
void writeV1(MemoryStore store, String master, List<Map<String, String>> entries) {
  final rng = Random.secure();
  final keyB64 = base64.encode(List.generate(32, (_) => rng.nextInt(256)));
  final ivB64 = base64.encode(List.generate(16, (_) => rng.nextInt(256)));
  final enc = encrypt.Encrypter(encrypt.AES(encrypt.Key.fromBase64(keyB64)));
  final iv = encrypt.IV.fromBase64(ivB64);
  String e(String s) => enc.encrypt(s, iv: iv).base64;

  store.data['encryption_key'] = keyB64;
  store.data['encryption_iv'] = ivB64;
  store.data['master_password'] = e(master);
  store.data['saved_passwords'] = jsonEncode([
    for (final p in entries) {...p, 'password': e(p['password']!)},
  ]);
}

void main() {
  final entries = [
    {'title': 'Bank', 'username': 'alice', 'password': 'hunter2!', 'category': 'Banka'},
    {'title': 'Mail', 'username': 'alice@example.com', 'password': 'pa55word', 'category': 'E-posta'},
  ];

  test('create, save, lock and unlock round trip; nothing stored in clear', () async {
    final store = MemoryStore();
    final vault = serviceFor(store);
    expect(await vault.state(), VaultState.empty);

    await vault.create('correct horse');
    await vault.save(entries);
    vault.lock();
    expect(vault.isUnlocked, isFalse);

    final raw = store.data.values.join();
    for (final s in ['Bank', 'alice', 'hunter2!', 'correct horse']) {
      expect(raw.contains(s), isFalse, reason: s);
    }
    expect(await serviceFor(store).unlock('correct horse'), entries);
  });

  test('master password shorter than 8 characters is refused', () async {
    expect(serviceFor(MemoryStore()).create('1234567'),
        throwsA(isA<VaultCryptoException>()));
  });

  test('wrong password is rejected and counted', () async {
    final store = MemoryStore();
    await serviceFor(store).create('correct horse');

    final vault = serviceFor(store);
    await expectLater(vault.unlock('wrong horse!'), throwsA(isA<WrongPasswordException>()));
    expect(vault.isUnlocked, isFalse);
    expect(store.data['login_failures'], '1');
  });

  test('saving while locked fails closed', () async {
    expect(serviceFor(MemoryStore()).save(entries), throwsA(isA<VaultCryptoException>()));
  });

  test('v1 -> v2 migration re-encrypts data and removes v1 key material', () async {
    final store = MemoryStore();
    writeV1(store, 'old1', entries); // v1 allowed 4-character passwords
    final vault = serviceFor(store);
    expect(await vault.state(), VaultState.legacyV1);

    // Wrong password: rejected, v1 data untouched.
    await expectLater(vault.unlock('nope'), throwsA(isA<WrongPasswordException>()));
    expect(store.data.containsKey('encryption_key'), isTrue);
    expect(store.data.containsKey('vault_v2'), isFalse);
    await LoginThrottle(store).reset();

    expect(await vault.unlock('old1'), entries);
    for (final k in ['encryption_key', 'encryption_iv', 'master_password', 'saved_passwords']) {
      expect(store.data.containsKey(k), isFalse, reason: k);
    }
    expect(await vault.state(), VaultState.v2);
    expect(store.data['vault_v2']!.contains('Bank'), isFalse);

    vault.lock();
    expect(await serviceFor(store).unlock('old1'), entries);
  });

  test('corrupted v1 data fails closed and is not deleted', () async {
    final store = MemoryStore();
    writeV1(store, 'old1', entries);
    store.data['encryption_key'] = base64.encode(List.filled(32, 7)); // wrong key

    await expectLater(serviceFor(store).unlock('old1'), throwsA(isA<VaultCryptoException>()));
    expect(store.data.containsKey('saved_passwords'), isTrue);
    expect(store.data.containsKey('vault_v2'), isFalse);
  });

  group('login throttle', () {
    test('delay grows after 3 failures and is capped', () {
      expect(LoginThrottle.delayAfter(2), Duration.zero);
      expect(LoginThrottle.delayAfter(3), const Duration(seconds: 5));
      expect(LoginThrottle.delayAfter(4), const Duration(seconds: 10));
      expect(LoginThrottle.delayAfter(5), const Duration(seconds: 20));
      expect(LoginThrottle.delayAfter(50), LoginThrottle.maxDelay);
    });

    test('unlock is refused during the delay, before running the KDF', () async {
      final store = MemoryStore();
      await serviceFor(store).create('correct horse');
      final vault = serviceFor(store);
      for (var i = 0; i < 3; i++) {
        await expectLater(vault.unlock('wrong horse!'), throwsA(isA<WrongPasswordException>()));
      }
      await expectLater(vault.unlock('correct horse'), throwsA(isA<LockedOutException>()));
    });
  });
}
