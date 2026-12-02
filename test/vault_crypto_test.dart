import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault/crypto/vault_crypto.dart';

// Low Argon2id cost keeps the tests fast; production uses the defaults.
KdfParams fastKdf() => KdfParams.generate(memoryKiB: 256, iterations: 1);

void main() {
  final payload = {
    'entries': [
      {'title': 'Mail', 'username': 'me@example.com', 'password': 'p@ss', 'category': 'E-posta'},
    ],
  };

  test('default KDF parameters match the OWASP Argon2id minimum', () {
    final kdf = KdfParams.generate();
    expect(kdf.memoryKiB, 19456);
    expect(kdf.iterations, 2);
    expect(kdf.parallelism, 1);
    expect(kdf.salt.length, 16);
  });

  test('encrypt -> decrypt round trip', () async {
    final kdf = fastKdf();
    final key = await VaultCrypto.deriveKey('correct horse battery', kdf);
    final blob = await VaultCrypto.seal(payload, key, kdf);

    final env = VaultEnvelope.decode(blob);
    final again = await VaultCrypto.deriveKey('correct horse battery', env.kdf);
    expect(await VaultCrypto.open(env, again), payload);
    expect(blob.contains('me@example.com'), isFalse);
  });

  test('wrong password is rejected', () async {
    final kdf = fastKdf();
    final blob = await VaultCrypto.seal(
        payload, await VaultCrypto.deriveKey('correct horse battery', kdf), kdf);

    final env = VaultEnvelope.decode(blob);
    final wrong = await VaultCrypto.deriveKey('wrong password!', env.kdf);
    expect(VaultCrypto.open(env, wrong), throwsA(isA<WrongPasswordException>()));
  });

  test('two encryptions use different nonces', () async {
    final kdf = fastKdf();
    final key = await VaultCrypto.deriveKey('correct horse battery', kdf);
    final a = VaultEnvelope.decode(await VaultCrypto.seal(payload, key, kdf));
    final b = VaultEnvelope.decode(await VaultCrypto.seal(payload, key, kdf));
    expect(a.nonce.length, 12);
    expect(a.nonce, isNot(equals(b.nonce)));
    expect(a.cipherText, isNot(equals(b.cipherText)));
  });

  test('tampered ciphertext, tag or nonce is rejected', () async {
    final kdf = fastKdf();
    final key = await VaultCrypto.deriveKey('correct horse battery', kdf);
    final blob = await VaultCrypto.seal(payload, key, kdf);

    for (final field in ['ciphertext', 'tag', 'nonce']) {
      final json = jsonDecode(blob) as Map<String, dynamic>;
      final bytes = base64.decode(json[field] as String);
      bytes[0] ^= 0x01;
      json[field] = base64.encode(bytes);
      final env = VaultEnvelope.decode(jsonEncode(json));
      await expectLater(VaultCrypto.open(env, key), throwsA(isA<WrongPasswordException>()),
          reason: field);
    }
  });

  test('malformed or unknown-version blobs fail closed', () {
    expect(() => VaultEnvelope.decode('not json'), throwsA(isA<VaultFormatException>()));
    expect(() => VaultEnvelope.decode('{"format":"securevault","version":3}'),
        throwsA(isA<VaultFormatException>()));
  });
}
