import 'package:encrypt/encrypt.dart' as encrypt;

import 'vault_crypto.dart';

/// Read-only decoder for the v1 format, used only for migration.
///
/// v1 used `encrypt`'s `AES(key)` defaults: AES-256 in SIC (CTR) mode with
/// PKCS7 padding and one fixed IV for every value. That is insecure (keystream
/// reuse, no authentication); this class exists only to read old data once.
/// Unlike v1, it fails closed: any error throws instead of returning input.
class LegacyV1Decryptor {
  LegacyV1Decryptor(String keyBase64, String ivBase64) {
    try {
      _key = encrypt.Key.fromBase64(keyBase64);
      _iv = encrypt.IV.fromBase64(ivBase64);
    } catch (_) {
      throw const VaultFormatException('v1 key or IV is malformed.');
    }
    if (_key.bytes.length != 32 || _iv.bytes.length != 16) {
      throw const VaultFormatException('v1 key or IV has the wrong length.');
    }
  }

  late final encrypt.Key _key;
  late final encrypt.IV _iv;

  String decrypt(String cipherTextBase64) {
    try {
      return encrypt.Encrypter(encrypt.AES(_key)).decrypt64(cipherTextBase64, iv: _iv);
    } catch (_) {
      throw const VaultFormatException('v1 data could not be decrypted.');
    }
  }
}
