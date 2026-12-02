import 'dart:convert';
import 'dart:math' show Random;
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/foundation.dart' show compute;

/// Base class for every cryptographic failure. Crypto code never returns
/// plaintext or ciphertext as a fallback: it throws one of these instead.
class VaultCryptoException implements Exception {
  const VaultCryptoException(this.message);
  final String message;

  @override
  String toString() => '$runtimeType: $message';
}

/// GCM authentication failed: wrong master password or modified ciphertext.
/// AES-GCM cannot tell these two cases apart.
class WrongPasswordException extends VaultCryptoException {
  const WrongPasswordException()
      : super('Wrong master password or corrupted vault data.');
}

/// The stored blob is not a well-formed v2 vault.
class VaultFormatException extends VaultCryptoException {
  const VaultFormatException(super.message);
}

/// Argon2id parameters. They are stored next to the ciphertext so they can
/// be raised in a later version without breaking existing vaults.
class KdfParams {
  KdfParams({
    required this.memoryKiB,
    required this.iterations,
    required this.parallelism,
    required this.salt,
  });

  static const algorithm = 'argon2id';
  static const saltLength = 16;

  // OWASP Password Storage Cheat Sheet, Argon2id minimum: m=19 MiB, t=2, p=1.
  static const defaultMemoryKiB = 19456;
  static const defaultIterations = 2;
  static const defaultParallelism = 1;

  final int memoryKiB;
  final int iterations;
  final int parallelism;
  final Uint8List salt;

  /// New parameters with a fresh 16-byte salt from a CSPRNG.
  factory KdfParams.generate({
    int memoryKiB = defaultMemoryKiB,
    int iterations = defaultIterations,
    int parallelism = defaultParallelism,
  }) {
    final rng = Random.secure();
    final salt = Uint8List.fromList(List.generate(saltLength, (_) => rng.nextInt(256)));
    return KdfParams(
      memoryKiB: memoryKiB,
      iterations: iterations,
      parallelism: parallelism,
      salt: salt,
    );
  }

  Map<String, dynamic> toJson() => {
        'alg': algorithm,
        'm': memoryKiB,
        't': iterations,
        'p': parallelism,
        'salt': base64.encode(salt),
      };

  factory KdfParams.fromJson(Object? json) {
    if (json is! Map<String, dynamic> || json['alg'] != algorithm) {
      throw const VaultFormatException('Unsupported key derivation function.');
    }
    final m = json['m'], t = json['t'], p = json['p'], salt = json['salt'];
    if (m is! int || t is! int || p is! int || salt is! String) {
      throw const VaultFormatException('Invalid key derivation parameters.');
    }
    // Upper bounds stop a tampered file from making the app allocate
    // gigabytes or spin forever. Argon2 itself requires m >= 8 * p.
    if (p < 1 || p > 16 || t < 1 || t > 100 || m < 8 * p || m > 1048576) {
      throw const VaultFormatException('Key derivation parameters out of range.');
    }
    final saltBytes = _b64(salt);
    if (saltBytes.length != saltLength) {
      throw const VaultFormatException('Invalid salt length.');
    }
    return KdfParams(
      memoryKiB: m,
      iterations: t,
      parallelism: p,
      salt: saltBytes,
    );
  }
}

/// v2 on-disk format:
/// {"format":"securevault","version":2,
///  "kdf":{"alg":"argon2id","m":..,"t":..,"p":..,"salt":b64},
///  "cipher":"aes-256-gcm","nonce":b64(12),"ciphertext":b64,"tag":b64(16)}
class VaultEnvelope {
  VaultEnvelope({
    required this.kdf,
    required this.nonce,
    required this.cipherText,
    required this.tag,
  });

  static const formatName = 'securevault';
  static const version = 2;
  static const cipherName = 'aes-256-gcm';

  final KdfParams kdf;
  final Uint8List nonce;
  final Uint8List cipherText;
  final Uint8List tag;

  String encode() => jsonEncode({
        'format': formatName,
        'version': version,
        'kdf': kdf.toJson(),
        'cipher': cipherName,
        'nonce': base64.encode(nonce),
        'ciphertext': base64.encode(cipherText),
        'tag': base64.encode(tag),
      });

  factory VaultEnvelope.decode(String blob) {
    final Object? json;
    try {
      json = jsonDecode(blob);
    } on FormatException {
      throw const VaultFormatException('Vault file is not valid JSON.');
    }
    if (json is! Map<String, dynamic> || json['format'] != formatName) {
      throw const VaultFormatException('Not a SecureVault file.');
    }
    if (json['version'] != version) {
      throw VaultFormatException('Unsupported vault version: ${json['version']}');
    }
    if (json['cipher'] != cipherName) {
      throw const VaultFormatException('Unsupported cipher.');
    }
    final nonce = json['nonce'], ct = json['ciphertext'], tag = json['tag'];
    if (nonce is! String || ct is! String || tag is! String) {
      throw const VaultFormatException('Vault file is missing fields.');
    }
    final env = VaultEnvelope(
      kdf: KdfParams.fromJson(json['kdf']),
      nonce: _b64(nonce),
      cipherText: _b64(ct),
      tag: _b64(tag),
    );
    if (env.nonce.length != VaultCrypto.nonceLength || env.tag.length != 16) {
      throw const VaultFormatException('Invalid nonce or tag length.');
    }
    return env;
  }
}

Uint8List _b64(String s) {
  try {
    return base64.decode(s);
  } on FormatException {
    throw const VaultFormatException('Invalid base64 in vault file.');
  }
}

/// Argon2id key derivation + AES-256-GCM sealing of the whole vault.
class VaultCrypto {
  static const nonceLength = 12;
  static final _aes = AesGcm.with256bits(nonceLength: nonceLength);

  /// Derives a 256-bit key. Runs in a background isolate so the UI does not
  /// freeze during the deliberately slow Argon2id computation.
  static Future<SecretKeyData> deriveKey(String password, KdfParams params) async {
    final bytes = await compute(_deriveKeyBytes, <Object>[
      utf8.encode(password),
      params.salt,
      params.memoryKiB,
      params.iterations,
      params.parallelism,
    ]);
    return SecretKeyData(bytes, overwriteWhenDestroyed: true);
  }

  static Future<Uint8List> _deriveKeyBytes(List<Object> job) async {
    final argon2 = Argon2id(
      memory: job[2] as int,
      iterations: job[3] as int,
      parallelism: job[4] as int,
      hashLength: 32,
    );
    final key = await argon2.deriveKey(
      secretKey: SecretKeyData(job[0] as List<int>),
      nonce: job[1] as List<int>,
    );
    return Uint8List.fromList(await key.extractBytes());
  }

  /// Encrypts the JSON payload with a fresh random 96-bit nonce.
  static Future<String> seal(
    Map<String, dynamic> payload,
    SecretKey key,
    KdfParams kdf,
  ) async {
    try {
      final box = await _aes.encrypt(
        utf8.encode(jsonEncode(payload)),
        secretKey: key,
        nonce: _aes.newNonce(),
      );
      return VaultEnvelope(
        kdf: kdf,
        nonce: Uint8List.fromList(box.nonce),
        cipherText: Uint8List.fromList(box.cipherText),
        tag: Uint8List.fromList(box.mac.bytes),
      ).encode();
    } catch (e) {
      throw VaultCryptoException('Encryption failed: $e');
    }
  }

  /// Decrypts and authenticates. Throws [WrongPasswordException] if the GCM
  /// tag does not verify; never returns unauthenticated data.
  static Future<Map<String, dynamic>> open(VaultEnvelope env, SecretKey key) async {
    final List<int> clear;
    try {
      clear = await _aes.decrypt(
        SecretBox(env.cipherText, nonce: env.nonce, mac: Mac(env.tag)),
        secretKey: key,
      );
    } on SecretBoxAuthenticationError {
      throw const WrongPasswordException();
    } catch (e) {
      throw VaultCryptoException('Decryption failed: $e');
    }
    try {
      final json = jsonDecode(utf8.decode(clear));
      if (json is Map<String, dynamic>) return json;
    } on FormatException {
      // fall through
    }
    throw const VaultFormatException('Decrypted vault is not valid JSON.');
  }
}
