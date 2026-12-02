import 'dart:math' show min;

import 'key_value_store.dart';

/// Increasing delay after consecutive wrong master passwords. The counter is
/// persisted, so restarting the app does not reset it.
///
/// This only slows down guessing through the app UI. An attacker who copies
/// the stored vault can attack it offline; there, only Argon2id's cost helps.
class LoginThrottle {
  LoginThrottle(this._store, {DateTime Function()? clock}) : _now = clock ?? DateTime.now;

  final KeyValueStore _store;
  final DateTime Function() _now;

  static const _failuresKey = 'login_failures';
  static const _lockedUntilKey = 'login_locked_until';
  static const freeAttempts = 3;
  static const maxDelay = Duration(minutes: 5);

  /// 0 for the first [freeAttempts] failures, then 5 s, 10 s, 20 s, ...
  /// capped at [maxDelay].
  static Duration delayAfter(int failures) {
    if (failures < freeAttempts) return Duration.zero;
    final seconds = 5 * (1 << min(failures - freeAttempts, 16));
    return Duration(seconds: min(seconds, maxDelay.inSeconds));
  }

  /// Time left before the next attempt is allowed (zero if allowed now).
  Future<Duration> remaining() async {
    final until = int.tryParse(await _store.read(_lockedUntilKey) ?? '');
    if (until == null) return Duration.zero;
    final left = Duration(milliseconds: until - _now().millisecondsSinceEpoch);
    if (left <= Duration.zero) return Duration.zero;
    // Cap so a clock moved backwards cannot lock the user out for longer.
    return left > maxDelay ? maxDelay : left;
  }

  Future<void> recordFailure() async {
    final failures = (int.tryParse(await _store.read(_failuresKey) ?? '') ?? 0) + 1;
    await _store.write(_failuresKey, '$failures');
    final until = _now().add(delayAfter(failures)).millisecondsSinceEpoch;
    await _store.write(_lockedUntilKey, '$until');
  }

  Future<void> reset() async {
    await _store.delete(_failuresKey);
    await _store.delete(_lockedUntilKey);
  }
}
