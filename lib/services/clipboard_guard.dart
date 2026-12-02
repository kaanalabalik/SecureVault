import 'dart:async';

import 'package:flutter/services.dart';

/// Copies text to the clipboard and clears it after [delay], unless the
/// clipboard was changed to something else in the meantime.
///
/// Limits: the timer dies if the OS kills the app, and clipboard history
/// features (keyboards, OS clipboard managers) may keep their own copy.
class ClipboardGuard {
  ClipboardGuard({this.delay = const Duration(seconds: 30)});

  final Duration delay;
  Timer? _timer;
  String? _copied;

  Future<void> copy(String text) async {
    await Clipboard.setData(ClipboardData(text: text));
    _copied = text;
    _timer?.cancel();
    _timer = Timer(delay, clearNow);
  }

  /// Clears the clipboard now if it still holds what we copied.
  Future<void> clearNow() async {
    _timer?.cancel();
    _timer = null;
    final copied = _copied;
    if (copied == null) return;
    _copied = null;
    final current = await Clipboard.getData(Clipboard.kTextPlain);
    // null: reading may be blocked in the background; clear to be safe.
    if (current == null || current.text == copied) {
      await Clipboard.setData(const ClipboardData(text: ''));
    }
  }
}
