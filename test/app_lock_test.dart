import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_vault/main.dart';
import 'package:secure_vault/services/clipboard_guard.dart';

void main() {
  String? clipboard;

  setUp(() {
    FlutterSecureStorage.setMockInitialValues({});
    clipboard = null;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(SystemChannels.platform, (call) async {
      if (call.method == 'Clipboard.setData') {
        clipboard = (call.arguments as Map)['text'] as String?;
      } else if (call.method == 'Clipboard.getData') {
        return {'text': clipboard};
      }
      return null;
    });
  });

  testWidgets('vault locks and hides entries when the app is paused', (tester) async {
    await tester.pumpWidget(const MaterialApp(
      home: HomeScreen(initialEntries: [
        {'title': 'Bank', 'username': 'alice', 'password': 'hunter2!', 'category': 'Banka'},
      ]),
    ));
    expect(find.text('Bank'), findsOneWidget);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    expect(vault.isUnlocked, isFalse);
    // Frames are not drawn while paused; come back to the foreground.
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();

    expect(find.text('Bank'), findsNothing);
    expect(find.byType(MasterPasswordScreen), findsOneWidget);
    expect(vault.isUnlocked, isFalse);
  });

  testWidgets('copied password is cleared from the clipboard after 30 s', (tester) async {
    final guard = ClipboardGuard();
    await guard.copy('hunter2!');
    expect(clipboard, 'hunter2!');

    await tester.pump(const Duration(seconds: 29));
    expect(clipboard, 'hunter2!');
    await tester.pump(const Duration(seconds: 2));
    expect(clipboard, '');
  });

  testWidgets('clipboard is left alone if the user copied something else', (tester) async {
    final guard = ClipboardGuard();
    await guard.copy('hunter2!');
    clipboard = 'unrelated text';
    await tester.pump(const Duration(seconds: 31));
    expect(clipboard, 'unrelated text');
  });
}
