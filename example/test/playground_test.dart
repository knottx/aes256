import 'package:example/main.dart' as example;
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('displays an encrypt and decrypt round trip', (tester) async {
    example.main();
    await tester.pump();

    final pending = find.text('Encrypting and decrypting…');
    for (var i = 0; i < 500 && pending.evaluate().isNotEmpty; i++) {
      // Web Crypto completes on the browser's clock.
      await tester.runAsync(() => Future<void>.delayed(Duration.zero));
      await tester.pump(const Duration(milliseconds: 10));
    }

    final result = find.textContaining('Decrypted\n');
    expect(result, findsOneWidget);
    final output = tester.widget<Text>(result);
    expect(output.data, contains('Original\nHello, AES-256!'));
    expect(
      output.data,
      matches(RegExp(r'Encrypted \(Base64\)\n[A-Za-z0-9+/]+=*')),
    );
    expect(output.data, endsWith('Decrypted\nHello, AES-256!'));
  });
}
