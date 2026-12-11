import 'package:aes256/aes256.dart';
import 'package:flutter/widgets.dart';

void main() {
  final result = encryptAndDecrypt();

  runApp(
    WidgetsApp(
      title: 'AES-256 example',
      color: const Color(0xFFFFFFFF),
      textStyle: const TextStyle(color: Color(0xFF1C1C1C), fontSize: 16),
      builder: (context, child) => ColoredBox(
        color: const Color(0xFFFFFFFF),
        child: SafeArea(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(16),
            child: FutureBuilder<String>(
              future: result,
              builder: (context, snapshot) => Text(
                snapshot.hasError
                    ? 'The example could not run.'
                    : snapshot.data ?? 'Encrypting and decrypting…',
              ),
            ),
          ),
        ),
      ),
    ),
  );
}

Future<String> encryptAndDecrypt() async {
  const message = 'Hello, AES-256!';
  const passphrase = 'example-only passphrase';

  final encrypted = await Aes256.encrypt(
    text: message,
    passphrase: passphrase,
  );
  final decrypted = await Aes256.decrypt(
    encrypted: encrypted,
    passphrase: passphrase,
  );

  return 'Original\n$message\n\n'
      'Encrypted (Base64)\n$encrypted\n\n'
      'Decrypted\n$decrypted';
}
