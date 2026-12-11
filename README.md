# 🔐 AES256

Passphrase-based **AES-256-GCM** encryption for Flutter, with a ciphertext
format that works across platforms.

[Run the example in DartPad](https://dartpad.dev/?package=aes256&root=example&file=example/lib/main.dart)

---

## 🚀 Features

- **AES-256-GCM** — Authenticated encryption with integrity protection
- **PBKDF2-HMAC-SHA256** — Password-based key derivation
- **Random salt & nonce** — Automatically handled
- **Stateless API** — Easy to integrate into any architecture
- **Every Flutter platform** — Platform cryptography where available, with a Dart fallback

---

## 🔧 Usage

```dart
import 'package:aes256/aes256.dart';

Future<void> main() async {
  const passphrase = 'example-only passphrase';

  final encrypted = await Aes256.encrypt(
    text: 'Hello, AES-256!',
    passphrase: passphrase,
  );
  final decrypted = await Aes256.decrypt(
    encrypted: encrypted,
    passphrase: passphrase,
  );

  print(decrypted); // Hello, AES-256!
}
```

`decrypt` throws:

- `SecretBoxAuthenticationError` (from `package:cryptography`) for a wrong passphrase or modified ciphertext
- `FormatException` for input that isn't valid Base64
- `ArgumentError` for a payload too short to contain a salt, nonce, and tag

---

## 🔒 How It Works

AES256 outputs Base64 (standard alphabet, padded) of a self-contained binary payload:

```text
salt(16) + nonce(12) + ciphertext + tag(16)
```

### Security Parameters

| Component      | Value                     |
| -------------- | ------------------------- |
| Cipher         | **AES-256-GCM**           |
| Key Derivation | **PBKDF2-HMAC-SHA256**    |
| Iterations     | **100,000**               |
| Salt           | 16 bytes (random, public) |
| Nonce          | 12 bytes (random, public) |
| Auth Tag       | 16 bytes                  |
| Integrity      | Built-in (GCM tag)        |

### Salt and nonce

The salt gives each encryption a separately derived key. The nonce is a
required input to AES-GCM. Both travel with the ciphertext so it can be
decrypted with the original passphrase.

### Performance

PBKDF2 accounts for most of the runtime for short messages. Its work factor
of 100,000 iterations is fixed by the 2.2.x format for compatibility with
existing ciphertext.

---

## 🧪 Example Output (Base64)

`Hello World!` encrypted with the passphrase `passphrase`:

```text
0F9DWJW8a+cWCSXF80S+l52+MPA6xj6XVTUyf9ItcZspDLo+hOPTG0V6kQTecBLyq134OQnVr2o=
```

---

## 🛡️ Security Notes

- Use a strong, unique passphrase. Anyone who obtains the ciphertext can try guesses offline.
- The package generates a fresh random salt and nonce for each encryption.

---

## ❓ FAQ

### **Is the encrypted output safe to store publicly?**

Ciphertext can be stored publicly when protected by a strong, secret
passphrase. Anyone who obtains a copy can try passphrases offline.

### **Can I decrypt data encrypted in another language?**

Yes — as long as the other implementation uses the same payload structure and AES-256-GCM + PBKDF2-HMAC-SHA256 parameters (100,000 iterations, 32-byte key, UTF-8 passphrase and plaintext).

```text
salt(16) + nonce(12) + ciphertext + tag(16)
```

For example, Node.js `crypto.pbkdf2Sync` with `createDecipheriv('aes-256-gcm', ...)` decrypts this package's output.

### **Does it work on Flutter Web?**

Yes. In browsers the package uses Web Crypto when available, which requires
a secure context such as HTTPS or `localhost`. It uses the Dart fallback
when Web Crypto is unavailable. Both backends use the same ciphertext format.

### **Can I use it in a Dart-only (non-Flutter) project?**

Not currently. The package depends on `cryptography_flutter` for native acceleration, so `dart pub get` fails outside a Flutter project ("requires the Flutter SDK"). In a server or CLI app, use `package:cryptography` directly with the same parameters.
