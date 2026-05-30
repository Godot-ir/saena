# Saena

> End-to-end encryption overlay for Bale Web

📖 **[Full documentation →](https://Godot-ir.github.io/saena)**

---

## Quick Install

1. Clone or download this repo:
   ```bash
   git clone https://github.com/Godot-ir/saena.git
   ```
2. Open `chrome://extensions` and enable **Developer mode**
3. Click **Load unpacked** → select the `saena/` folder

---

## How it works

Both parties need the extension installed.

1. **Alice** clicks *Send my public key* — a `[BSEC-KEY]…` message appears in chat
2. **Bob** pastes that key into Step 2 and clicks *Generate & Send Session Key* — a `[BSEC-SK]…` message appears
3. **Alice** pastes the `[BSEC-SK]…` message into Step 3 and clicks *Extract Session Key* — encryption is now active

From this point, all messages are silently encrypted and decrypted on both sides.

---

## Cryptographic architecture

| Layer | Algorithm | Purpose |
|---|---|---|
| Key exchange | RSA-OAEP 2048 | Securely wrap and deliver the session key |
| Message encryption | AES-256-GCM | Confidentiality + integrity per message |
| Private key storage | PBKDF2 + AES-GCM | Password-based protection on device |

---

MIT License · Built for privacy and freedom of speech
