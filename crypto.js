/**
 * BaleCrypto — Session-key architecture
 *
 * Key-exchange protocol:
 *   1. Alice sends her RSA public key  → [BSEC-KEY]userId:base64spki
 *   2. Bob generates an AES-256-GCM session key, wraps it with Alice's
 *      RSA-OAEP public key and sends   → [BSEC-SK]userId:base64(RSA(AESraw))
 *   3. Both sides encrypt/decrypt all subsequent messages with that
 *      shared AES session key          → [BSEC]base64(JSON{iv,data})
 *
 * Private key is protected with a user passphrase (PBKDF2 → AES-GCM wrap).
 */
const BaleCrypto = (() => {

    const encoder = new TextEncoder();
    const decoder = new TextDecoder();

    // ── Utility ──────────────────────────────────────────────────────────

    function arrayBufferToBase64(buffer) {
        let binary = "";
        const bytes = new Uint8Array(buffer);
        for (let i = 0; i < bytes.byteLength; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary);
    }

    function base64ToArrayBuffer(base64) {
        const binary = atob(base64);
        const bytes  = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
    }

    // ── RSA key-pair ──────────────────────────────────────────────────────

    async function generateRSAKeys() {
        return await crypto.subtle.generateKey(
            {
                name:            "RSA-OAEP",
                modulusLength:   2048,
                publicExponent:  new Uint8Array([1, 0, 1]),
                hash:            "SHA-256"
            },
            true,
            ["encrypt", "decrypt"]
        );
    }

    async function exportPublicKey(key) {
        const exported = await crypto.subtle.exportKey("spki", key);
        return arrayBufferToBase64(exported);
    }

    async function importPublicKey(base64Key) {
        const binary = base64ToArrayBuffer(base64Key);
        return await crypto.subtle.importKey(
            "spki",
            binary,
            { name: "RSA-OAEP", hash: "SHA-256" },
            true,
            ["encrypt"]
        );
    }

    async function publicKeyFingerprint(key) {
        const spki   = await crypto.subtle.exportKey("spki", key);
        const digest = await crypto.subtle.digest("SHA-256", spki);
        const hex    = Array.from(new Uint8Array(digest))
                           .map(b => b.toString(16).padStart(2, "0"))
                           .join("");
        return hex.slice(0, 16).match(/.{4}/g).join(":");
    }

    // ── Private key — passphrase-protected storage ────────────────────────

    async function deriveWrappingKey(passphrase, salt) {
        const passphraseKey = await crypto.subtle.importKey(
            "raw",
            encoder.encode(passphrase),
            "PBKDF2",
            false,
            ["deriveKey"]
        );
        return await crypto.subtle.deriveKey(
            {
                name:       "PBKDF2",
                salt:       salt,
                iterations: 200_000,
                hash:       "SHA-256"
            },
            passphraseKey,
            { name: "AES-GCM", length: 256 },
            false,
            ["encrypt", "decrypt"]
        );
    }

    async function exportEncryptedPrivateKey(privateKey, passphrase) {
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const iv   = crypto.getRandomValues(new Uint8Array(12));

        const wrappingKey = await deriveWrappingKey(passphrase, salt);
        const pkcs8       = await crypto.subtle.exportKey("pkcs8", privateKey);
        const encrypted   = await crypto.subtle.encrypt(
            { name: "AES-GCM", iv },
            wrappingKey,
            pkcs8
        );

        return btoa(JSON.stringify({
            salt: arrayBufferToBase64(salt),
            iv:   arrayBufferToBase64(iv),
            data: arrayBufferToBase64(encrypted)
        }));
    }

    async function importEncryptedPrivateKey(envelope, passphrase) {
        const { salt, iv, data } = JSON.parse(atob(envelope));

        const wrappingKey = await deriveWrappingKey(
            passphrase,
            base64ToArrayBuffer(salt)
        );

        const pkcs8 = await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: new Uint8Array(base64ToArrayBuffer(iv)) },
            wrappingKey,
            base64ToArrayBuffer(data)
        );

        return await crypto.subtle.importKey(
            "pkcs8",
            pkcs8,
            { name: "RSA-OAEP", hash: "SHA-256" },
            true,
            ["decrypt"]
        );
    }

    // ── Session key ───────────────────────────────────────────────────────

    /**
     * Generate a fresh AES-256-GCM session key.
     */
    async function generateSessionKey() {
        return await crypto.subtle.generateKey(
            { name: "AES-GCM", length: 256 },
            true,
            ["encrypt", "decrypt"]
        );
    }

    /**
     * Wrap (encrypt) a session key with the recipient's RSA public key.
     * Returns base64-encoded ciphertext.
     */
    async function wrapSessionKey(aesKey, recipientPublicKey) {
        const raw       = await crypto.subtle.exportKey("raw", aesKey);
        const encrypted = await crypto.subtle.encrypt(
            { name: "RSA-OAEP" },
            recipientPublicKey,
            raw
        );
        return arrayBufferToBase64(encrypted);
    }

    /**
     * Unwrap a session key using our RSA private key.
     * Returns a CryptoKey (AES-GCM).
     */
    async function unwrapSessionKey(base64Ciphertext, privateKey) {
        const raw = await crypto.subtle.decrypt(
            { name: "RSA-OAEP" },
            privateKey,
            base64ToArrayBuffer(base64Ciphertext)
        );
        return await crypto.subtle.importKey(
            "raw",
            raw,
            { name: "AES-GCM" },
            true,
            ["encrypt", "decrypt"]
        );
    }

    // ── Message encryption / decryption (uses session key) ───────────────

    /**
     * Encrypt `message` with `sessionKey` (AES-GCM).
     * Wire format: [BSEC]<base64(JSON({iv, data}))>
     */
    async function encryptMessage(message, sessionKey) {
        const iv               = crypto.getRandomValues(new Uint8Array(12));
        const encryptedMessage = await crypto.subtle.encrypt(
            { name: "AES-GCM", iv },
            sessionKey,
            encoder.encode(message)
        );

        return "[BSEC]" + btoa(JSON.stringify({
            iv:   arrayBufferToBase64(iv),
            data: arrayBufferToBase64(encryptedMessage)
        }));
    }

    /**
     * Decrypt a [BSEC]… ciphertext with `sessionKey`.
     * Returns plaintext string, or null if prefix is absent.
     * Throws on decryption failure (wrong key / tampered ciphertext).
     */
    async function decryptMessage(ciphertext, sessionKey) {
        if (!ciphertext.startsWith("[BSEC]")) return null;

        const payload = JSON.parse(atob(ciphertext.replace("[BSEC]", "")));

        const decrypted = await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: new Uint8Array(base64ToArrayBuffer(payload.iv)) },
            sessionKey,
            base64ToArrayBuffer(payload.data)
        );

        return decoder.decode(decrypted);
    }

    // ── Public API ────────────────────────────────────────────────────────

    return {
        generateRSAKeys,
        exportPublicKey,
        importPublicKey,
        publicKeyFingerprint,
        exportEncryptedPrivateKey,
        importEncryptedPrivateKey,
        generateSessionKey,
        wrapSessionKey,
        unwrapSessionKey,
        encryptMessage,
        decryptMessage
    };

})();
