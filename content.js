"use strict";

/**
 * Saena — content script (v3.2 — session-key architecture)
 *
 * Key-exchange protocol
 * ─────────────────────
 * Step 1 — Alice sends /bsec-share:
 *           → [BSEC-KEY]aliceId|base64(RSApubkey)
 *           → Alice marks herself as INITIATOR for this chat
 *             and waits — she does NOT generate a session key
 *
 * Step 2 — Bob sees [BSEC-KEY] from Alice:
 *           → generates ONE AES-256-GCM session key
 *           → stores it under aliceId
 *           → sends [BSEC-SK]bobId|base64(RSA-OAEP(AESraw))
 *
 * Step 3 — Alice sees [BSEC-SK] from Bob:
 *           → unwraps AES key with her RSA private key
 *           → stores it under bobId
 *           → clears her INITIATOR flag
 *
 * Step 4 — All messages: [BSEC]base64(JSON({iv,data}))
 *
 * KEY INVARIANT: only the RECEIVER of /bsec-share generates the
 * session key. The SENDER always waits. This guarantees both sides
 * end up with exactly the same key even if both /bsec-share
 * simultaneously (the first received wins; the second is ignored
 * because skSentTo blocks a duplicate response).
 *
 * Rule: ONLY the receiver of /bsec-share generates the session key.
 *  - Alice sends /bsec-share → Bob receives it → Bob generates SK,
 *    encrypts with Alice's RSA key, sends [BSEC-SK] → Alice unwraps it.
 *  - skSentTo prevents Bob from sending a second SK if Alice's key
 *    arrives again (e.g. page reload).
 */

(async () => {

    // ── Storage helper ─────────────────────────────────────────────────

    const extStorage =
        typeof browser !== "undefined"
            ? browser.storage.local
            : chrome.storage.local;

    async function storageGet(keys) {
        return new Promise((resolve, reject) => {
            extStorage.get(keys, result => {
                if (chrome.runtime.lastError) reject(chrome.runtime.lastError);
                else resolve(result);
            });
        });
    }

    async function storageSet(items) {
        return new Promise((resolve, reject) => {
            extStorage.set(items, () => {
                if (chrome.runtime.lastError) reject(chrome.runtime.lastError);
                else resolve();
            });
        });
    }

    // ── Wire-format prefixes ───────────────────────────────────────────
    // Separator is "|" — never appears in standard base64 (A-Za-z0-9+/=)

    const KEY_PREFIX = "[BSEC-KEY]";   // RSA public key announcement
    const SK_PREFIX  = "[BSEC-SK]";    // AES session key (RSA-wrapped)
    const MSG_PREFIX = "[BSEC]";       // AES-GCM encrypted message
    const SEP        = "|";            // userId separator
    const SHARE_CMD  = "/bsec-share";

    // ── State ──────────────────────────────────────────────────────────

    let myPublicKey   = null;
    let myPrivateKey  = null;
    let myFingerprint = "";
    let myUserId      = null;

    const peerRSAKeys = new Map();   // userId → CryptoKey (RSA public)
    const sessionKeys = new Map();   // userId → CryptoKey (AES-GCM)
    const skSentTo        = new Set();   // userIds we already sent a SK to
    const pendingWrappedSK = new Map();  // userId → base64 wrapped SK waiting for Alice to extract

    // ── UI ─────────────────────────────────────────────────────────────

    let fpSpan        = null;
    let recipientSpan = null;

    // ═══════════════════════════════════════════════════════════════════
    //  SECTION 1 — Key initialisation
    // ═══════════════════════════════════════════════════════════════════

    function askPassphrase(isNew) {
        return new Promise(resolve => {
            const overlay = document.createElement("div");
            overlay.id = "bsec-passphrase-overlay";
            overlay.innerHTML = `
                <div class="bsec-modal">
                    <div class="bsec-modal-header">
                        <div class="bsec-modal-icon">
                            <svg width="26" height="26" viewBox="0 0 24 24" fill="none"
                                 stroke="#d1b02c" stroke-width="1.7"
                                 stroke-linecap="round" stroke-linejoin="round">
                                <rect x="3" y="11" width="18" height="11" rx="2"/>
                                <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
                                <circle cx="12" cy="16" r="1.2" fill="#d1b02c" stroke="none"/>
                            </svg>
                        </div>
                        <h2 class="bsec-modal-title">Saena</h2>
                        <p class="bsec-modal-desc">
                            ${isNew
                                ? "Choose a passphrase to protect your private key."
                                : "Enter your passphrase to unlock your private key."}
                        </p>
                    </div>
                    <div class="bsec-modal-body">
                        <input id="bsec-pp-input" type="password"
                               placeholder="${isNew ? "New passphrase…" : "Passphrase…"}"
                               class="bsec-input" autocomplete="off"/>
                        ${isNew ? `<input id="bsec-pp-confirm" type="password"
                               placeholder="Confirm passphrase…"
                               class="bsec-input" autocomplete="off"/>` : ""}
                        <p id="bsec-pp-error" class="bsec-error" style="display:none"></p>
                        <button id="bsec-pp-btn" class="bsec-btn-primary">
                            ${isNew ? "Create keys" : "Unlock"}
                        </button>
                        ${!isNew ? `
                        <div class="bsec-forgot-wrap">
                            <button id="bsec-pp-reset" class="bsec-btn-forgot">
                                <svg width="13" height="13" viewBox="0 0 24 24" fill="none"
                                     stroke="currentColor" stroke-width="2"
                                     stroke-linecap="round" stroke-linejoin="round">
                                    <polyline points="23 4 23 10 17 10"/>
                                    <path d="M20.49 15a9 9 0 1 1-.02-9.02"/>
                                </svg>
                                Forgot passphrase — generate new keys
                            </button>
                        </div>` : ""}
                    </div>
                </div>`;
            document.body.appendChild(overlay);

            const btn   = document.getElementById("bsec-pp-btn");
            const input = document.getElementById("bsec-pp-input");
            const errEl = document.getElementById("bsec-pp-error");
            input.focus();

            function submit() {
                const pp = input.value;
                if (!pp || pp.length < 6) {
                    errEl.textContent   = "Passphrase must be at least 6 characters.";
                    errEl.style.display = "block";
                    return;
                }
                if (isNew) {
                    const c = document.getElementById("bsec-pp-confirm").value;
                    if (pp !== c) {
                        errEl.textContent   = "Passphrases do not match.";
                        errEl.style.display = "block";
                        return;
                    }
                }
                overlay.remove();
                resolve(pp);
            }

            btn.addEventListener("click", submit);
            input.addEventListener("keydown", e => { if (e.key === "Enter") submit(); });

            if (!isNew) {
                document.getElementById("bsec-pp-reset")?.addEventListener("click", () => {
                    if (confirm("⚠️ Your private key will be deleted.\nAll session keys will be lost.\n\nContinue?")) {
                        extStorage.clear(() => {});
                        overlay.remove();
                        resolve(null);
                    }
                });
            }
        });
    }

    async function initializeKeys() {
        const stored = await storageGet(["public_key", "private_key_enc"]);

        if (stored.public_key && stored.private_key_enc) {
            let unlocked = false;
            while (!unlocked) {
                const pp = await askPassphrase(false);
                if (pp === null) break;
                try {
                    myPrivateKey = await BaleCrypto.importEncryptedPrivateKey(
                        stored.private_key_enc, pp);
                    unlocked = true;
                } catch { console.warn("[BSEC] Wrong passphrase"); }
            }
            if (unlocked) {
                myPublicKey   = await BaleCrypto.importPublicKey(stored.public_key);
                myFingerprint = await BaleCrypto.publicKeyFingerprint(myPublicKey);
                console.log("[BSEC] RSA Keys Loaded");
                return;
            }
        }

        const pp              = await askPassphrase(true);
        const keys            = await BaleCrypto.generateRSAKeys();
        myPublicKey           = keys.publicKey;
        myPrivateKey          = keys.privateKey;
        const exportedPub     = await BaleCrypto.exportPublicKey(myPublicKey);
        const exportedPrivEnc = await BaleCrypto.exportEncryptedPrivateKey(myPrivateKey, pp);
        await storageSet({ public_key: exportedPub, private_key_enc: exportedPrivEnc });
        myFingerprint = await BaleCrypto.publicKeyFingerprint(myPublicKey);
        console.log("[BSEC] RSA Keys Generated");
    }

    // ═══════════════════════════════════════════════════════════════════
    //  SECTION 2 — Persistent key store
    // ═══════════════════════════════════════════════════════════════════

    function b64ToBuffer(b64) {
        const bin = atob(b64);
        const arr = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
        return arr.buffer;
    }

    function bufferToB64(buf) {
        let bin = "";
        new Uint8Array(buf).forEach(b => bin += String.fromCharCode(b));
        return btoa(bin);
    }

    async function loadStoredKeys() {
        const stored = await storageGet(["peer_rsa_keys", "session_keys"]);

        if (stored.peer_rsa_keys) {
            for (const [uid, b64] of Object.entries(JSON.parse(stored.peer_rsa_keys))) {
                try { peerRSAKeys.set(uid, await BaleCrypto.importPublicKey(b64)); }
                catch { /* corrupt — skip */ }
            }
        }

        if (stored.session_keys) {
            for (const [uid, b64] of Object.entries(JSON.parse(stored.session_keys))) {
                try {
                    const key = await crypto.subtle.importKey(
                        "raw", b64ToBuffer(b64), { name: "AES-GCM" }, true,
                        ["encrypt", "decrypt"]);
                    sessionKeys.set(uid, key);
                } catch { /* corrupt — skip */ }
            }
        }
    }

    async function savePeerRSAKeys() {
        const obj = {};
        for (const [uid, key] of peerRSAKeys.entries())
            obj[uid] = await BaleCrypto.exportPublicKey(key);
        await storageSet({ peer_rsa_keys: JSON.stringify(obj) });
    }

    async function saveSessionKeys() {
        const obj = {};
        for (const [uid, key] of sessionKeys.entries()) {
            const raw = await crypto.subtle.exportKey("raw", key);
            obj[uid]  = bufferToB64(raw);
        }
        await storageSet({ session_keys: JSON.stringify(obj) });
    }

    // ═══════════════════════════════════════════════════════════════════
    //  SECTION 3 — DOM helpers
    // ═══════════════════════════════════════════════════════════════════

    function findMessageBox() {
        return document.querySelector("div[contenteditable='true']");
    }

    /** Wait up to `ms` for the message box, retrying every 100 ms. */
    async function waitForMessageBox(ms = 2000) {
        const deadline = Date.now() + ms;
        while (Date.now() < deadline) {
            const box = findMessageBox();
            if (box) return box;
            await new Promise(r => setTimeout(r, 100));
        }
        return null;
    }

    function detectMyUserId() {
        if (myUserId) return myUserId;
        const items = [...document.querySelectorAll("[data-sid][aria-label='message-item']")];

        for (const el of items) {
            if (el.dataset.bsecOwn === "true") {
                const uid = el.dataset.sid.split("-").pop();
                myUserId  = uid;
                storageSet({ my_user_id: uid });
                return uid;
            }
        }
        for (const el of items) {
            if (el.innerText?.includes("📤")) {
                const uid = el.dataset.sid.split("-").pop();
                myUserId  = uid;
                storageSet({ my_user_id: uid });
                return uid;
            }
        }
        for (const el of items) {
            let p = el;
            for (let i = 0; i < 5; i++) {
                p = p?.parentElement;
                if (!p) break;
                const cs = getComputedStyle(p);
                if (cs.justifyContent === "flex-end" ||
                    cs.alignSelf      === "flex-end"  ||
                    cs.marginLeft     === "auto") {
                    const uid = el.dataset.sid.split("-").pop();
                    myUserId  = uid;
                    storageSet({ my_user_id: uid });
                    return uid;
                }
            }
        }
        return null;
    }

    function isOwnMessage(msgItem) {
        const uid = detectMyUserId();
        if (!uid) return false;
        return msgItem.dataset.sid.split("-").pop() === uid;
    }

    function getCurrentChatId() {
        const myUid = detectMyUserId();
        for (const el of document.querySelectorAll("[data-sid][aria-label='message-item']")) {
            const uid = el.dataset.sid.split("-").pop();
            if (myUid && uid !== myUid) return uid;
        }
        return location.pathname.split("/").filter(Boolean).pop() || "unknown";
    }

    /**
     * Given any DOM node that triggered processNode, find the specific
     * child text node that actually contains a BSEC prefix.
     * This avoids picking up timestamp / sender-name noise that
     * `node.innerText` would include.
     */
    function findBsecTextNode(root) {
        // Walk all text-bearing descendants (including root itself)
        const walk = (el) => {
            if (!el) return null;
            // Leaf: check own text
            if (el.childNodes.length === 0 || el.nodeName === "SPAN") {
                const t = (el.innerText || el.textContent || "").trim();
                if (t.startsWith(MSG_PREFIX) ||
                    t.startsWith(KEY_PREFIX)  ||
                    t.startsWith(SK_PREFIX))   return el;
                return null;
            }
            for (const child of el.childNodes) {
                if (child.nodeType === Node.ELEMENT_NODE) {
                    const found = walk(child);
                    if (found) return found;
                }
            }
            // Fall back to the element's own trimmed text
            const t = (el.innerText || "").trim();
            if (t.startsWith(MSG_PREFIX) ||
                t.startsWith(KEY_PREFIX)  ||
                t.startsWith(SK_PREFIX))   return el;
            return null;
        };
        return walk(root);
    }

    // ═══════════════════════════════════════════════════════════════════
    //  SECTION 4 — Session key handshake
    // ═══════════════════════════════════════════════════════════════════

    async function respondWithSessionKey(peerId, peerRSAKey) {
        if (skSentTo.has(peerId)) {
            console.log("[BSEC] Already sent SK to", peerId);
            return;
        }
        skSentTo.add(peerId);

        const sk       = await BaleCrypto.generateSessionKey();
        sessionKeys.set(peerId, sk);
        await saveSessionKeys();

        const wrapped  = await BaleCrypto.wrapSessionKey(sk, peerRSAKey);
        const myUid    = detectMyUserId() || "unknown";

        const box = await waitForMessageBox(3000);
        if (!box) {
            console.warn("[BSEC] No message box found — cannot send SK");
            showToast("⚠️ Could not find message box to send session key");
            return;
        }

        box.innerText = SK_PREFIX + myUid + SEP + wrapped;
        dispatchSend(box);
        showToast(`🔑 Session key sent to ${peerId}`);
        updateStatusPanel();
    }

    // ═══════════════════════════════════════════════════════════════════
    //  SECTION 5 — Outgoing message
    // ═══════════════════════════════════════════════════════════════════

    async function handleOutgoingMessage(e) {
        if (e.key !== "Enter" || e.shiftKey) return;

        const box = findMessageBox();
        if (!box) return;

        const text = box.innerText.trim();
        if (!text) return;

        if (text.startsWith(MSG_PREFIX) ||
            text.startsWith(KEY_PREFIX)  ||
            text.startsWith(SK_PREFIX))   return;

        if (text === SHARE_CMD) {
            e.preventDefault(); e.stopPropagation();
            const pub    = await BaleCrypto.exportPublicKey(myPublicKey);
            const myUid  = detectMyUserId() || "unknown";
            box.innerText = KEY_PREFIX + myUid + SEP + pub;
            dispatchSend(box);
            showToast("📤 RSA key sent — waiting for session key…");
            return;
        }

        const chatId = getCurrentChatId();
        const sk     = sessionKeys.get(chatId);

        if (!sk) {
            const go = confirm(
                `⚠️ Saena\n\nNo session key for "${chatId}".\n` +
                "Message will be sent unencrypted.\n\n" +
                "To set up encryption: both sides send /bsec-share\n\n" +
                "Send without encryption?");
            if (!go) { e.preventDefault(); e.stopPropagation(); }
            return;
        }

        e.preventDefault(); e.stopPropagation();
        box.innerText = await BaleCrypto.encryptMessage(text, sk);
        dispatchSend(box);
    }

    function dispatchSend(box) {
        box.dispatchEvent(new InputEvent("input", { bubbles: true }));
        setTimeout(() => {
            document.dispatchEvent(new KeyboardEvent("keydown", {
                key: "Enter", code: "Enter", which: 13, keyCode: 13, bubbles: true
            }));
        }, 50);
    }

    // ═══════════════════════════════════════════════════════════════════
    //  SECTION 6 — Incoming message processing
    // ═══════════════════════════════════════════════════════════════════

    /**
     * Parse "userId|payload" — separator is "|" which never appears in base64.
     * Falls back to deriving senderId from the DOM if no separator is found.
     */
    function parseProtocolMessage(raw, msgItem) {
        const sepIdx = raw.indexOf(SEP);
        if (sepIdx > 0 && /^\d+$/.test(raw.slice(0, sepIdx))) {
            return { senderId: raw.slice(0, sepIdx), payload: raw.slice(sepIdx + 1) };
        }
        // Legacy / fallback
        let senderId = getCurrentChatId();
        if (msgItem) senderId = msgItem.dataset.sid.split("-").pop();
        return { senderId, payload: raw };
    }

    /**
     * Stamp a node with a label and guard it from being re-rendered by
     * virtual DOM (which sometimes replaces our innerHTML).
     */
    function labelNode(node, html, guardAttr, rawPayload) {
        if (rawPayload) node.dataset.bsecRaw = rawPayload;  // preserve original for button handlers
        node.innerHTML          = html;
        node.dataset[guardAttr] = "true";
    }

    async function processNode(node) {
        if (!node) return;

        // Find the specific child that holds a BSEC prefix
        const target = findBsecTextNode(node);
        if (!target) return;

        const text    = (target.innerText || target.textContent || "").trim();
        const msgItem = target.closest("[data-sid][aria-label='message-item']") ||
                        node.closest("[data-sid][aria-label='message-item']");

        // ── [BSEC-KEY] — peer's RSA public key ────────────────────────
        if (text.startsWith(KEY_PREFIX)) {
            if (target.dataset.bsecKey === "processed") return;

            const raw                  = text.slice(KEY_PREFIX.length).trim();
            const { senderId, payload: base64Key } = parseProtocolMessage(raw, msgItem);

            const myUid = detectMyUserId() ||
                          (msgItem && msgItem.dataset.sid.split("-").pop());

            if (senderId === myUid) {
                if (!myUserId && myUid) { myUserId = myUid; storageSet({ my_user_id: myUid }); }
                labelNode(target,
                    `<span class="bsec-key-notice">📤 Your public key was sent</span>`,
                    "bsecKey");
                return;
            }

            try {
                const rsaKey = await BaleCrypto.importPublicKey(base64Key);
                peerRSAKeys.set(senderId, rsaKey);
                await savePeerRSAKeys();
                labelNode(target,
                    `<span class="bsec-key-notice">🔑 RSA key received from ${senderId} — click "Generate Session Key" in the panel</span>`,
                    "bsecKey", text);  // preserve raw [BSEC-KEY]... for button
                showToast(`🔑 RSA key received — click Generate Session Key`);

            } catch (err) {
                console.warn("[BSEC] importPublicKey failed:", err, "\nKey string length:", base64Key?.length);
                labelNode(target,
                    `<span class="bsec-cant-decrypt">⚠️ Failed to import RSA key (${err.message})</span>`,
                    "bsecKey");
            }
            return;
        }

        // ── [BSEC-SK] — AES session key wrapped with our RSA key ──────
        if (text.startsWith(SK_PREFIX)) {
            if (target.dataset.bsecSK === "processed") return;

            const raw = text.slice(SK_PREFIX.length).trim();
            const { senderId, payload: wrappedKey } = parseProtocolMessage(raw, msgItem);

            const myUid = detectMyUserId() ||
                          (msgItem && msgItem.dataset.sid.split("-").pop());

            if (senderId === myUid) {
                labelNode(target,
                    `<span class="bsec-key-notice">📤 Session key sent (encrypted for peer)</span>`,
                    "bsecSK");
                return;
            }

            // Store the wrapped SK — Alice will extract it manually via the button
            pendingWrappedSK.set(senderId, wrappedKey);
            labelNode(target,
                `<span class="bsec-key-notice">🔑 Session key arrived — click "Extract Session Key" in the panel</span>`,
                "bsecSK", text);  // preserve raw [BSEC-SK]... for button
            showToast(`🔑 Session key arrived — click Extract Session Key`);

            return;
        }

        // ── [BSEC] — AES-GCM message ──────────────────────────────────
        if (text.startsWith(MSG_PREFIX)) {
            if (target.dataset.bsecDecrypted === "true") return;

            // For own outgoing messages, look up session key by chat partner id
            // (not our own id), so we can decrypt our own sent messages too.
            const isOwn    = msgItem && isOwnMessage(msgItem);
            const senderId = isOwn
                ? getCurrentChatId()
                : (msgItem ? msgItem.dataset.sid.split("-").pop() : getCurrentChatId());

            if (isOwn) {
                // Mark for detectMyUserId heuristic
                if (msgItem) msgItem.dataset.bsecOwn = "true";
            }

            const sk = sessionKeys.get(senderId);
            if (!sk) {
                if (!target.dataset.bsecFailed) {
                    target.dataset.bsecFailed = "true";
                    target.innerHTML = `<span class="bsec-cant-decrypt">🔒 No session key — exchange keys first</span>`;
                }
                return;
            }

            try {
                const decrypted = await BaleCrypto.decryptMessage(text, sk);
                if (decrypted !== null) {
                    target.innerText           = "🔓 " + decrypted;
                    target.dataset.bsecDecrypted = "true";
                    target.classList.add("bsec-message");
                }
            } catch {
                if (!target.dataset.bsecFailed) {
                    target.dataset.bsecFailed = "true";
                    target.innerHTML = `<span class="bsec-cant-decrypt">🔒 Cannot decrypt — session key mismatch</span>`;
                }
            }
        }
    }

    async function scanExistingMessages() {
        const nodes = document.querySelectorAll(
            ".message-text, .text-content, [class*='message'] span, [class*='bubble'] span"
        );
        for (const n of nodes) await processNode(n);
    }

    function startObserver() {
        const observer = new MutationObserver(async mutations => {
            for (const m of mutations) {
                for (const added of m.addedNodes) {
                    if (added.nodeType !== Node.ELEMENT_NODE) continue;
                    await processNode(added);
                    for (const child of added.querySelectorAll(
                            ".message-text, .text-content, span"))
                        await processNode(child);
                }
            }
        });
        observer.observe(document.body, { childList: true, subtree: true });
        return observer;
    }


    /**
     * Returns the raw text of the last message sent by the peer
     * (i.e. not by us) in the current chat.
     */
    // ═══════════════════════════════════════════════════════════════════
    //  SECTION 7 — Status panel
    // ═══════════════════════════════════════════════════════════════════

    function buildStatusPanel() {
        const panel = document.createElement("div");
        panel.id    = "bsec-panel";
        panel.innerHTML = `
            <div class="bsec-panel-header">
                <span class="bsec-panel-logo">🔐</span>
                <span class="bsec-panel-title">Saena</span>
                <button id="bsec-panel-toggle" class="bsec-icon-btn" title="Hide">−</button>
            </div>
            <div id="bsec-panel-body" class="bsec-panel-body">
                <div class="bsec-panel-row">
                    <span class="bsec-label">Fingerprint:</span>
                    <code id="bsec-fp" class="bsec-fp">---</code>
                    <button id="bsec-copy-fp" class="bsec-icon-btn" title="Copy">📋</button>
                </div>
                <div class="bsec-panel-row">
                    <span class="bsec-label">Chat partner:</span>
                    <span id="bsec-recipient" class="bsec-recipient">—</span>
                    <span id="bsec-lock-icon" class="bsec-lock-icon">🔓</span>
                </div>
                <div class="bsec-panel-row">
                    <span class="bsec-label">Session key:</span>
                    <span id="bsec-sk-status" class="bsec-recipient" style="color:#f44336">❌ None</span>
                </div>
                <hr style="border-color:#ffffff22;margin:6px 0"/>

                <div class="bsec-panel-hint" style="margin-bottom:4px">
                    <b>Step 1 — Alice</b>
                </div>
                <div class="bsec-panel-actions">
                    <button id="bsec-share-btn" class="bsec-btn-primary">📤 Share my RSA key</button>
                </div>

                <hr style="border-color:#ffffff22;margin:8px 0"/>

                <div class="bsec-panel-hint" style="margin-bottom:4px">
                    <b>Step 2 — Bob:</b> paste Alice's public key
                </div>
                <textarea id="bsec-pubkey-input"
                    placeholder="Paste Alice's public key here…"
                    class="bsec-textarea"></textarea>
                <div class="bsec-panel-actions" style="margin-top:4px">
                    <button id="bsec-gen-sk-btn" class="bsec-btn-primary">🔑 Generate &amp; Send Session Key</button>
                </div>

                <hr style="border-color:#ffffff22;margin:8px 0"/>

                <div class="bsec-panel-hint" style="margin-bottom:4px">
                    <b>Step 3 — Alice:</b> paste Bob's [BSEC-SK] message
                </div>
                <textarea id="bsec-sk-input"
                    placeholder="Paste [BSEC-SK]… message here…"
                    class="bsec-textarea"></textarea>
                <div class="bsec-panel-actions" style="margin-top:4px">
                    <button id="bsec-extract-sk-btn" class="bsec-btn-primary">🔓 Extract Session Key</button>
                </div>

                <hr style="border-color:#ffffff22;margin:8px 0"/>

                <div class="bsec-panel-actions">
                    <button id="bsec-reset-sk-btn" class="bsec-btn-secondary">🔄 Reset session key</button>
                </div>
                <div class="bsec-panel-actions" style="margin-top:4px">
                    <button id="bsec-reset-btn" class="bsec-btn-secondary">🗑️ Clear all keys</button>
                </div>
            </div>`;
        document.body.appendChild(panel);

        document.getElementById("bsec-panel-toggle").addEventListener("click", () => {
            const body = document.getElementById("bsec-panel-body");
            const btn  = document.getElementById("bsec-panel-toggle");
            const hide = body.style.display !== "none";
            body.style.display = hide ? "none" : "";
            btn.textContent    = hide ? "+" : "−";
        });

        document.getElementById("bsec-copy-fp").addEventListener("click", () => {
            navigator.clipboard.writeText(myFingerprint)
                .then(() => showToast("✅ Fingerprint copied"));
        });

        document.getElementById("bsec-share-btn").addEventListener("click", async () => {
            const box = findMessageBox();
            if (!box) { showToast("⚠️ Message box not found"); return; }
            const pub   = await BaleCrypto.exportPublicKey(myPublicKey);
            const myUid = detectMyUserId() || "unknown";
            box.innerText = KEY_PREFIX + myUid + SEP + pub;
            dispatchSend(box);
        });

        document.getElementById("bsec-extract-sk-btn").addEventListener("click", async () => {
            const chatId = getCurrentChatId();
            const input  = document.getElementById("bsec-sk-input");
            let   pasted = (input?.value || "").trim();

            if (!pasted) {
                showToast("⚠️ Paste Bob's [BSEC-SK] message in the field first");
                return;
            }

            // Strip [BSEC-SK]userId| prefix
            if (pasted.startsWith(SK_PREFIX)) {
                pasted = pasted.slice(SK_PREFIX.length).trim();
                const sepIdx = pasted.indexOf(SEP);
                if (sepIdx > 0 && /^\d+$/.test(pasted.slice(0, sepIdx)))
                    pasted = pasted.slice(sepIdx + 1);
            }

            try {
                const sk = await BaleCrypto.unwrapSessionKey(pasted, myPrivateKey);
                sessionKeys.set(chatId, sk);
                await saveSessionKeys();
                pendingWrappedSK.delete(chatId);
                if (input) input.value = "";
                showToast("🔒 Session key extracted — encryption active!");
                updateStatusPanel();
            } catch (err) {
                console.warn("[BSEC] Extract failed:", err);
                showToast("⚠️ Failed to extract — did you paste the full [BSEC-SK] message?");
            }
        });

        document.getElementById("bsec-gen-sk-btn").addEventListener("click", async () => {
            const chatId  = getCurrentChatId();
            const input   = document.getElementById("bsec-pubkey-input");
            let   pasted  = (input?.value || "").trim();

            if (!pasted) {
                showToast("⚠️ Paste Alice's public key in the field first");
                return;
            }

            // Strip [BSEC-KEY]userId| prefix if pasted with it
            if (pasted.startsWith(KEY_PREFIX)) {
                pasted = pasted.slice(KEY_PREFIX.length).trim();
                const sepIdx = pasted.indexOf(SEP);
                if (sepIdx > 0 && /^\d+$/.test(pasted.slice(0, sepIdx)))
                    pasted = pasted.slice(sepIdx + 1);
            }

            let rsaKey;
            try {
                rsaKey = await BaleCrypto.importPublicKey(pasted);
            } catch (err) {
                showToast("⚠️ Invalid public key — check what you pasted");
                console.warn("[BSEC] importPublicKey:", err);
                return;
            }

            peerRSAKeys.set(chatId, rsaKey);
            await savePeerRSAKeys();

            if (skSentTo.has(chatId)) {
                if (!confirm("Session key already sent. Generate a new one?")) return;
                skSentTo.delete(chatId);
                sessionKeys.delete(chatId);
            }
            await respondWithSessionKey(chatId, rsaKey);
            if (input) input.value = "";
        });

        document.getElementById("bsec-reset-sk-btn").addEventListener("click", async () => {
            const chatId = getCurrentChatId();
            if (!confirm(`Reset session key for "${chatId}"?\nBoth sides must /bsec-share again.`)) return;
            sessionKeys.delete(chatId);
            skSentTo.delete(chatId);
            await saveSessionKeys();
            showToast("🔄 Session key cleared");

            updateStatusPanel();
        });

        document.getElementById("bsec-reset-btn").addEventListener("click", async () => {
            if (!confirm("Delete ALL keys (RSA + session)?\n\nContinue?")) return;
            peerRSAKeys.clear(); sessionKeys.clear(); skSentTo.clear(); myUserId = null;
            await storageSet({ peer_rsa_keys: "{}", session_keys: "{}", my_user_id: null });
            showToast("🗑️ All keys cleared");
            updateStatusPanel();
        });

        fpSpan        = document.getElementById("bsec-fp");
        recipientSpan = document.getElementById("bsec-recipient");
    }

    function updateStatusPanel() {
        if (!fpSpan) return;
        fpSpan.textContent = myFingerprint || "---";

        const chatId = getCurrentChatId();
        const hasSK  = sessionKeys.has(chatId);
        recipientSpan.textContent = chatId || "—";

        const lock = document.getElementById("bsec-lock-icon");
        if (lock) { lock.textContent = hasSK ? "🔒" : "🔓"; lock.title = hasSK ? "Active" : "No key"; }

        const sk = document.getElementById("bsec-sk-status");
        if (sk) {
            sk.textContent = hasSK ? "✅ Active" : "❌ None";
            sk.style.color = hasSK ? "#4caf50" : "#f44336";
        }
    }

    let _lastPath = location.pathname;
    setInterval(() => {
        if (location.pathname !== _lastPath) { _lastPath = location.pathname; myUserId = null; }
        updateStatusPanel();
    }, 2000);

    // ═══════════════════════════════════════════════════════════════════
    //  SECTION 8 — Toasts
    // ═══════════════════════════════════════════════════════════════════

    function showToast(msg, ms = 3000) {
        const t = document.createElement("div");
        t.className   = "bsec-toast";
        t.textContent = msg;
        document.body.appendChild(t);
        requestAnimationFrame(() => requestAnimationFrame(() => t.classList.add("bsec-toast-visible")));
        setTimeout(() => {
            t.classList.remove("bsec-toast-visible");
            t.addEventListener("transitionend", () => t.remove());
        }, ms);
    }

    // ═══════════════════════════════════════════════════════════════════
    //  SECTION 9 — Bootstrap
    // ═══════════════════════════════════════════════════════════════════

    await initializeKeys();
    await loadStoredKeys();

    const storedUid = await storageGet(["my_user_id"]);
    if (storedUid.my_user_id) myUserId = storedUid.my_user_id;

    document.addEventListener("keydown", handleOutgoingMessage, true);
    startObserver();
    await scanExistingMessages();


    // ═══════════════════════════════════════════════════════════════════
    //  SECTION 10 — Message listener for popup
    // ═══════════════════════════════════════════════════════════════════

    chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
        (async () => {
            const chatId = getCurrentChatId();

            if (msg.action === "get_state") {
                sendResponse({
                    fingerprint:   myFingerprint,
                    sessionActive: sessionKeys.has(chatId),
                    chatId
                });

            } else if (msg.action === "share_key") {
                const box = findMessageBox();
                if (!box) { sendResponse({ error: "Message box not found" }); return; }
                const pub   = await BaleCrypto.exportPublicKey(myPublicKey);
                const myUid = detectMyUserId() || "unknown";
                box.innerText = KEY_PREFIX + myUid + SEP + pub;
                dispatchSend(box);
                sendResponse({ ok: true });

            } else if (msg.action === "gen_session_key") {
                try {
                    const rsaKey = await BaleCrypto.importPublicKey(msg.pubkey);
                    peerRSAKeys.set(chatId, rsaKey);
                    await savePeerRSAKeys();
                    skSentTo.delete(chatId);
                    sessionKeys.delete(chatId);
                    await respondWithSessionKey(chatId, rsaKey);
                    sendResponse({ ok: true });
                } catch (e) {
                    sendResponse({ error: e.message });
                }

            } else if (msg.action === "extract_session_key") {
                try {
                    const sk = await BaleCrypto.unwrapSessionKey(msg.wrapped, myPrivateKey);
                    sessionKeys.set(chatId, sk);
                    await saveSessionKeys();
                    pendingWrappedSK.delete(chatId);
                    updateStatusPanel();
                    sendResponse({ ok: true });
                } catch (e) {
                    sendResponse({ error: e.message });
                }

            } else if (msg.action === "reset_sk") {
                sessionKeys.delete(chatId);
                skSentTo.delete(chatId);
                await saveSessionKeys();
                updateStatusPanel();
                sendResponse({ ok: true });

            } else if (msg.action === "reset_all") {
                peerRSAKeys.clear(); sessionKeys.clear(); skSentTo.clear();
                pendingWrappedSK.clear(); myUserId = null;
                await storageSet({ peer_rsa_keys: "{}", session_keys: "{}", my_user_id: null });
                updateStatusPanel();
                sendResponse({ ok: true });
            }
        })();
        return true; // keep message channel open for async response
    });

    console.log(`[BSEC] Saena v1.0 ready — fingerprint: ${myFingerprint}`);

})();
