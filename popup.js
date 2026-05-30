"use strict";

// popup.js — communicates with content.js via chrome.tabs.sendMessage

const KEY_PREFIX = "[BSEC-KEY]";
const SK_PREFIX  = "[BSEC-SK]";
const SEP        = "|";

/* ───────────────── Toast ───────────────── */

function toast(msg, ms = 2500) {
  const el = document.getElementById("toast");

  el.textContent = msg;
  el.classList.add("show");

  clearTimeout(el._t);

  el._t = setTimeout(() => {
    el.classList.remove("show");
  }, ms);
}

/* ───────────────── Tabs ───────────────── */

async function getActiveTab() {

  const [tab] = await chrome.tabs.query({
    active: true,
    currentWindow: true
  });

  return tab;
}

async function sendToContent(action, data = {}) {

  const tab = await getActiveTab();

  if (!tab?.id) {
    return { error: "No active tab" };
  }

  try {

    return await chrome.tabs.sendMessage(
      tab.id,
      {
        action,
        ...data
      }
    );

  } catch (e) {

    return {
      error: e.message
    };
  }
}

/* ───────────────── Theme Toggle ───────────────── */

const themeToggle = document.getElementById("theme-toggle");

function setTheme(theme) {

  document.documentElement.setAttribute(
    "data-theme",
    theme
  );

  localStorage.setItem(
    "theme",
    theme
  );

  if (theme === "dark") {

    themeToggle.textContent = "☀️ Light";

  } else {

    themeToggle.textContent = "🌙 Dark";
  }
}

const savedTheme =
  localStorage.getItem("theme") || "dark";

setTheme(savedTheme);

themeToggle.addEventListener("click", () => {

  const current =
    document.documentElement.getAttribute(
      "data-theme"
    );

  setTheme(
    current === "dark"
      ? "light"
      : "dark"
  );
});

/* ───────────────── Init ───────────────── */

async function init() {

  const tab = await getActiveTab();

  const onBale =
    tab?.url?.startsWith(
      "https://web.bale.ai"
    );

  if (!onBale) {

    document.getElementById(
      "not-bale"
    ).style.display = "block";

    document.getElementById(
      "main-ui"
    ).style.display = "none";

    return;
  }

  // Ask content.js for current state

  const state =
    await sendToContent("get_state");

  if (state?.fingerprint) {

    document.getElementById(
      "fp-val"
    ).textContent = state.fingerprint;
  }

  if (state?.sessionActive) {

    const badge =
      document.getElementById(
        "status-badge"
      );

    badge.textContent = "🔒 Active";
    badge.className   = "badge active";
  }
}

/* ───────────────── Copy Fingerprint ───────────────── */

document.getElementById(
  "copy-fp"
).addEventListener("click", async () => {

  const fp =
    document.getElementById(
      "fp-val"
    ).textContent;

  if (fp && fp !== "—") {

    await navigator.clipboard.writeText(fp);

    toast("✅ Fingerprint copied");
  }
});

/* ───────────────── Step 1: Share RSA Key ───────────────── */

document.getElementById(
  "btn-share"
).addEventListener("click", async () => {

  const res =
    await sendToContent("share_key");

  if (res?.ok) {

    toast("📤 Public key sent");

  } else {

    toast(
      "⚠️ " +
      (res?.error || "Failed")
    );
  }
});

/* ───────────────── Step 2: Generate Session Key ───────────────── */

document.getElementById(
  "btn-gen"
).addEventListener("click", async () => {

  let pasted =
    document.getElementById(
      "pubkey-input"
    ).value.trim();

  if (!pasted) {

    toast(
      "⚠️ Paste the peer's public key first"
    );

    return;
  }

  // Strip prefix if full message pasted

  if (pasted.startsWith(KEY_PREFIX)) {

    pasted =
      pasted.slice(
        KEY_PREFIX.length
      ).trim();

    const s =
      pasted.indexOf(SEP);

    if (
      s > 0 &&
      /^\d+$/.test(
        pasted.slice(0, s)
      )
    ) {
      pasted =
        pasted.slice(s + 1);
    }
  }

  const res =
    await sendToContent(
      "gen_session_key",
      {
        pubkey: pasted
      }
    );

  if (res?.ok) {

    toast("🔑 Session key sent!");

    document.getElementById(
      "pubkey-input"
    ).value = "";

  } else {

    toast(
      "⚠️ " +
      (
        res?.error ||
        "Failed — check the key"
      )
    );
  }
});

/* ───────────────── Step 3: Extract Session Key ───────────────── */

document.getElementById(
  "btn-extract"
).addEventListener("click", async () => {

  let pasted =
    document.getElementById(
      "sk-input"
    ).value.trim();

  if (!pasted) {

    toast(
      "⚠️ Paste the [BSEC-SK] message first"
    );

    return;
  }

  // Strip prefix if full message pasted

  if (pasted.startsWith(SK_PREFIX)) {

    pasted =
      pasted.slice(
        SK_PREFIX.length
      ).trim();

    const s =
      pasted.indexOf(SEP);

    if (
      s > 0 &&
      /^\d+$/.test(
        pasted.slice(0, s)
      )
    ) {
      pasted =
        pasted.slice(s + 1);
    }
  }

  const res =
    await sendToContent(
      "extract_session_key",
      {
        wrapped: pasted
      }
    );

  if (res?.ok) {

    toast("🔒 Encryption active!");

    document.getElementById(
      "sk-input"
    ).value = "";

    const badge =
      document.getElementById(
        "status-badge"
      );

    badge.textContent = "🔒 Active";
    badge.className   = "badge active";

  } else {

    toast(
      "⚠️ " +
      (
        res?.error ||
        "Failed — check the message"
      )
    );
  }
});

/* ───────────────── Reset Session Key ───────────────── */

document.getElementById(
  "btn-reset-sk"
).addEventListener("click", async () => {

  const res =
    await sendToContent("reset_sk");

  if (res?.ok) {

    toast("🔄 Session key cleared");

    const badge =
      document.getElementById(
        "status-badge"
      );

    badge.textContent = "🔓 No key";
    badge.className   = "badge inactive";
  }
});

/* ───────────────── Clear All Keys ───────────────── */

document.getElementById(
  "btn-reset-all"
).addEventListener("click", async () => {

  const ok = confirm(
    "Delete ALL keys?\n\nBoth sides will need to set up again."
  );

  if (!ok) return;

  const res =
    await sendToContent("reset_all");

  if (res?.ok) {

    toast("🗑️ All keys cleared");

    const badge =
      document.getElementById(
        "status-badge"
      );

    badge.textContent = "🔓 No key";
    badge.className   = "badge inactive";
  }
});

init();