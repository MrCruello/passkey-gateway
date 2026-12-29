"use strict";

const loadedAt = performance.now();
const $ = (selector) => document.querySelector(selector);

// --- WebAuthn encoding ---

function toBytes(text) {
  const raw = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
}

function toText(buffer) {
  let raw = "";
  for (const b of new Uint8Array(buffer)) raw += String.fromCharCode(b);
  return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function post(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "Something went wrong. Try again.");
  return data;
}

async function usePasskey(kind) {
  const { publicKey } = await post(`/api/${kind}/begin`);
  publicKey.challenge = toBytes(publicKey.challenge);
  for (const c of publicKey.allowCredentials || []) c.id = toBytes(c.id);
  const cred = await navigator.credentials.get({ publicKey });
  const r = cred.response;
  await post(`/api/${kind}/finish`, {
    id: cred.id,
    rawId: toText(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment || undefined,
    clientExtensionResults: cred.getClientExtensionResults(),
    response: {
      clientDataJSON: toText(r.clientDataJSON),
      authenticatorData: toText(r.authenticatorData),
      signature: toText(r.signature),
      userHandle: r.userHandle ? toText(r.userHandle) : undefined,
    },
  });
}

async function createPasskey(kind, label, body) {
  const { publicKey } = await post(`/api/${kind}/begin`, body);
  publicKey.challenge = toBytes(publicKey.challenge);
  publicKey.user.id = toBytes(publicKey.user.id);
  for (const c of publicKey.excludeCredentials || []) c.id = toBytes(c.id);
  const cred = await navigator.credentials.create({ publicKey });
  const r = cred.response;
  await post(`/api/${kind}/finish?label=${encodeURIComponent(label)}`, {
    id: cred.id,
    rawId: toText(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment || undefined,
    clientExtensionResults: cred.getClientExtensionResults(),
    response: {
      clientDataJSON: toText(r.clientDataJSON),
      attestationObject: toText(r.attestationObject),
      transports: r.getTransports ? r.getTransports() : [],
    },
  });
}

// --- feedback ---

function explain(err) {
  if (err.name === "NotAllowedError") return "The passkey prompt was closed or timed out. Try again when you are ready.";
  if (err.name === "InvalidStateError") return "This device already has a passkey for this account.";
  if (err.name === "SecurityError") return "Passkeys do not work at this address. Check that the page is open at the gateway's sign-in address.";
  return err.message;
}

function showError(text) {
  const box = $("#error");
  box.textContent = text;
  box.hidden = !text;
  if (text) box.scrollIntoView({ block: "nearest" });
}

async function busy(button, work) {
  showError("");
  if (!window.PublicKeyCredential) {
    showError("This browser does not support passkeys.");
    return;
  }
  button.disabled = true;
  try {
    await work();
  } catch (err) {
    showError(explain(err));
    button.disabled = false;
  }
}

// --- sensitive changes ---

const isFresh = () => (performance.now() - loadedAt) / 1000 < Number(document.body.dataset.freshFor);

document.addEventListener("submit", (event) => {
  const form = event.target;
  if (form.dataset.confirm && !window.confirm(form.dataset.confirm)) {
    event.preventDefault();
    return;
  }
  if (form.hasAttribute("data-sensitive") && !isFresh()) {
    event.preventDefault();
    busy(event.submitter || form.querySelector("button"), async () => {
      await usePasskey("reauth");
      form.submit();
    });
  }
});

// Going back to a page restores it with its buttons still disabled.
window.addEventListener("pageshow", (event) => {
  if (event.persisted) location.reload();
});

// --- pages ---

const login = $("#login");
if (login) {
  login.addEventListener("click", () =>
    busy(login, async () => {
      await usePasskey("login");
      location.assign(login.dataset.next);
    }),
  );
}

const enroll = $("#enroll");
if (enroll) {
  const token = location.hash.slice(1);
  if (!token) {
    showError("This enrollment link is incomplete. Copy the whole link and open it again.");
    enroll.querySelector("button").disabled = true;
  }
  enroll.addEventListener("submit", (event) => {
    event.preventDefault();
    busy(enroll.querySelector("button"), async () => {
      await createPasskey("enroll", enroll.elements.label.value, { token });
      location.replace("/");
    });
  });
}

const add = $("#add-passkey");
if (add) {
  add.addEventListener("submit", (event) => {
    event.preventDefault();
    busy(add.querySelector("button"), async () => {
      if (!isFresh()) await usePasskey("reauth");
      await createPasskey("passkey", add.elements.label.value);
      location.assign("/?done=passkey");
    });
  });
}

const confirmButton = $("#confirm");
if (confirmButton) {
  confirmButton.addEventListener("click", () =>
    busy(confirmButton, async () => {
      await usePasskey("reauth");
      history.back();
    }),
  );
}

for (const button of document.querySelectorAll("[data-copy]")) {
  button.addEventListener("click", async () => {
    const source = $(button.dataset.copy);
    try {
      await navigator.clipboard.writeText(source.value ?? source.textContent);
      button.textContent = "Copied";
    } catch {
      getSelection().selectAllChildren(source);
      button.textContent = "Press Ctrl+C";
    }
    setTimeout(() => (button.textContent = "Copy"), 2000);
  });
}

for (const el of document.querySelectorAll("time")) {
  el.textContent = new Date(el.dateTime).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}
