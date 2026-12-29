// Browser test: runs the real program, a small app, and Chromium with a virtual
// passkey. Usage: node e2e/run.js <gateway binary> [screenshot folder]
"use strict";

const assert = require("node:assert/strict");
const { spawn, execFileSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { chromium } = require("playwright");

const binary = path.resolve(process.argv[2]);
const shots = process.argv[3];
const PORT = { auth: 17000, one: 17001, two: 17002, app: 17011 };
const AUTH = `http://auth.localhost:${PORT.auth}`;
const ONE = `http://one.localhost:${PORT.one}`;
const TWO = `http://two.localhost:${PORT.two}`;

// A small app with a page, an event stream, an upload and a WebSocket.
const app = http.createServer((req, res) => {
  if (req.url === "/stream") {
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    res.write("data: first\n\n");
    const timer = setInterval(() => res.write("data: more\n\n"), 200);
    req.on("close", () => clearInterval(timer));
    return;
  }
  if (req.url === "/upload") {
    const hash = crypto.createHash("sha256");
    req.on("data", (d) => hash.update(d)).on("end", () => res.end(hash.digest("hex")));
    return;
  }
  res.setHeader("Content-Type", "text/html");
  res.end(`<title>App</title><link rel="icon" href="data:,"><p id="user">${req.headers["x-gateway-user"]}</p><p id="url">${req.url}</p><p id="cookie">${req.headers.cookie || ""}</p>`);
});
app.on("upgrade", (req, socket) => {
  const accept = crypto.createHash("sha1").update(req.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
  socket.write(Buffer.from([0x81, 2, 0x68, 0x69])); // the text "hi"
  socket.on("error", () => {});
});

async function person(browser) {
  const context = await browser.newContext({ viewport: { width: 1200, height: 800 } });
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  page.problems = [];
  page.on("pageerror", (e) => page.problems.push(String(e)));
  page.on("console", (m) => {
    // Refused requests are expected; blocked resources and script errors are not.
    if (m.type() === "error" && !/Failed to load resource/.test(m.text())) page.problems.push(m.text());
  });
  page.on("dialog", (d) => d.accept());
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  page.verified = (isUserVerified) => cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified });
  return page;
}

async function shot(page, name) {
  if (shots) await page.screenshot({ path: path.join(shots, `${name}.png`), fullPage: true });
}

async function step(name, fn) {
  await fn();
  console.log("ok  ", name);
}

async function main() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pg-e2e-"));
  const data = path.join(root, "data");
  if (shots) fs.mkdirSync(shots, { recursive: true });
  await new Promise((ok) => app.listen(PORT.app, "127.0.0.1", ok));
  const output = execFileSync(binary, ["setup", "-data", data, "-auth-url", AUTH, "-port", String(PORT.auth)], { encoding: "utf8" });
  const firstLink = output.match(/http\S+\/enroll#\S+/)[0];
  const gateway = spawn(binary, ["run", "-data", data], { stdio: ["ignore", "ignore", "pipe"] });
  let log = "";
  await new Promise((ok, fail) => {
    gateway.stderr.on("data", (d) => {
      log += d;
      if (log.includes("gateway running")) ok();
    });
    gateway.on("exit", () => fail(new Error("the gateway stopped:\n" + log)));
  });
  const browser = await chromium.launch();
  try {
    const admin = await person(browser);
    const guest = await person(browser);

    await step("the first administrator enrolls", async () => {
      await admin.goto(firstLink);
      await shot(admin, "enroll");
      await admin.fill("[name=label]", "Test key");
      await admin.click("button:text('Create passkey')");
      await admin.waitForSelector("h1:text('Your applications')");
      await shot(admin, "home-empty");
    });

    await step("the enrollment link works once", async () => {
      await guest.goto(firstLink);
      await guest.click("button:text('Create passkey')");
      await guest.waitForSelector("#error:has-text('already used')");
    });

    await step("the administrator adds two applications", async () => {
      for (const [name, url, port] of [["Wiki", ONE, PORT.one], ["Photos", TWO, PORT.two]]) {
        await admin.goto(AUTH + "/admin/apps/new");
        await admin.fill("[name=name]", name);
        await admin.fill("[name=public_url]", url);
        await admin.fill("[name=port]", String(port));
        await admin.fill("[name=upstream]", `http://127.0.0.1:${PORT.app}`);
        if (name === "Wiki") await shot(admin, "app-form");
        await admin.click("button:text('Add application')");
        await admin.waitForSelector("text=Changes saved");
      }
      assert.equal(await admin.locator("td:text('Port open')").count(), 2);
      await shot(admin, "apps");
    });

    let guestLink;
    await step("the administrator invites a user with access to one application", async () => {
      await admin.goto(AUTH + "/admin/users");
      await admin.fill("[name=name]", "Guest");
      await admin.click("button:text('Create enrollment link')");
      guestLink = await admin.textContent("#link");
      await shot(admin, "invite");
      await admin.click("text=Choose which applications");
      await admin.check("label:has-text('Wiki') input");
      await admin.click("text=Save changes");
      await admin.waitForSelector("text=Changes saved");
      await shot(admin, "user");
    });

    await step("the user enrolls and opens the application", async () => {
      await guest.goto(guestLink);
      await guest.reload(); // the page was open already; only the fragment changed
      await guest.click("button:text('Create passkey')");
      await guest.click("a:has-text('Wiki')");
      await guest.waitForSelector("#user:text('Guest')");
      assert.equal(await guest.textContent("#cookie"), "");
    });

    await step("the other application stays closed", async () => {
      await guest.goto(TWO + "/");
      await guest.waitForSelector("text=You don't have access to Photos");
      await shot(guest, "no-access");
    });

    await step("sign out ends application sessions", async () => {
      await guest.goto(AUTH + "/");
      await guest.click("text=Sign out");
      await guest.waitForSelector("#login");
      await guest.goto(ONE + "/deep/page?q=1");
      await guest.waitForSelector("text=Sign in to open Wiki");
      await shot(guest, "login");
    });

    await step("a passkey without user verification is refused", async () => {
      await guest.verified(false);
      await guest.click("#login");
      await guest.waitForSelector("#error:visible");
      await guest.verified(true);
    });

    await step("sign-in returns to the requested page", async () => {
      await guest.click("#login");
      await guest.waitForSelector("#url:text('/deep/page?q=1')");
      assert.equal(guest.url(), ONE + "/deep/page?q=1");
    });

    await step("large uploads arrive intact", async () => {
      const [sent, received] = await guest.evaluate(async () => {
        const body = new Uint8Array(50 << 20).fill(7);
        const digest = await crypto.subtle.digest("SHA-256", body);
        const res = await fetch("/upload", { method: "POST", body });
        return [[...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join(""), await res.text()];
      });
      assert.equal(received, sent);
    });

    await step("removing access closes open streams and WebSockets", async () => {
      await guest.evaluate(async () => {
        window.ended = {};
        const socket = new WebSocket(`ws://${location.host}/ws`);
        await new Promise((ok) => (socket.onmessage = ok));
        socket.onclose = () => (window.ended.socket = true);
        const reader = (await fetch("/stream")).body.getReader();
        await reader.read(); // arrives while the response is still open
        (async () => {
          try {
            while (!(await reader.read()).done);
          } catch {}
          window.ended.stream = true;
        })();
      });
      await guest.waitForTimeout(500);
      assert.deepEqual(await guest.evaluate(() => window.ended), {});
      await admin.goto(AUTH + "/admin/users");
      await admin.click("a:text('Guest')");
      await admin.uncheck("label:has-text('Wiki') input");
      await admin.click("text=Save changes");
      await admin.waitForSelector("text=Changes saved");
      await guest.waitForFunction(() => window.ended.socket && window.ended.stream);
      assert.equal(await guest.evaluate(() => fetch("/").then((r) => r.status)), 401);
    });

    await step("an old session confirms with the passkey before a change", async () => {
      await admin.goto(AUTH + "/admin/users");
      await admin.evaluate(() => (document.body.dataset.freshFor = "0"));
      const confirmed = admin.waitForResponse((r) => r.url().endsWith("/api/reauth/finish"));
      await admin.fill("[name=name]", "Second");
      await admin.click("button:text('Create enrollment link')");
      assert.equal((await confirmed).status(), 200);
      await admin.waitForSelector("#link");
    });

    await step("the last administrator cannot be disabled", async () => {
      await admin.goto(AUTH + "/admin/users/1");
      await admin.uncheck("[name=enabled]");
      await admin.click("text=Save changes");
      await admin.waitForSelector("text=This is the last administrator");
    });

    await step("audit log, tunnel page and phone layout", async () => {
      await admin.goto(AUTH + "/admin/audit");
      await admin.waitForSelector("td:text('access denied')");
      await shot(admin, "audit");
      await admin.goto(AUTH + "/admin/tunnel");
      assert.match(await admin.textContent("#yaml"), /hostname: one\.localhost\n\s+service: http:\/\/127\.0\.0\.1:17001/);
      await shot(admin, "tunnel");
      await admin.goto(AUTH + "/");
      await shot(admin, "home");
      await admin.setViewportSize({ width: 390, height: 800 });
      await admin.goto(AUTH + "/admin/apps");
      const overflow = await admin.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      assert.ok(overflow <= 0, `page is ${overflow}px too wide on a phone`);
      await admin.emulateMedia({ colorScheme: "dark" });
      await shot(admin, "phone-dark");
    });

    await step("no script errors or blocked resources", async () => {
      assert.deepEqual([...admin.problems, ...guest.problems], []);
    });
  } catch (err) {
    console.error(log);
    throw err;
  } finally {
    await browser.close();
    gateway.removeAllListeners("exit");
    const gone = new Promise((ok) => gateway.on("exit", ok));
    gateway.kill();
    await gone;
    app.closeAllConnections();
    app.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("FAILED", err);
  process.exit(1);
});
