# Passkey Gateway

A reverse proxy for Windows and Android that puts passkey sign-in in front of
your HTTP applications. Each application has its own domain or subdomain and its own
gateway port. Cloudflare Tunnel handles TLS.

```
Browser ── HTTPS ──> Cloudflare ── tunnel ──> cloudflared (your machine)

  auth.example.com   ->  127.0.0.1:7000   sign-in and administration
  wiki.example.com   ->  127.0.0.1:7001   ->  http://127.0.0.1:3000
  photos.example.net ->  127.0.0.1:7002   ->  http://127.0.0.1:8080
```

- **Passkeys only.** Fingerprint, face, PIN or security key. No passwords.
- **One sign-in for every domain**, including unrelated ones.
- **Access per user and application.** Removing it takes effect at once, and
  closes open WebSockets and streams.
- **Web administration** for applications, ports, users and an audit log.
- **One `.exe`**, running as a Windows service with its own limited account, or
  **one Android app**.

## Install on Windows

You need Windows 10, 11 or Server 2016 and later (64-bit), and a Cloudflare
Tunnel with `cloudflared` on the same machine.

1. Download `passkey-gateway.exe` from the
   [latest release](../../releases/latest). It is not code-signed, so Windows
   may warn you. Compare its SHA-256 with the `.sha256` file:

   ```powershell
   Get-FileHash .\passkey-gateway.exe
   ```

2. In a terminal opened with **Run as administrator**:

   ```powershell
   .\passkey-gateway.exe setup -auth-url https://auth.example.com
   ```

   This prints tunnel rules and a one-time enrollment link.

3. Add the rules to the tunnel and create the DNS record for the sign-in
   address. In a tunnel managed from the Cloudflare dashboard, add the public
   hostname `auth.example.com` with the service `http://127.0.0.1:7000`.

4. Install and start the service:

   ```powershell
   .\passkey-gateway.exe install
   ```

5. Open the enrollment link and create your passkey. Then add a second passkey
   on another device, so that losing one does not lock you out.

**Choose the sign-in address carefully.** Passkeys belong to that hostname. If
you change it later, everyone has to enroll again.

## Install on Android

The app does two things. **Gateways** opens gateways you use, on any machine, in
your phone's browser. **This device** runs a gateway on the phone or tablet
itself. For the first you only need step 1.

You need Android 9 or later on a 64-bit ARM device.

1. Download `passkey-gateway.apk` from the
   [latest release](../../releases/latest) and open it. Android asks you to
   allow installing from your browser.
2. Under **This device**, enter the sign-in address and tap **Set up and
   start**. Then tap **Allow running in the background**.
3. Install `cloudflared` in [Termux](https://termux.dev) and sign in to your
   Cloudflare account:

   ```sh
   pkg install cloudflared
   cloudflared tunnel login
   cloudflared tunnel create phone
   ```

4. Copy the **tunnel rules** from the app into `~/.cloudflared/config.yml`,
   below the `tunnel:` and `credentials-file:` lines for the tunnel you made.
   Then create the DNS record and start the tunnel:

   ```sh
   cloudflared tunnel route dns phone auth.example.com
   termux-wake-lock
   cloudflared tunnel run phone
   ```

   Turn off battery optimization for Termux too.
5. Open the enrollment link from the app and create your passkey.

Everything else works as on Windows, in the same administration pages. Some
differences:

- **Uninstalling the app or clearing its data deletes the gateway.** It is never
  backed up, and you cannot move it to another device.
- After a restart of the device, the gateway starts once you have unlocked it.
  You have to start `cloudflared` again yourself, unless you set up
  Termux:Boot.
- Some manufacturers stop background apps even when you allow them. See
  [dontkillmyapp.com](https://dontkillmyapp.com) for your device.
- Gateway ports must be 1024 or higher.
- Every app on the device can reach the gateway's ports. It still has to sign
  in, but it can fake the visitor address in the audit log.
- While the gateway is stopped, another app on the device could take over its
  ports and receive visitors' sessions. Install only apps you trust, and stop
  `cloudflared` when you stop the gateway for longer.
- **Administrator recovery** in the app replaces the `recover-admin` command,
  and asks for the device's screen lock.

## Add an application

1. **Manage applications → Add application.** Enter its public address, a free
   gateway port and the address where the application listens.
2. Copy the rules from the **Tunnel** page into your tunnel, and create the DNS
   record for the new hostname.

Changes to applications apply immediately. Only the port you change restarts.

### Check that sign-in cannot be bypassed

- The tunnel sends each hostname to its **gateway port**, never straight to the
  application.
- The application listens on `127.0.0.1` only, or a firewall blocks its port.
  Otherwise people on your network can reach it without signing in.
- No Cloudflare cache rule ignores origin headers for these hostnames. The
  gateway tells Cloudflare not to cache protected responses; a rule that
  overrides this can expose them to people who are not signed in.
- In a private browser window, the application asks you to sign in.

## What the application receives

| Header | Value |
|---|---|
| `X-Gateway-User` | User name, percent-encoded (`Zoé` is `Zo%C3%A9`) |
| `X-Gateway-User-Id` | Number that never changes for a user |
| `X-Forwarded-For`, `X-Real-IP` | Visitor's address |
| `X-Forwarded-Proto`, `X-Forwarded-Host` | Public scheme and hostname |

The gateway removes these headers when a visitor sends them. Trust them only if
the application cannot be reached except through the gateway.

The path `/.passkey-gateway/` is reserved on every application's domain.

## Commands on Windows

| Command | Purpose |
|---|---|
| `setup` | Create the configuration. Options: `-auth-url`, `-port`, `-bind`, `-admin` |
| `install` | Install the service. Run it from a newer `.exe` to update |
| `uninstall` | Remove the service. Your data is kept |
| `start`, `stop` | Control the service |
| `run` | Run in the current window instead |
| `recover-admin` | Print a new administrator enrollment link |
| `version` | Print the version |

Everything is stored in `C:\ProgramData\PasskeyGateway`, readable only by
administrators, SYSTEM and the service. To back up, stop the service and copy
the folder. The service writes its log to `gateway.log` there.

**Lost every passkey?** Run `passkey-gateway recover-admin` as administrator on
the machine itself, or use **Administrator recovery** in the Android app.

## How it stays secure

- Browsers tie a passkey to one domain, so all passkey prompts happen on the
  sign-in address. An application's domain then gets its own session through a
  code that works once, for 60 seconds, for that application and that browser.
- Sessions end after 12 hours without use, and after 7 days at most. Only hashes
  of session and enrollment tokens are stored.
- Every request checks the session, the user, the application and the access
  between them.
- Changes in the administration pages need a passkey check from the last
  5 minutes.
- Ports listen on `127.0.0.1` and refuse other hostnames.

The gateway trusts the machine it runs on: an administrator of that machine can
do anything. Applications on sibling subdomains can still set cookies for each
other, as on any shared domain. The project has not had an independent security
audit. See [SECURITY.md](SECURITY.md) to report a problem.

## Limits

- Native mobile apps, webhooks and API clients that cannot sign in through a
  browser do not work through the gateway.
- HTTP and WebSocket only. No raw TCP or UDP.
- `cloudflared` should run on the same machine. Between two machines the traffic
  would be unencrypted, and visitor addresses would not be known.
- Cloudflare's own limits apply, such as the maximum upload size of your plan.

## Development

Needs Go 1.27 or later. The gateway also runs on Linux and macOS with `run`, but
only Windows has service support.

```sh
go test ./...
go build -o passkey-gateway ./cmd/passkey-gateway
cd e2e && npm ci && npx playwright install chromium && cd ..
node e2e/run.js ./passkey-gateway
```

The Android app also needs the Android SDK and NDK. Set `ANDROID_HOME` and
`ANDROID_NDK_HOME`, then:

```sh
android/build-gateway.sh
cd android && ./gradlew assembleDebug
```

Android blocks system calls that the pure Go SQLite makes, so the app uses the C
version. `go test -tags cgosqlite ./...` runs the tests with it.

To try it on one machine without a tunnel, use `.localhost` addresses, where
browsers allow passkeys without TLS:

```sh
./passkey-gateway setup -data ./data -auth-url http://auth.localhost:7000
./passkey-gateway run -data ./data
```

Applications then use addresses such as `http://wiki.localhost:7001`.

## License

[MIT](LICENSE)
