<p align="center">
  <img src="public/icons/icon-512.png" alt="Aegis Guard logo" width="128" height="128" />
</p>

<h1 align="center">Aegis Guard</h1>

<p align="center"><strong>Private by design. Checked before you trust it.</strong></p>

<p align="center">
  <a href="https://aegis-guard-sjfn.onrender.com"><img alt="Live app" src="https://img.shields.io/badge/Live%20app-Open-10b981?style=for-the-badge" /></a>
  <img alt="Platform" src="https://img.shields.io/badge/Web%20%2B%20Android-0ea5e9?style=for-the-badge" />
  <img alt="Version" src="https://img.shields.io/badge/Version-1.0.0-6366f1?style=for-the-badge" />
</p>

---

## Live app

**Web:** https://aegis-guard-sjfn.onrender.com

The server runs on Render's free plan. It sleeps after 15 minutes of no use.
The first load after sleep can take about 50 seconds.

**Android:** A Trusted Web Activity (TWA) wrapper with package name
`com.aegisguard.app`. Release build steps are in
[ANDROID_RELEASE.md](ANDROID_RELEASE.md).

---

## What is Aegis Guard?

Aegis Guard is a private chat and call app with a built-in scam scanner.

You can send messages, files, photos, voice notes and status updates. You can
make voice calls, video calls and group calls. You can also link your phone and
your computer to the same account.

Before you trust a message or a call, the app checks it for scam signs. It
looks for fake bank links, OTP requests, pressure words and hidden payloads.
The result is a score from 0 to 100 with a short reason.

---

## Features

### Private chat
- One-to-one chat and group chat.
- Text messages, files, photos, voice notes and status updates.
- Messages are locked with AES-256-GCM on your device.
- Each message gets a new random key. The key is locked for each recipient
  with RSA-OAEP.
- Your private key stays on your device. The server does not hold it.
- Chat attachments and voice notes are encrypted before upload.
- Status media is not encrypted. Status items are removed after 24 hours.

### Scam scan
- **Fast local check:** the browser looks for links, risk words (OTP,
  password, KYC) and long random tokens.
- **AI review:** the server sends readable text to an NVIDIA AI model.
- The model returns a score (0 to 100), a threat type, the reasons and a
  hidden-payload report.
- If the check cannot finish, the message is marked unsafe. The app does not
  guess.
- Scans cover text messages, attachments, video, group chats and call
  transcripts.
- The app also checks live call speech for scam patterns.

### Calls
- Voice calls, video calls and group calls.
- Live scam pattern check during a call.
- Call transcripts can be scanned for scam signs.

### Linked devices
- Link your phone and computer with an in-app QR scanner.
- See each linked device with its name and IP address.
- Log out a linked device from another device.
- Logout on one device does not sign out the other devices.

### Other
- Push notifications.
- Installable as a web app (PWA). Works like a phone app.
- In-app account deletion, with a link sent by email.
- Privacy Policy, Terms of Service and account deletion pages.
- Dark, mobile-first design.

---

## How the scam scan works

1. Your device decrypts the message with your private key.
2. A local rule checks the plain text. If the text has no link, attachment or
   risk word, the app shows a safe result at once.
3. The app sends the readable text to `POST /api/analyze` on our server.
4. The server sends the text to NVIDIA for analysis and returns a JSON
   verdict.
5. The verdict (score, summary, reasons) is saved with the message.

**Important:** The AI review must read the message text. For reviewed messages,
the server sees the text during the check. Do not read this as "full
end-to-end encryption for every message". See [SECURITY.md](SECURITY.md) for
the full picture.

---

## Tech stack

### Front end
| Part | Tool |
|---|---|
| UI library | React 19 |
| Language | TypeScript 5.8 |
| Build tool | Vite 6 |
| Styles | Tailwind CSS 4 |
| Icons | lucide-react |
| Animation | motion |
| QR scan | jsqr |
| QR make | qrcode |
| PDF and file read | pdfjs-dist |
| Markdown | react-markdown |

### Android
- Trusted Web Activity (TWA) wrapper around the live web app.
- Package: `com.aegisguard.app`.
- Camera permission for the in-app QR scanner.
- Push notification support.

### Server
| Part | Tool |
|---|---|
| Runtime | Node.js 22 |
| Web server | Express 4 |
| Language | TypeScript (bundled with esbuild) |
| Security headers | helmet |
| Request limits | express-rate-limit |
| CORS | cors |

### Services
| Need | Service |
|---|---|
| AI scam scan | NVIDIA Nemotron model (`integrate.api.nvidia.com`) |
| Login | Firebase Auth |
| Chat and data | Cloud Firestore |
| Realtime | Firebase Realtime Database |
| Push | Firebase Cloud Messaging |
| Media files | Backblaze B2 (private bucket, S3-compatible) |
| Calls | WebRTC + Jitsi |
| Email | Resend |
| Hosting | GitHub + Render |

### Server routes
- `POST /api/analyze` — scan text and images.
- `POST /api/analyze-call` — scan call transcripts.
- `POST /api/analyze-group` — scan group messages.
- `POST /api/analyze-video` — scan video frames and metadata.
- `POST /api/chat` — AI assistant.
- `GET /api/storage/status` — storage health (public).
- `POST /api/storage/upload` — upload encrypted media to B2.
- `GET /api/storage/b2/...` — download media (token checked).
- `POST /api/push/send` — send push notifications.
- `POST /api/meet/create` — create a call room.
- `POST /api/account-deletion` — start account deletion by email.
- `/api/link/*` — device linking, device list and device logout.

### Testing and checks
- `npm run lint` — TypeScript check.
- `npm run test:rules` — Firestore security rules tests with the Firebase
  emulator and Jest.

---

## Run locally

Copy `.env.example` to `.env.local`. Add your NVIDIA key and Backblaze B2
credentials.

```powershell
npm install
npm run dev
```

Open `http://localhost:3000`.

Check storage at `http://localhost:3000/api/storage/status`. The endpoint is
public and reports health only. It never shows credentials.

Build and start the production bundle:

```powershell
npm run build
npm start
```

---

## Environment variables

| Variable | Use |
|---|---|
| `NVIDIA_API_KEY` | NVIDIA API key (`nvapi-...`). |
| `NVIDIA_API_URL` | NVIDIA chat completions URL. |
| `NVIDIA_MODEL` | Text scan model. |
| `NVIDIA_VISION_MODEL` | Image scan model. |
| `AI_MAX_TOKENS` | Max tokens for an AI reply. |
| `VITE_FIREBASE_DATABASE_URL` | Firebase Realtime Database URL. |
| `VITE_FIREBASE_VAPID_KEY` | Web push certificate key. |
| `FIREBASE_SERVICE_ACCOUNT_JSON` | Firebase service account JSON (server only, one line). |
| `RESEND_API_KEY` | Resend API key for account deletion emails. |
| `DELETION_EMAIL_FROM` | Sender address on a verified domain. |
| `PUBLIC_BASE_URL` | Public site URL used in email links. |
| `B2_KEY_ID` | Backblaze B2 key ID. |
| `B2_APPLICATION_KEY` | Backblaze B2 application key. |
| `B2_BUCKET_NAME` | B2 bucket name. |
| `B2_REGION` | B2 bucket region. |
| `B2_ENDPOINT` | Optional. Defaults to the B2 region endpoint. |
| `APPWRITE_*` | Legacy only. Keeps old file links working. |

Device endpoints return 503 if `FIREBASE_SERVICE_ACCOUNT_JSON` is missing.

---

## Storage: Backblaze B2

B2 is S3-compatible. The Express server talks to it with signed requests. The
bucket stays private. The B2 application key never reaches the browser.

### One-time B2 setup

1. In the Backblaze B2 console, create a **private** bucket (for example,
   `aegis-guard-media`). Note the region, such as `us-west-004`.
2. Create an **application key** with **Read and Write** access, restricted to
   that bucket. Copy the key ID and application key.
3. Set these variables on the server (Render → Environment, or `.env.local`
   for local development):

   ```text
   B2_KEY_ID=...
   B2_APPLICATION_KEY=...
   B2_BUCKET_NAME=aegis-guard-media
   B2_REGION=us-west-004
   ```

4. Redeploy and check `GET /api/storage/status`. You should see
   `"preferred": "b2"`. The authenticated `POST /api/storage/write-test` also
   uploads and deletes a small probe object.

### How uploads work

- The browser encrypts chat attachments and voice notes before sending them to
  `POST /api/storage/upload`. The server stores the locked data in B2.
- Chat media keeps a stable same-origin URL (`/api/storage/b2/...`). The server
  checks the Firebase token before it streams the object back, so old messages
  keep working.
- Status media is not encrypted. The upload response includes a seven-day
  presigned B2 URL, because statuses disappear after 24 hours.
- The bucket needs no public access or CORS rules for this flow.
- Chat media downloads go through Express. On Render's free plan this counts
  toward the 100 GB/month service bandwidth. Status media loads direct from B2
  and does not count.

### Limits and legacy files

Backblaze B2 includes 10 GB of free storage and free egress up to 3× your
stored data. New uploads do not use Firebase Storage.

Deleting a message or status removes its Firestore document, not the B2 object.
Add a B2 lifecycle rule on the `status/` prefix (for example, delete after
2 days). Chat attachments stay in `media/` because old messages may need them.

Firebase Storage stays configured for **read-only legacy media**. Do not delete
the old Firebase Storage bucket (or the old Appwrite bucket) until those files
are migrated. Old Appwrite file links keep working through
`/api/storage/files/...` when the `APPWRITE_*` variables are present.

---

## Render deployment

1. Upload the project to a GitHub repository.
2. In Render, create a Blueprint from the repository.
3. Enter `NVIDIA_API_KEY`, `B2_KEY_ID` and `B2_APPLICATION_KEY` when Render asks.
   Paste the NVIDIA key exactly as shown on build.nvidia.com (it starts with
   `nvapi-`). Do not add quotes, spaces or `Bearer`.
4. Set `B2_BUCKET_NAME` and `B2_REGION` to match your bucket.
5. Deploy the service.

`render.yaml` builds the Vite front end and the Express server together. The
front end goes to `dist`. The server bundle goes to `dist-server`, so server
code is not exposed as a static file.

Firebase Auth and Firestore use the project configured in
`firebase-applet-config.json`.

---

## Project structure

```text
src/
  App.tsx                  Main app and screens
  components/              UI parts (QrScanner, and more)
  services/                Device, keys, storage and scam pattern services
server/
  linkDevice.ts            Device link, list and logout logic
server.ts                  Express server and API routes
public/
  sw.js                    Service worker (offline shell cache)
  manifest.webmanifest     PWA manifest
  icons/                   App icons
  privacy_policy.html      Legal pages
android/                   TWA Android wrapper
tests/                     Firestore rules tests
render.yaml                Render Blueprint
```

---

## Security and honest claims

- Messages, media and attachments are encrypted on your device.
- Your private key stays on your device.
- The AI review needs readable text. For reviewed messages, the text goes to
  our server and then to NVIDIA.
- Status media and AI assistant chats are not encrypted.
- No third-party security audit exists yet.

Read [SECURITY.md](SECURITY.md) for details.

**Do not say:** "Full end-to-end encryption for every message", "military
grade", or "the server can never see your text". These are not true for
messages the AI reviews.

---

## Links

- **Web app:** https://aegis-guard-sjfn.onrender.com
- **Privacy Policy:** https://aegis-guard-sjfn.onrender.com/privacy_policy.html
- **Terms of Service:** https://aegis-guard-sjfn.onrender.com/terms_of_service.html
- **Delete your account:** https://aegis-guard-sjfn.onrender.com/account-deletion.html
- **What we see (data explainer):** https://aegis-guard-sjfn.onrender.com/what_we_see.html
- **Android release guide:** [ANDROID_RELEASE.md](ANDROID_RELEASE.md)
- **Grant one-pager:** [GRANT_ONE_PAGER.pdf](GRANT_ONE_PAGER.pdf)

For security reports, use the Contact & Feedback option in the app.

---

<p align="center"><sub>Aegis Guard · Private by design. Checked before you trust it.</sub></p>
