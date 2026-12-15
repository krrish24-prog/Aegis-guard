# Aegis Guard — Security Overview

This page describes how Aegis Guard protects data. It is written for
investors, partners, and security reviewers. It states what the product does
today and what it does not claim.

## Short summary

- Messages, media, and attachments are encrypted on the user's device.
- Data is encrypted in transit (HTTPS) and at rest.
- Each user's private key stays on their device. Aegis Guard does not hold it.
- AI threat review needs readable text. For a reviewed message, the text goes
  to our server and then to our AI provider, NVIDIA.
- Aegis Guard does **not** claim full end-to-end encryption for AI-reviewed
  messages. The server can read the text that it reviews.

## How encryption works

| Step | What happens | Where |
|---|---|---|
| Account keys | The browser makes an RSA-OAEP 2048 key pair. The private key stays in browser storage. The public key is saved in Firestore. | Device |
| Message key | Each message gets a random AES-GCM 256 key. | Device |
| Key lock | The message key is encrypted with the public key of each recipient (RSA-OAEP). | Device |
| Message save | Firestore stores ciphertext (`content`, `encryptedText`), the IV, and the locked key for each recipient. | Firestore |
| Attachments | The browser encrypts files, images, and voice notes before upload. | Backblaze B2 |
| Read | The recipient's browser opens the message key with the private key and decrypts the message. | Device |

## What is stored where

| Data | Where | Readable by the service? |
|---|---|---|
| Message text (encrypted chats) | Firestore, as ciphertext | No, until AI review |
| Attachments and voice notes | Backblaze B2, as ciphertext | No, until AI review |
| User keys | Public key in Firestore; private key on the device only | No |
| Chat list preview | Firestore, short type label only ("New message", "Photo", "File") | Label only |
| AI verdict (score, summary, points) | Firestore, with the message | Yes |
| API keys (NVIDIA, Backblaze B2) | Server environment only | Server only |
| AI review cache | Server memory, up to 10 minutes | Server only |

The app does not save plain message text, plain reply previews, or plain AI
explanations to Firestore. The server does not write message text to a
database.

## Data flow of the safety check

1. The device decrypts the message with the private key.
2. A local rule checks short plain text. If the text has no link, attachment,
   or risk word, the app shows a safe verdict at once. The model review still
   runs on the server to confirm it.
3. The app sends the readable text (and, for attachments, the image data or
   extracted file text) to `POST /api/analyze` on our server.
4. The server sends the text to NVIDIA (`integrate.api.nvidia.com`) for
   analysis and returns a JSON verdict.
5. The server keeps the verdict in memory for up to 10 minutes so the sender
   and each recipient do not pay for the same check twice.
6. The verdict is saved with the message in Firestore.

Call analysis (`/api/analyze-call`) sends the call transcript through the same
path. Threat explanations (`/api/threat-explain`) also send the message text.

NVIDIA processes the request under its own API terms.

## What we do not claim

- Full end-to-end encryption for messages that get an AI review.
- Zero knowledge of message text that our server reviews.
- Encryption of status media.
- Encryption of AI assistant chats. The assistant must read those messages, so
  they are stored as plain text.
- Encryption of the AI verdict. The score and summary are stored in plain text
  with the message.

## Known limits and next steps

- **Link-only review.** The device can pull out links, domains, and file
  metadata and send only those to the server. The server never sees the
  message text. This is the planned next step.
- **AI review consent.** Add a clear opt-in for AI review in the app.
- **Call transcripts.** Transcripts go to the server in plain text today.
- **Rate limits and access.** The AI routes have a rate limit of 20 requests
  per minute per client.
- **Independent review.** No third-party security audit exists yet.

## Contact

Report a security problem through the Contact & Feedback option in the app.
