# Whisper — Ephemeral End-to-End Encrypted Enterprise Chat

Whisper is a full-stack, real-time disappearing-message web application built for internal team communication with zero residual data footprint. Messages are encrypted client-side using **AES-GCM (256-bit)** before transmission and feature **asymmetric expiration timers**—starting immediately on send for the sender and only upon message open for the recipient.

**Live Deployment:** https://whisper-chat-36t4.onrender.com

## Key Features
- **Client-Side End-to-End Encryption (E2EE):** Uses the browser's Web Crypto API (`AES-GCM` with SHA-256 derived room keys and 96-bit random IVs). The server and database store only Base64 ciphertext (`iv:ciphertext`).
- **Asymmetric Disappearing Timers:** Senders choose per-contact or per-message lifespans (`5s`, `10s`, `30s`, `1m`, `5m`, custom, or permanent). The sender's countdown begins on send, while the recipient's countdown starts only when they open the conversation.
- **View-Once Media & File Attachments:** Supports image and file uploads via Multer with automatic disk cleanup (`fs.unlink`) upon expiration, view-once close, or chat wipe.
- **Cross-Browser Real-Time Sync:** Powered by Socket.io for instant message delivery, room-level chat wipes, and global "Vanish All" purges.
- **Two-Tier Role-Based Access Control (RBAC):**
  - **Whisper Super Admin (`WHISPER-HQ`):** Manages global platform policies (sign-ups, uploads, view-once permissions, file size limits), audit logs, company admins, and all tenants.
  - **Company Admin (e.g., `WH-1001`):** Manages employees, account suspensions, and password resets scoped strictly to their own organization.

## Tech Stack
- **Frontend:** HTML5, CSS3, Vanilla JavaScript (ES6+), Web Crypto API (`crypto.subtle`)
- **Backend:** Node.js, Express.js, Socket.io
- **Database:** MongoDB Atlas with Mongoose & TTL (`expireAfterSeconds`) auto-cleanup indexes
- **Auth & Storage:** JWT (`jsonwebtoken`), `bcryptjs`, `multer`
- **Hosting:** Render (Web Service)

## Local Setup
1. Clone the repository:
   ```bash
   git clone [https://github.com/piyushbharade/whisper-chat.git](https://github.com/piyushbharade/whisper-chat.git)
   cd whisper-chat
