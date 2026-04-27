# 0TRACE — Real-Time End-to-End Encrypted Chat Application

## Overview

**0TRACE** is a real-time encrypted chat prototype built with WebSocket transport, AES-256-GCM encryption, and derived session/group keys. The application demonstrates secure messaging where the server relays ciphertext but does not decrypt message content.

### Key Features

- **End-to-End Encryption**: AES-256-GCM ensures confidentiality and message integrity.
- **Secure Key Agreement**: ECDH P-256 establishes shared keys for direct chats.
- **Real-Time Communication**: WebSockets provide instant messaging.
- **JWT Authentication**: WebSocket and API access are secured with JWT.
- **Email Verification**: OTP-based signup and verification workflow.
- **Encrypted Group Chat**: Shared group codes derive a common AES key.
- **Encrypted Persistence**: Messages are stored encrypted in MongoDB.
- **Python Client Demo**: Basic JWT-authenticated WebSocket client included.

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| **Frontend** | HTML5, CSS3, JavaScript (SubtleCrypto API) |
| **Backend** | Node.js, Express.js, WebSocket (`ws`) |
| **Database** | MongoDB with Mongoose |
| **Crypto** | ECDH P-256, AES-256-GCM, SHA-256 |
| **Auth** | JWT, bcryptjs |
| **Python Client** | `websockets`, `asyncio` |

---

## Project Summary

This repository implements a secure messaging prototype with:

- User registration, email OTP verification, login, and password recovery.
- JWT-based authentication for REST and WebSocket access.
- Real-time secure 1-on-1 messaging with ECDH-derived AES keys.
- Encrypted group chat using pre-shared group codes.
- Server-side storage of encrypted messages and group metadata.

---

## How It Works

### 1. Authentication Flow

- Users register with username, email, and password.
- The server creates a pending registration with a 6-digit OTP.
- Users verify their email and OTP to create an account.
- On login, users receive a JWT token.
- The frontend stores the JWT in localStorage and uses it to authenticate WebSocket connections.

### 2. WebSocket Session Management

- The frontend connects to the server using `ws://<host>?token=<JWT>`.
- The server validates the JWT and assigns a unique `sessionId`.
- Each user connection is tracked in memory while active.
- The server stores the user's public ECDH key and username for routing.

### 3. Direct Chat Encryption

- The frontend generates an ECDH P-256 key pair using Web Crypto.
- The client sends its public key to the server via `announce_key`.
- For direct chat, a rendezvous code is used to match two peers.
- The server shares public keys between matched peers.
- Each peer derives the same AES-256 shared key using ECDH.
- Messages are encrypted locally with AES-256-GCM and sent to the server.
- The server relays ciphertext and IV to the recipient without decrypting.

### 4. Group Chat Encryption

- A group is joined or created with a shared group code.
- The browser derives the group AES key by hashing the code with SHA-256.
- The client subscribes to the server's group routing channel.
- Messages are encrypted with AES-256-GCM using the group key.
- The server broadcasts ciphertext to group members.
- Members decrypt the payload locally with the shared group key.

### 5. Persistence

- Encrypted messages are saved in MongoDB in the `Message` collection.
- Group metadata is saved in MongoDB in the `Group` collection.
- Message documents include `type`, `sender`, `target`, `ciphertext`, `iv`, and `timestamp`.
- This means the server does have encrypted history data.

---

## WebSocket Protocol

### Client-to-server message types

- `announce_key`: share public ECDH key and username.
- `rendezvous_request`: request peer matching.
- `direct_message`: send encrypted direct chat data.
- `join_group_channel`: subscribe to a secure group channel.
- `group_message`: broadcast encrypted group data.

### Server-to-client message types

- `welcome`: confirms connection and provides `sessionId`.
- `server_notification`: sends informational messages.
- `user_joined`: announces peer handshake information.
- `user_left`: notifies peer disconnection.
- `direct_message`: relayed encrypted direct message.
- `group_message`: relayed encrypted group message.
- `error`: sends error details.

---

## Repository Structure

```
0trace/
├── server.js
├── client.py
├── package.json
├── requirements.txt
├── Workflow
├── controllers/
│   └── authController.js
├── models/
│   ├── Group.js
│   ├── Message.js
│   ├── PendingUser.js
│   └── User.js
├── routes/
│   └── auth.js
├── utils/
│   └── sendEmail.js
└── public/
    ├── app.js
    ├── index.html
    ├── login.html
    ├── signup.html
    ├── verify.html
    ├── forgot-password.html
    ├── reset-password.html
    └── style.css
```

---

## Current Behavior and Limitations

### What works well

- Secure user registration with email OTP verification.
- Login and JWT issuance for authenticated WebSocket connections.
- Real-time encrypted 1-on-1 chat using ECDH P-256 key exchange.
- Encrypted group chat with shared group code key derivation.
- Server relays ciphertext only and stores encrypted messages in MongoDB.
- Local browser persistence of chat history and group membership for the same browser.

### What still needs improvement

- The frontend does not replay server-side encrypted history after a fresh login on a different browser or after clearing localStorage.
- Peer connections and contacts are ephemeral; they are recreated per session and not stored as a permanent contact list.
- Group membership is restored only from localStorage, not from server-side group records.
- The application does not currently support fetching or decrypting saved history from the server.

### Why this matters

- The server does have encrypted history data in MongoDB.
- The limitation is in the client workflow, not in server storage.
- Because the client only restores local browser state, history is not available on a new device or if localStorage is removed.

### Example: Three users

1. **Alice** signs up, verifies via OTP, and logs in.
2. **Bob** does the same and uses a rendezvous code to establish a secure direct channel with Alice.
3. **Carol** joins the same group channel using a shared group code.
4. Alice and Bob exchange AES-256-GCM encrypted direct messages.
5. Carol receives group messages encrypted with the shared group key.
6. If Alice refreshes the browser, her local group and chat state are restored from `localStorage`, but a fresh login from another browser would not replay the server-side history.

---

## Setup & Installation Instructions

### **Prerequisites**
- Node.js v16+ and npm
- MongoDB (local or Atlas cloud)
- Python 3.8+ (for client.py)
- SMTP server credentials (or use dev mock)

### **Backend Setup**

1. **Install dependencies**:
   ```bash
   npm install
   ```

2. **Configure environment** (create `.env`):
   ```env
   # MongoDB
   MONGO_URI=mongodb://localhost:27017/0trace
   
   # JWT
   JWT_SECRET=your_super_secret_key_here
   JWT_EXPIRE=30d
   
   # Email (SMTP)
   SMTP_HOST=smtp.gmail.com
   SMTP_PORT=587
   SMTP_USER=your-email@gmail.com
   SMTP_PASS=your-app-password
   
   # Server
   PORT=3000
   NODE_ENV=development
   ```

3. **Start MongoDB**:
   ```bash
   mongod
   ```

4. **Run server**:
   ```bash
   npm start       # Production mode
   npm run dev     # Development with auto-reload (nodemon)
   ```

   Server runs on `http://localhost:3000`

### **Frontend Access**
- Open browser to `http://localhost:3000`
- Redirects to login page if not authenticated
- Create account → verify OTP → login → access chat interface

### **Python Client Setup**

1. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

2. **Get JWT token** from web login, then connect:
   ```bash
   python client.py --token "eyJhbGc..." --host localhost --port 3000
   ```

---

## 🎯 Project Highlights

- This project demonstrates secure real-time chat using modern cryptography.
- Client-side encryption means the server only ever sees ciphertext.
- Core cryptography: ECDH P-256 for shared key derivation and AES-256-GCM for message encryption.
- The main future improvement is adding frontend history replay and session restoration.

For a review summary, also see the separate `Workflow` file included in the repository.

---
## Contact & Support

For questions or issues, please refer to the inline code documentation or open an issue in the repository.

**Author**: 0TRACE Development Team  
**Version**: 1.0.0  
**Last Updated**: April 2026
