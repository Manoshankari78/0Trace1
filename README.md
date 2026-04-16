# 0TRACE — Real-Time End-to-End Encrypted Chat Application

## Overview

**0TRACE** is a sophisticated real-time encrypted messaging platform built with modern cryptography standards. It enables secure, private communication between users with complete end-to-end encryption (E2EE), ensuring that the server cannot access or decrypt message content.

### Key Features

- **End-to-End Encryption**: AES-256-GCM encryption with ECDH P-256 key exchange
- **Real-Time Communication**: WebSocket-based instant messaging
- **Multi-Level Authentication**: Email/OTP verification system with password reset capability
- **Multi-Party Messaging**: Support for 1-on-1 direct messages and encrypted group channels
- **Cross-Platform**: Web browser frontend + Python client support
- **Server Transparency**: Server acts as a blind relay — cannot decrypt messages
- **JWT Authentication**: Secure token-based WebSocket connections
- **Responsive Design**: Mobile-friendly UI with dark/light theme support

---

## Project Architecture

### Tech Stack

| Layer | Technology |
|-------|-----------|
| **Frontend** | HTML5, CSS3, JavaScript (SubtleCrypto API) |
| **Backend** | Node.js, Express.js, WebSocket (ws) |
| **Database** | MongoDB with Mongoose ODM |
| **Crypto** | ECDH P-256 + AES-256-GCM |
| **Auth** | JWT, bcryptjs |
| **Python Client** | asyncio, websockets |

---

## Workflow & Data Flow

### 1. **User Authentication Flow**

```
┌─────────────────────────────────────────────────────────────┐
│                    USER REGISTRATION & LOGIN                 │
└─────────────────────────────────────────────────────────────┘

SIGNUP/REGISTER:
  1. User submits: username, email, password
  2. System validates and generates 6-digit OTP
  3. OTP sent to user's email (10-minute expiry)
  4. Server stores pending user in PendingUser collection (TTL index)
  5. Password hashed with bcrypt before storage

EMAIL VERIFICATION:
  1. User submits email + OTP
  2. Server validates OTP against PendingUser record
  3. On success: Move user to User collection, delete from PendingUser
  4. User account is now active and ready for login

LOGIN:
  1. User submits username/email + password
  2. Server validates credentials against User collection
  3. On success: JWT token generated with 30-day expiry
  4. Client stores JWT in localStorage

PASSWORD RESET:
  1. User initiates forgot-password → generates reset token
  2. Reset link sent to email with token
  3. User submits new password
  4. Server validates token and updates password
  5. User can login with new credentials
```

### 2. **End-to-End Encryption & Key Exchange**

```
┌─────────────────────────────────────────────────────────────┐
│           ECDH P-256 KEY EXCHANGE & MESSAGE ENCRYPTION       │
└─────────────────────────────────────────────────────────────┘

KEY PAIR GENERATION (Client-Side):
  1. Browser generates ECDH P-256 key pair (non-extractable private key)
  2. Public key exported as JWK
  3. Public key transmitted to server via WebSocket (announce_key)
  4. Server broadcasts public key to peers during rendezvous

PEER DISCOVERY & HANDSHAKE:
  1. User initiates rendezvous with code (e.g., "ABC123")
  2. First peer: Waits in rendezvous room by code
  3. Second peer: Joins room, server matches peers
  4. Both peers exchange public keys via server
  5. Each peer derives shared secret using ECDH + HKDF

DIRECT MESSAGE ENCRYPTION:
  1. Sender: Derives shared key via ECDH(sender_private, recipient_public)
  2. Sender: Generates random nonce (IV)
  3. Sender: Encrypts message: AES-256-GCM(plaintext, derivedKey, IV)
  4. Sender: Transmits ciphertext + IV to server
  5. Server: Blind relay (cannot decrypt) — forwards to recipient
  6. Recipient: Derives same shared key via ECDH(recipient_private, sender_public)
  7. Recipient: Decrypts: AES-256-GCM.decrypt(ciphertext, sameKey, IV)

GROUP MESSAGING:
  1. Group created with shared group key (distributed out-of-band or via key agreement)
  2. Messages encrypted with group key: AES-256-GCM(plaintext, groupKey, IV)
  3. Sender broadcasts ciphertext to all group members
  4. All members decrypt using same group key
```

### 3. **WebSocket Message Types & Server Routing**

```
┌─────────────────────────────────────────────────────────────┐
│              WEBSOCKET MESSAGE PROTOCOL (JSON)               │
└─────────────────────────────────────────────────────────────┘

FROM CLIENT TO SERVER:

1. announce_key
   - Purpose: Share ECDH public key with the server
   - Fields: { type, publicKey (JWK), username }
   - Processed: Server stores public key in client session

2. rendezvous_request
   - Purpose: Initiate 1-on-1 encrypted connection setup
   - Fields: { type, code }
   - Logic: 
     * First client: Waits in rendezvous room by code
     * Second client: Matches with waiting peer, exchange public keys
     * Server: Cannot decrypt — only relays key material

3. direct_message
   - Purpose: Send encrypted 1-on-1 message
   - Fields: { type, targetSessionId, ciphertext, iv }
   - Server: Blind relay to target session

4. join_group_channel
   - Purpose: Subscribe to group messaging channel
   - Fields: { type, groupId }
   - Server: Adds session to group subscribers set

5. group_message
   - Purpose: Broadcast encrypted message to group
   - Fields: { type, groupId, ciphertext, iv }
   - Server: Broadcasts to all group members except sender

FROM SERVER TO CLIENT:

1. welcome
   - Sent: On successful WebSocket connection
   - Fields: { type, sessionId (UUID), username }

2. server_notification
   - Purpose: Inform client of server events
   - Fields: { type, message }
   - Examples: "Waiting for peer", "Joined group"

3. user_joined
   - Purpose: Announce peer connection for rendezvous
   - Fields: { type, sessionId, username, publicKey (JWK) }

4. user_left
   - Purpose: Notify peer disconnection
   - Fields: { type, sessionId }

5. direct_message
   - Purpose: Relay encrypted message from sender
   - Fields: { type, fromSessionId, ciphertext, iv }

6. group_message
   - Purpose: Relay encrypted message to group
   - Fields: { type, groupId, fromSessionId, ciphertext, iv }

7. error
   - Purpose: Communicate errors to client
   - Fields: { type, message }
```

### 4. **Server-Side Session Management**

```
┌─────────────────────────────────────────────────────────────┐
│              SERVER STATE & CLIENT TRACKING                  │
└─────────────────────────────────────────────────────────────┘

clients (Map<sessionId, clientInfo>):
  - sessionId: UUID assigned at connection
  - ws: WebSocket connection object
  - publicKey: Client's ECDH public key (JWK)
  - username: Display name for the user
  - Status: Active connections only; cleaned up on disconnect

rendezvousRooms (Map<code, sessionId>):
  - code: User-provided meeting code (e.g., "ABC123")
  - sessionId: First peer waiting in the room
  - Logic: When second peer joins, match and exchange keys
  - Cleanup: Room deleted after successful match

groupChannels (Map<groupId, Set<sessionId>>):
  - groupId: Group identifier
  - Set<sessionId>: Active subscribers to this group
  - Logic: Messages broadcast to all members except sender
  - Cleanup: Removed when no subscribers remain
```

---

## File Structure & Components

```
0trace/
├── server.js                    # Main Express + WebSocket server
├── client.py                    # Python WebSocket client (JWT auth)
├── package.json                 # Node.js dependencies
├── requirements.txt             # Python dependencies
├── .env                         # Environment variables (MongoDB URI, JWT secret, SMTP)
│
├── controllers/
│   └── authController.js        # Auth logic: register, login, OTP verify, password reset
│
├── models/
│   ├── User.js                  # Mongoose schema: verified users
│   └── PendingUser.js           # Mongoose schema: OTP-pending registrations (TTL: 10 min)
│
├── routes/
│   └── auth.js                  # Express routes for /api/auth endpoints
│
├── utils/
│   └── sendEmail.js             # Nodemailer integration (dev mock + SMTP)
│
└── public/                      # Frontend SPA
    ├── index.html               # Main chat interface
    ├── login.html               # Login page
    ├── signup.html              # Registration page
    ├── verify.html              # OTP verification page
    ├── forgot-password.html      # Password recovery request
    ├── reset-password.html       # Password reset form
    ├── app.js                   # Frontend logic: crypto, chat, WebSocket
    └── style.css                # Responsive UI styles
```

---

## Detailed Component Descriptions

### **client.py** (Python Client)

**Purpose**: Demonstrates how to interact with the 0TRACE WebSocket server from a Python application.

**Key Capabilities**:
- JWT-authenticated WebSocket connection via query parameter
- Receives encrypted relay blobs (AES-256-GCM ciphertext)
- Display system notifications (peer joins, messages)
- Plaintext message sending for testing
- Error handling and graceful disconnection

**Current Limitations**:
- Does NOT perform ECDH key derivation (placeholder only)
- Cannot decrypt messages without implementing P-256 ECDH
- Requires `cryptography` library for full E2EE support

**Usage**:
```bash
python client.py --token <JWT_TOKEN> --host localhost --port 3000
```

**Example Message Types Handled**:
- `welcome`: Session ID and auth confirmation
- `user_joined`: Peer connection notification
- `direct_message`: Encrypted message (ciphertext shown, not decrypted)
- `group_message`: Group message notification
- `error`: Protocol errors

---

### **server.js** (Node.js Backend)

**Purpose**: Core server managing authentication, WebSocket routing, and message relaying.

**Key Responsibilities**:
1. **Authentication**: JWT token verification from login endpoint
2. **Session Management**: Track connected clients with UUID session IDs
3. **Key Exchange Coordination**: Facilitate ECDH public key transfer via rendezvous
4. **Message Routing**: Blind relay of encrypted messages (1-on-1 and group)
5. **Group Management**: Subscribe/unsubscribe from encrypted group channels
6. **Connection Cleanup**: Remove stale sessions and close WebSocket gracefully

**Database Connections**:
- MongoDB via Mongoose for user persistence
- Automatic cleanup of TTL-indexed PendingUser records

---

### **authController.js** (Authentication Logic)

**Key Functions**:

| Function | Endpoint | Purpose |
|----------|----------|---------|
| `register` | `POST /api/auth/register` | Create user → generate OTP → send email |
| `verifyOTP` | `POST /api/auth/verify` | Validate OTP → create User document → delete PendingUser |
| `resendOTP` | `POST /api/auth/resend-otp` | Generate new OTP → extend expiry → resend email |
| `login` | `POST /api/auth/login` | Validate credentials → generate JWT token |
| `forgotPassword` | `POST /api/auth/forgotpassword` | Generate reset token → send reset link |
| `resetPassword` | `PUT /api/auth/resetpassword/:resettoken` | Validate token → update password |

**Security Features**:
- bcryptjs hashing with salt factor 10
- OTP 10-minute expiry with TTL index
- JWT tokens with 30-day default expiry
- Password reset tokens with expiration
- Email verification before account activation

---

### **app.js** (Frontend Application)

**Responsibilities**:
1. **Crypto Initialization**: Generate ECDH P-256 key pair on page load
2. **WebSocket Connection**: Establish JWT-authenticated connection
3. **Key Exchange**: Manage public key announcement and peer discovery
4. **Message Encryption/Decryption**: AES-256-GCM operations
5. **UI Management**: Render chat interface, user list, groups
6. **State Management**: Track peers, messages, groups, message history
7. **Theme Management**: Dark/light mode toggle with localStorage persistence
8. **Mobile Responsiveness**: Adaptive layout for desktop, tablet, mobile

**Core Data Structures**:
```javascript
peers:              Map<sessionId, {username, publicKeyJWK, derivedKey}>
groups:             Map<groupCode, {name, groupKey}>
messageHistories:   Map<chatId, Array<{sender, text, isOwn, timestamp}>>
unreadCounts:       Map<chatId, count>
currentChatContext: {type, id}  // 'global', 'peer', or 'group'
```

---

## Setup & Installation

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

## Security Considerations

### **Encryption Strength**
- ECDH P-256: 128-bit security level (NIST standards)
- AES-256-GCM: 256-bit symmetric key, authenticated encryption

### **Key Material**
- Private keys: **Never leave the client** (non-extractable in SubtleCrypto)
- Public keys: Shared freely via server (required for ECDH)
- Shared secrets: Derived via HKDF, used only for AES-256-GCM

### **Authentication & Authorization**
- JWT tokens: Verified on WebSocket connection
- Passwords: Hashed with bcrypt (salt factor 10)
- OTP emails: 10-minute window, single-use, TTL-indexed cleanup
- Token expiry: 30 days (configurable)

### **Server Blind to Content**
- Server cannot decrypt messages (no access to shared secrets)
- Ciphertext + IV relay only
- Message integrity: AES-256-GCM includes authentication

### **Defense Against Common Attacks**
| Attack | Mitigation |
|--------|-----------|
| Man-in-the-Middle (MITM) | HTTPS/WSS + ECDH forward secrecy |
| Replay | AES-256-GCM with unique IV per message |
| Brute Force Passwords | bcrypt salt factor + rate limiting (can add) |
| Session Hijacking | JWT expiry + non-extractable keys |
| SQL/NoSQL Injection | Mongoose schema validation + parameterized queries |

---

## API Endpoints

### **Authentication Routes** (`/api/auth`)

| Method | Endpoint | Body | Response |
|--------|----------|------|----------|
| POST | `/register` | `{username, email, password}` | `{success, message}` |
| POST | `/verify` | `{email, otp}` | `{success, message}` |
| POST | `/resend-otp` | `{email}` | `{success, message}` |
| POST | `/login` | `{email/username, password}` | `{success, token, username}` |
| POST | `/forgotpassword` | `{email}` | `{success, message}` |
| PUT | `/resetpassword/:resettoken` | `{password}` | `{success, message}` |

### **WebSocket Connection**

```
URL: ws://localhost:3000?token=<JWT_TOKEN>
Protocol: JSON-based message exchange
Session Timeout: Automatic cleanup when disconnected
```

---

## Development Roadmap

### **Current Features**
✅ User registration with email OTP verification  
✅ JWT authentication with WebSocket  
✅ ECDH P-256 key exchange coordination  
✅ AES-256-GCM encryption (client-side)  
✅ 1-on-1 encrypted messaging  
✅ Group channel support  
✅ Password reset flow  
✅ Responsive mobile UI  
✅ Dark/light theme toggle  

### **Future Enhancements**
- [ ] Rate limiting on auth endpoints (brute-force prevention)
- [ ] Message read receipts
- [ ] Voice/video call signaling
- [ ] Message history (E2EE with client-side storage)
- [ ] File sharing (encrypted chunks)
- [ ] User profiles and avatars
- [ ] Multi-device support (sync via encrypted cloud storage)
- [ ] Admin dashboard for moderation
- [ ] Python client ECDH support (full crypto interop)

---

## Troubleshooting

### **WebSocket Connection Fails**
- ✓ Verify server is running: `npm start`
- ✓ Check JWT token validity (30-day expiry)
- ✓ Ensure WebSocket URL includes token: `ws://host?token=...`
- ✓ Check browser console for auth errors

### **OTP Email Not Received**
- ✓ Check SMTP configuration in `.env`
- ✓ If using dev mock: Check server console for OTP (printed as mock)
- ✓ Verify email address during signup (typo check)
- ✓ Check spam/promotions folder

### **MongoDB Connection Error**
- ✓ Verify MongoDB service is running: `mongod`
- ✓ Check `MONGO_URI` in `.env` (syntax: `mongodb://[user:pass@]host:port/dbname`)
- ✓ Ensure database credentials are correct
- ✓ Test connection: `mongo <MONGO_URI>`

### **Crypto Errors (SubtleCrypto)**
- ✓ Use HTTPS in production (SubtleCrypto requires secure context)
- ✓ Verify browser supports SubtleCrypto (Chrome 37+, Firefox 34+, Safari 11+)
- ✓ Check private key is non-extractable (cannot export)

---

## License

MIT License — See LICENSE file for details.

---

## Contact & Support

For questions or issues, please refer to the inline code documentation or open an issue in the repository.

**Author**: 0TRACE Development Team  
**Version**: 1.0.0  
**Last Updated**: April 2026
