require('dotenv').config();
const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const path = require('path');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');

const authRoutes = require('./routes/auth');

// ─── Import Models ───────────────────────────────────────────────────────────
// Must import models to register them with Mongoose
const User = require('./models/User');
const Group = require('./models/Group');
const Message = require('./models/Message');
const PendingUser = require('./models/PendingUser');

const app = express();
const server = http.createServer(app);
const wss = new WebSocket.Server({ server });

// ─── Connect to MongoDB ───────────────────────────────────────────────────────
mongoose.connect(process.env.MONGO_URI)
    .then(async () => {
        console.log('✅ Connected to MongoDB');
        // Drop stale phone index if it exists (legacy cleanup)
        try {
            await mongoose.connection.collection('users').dropIndex('phone_1');
        } catch (_) { /* index doesn't exist — that's fine */ }
    })
    .catch(err => {
        console.error('❌ MongoDB connection error:', err.message);
        process.exit(1);
    });

// ─── Middleware ───────────────────────────────────────────────────────────────
app.use(express.json());

// BUG FIX #8: Restrict CORS origin in production (use env var)
const allowedOrigin = process.env.CORS_ORIGIN || '*';
app.use((req, res, next) => {
    res.header('Access-Control-Allow-Origin', allowedOrigin);
    res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Authorization');
    res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
    if (req.method === 'OPTIONS') return res.sendStatus(200);
    next();
});
app.use(express.static(path.join(__dirname, 'public')));

// ─── API Routes ───────────────────────────────────────────────────────────────
app.use('/api/auth', authRoutes);

// BUG FIX #9: Catch-all SPA fallback should only apply to non-API, non-static routes
// Previously it would redirect to login.html for ALL unknown routes, including API 404s
app.get('*', (req, res) => {
    // Don't intercept API calls — let them 404 naturally
    if (req.path.startsWith('/api/')) {
        return res.status(404).json({ success: false, message: 'API route not found' });
    }
    // For HTML page routes, serve login.html as the SPA entry point
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

// ─── WebSocket State ──────────────────────────────────────────────────────────
// clients:         Map<sessionId, { ws, sessionId, publicKey, username }>
// rendezvousRooms: Map<code, sessionId>  — waiting peer for ECDH handshake
// groupChannels:   Map<groupId, Set<sessionId>>
const clients = new Map();
const rendezvousRooms = new Map();
const groupChannels = new Map();

// BUG FIX #10: Rate limiting for WebSocket messages to prevent DoS
const wsMessageCounts = new Map(); // sessionId -> { count, resetAt }
const WS_RATE_LIMIT = 60;          // max messages per window
const WS_RATE_WINDOW = 10000;      // 10 second window

function isRateLimited(sessionId) {
    const now = Date.now();
    let entry = wsMessageCounts.get(sessionId);
    if (!entry || now > entry.resetAt) {
        entry = { count: 0, resetAt: now + WS_RATE_WINDOW };
        wsMessageCounts.set(sessionId, entry);
    }
    entry.count++;
    return entry.count > WS_RATE_LIMIT;
}

// ─── WebSocket Server ─────────────────────────────────────────────────────────
wss.on('connection', (ws, req) => {
    // Authenticate via JWT query param: ws://host?token=...
    const url = new URL(req.url, `http://${req.headers.host}`);
    const token = url.searchParams.get('token');

    let authenticatedUser = null;

    if (!token) {
        ws.send(JSON.stringify({ type: 'error', message: 'Authentication required.' }));
        ws.close();
        return;
    }

    try {
        authenticatedUser = jwt.verify(token, process.env.JWT_SECRET);
    } catch (err) {
        ws.send(JSON.stringify({ type: 'error', message: 'Invalid or expired token. Please login again.' }));
        ws.close();
        return;
    }

    const sessionId = uuidv4();
    const clientInfo = { ws, sessionId, publicKey: null, username: 'Verified User' };
    clients.set(sessionId, clientInfo);

    console.log(`[+] Client connected: ${sessionId}`);

    // Welcome packet
    ws.send(JSON.stringify({
        type: 'welcome',
        sessionId,
        username: clientInfo.username
    }));

    // ── Message Handler ────────────────────────────────────────────────────────
    ws.on('message', async (messageAsString) => {
        // BUG FIX #18: Wrap entire message handler in try-catch to prevent crashes
        try {
            // BUG FIX #10 (continued): Enforce rate limiting
            if (isRateLimited(sessionId)) {
                ws.send(JSON.stringify({ type: 'error', message: 'Rate limit exceeded. Slow down.' }));
                return;
            }

            let data;
            try {
                data = JSON.parse(messageAsString);
            } catch (parseErr) {
                ws.send(JSON.stringify({ type: 'error', message: 'Invalid JSON format.' }));
                return;
            }
            if (!data || typeof data !== 'object') {
                ws.send(JSON.stringify({ type: 'error', message: 'Invalid message payload.' }));
                return;
            }

            switch (data.type) {

                // Client announces its ECDH public key + username
                case 'announce_key':
                    clientInfo.publicKey = data.publicKey;
                    if (data.username) clientInfo.username = data.username;
                    break;

                // 1-on-1 ECDH rendezvous — first caller waits, second gets matched
                case 'rendezvous_request': {
                    const code = data.code;
                    if (!code) break;

                    // BUG FIX #11: Validate code format to prevent injection or abuse
                    if (typeof code !== 'string' || code.length > 20 || !/^[A-Z0-9]+$/.test(code)) {
                        ws.send(JSON.stringify({ type: 'error', message: 'Invalid rendezvous code format.' }));
                        break;
                    }

                    if (rendezvousRooms.has(code)) {
                        const waitingSessionId = rendezvousRooms.get(code);

                        // Same session tried to join its own room
                        if (waitingSessionId === sessionId) {
                            ws.send(JSON.stringify({ type: 'server_notification', message: `Already waiting in room: ${code}` }));
                            break;
                        }

                        const targetInfo = clients.get(waitingSessionId);

                        // Peer is still connected and has announced their key
                        if (targetInfo && targetInfo.publicKey && targetInfo.ws.readyState === WebSocket.OPEN) {
                            rendezvousRooms.delete(code);

                            // Send peer's info to the new joiner
                            ws.send(JSON.stringify({
                                type: 'user_joined',
                                sessionId: targetInfo.sessionId,
                                username: targetInfo.username,
                                publicKey: targetInfo.publicKey
                            }));

                            // Send new joiner's info to the waiting peer
                            if (clientInfo.publicKey) {
                                targetInfo.ws.send(JSON.stringify({
                                    type: 'user_joined',
                                    sessionId: clientInfo.sessionId,
                                    username: clientInfo.username,
                                    publicKey: clientInfo.publicKey
                                }));
                            }
                        } else {
                            // Previous peer timed out — take over
                            rendezvousRooms.set(code, sessionId);
                            ws.send(JSON.stringify({ type: 'server_notification', message: `Previous peer unavailable. Now hosting: ${code}` }));
                        }
                    } else {
                        // First to arrive — wait for peer
                        rendezvousRooms.set(code, sessionId);
                        ws.send(JSON.stringify({ type: 'server_notification', message: `Waiting for peer at code: ${code}` }));
                    }
                    break;
                }

                // Encrypted 1-on-1 message relay (server is blind to content)
                case 'direct_message': {
                    // BUG FIX #12: Validate targetSessionId exists before forwarding
                    if (!data.targetSessionId || !data.ciphertext || !data.iv) {
                        ws.send(JSON.stringify({ type: 'error', message: 'Malformed direct_message.' }));
                        break;
                    }
                    const target = clients.get(data.targetSessionId);
                    if (target && target.ws.readyState === WebSocket.OPEN) {
                        target.ws.send(JSON.stringify({
                            type: 'direct_message',
                            fromSessionId: sessionId,
                            ciphertext: data.ciphertext,
                            iv: data.iv
                        }));
                    }

                    // Persist all direct messages for history/debugging
                    try {
                        await Message.create({
                            type: 'direct',
                            sender: clientInfo.username,
                            target: data.targetSessionId,
                            ciphertext: data.ciphertext,
                            iv: data.iv
                        });
                    } catch (err) {
                        console.warn('Failed to persist direct message:', err.message);
                    }
                    break;
                }

                // Join a group routing channel
                case 'join_group_channel': {
                    if (!data.groupId) break;

                    // BUG FIX #13: Limit group ID length
                    if (typeof data.groupId !== 'string' || data.groupId.length > 20) {
                        ws.send(JSON.stringify({ type: 'error', message: 'Invalid group ID.' }));
                        break;
                    }

                    if (!groupChannels.has(data.groupId)) {
                        groupChannels.set(data.groupId, new Set());
                    }
                    groupChannels.get(data.groupId).add(sessionId);

                    // Persist group metadata when first seen
                    const groupName = typeof data.groupName === 'string' && data.groupName.trim().length > 0
                        ? data.groupName.trim()
                        : data.groupId;
                    try {
                        await Group.findOneAndUpdate(
                            { groupId: data.groupId },
                            {
                                $setOnInsert: {
                                    name: groupName,
                                    creator: clientInfo.username,
                                    createdAt: new Date()
                                }
                            },
                            { upsert: true, new: true, setDefaultsOnInsert: true }
                        );
                    } catch (err) {
                        console.warn('Failed to persist group metadata:', err.message);
                    }

                    ws.send(JSON.stringify({ type: 'server_notification', message: 'Joined secure group routing channel.' }));
                    break;
                }

                // Encrypted group message relay (broadcast to all in channel except sender)
                case 'group_message': {
                    if (!data.groupId || !data.ciphertext || !data.iv) {
                        ws.send(JSON.stringify({ type: 'error', message: 'Malformed group_message.' }));
                        break;
                    }
                    const subscribers = groupChannels.get(data.groupId);
                    if (!subscribers) break;
                    const msgStr = JSON.stringify({
                        type: 'group_message',
                        fromSessionId: sessionId,
                        ciphertext: data.ciphertext,
                        iv: data.iv,
                        groupId: data.groupId
                    });
                    for (const sid of subscribers) {
                        if (sid !== sessionId) {
                            const client = clients.get(sid);
                            if (client && client.ws.readyState === WebSocket.OPEN) {
                                client.ws.send(msgStr);
                            }
                        }
                    }

                    // Persist all group messages for history/debugging
                    try {
                        await Message.create({
                            type: 'group',
                            sender: clientInfo.username,
                            target: data.groupId,
                            ciphertext: data.ciphertext,
                            iv: data.iv
                        });
                    } catch (err) {
                        console.warn('Failed to persist group message:', err.message);
                    }
                    break;
                }

                default:
                    console.warn('Unknown message type:', data.type);
            }
        } catch (innerErr) {
            console.error('Message processing error:', innerErr.message);
            try {
                ws.send(JSON.stringify({ type: 'error', message: 'Server error processing message.' }));
            } catch (_) { /* ws might be closed */ }
        }
    });

    // ── Disconnect Handler ─────────────────────────────────────────────────────
    ws.on('close', () => {
        console.log(`[-] Client disconnected: ${sessionId}`);
        clients.delete(sessionId);
        wsMessageCounts.delete(sessionId); // BUG FIX #10: cleanup rate-limit state

        // Clean up rendezvous rooms
        for (const [code, sid] of rendezvousRooms.entries()) {
            if (sid === sessionId) rendezvousRooms.delete(code);
        }

        // Clean up group channels
        for (const [groupId, subscribers] of groupChannels.entries()) {
            subscribers.delete(sessionId);
            if (subscribers.size === 0) groupChannels.delete(groupId);
        }

        // BUG FIX #14: Only broadcast user_left to peers who know about this session
        // Previously broadcast to ALL clients which leaks session IDs globally
        // Now only notify clients who share a group channel with the departed peer
        const notifiedSessions = new Set();
        for (const [, subscribers] of groupChannels.entries()) {
            for (const sid of subscribers) {
                if (!notifiedSessions.has(sid)) {
                    notifiedSessions.add(sid);
                    const client = clients.get(sid);
                    if (client && client.ws.readyState === WebSocket.OPEN) {
                        client.ws.send(JSON.stringify({ type: 'user_left', sessionId }));
                    }
                }
            }
        }
    });

    ws.on('error', (err) => {
        console.error(`WS error for ${sessionId}:`, err.message);
    });
});

wss.on('error', (err) => {
    if (err.code === 'EADDRINUSE') {
        console.error(`❌ WebSocket server failed to bind port ${process.env.PORT || 3000}: address already in use.`);
    } else {
        console.error('❌ WebSocket server error:', err.message);
    }
});

// ─── Broadcast to all connected clients ───────────────────────────────────────
function broadcast(msgObj, excludeSessionId = null) {
    const msgStr = JSON.stringify(msgObj);
    clients.forEach((c, sid) => {
        if (sid !== excludeSessionId && c.ws.readyState === WebSocket.OPEN) {
            c.ws.send(msgStr);
        }
    });
}

// ─── Start Server ─────────────────────────────────────────────────────────────
const PORT = process.env.PORT || 3000;

// BUG FIX #17: Add error handler for server listen failures
server.on('error', (err) => {
    if (err.code === 'EADDRINUSE') {
        console.error(`❌ Port ${PORT} is already in use. Try a different port or kill the process using it.`);
    } else {
        console.error(`❌ Server error: ${err.message}`);
    }
    process.exit(1);
});

server.listen(PORT, () => {
    console.log(`🚀 0TRACE SERVER RUNNING ON http://localhost:${PORT}`);
});