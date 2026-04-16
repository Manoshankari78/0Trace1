require('dotenv').config();
const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const path = require('path');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');

const authRoutes = require('./routes/auth');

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
app.use((req, res, next) => {
    res.header('Access-Control-Allow-Origin', '*');
    res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Authorization');
    res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
    if (req.method === 'OPTIONS') return res.sendStatus(200);
    next();
});
app.use(express.static(path.join(__dirname, 'public')));

// ─── API Routes ───────────────────────────────────────────────────────────────
app.use('/api/auth', authRoutes);

// Catch-all: serve index.html for any unknown GET (SPA fallback)
app.get('*', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

// ─── WebSocket State ──────────────────────────────────────────────────────────
// clients:         Map<sessionId, { ws, sessionId, publicKey, username }>
// rendezvousRooms: Map<code, sessionId>  — waiting peer for ECDH handshake
// groupChannels:   Map<groupId, Set<sessionId>>
const clients = new Map();
const rendezvousRooms = new Map();
const groupChannels = new Map();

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
    ws.on('message', (messageAsString) => {
        try {
            const data = JSON.parse(messageAsString);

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
                    const target = clients.get(data.targetSessionId);
                    if (target && target.ws.readyState === WebSocket.OPEN) {
                        target.ws.send(JSON.stringify({
                            type: 'direct_message',
                            fromSessionId: sessionId,
                            ciphertext: data.ciphertext,
                            iv: data.iv
                        }));
                    }
                    break;
                }

                // Join a group routing channel
                case 'join_group_channel': {
                    if (!data.groupId) break;
                    if (!groupChannels.has(data.groupId)) {
                        groupChannels.set(data.groupId, new Set());
                    }
                    groupChannels.get(data.groupId).add(sessionId);
                    ws.send(JSON.stringify({ type: 'server_notification', message: 'Joined secure group routing channel.' }));
                    break;
                }

                // Encrypted group message relay (broadcast to all in channel except sender)
                case 'group_message': {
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
                    break;
                }

                default:
                    console.warn('Unknown message type:', data.type);
            }

        } catch (e) {
            console.error('Message parse error:', e.message);
        }
    });

    // ── Disconnect Handler ─────────────────────────────────────────────────────
    ws.on('close', () => {
        console.log(`[-] Client disconnected: ${sessionId}`);
        clients.delete(sessionId);

        // Clean up rendezvous rooms
        for (const [code, sid] of rendezvousRooms.entries()) {
            if (sid === sessionId) rendezvousRooms.delete(code);
        }

        // Clean up group channels
        for (const [groupId, subscribers] of groupChannels.entries()) {
            subscribers.delete(sessionId);
            if (subscribers.size === 0) groupChannels.delete(groupId);
        }

        // Notify other peers
        broadcast({ type: 'user_left', sessionId }, sessionId);
    });

    ws.on('error', (err) => {
        console.error(`WS error for ${sessionId}:`, err.message);
    });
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
server.listen(PORT, () => {
    console.log(`🚀 0TRACE SERVER RUNNING ON http://localhost:${PORT}`);
});
