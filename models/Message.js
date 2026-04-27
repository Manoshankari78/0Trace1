const mongoose = require('mongoose');

const MessageSchema = new mongoose.Schema({
    type: {
        type: String,
        enum: ['direct', 'group'],
        required: true
    },
    sender: {
        type: String, // Username
        required: true
    },
    target: {
        type: String, // Target Username or GroupId
        required: true
    },
    ciphertext: {
        type: String,
        required: true
    },
    iv: {
        type: String,
        required: true
    },
    timestamp: {
        type: Date,
        default: Date.now
    }
});

// Index for fast history retrieval
MessageSchema.index({ target: 1, timestamp: -1 });

module.exports = mongoose.model('Message', MessageSchema);