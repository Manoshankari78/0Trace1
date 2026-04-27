const mongoose = require('mongoose');

const GroupSchema = new mongoose.Schema({
    groupId: {
        type: String, // 6-digit random code
        unique: true,
        required: true
    },
    name: {
        type: String,
        required: true
    },
    creator: {
        type: String, // Username
        required: true
    },
    createdAt: {
        type: Date,
        default: Date.now
    }
});

module.exports = mongoose.model('Group', GroupSchema);