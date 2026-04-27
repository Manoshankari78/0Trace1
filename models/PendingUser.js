const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');

const PendingUserSchema = new mongoose.Schema({
    username: {
        type: String,
        required: true,
        trim: true
    },
    email: {
        type: String,
        required: true,
        match: [
            /^\w+([\.-]?\w+)*@\w+([\.-]?\w+)*(\.\w{2,3})+$/,
            'Please add a valid email'
        ]
    },
    password: {
        type: String,
        required: true
    },
    otp: {
        type: String,
        required: true
    },
    otpCount: {
        type: Number,
        default: 1
    },
    expiresAt: {
        type: Date,
        required: true,
        // BUG FIX #7: Removed the inline TTL index definition — it was non-standard
        // Mongoose does NOT support `index: { expires: ... }` inside field options.
        // The correct TTL index is defined below using PendingUserSchema.index()
        default: () => new Date(Date.now() + 10 * 60 * 1000)
    }
});

// BUG FIX #7 (continued): Correct Mongoose TTL index syntax
// expireAfterSeconds: 0 means MongoDB checks the `expiresAt` date field itself
PendingUserSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

// Hash password before saving to PendingUser
PendingUserSchema.pre('save', async function (next) {
    // Only hash if password field is new or modified
    if (!this.isModified('password')) return next();
    // Don't double-hash (check if already a bcrypt hash)
    if (this.password && this.password.startsWith('$2')) return next();
    const salt = await bcrypt.genSalt(10);
    this.password = await bcrypt.hash(this.password, salt);
    next();
});

module.exports = mongoose.model('PendingUser', PendingUserSchema);