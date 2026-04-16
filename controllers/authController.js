const crypto = require('crypto');
const User = require('../models/User');
const PendingUser = require('../models/PendingUser');
const jwt = require('jsonwebtoken');
const sendEmail = require('../utils/sendEmail');

// Generate JWT Token
const generateToken = (id) => {
    return jwt.sign({ id }, process.env.JWT_SECRET, {
        expiresIn: process.env.JWT_EXPIRE || '30d'
    });
};

// Helper for ordinal numbers (1st, 2nd, 3rd...)
const getOrdinal = (n) => {
    const s = ["th", "st", "nd", "rd"];
    const v = n % 100;
    return n + (s[(v - 20) % 10] || s[v] || s[0]);
};

// @desc    Register user
// @route   POST /api/auth/register
// @access  Public
exports.register = async (req, res, next) => {
    try {
        const { username, email, password } = req.body;

        if (!username || !email || !password) {
            return res.status(400).json({ success: false, message: 'Please provide username, email and password' });
        }

        // Check if user already exists in main collection
        const userExists = await User.findOne({
            $or: [{ email }, { username }]
        });

        if (userExists) {
            return res.status(400).json({ success: false, message: 'User already exists' });
        }

        // Generate OTP
        const otp = Math.floor(100000 + Math.random() * 900000).toString();

        // Overwrite any existing pending registration for this email
        await PendingUser.findOneAndDelete({ email });

        // Store RAW password — PendingUser pre-save hook will hash it
        await PendingUser.create({
            username,
            email,
            password,   // hashed by PendingUser pre-save hook
            otp,
            otpCount: 1,
            expiresAt: new Date(Date.now() + 10 * 60 * 1000)
        });

        // Send OTP email
        try {
            await sendEmail({
                email,
                subject: '0TRACE: Your Verification Code',
                message: `Your verification code is: <strong>${otp}</strong>. It expires in 10 minutes.`
            });
        } catch (err) {
            console.error('Email send error during register:', err.message);
            // OTP is still stored — user can use resend
        }

        res.status(201).json({
            success: true,
            message: 'OTP sent to email. Please verify your account.'
        });

    } catch (err) {
        console.error("REGISTRATION ERROR:", err);
        res.status(500).json({ success: false, message: err.message });
    }
};

// @desc    Verify OTP
// @route   POST /api/auth/verify
// @access  Public
exports.verifyOTP = async (req, res, next) => {
    try {
        const { email, otp } = req.body;

        if (!email || !otp) {
            return res.status(400).json({ success: false, message: 'Email and OTP are required' });
        }

        const pendingUser = await PendingUser.findOne({ email });

        if (!pendingUser) {
            return res.status(404).json({ success: false, message: 'No pending registration found or code expired. Please sign up again.' });
        }

        // Check OTP expiry manually (belt + suspenders over TTL index)
        if (pendingUser.expiresAt < new Date()) {
            await PendingUser.deleteOne({ _id: pendingUser._id });
            return res.status(400).json({ success: false, message: 'OTP has expired. Please sign up again.' });
        }

        if (pendingUser.otp !== otp) {
            return res.status(400).json({ success: false, message: 'Invalid OTP. Please try again.' });
        }

        // FIX: The password in PendingUser is already hashed by its pre-save hook.
        // We must use collection.insertOne (bypass Mongoose hooks) to avoid double-hashing.
        await User.collection.insertOne({
            username: pendingUser.username,
            email: pendingUser.email,
            password: pendingUser.password,  // Already bcrypt-hashed
            isEmailVerified: true,
            createdAt: new Date()
        });

        // Remove from pending
        await PendingUser.deleteOne({ _id: pendingUser._id });

        res.status(200).json({
            success: true,
            message: 'Account verified and created successfully. You can now login.'
        });

    } catch (err) {
        console.error("VERIFICATION ERROR:", err);
        res.status(500).json({ success: false, message: err.message });
    }
};

// @desc    Resend OTP
// @route   POST /api/auth/resend-otp
// @access  Public
exports.resendOTP = async (req, res, next) => {
    try {
        const { email } = req.body;

        if (!email) {
            return res.status(400).json({ success: false, message: 'Email is required' });
        }

        const pendingUser = await PendingUser.findOne({ email });

        if (!pendingUser) {
            return res.status(404).json({ success: false, message: 'No active registration found. Please sign up again.' });
        }

        // Generate new OTP and extend expiry
        const newOtp = Math.floor(100000 + Math.random() * 900000).toString();
        pendingUser.otp = newOtp;
        pendingUser.otpCount = (pendingUser.otpCount || 1) + 1;
        pendingUser.expiresAt = new Date(Date.now() + 10 * 60 * 1000);

        await pendingUser.save();

        const countStr = getOrdinal(pendingUser.otpCount);

        try {
            await sendEmail({
                email,
                subject: '0TRACE: New Verification Code',
                message: `This is your ${countStr} OTP. Your verification code is: <strong>${newOtp}</strong>. It expires in 10 minutes.`
            });
        } catch (err) {
            console.error('Resend email error:', err.message);
        }

        res.status(200).json({
            success: true,
            message: `The ${countStr} code has been sent to your email.`
        });

    } catch (err) {
        console.error("RESEND OTP ERROR:", err);
        res.status(500).json({ success: false, message: err.message });
    }
};

// @desc    Login user
// @route   POST /api/auth/login
// @access  Public
exports.login = async (req, res, next) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({ success: false, message: 'Please provide email and password' });
        }

        const user = await User.findOne({ email }).select('+password');

        if (!user) {
            return res.status(401).json({ success: false, message: 'Invalid credentials' });
        }

        const isMatch = await user.matchPassword(password);

        if (!isMatch) {
            return res.status(401).json({ success: false, message: 'Invalid credentials' });
        }

        if (!user.isEmailVerified) {
            return res.status(401).json({
                success: false,
                isVerified: false,
                message: 'Account not verified. Please verify your email first.'
            });
        }

        const token = generateToken(user._id);

        res.status(200).json({
            success: true,
            token,
            username: user.username
        });

    } catch (err) {
        console.error("LOGIN ERROR:", err);
        res.status(500).json({ success: false, message: err.message });
    }
};

// @desc    Forgot password
// @route   POST /api/auth/forgotpassword
// @access  Public
exports.forgotPassword = async (req, res, next) => {
    try {
        const { email } = req.body;

        if (!email) {
            return res.status(400).json({ success: false, message: 'Email is required' });
        }

        const user = await User.findOne({ email });

        if (!user) {
            return res.status(404).json({ success: false, message: 'No user found with that email' });
        }

        const resetToken = crypto.randomBytes(20).toString('hex');

        user.resetPasswordToken = crypto
            .createHash('sha256')
            .update(resetToken)
            .digest('hex');

        user.resetPasswordExpire = Date.now() + 10 * 60 * 1000;

        await user.save({ validateBeforeSave: false });

        const resetUrl = `${req.protocol}://${req.get('host')}/reset-password.html?token=${resetToken}`;
        const message = `You requested a password reset. Click here to set a new password:\n\n${resetUrl}\n\nIf you did not request this, please ignore this email.`;

        try {
            await sendEmail({
                email: user.email,
                subject: '0TRACE: Password Reset Request',
                message
            });

            res.status(200).json({ success: true, message: 'Reset link sent to your email.' });
        } catch (err) {
            console.error('Forgot password email error:', err.message);
            user.resetPasswordToken = undefined;
            user.resetPasswordExpire = undefined;
            await user.save({ validateBeforeSave: false });

            return res.status(500).json({ success: false, message: 'Email could not be sent. Please try again.' });
        }
    } catch (err) {
        console.error("FORGOT PASSWORD ERROR:", err);
        res.status(500).json({ success: false, message: err.message });
    }
};

// @desc    Reset password
// @route   PUT /api/auth/resetpassword/:resettoken
// @access  Public
exports.resetPassword = async (req, res, next) => {
    try {
        const resetPasswordToken = crypto
            .createHash('sha256')
            .update(req.params.resettoken)
            .digest('hex');

        const user = await User.findOne({
            resetPasswordToken,
            resetPasswordExpire: { $gt: Date.now() }
        });

        if (!user) {
            return res.status(400).json({ success: false, message: 'Invalid or expired reset token. Please request a new one.' });
        }

        if (!req.body.password || req.body.password.length < 6) {
            return res.status(400).json({ success: false, message: 'Password must be at least 6 characters.' });
        }

        user.password = req.body.password;
        user.resetPasswordToken = undefined;
        user.resetPasswordExpire = undefined;

        await user.save();

        res.status(200).json({
            success: true,
            message: 'Password reset successful. You can now login.'
        });
    } catch (err) {
        console.error("RESET PASSWORD ERROR:", err);
        res.status(500).json({ success: false, message: err.message });
    }
};
