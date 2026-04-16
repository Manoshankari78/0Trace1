const nodemailer = require('nodemailer');

const sendEmail = async (options) => {
    // Dev mock — if SMTP_HOST is not configured
    if (!process.env.SMTP_HOST || process.env.SMTP_HOST === 'smtp.example.com') {
        console.warn('⚠️  WARNING: SMTP not configured. Mocking email send.');
        console.log(`[DEV EMAIL MOCK] To: ${options.email} | Subject: ${options.subject} | Content: ${options.message}`);
        return;
    }

    const transporter = nodemailer.createTransport({
        host: process.env.SMTP_HOST,
        port: parseInt(process.env.SMTP_PORT) || 587,
        secure: parseInt(process.env.SMTP_PORT) === 465,
        auth: {
            user: process.env.SMTP_USER,
            pass: process.env.SMTP_PASS,
        },
        tls: {
            rejectUnauthorized: false
        }
    });

    const mailOptions = {
        from: `0TRACE <${process.env.SMTP_USER}>`,
        to: options.email,
        subject: options.subject,
        text: options.message.replace(/<[^>]*>/g, ''), // strip HTML tags for plain text
        html: `
            <div style="font-family: Arial, sans-serif; max-width: 600px; margin: auto; padding: 24px; background: #0a0f1e; border-radius: 12px; color: #e2e8f0;">
                <h2 style="color: #3b82f6; font-size: 1.5rem; margin-bottom: 8px;">0TRACE</h2>
                <p style="color: #94a3b8; font-size: 0.85rem; margin-bottom: 20px;">Secure Encrypted Messenger</p>
                <hr style="border: none; border-top: 1px solid #1e293b; margin-bottom: 20px;"/>
                <p style="color: #e2e8f0;">${options.message}</p>
                <hr style="border: none; border-top: 1px solid #1e293b; margin-top: 24px; margin-bottom: 12px;"/>
                <p style="font-size: 0.75rem; color: #64748b;">If you did not request this, please ignore this email.</p>
            </div>`
    };

    const info = await transporter.sendMail(mailOptions);
    console.log('✅ Email sent:', info.messageId);
};

module.exports = sendEmail;
