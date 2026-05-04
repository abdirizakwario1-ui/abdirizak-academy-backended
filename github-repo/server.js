require('dotenv').config();
const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const axios = require('axios');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET || 'abrizak-secret-key-2026';

app.use(cors());
app.use(express.json());
app.use(express.static(__dirname));

// ============ DATA SETUP ============
const DATA_DIR = path.join(__dirname, 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const VIDEOS_FILE = path.join(DATA_DIR, 'videos.json');
const MODULES_FILE = path.join(DATA_DIR, 'modules.json');

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR);
if (!fs.existsSync(USERS_FILE)) fs.writeFileSync(USERS_FILE, '[]');
if (!fs.existsSync(VIDEOS_FILE)) fs.writeFileSync(VIDEOS_FILE, '[]');
if (!fs.existsSync(MODULES_FILE)) fs.writeFileSync(MODULES_FILE, JSON.stringify([
    { id: "1", number: 1, title: "Getting Started", description: "Foundation principles", icon: "🎯", status: "active", videoCount: 0 },
    { id: "2", number: 2, title: "Making Money Online", description: "Practical strategies", icon: "💰", status: "active", videoCount: 0 }
], null, 2));

function readJSON(file) { return JSON.parse(fs.readFileSync(file, 'utf8')); }
function writeJSON(file, data) { fs.writeFileSync(file, JSON.stringify(data, null, 2)); }

// ============ M-PESA SETUP ============
let mpesaToken = null;
let tokenExpiry = null;

async function getMpesaToken() {
    const consumerKey = process.env.MPESA_CONSUMER_KEY;
    const consumerSecret = process.env.MPESA_CONSUMER_SECRET;
    
    // Check if we have real credentials
    if (!consumerKey || consumerKey === 'YOUR_ACTUAL_CONSUMER_KEY_HERE' || consumerKey === 'YOUR_CONSUMER_KEY_HERE') {
        return null;
    }
    
    if (mpesaToken && tokenExpiry > Date.now()) return mpesaToken;
    
    try {
        const auth = Buffer.from(`${consumerKey}:${consumerSecret}`).toString('base64');
        const response = await axios.get(
            'https://sandbox.safaricom.co.ke/oauth/v1/generate?grant_type=client_credentials',
            { headers: { 'Authorization': `Basic ${auth}` } }
        );
        mpesaToken = response.data.access_token;
        tokenExpiry = Date.now() + (response.data.expires_in - 60) * 1000;
        console.log('✅ M-Pesa token obtained');
        return mpesaToken;
    } catch (error) {
        console.error('❌ M-Pesa token failed:', error.response?.data || error.message);
        return null;
    }
}

function getTimestamp() {
    const d = new Date();
    return `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}${String(d.getHours()).padStart(2, '0')}${String(d.getMinutes()).padStart(2, '0')}${String(d.getSeconds()).padStart(2, '0')}`;
}

function generatePassword(timestamp) {
    const passkey = process.env.MPESA_PASSKEY || 'bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919';
    const shortcode = process.env.MPESA_SHORTCODE || '174379';
    const str = shortcode + passkey + timestamp;
    return crypto.createHash('sha256').update(str).digest('hex');
}

function formatPhoneNumber(phone) {
    // Remove all non-digit characters
    let cleaned = phone.toString().replace(/\D/g, '');
    
    // Handle different formats
    if (cleaned.startsWith('0') && cleaned.length === 10) {
        cleaned = '254' + cleaned.substring(1);
    } else if (cleaned.startsWith('254') && cleaned.length === 12) {
        cleaned = cleaned;
    } else if (cleaned.startsWith('+254') && cleaned.length === 13) {
        cleaned = cleaned.substring(1);
    } else if (cleaned.length === 9 && (cleaned.startsWith('7') || cleaned.startsWith('1'))) {
        cleaned = '254' + cleaned;
    } else if (cleaned.length === 10 && (cleaned.startsWith('07') || cleaned.startsWith('01'))) {
        cleaned = '254' + cleaned.substring(1);
    }
    
    return cleaned;
}

const pendingPayments = new Map();

// ============ HEALTH CHECK ============
app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', message: 'Server running!' });
});

// ============ TEST PHONE ENDPOINT ============
app.post('/api/mpesa/test-phone', (req, res) => {
    const { phone } = req.body;
    const formatted = formatPhoneNumber(phone);
    res.json({ 
        original: phone, 
        formatted: formatted,
        isValid: formatted.startsWith('254') && formatted.length === 12
    });
});

// ============ AUTH ROUTES ============
app.post('/api/auth/signup', async (req, res) => {
    const { name, email, phone, password } = req.body;
    if (!name || !email || !password) return res.status(400).json({ error: 'Missing fields' });
    
    const users = readJSON(USERS_FILE);
    if (users.find(u => u.email === email)) return res.status(400).json({ error: 'User exists' });
    
    const hashed = await bcrypt.hash(password, 10);
    const newUser = {
        id: Date.now().toString(),
        name, email, phone: phone || '',
        password: hashed,
        paid: false,
        createdAt: new Date().toISOString()
    };
    users.push(newUser);
    writeJSON(USERS_FILE, users);
    
    const token = jwt.sign({ id: newUser.id, email }, SECRET);
    res.json({ success: true, token, user: { id: newUser.id, name, email, paid: false } });
});

app.post('/api/auth/login', async (req, res) => {
    const { email, password } = req.body;
    const users = readJSON(USERS_FILE);
    const user = users.find(u => u.email === email);
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });
    
    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(401).json({ error: 'Invalid credentials' });
    
    const token = jwt.sign({ id: user.id, email }, SECRET);
    res.json({ success: true, token, paid: user.paid, name: user.name });
});

app.get('/api/auth/verify', (req, res) => {
    const token = req.headers.authorization?.split(' ')[1];
    if (!token) return res.status(401).json({ valid: false });
    try {
        const decoded = jwt.verify(token, SECRET);
        const users = readJSON(USERS_FILE);
        const user = users.find(u => u.id === decoded.id);
        res.json({ valid: true, paid: user?.paid || false });
    } catch {
        res.status(401).json({ valid: false });
    }
});

// ============ M-PESA STK PUSH ROUTE ============
app.post('/api/mpesa/stkpush', async (req, res) => {
    const { phone, amount, email, name } = req.body;
    
    console.log('📱 Payment request:', { phone, amount, email });
    
    if (!phone || !amount) {
        return res.status(400).json({ error: 'Phone number and amount are required' });
    }
    
    // Format the phone number
    let formattedPhone;
    try {
        formattedPhone = formatPhoneNumber(phone);
        console.log('📞 Formatted phone:', formattedPhone);
        
        if (!formattedPhone.startsWith('254') || formattedPhone.length !== 12) {
            return res.status(400).json({ 
                error: 'Invalid phone number format. Use 2547XXXXXXXX or 07XXXXXXXX',
                hint: 'Example: 254712345678 or 0712345678'
            });
        }
    } catch (err) {
        return res.status(400).json({ error: 'Invalid phone number format' });
    }
    
    // Check if we have real M-Pesa credentials
    const hasRealCreds = process.env.MPESA_CONSUMER_KEY && 
                         process.env.MPESA_CONSUMER_KEY !== 'YOUR_ACTUAL_CONSUMER_KEY_HERE' &&
                         process.env.MPESA_CONSUMER_KEY !== 'YOUR_CONSUMER_KEY_HERE';
    
    // ============ SIMULATION MODE ============
    if (!hasRealCreds) {
        console.log(`🔵 SIMULATION MODE: Payment for ${email} - KES ${amount}`);
        
        // Auto-confirm after 3 seconds
        setTimeout(() => {
            const users = readJSON(USERS_FILE);
            const user = users.find(u => u.email === email);
            if (user && !user.paid) {
                user.paid = true;
                user.paidAt = new Date().toISOString();
                user.paymentMethod = 'simulation';
                writeJSON(USERS_FILE, users);
                console.log(`✅ SIMULATION: ${email} marked as paid`);
            }
        }, 3000);
        
        return res.json({
            ResponseCode: '0',
            ResponseDescription: 'Success (Simulation Mode)',
            CustomerMessage: '✅ SIMULATION: Payment will auto-confirm in 3 seconds',
            CheckoutRequestID: `SIM_${Date.now()}`
        });
    }
    
    // ============ REAL M-PESA MODE ============
    try {
        // Get access token
        const token = await getMpesaToken();
        if (!token) {
            throw new Error('Failed to get M-Pesa token. Check your credentials.');
        }
        
        // Prepare STK Push request
        const timestamp = getTimestamp();
        const password = generatePassword(timestamp);
        const shortcode = process.env.MPESA_SHORTCODE || '174379';
        const callbackUrl = process.env.MPESA_CALLBACK_URL || `http://localhost:${PORT}/api/mpesa/callback`;
        
        const requestBody = {
            BusinessShortCode: shortcode,
            Password: password,
            Timestamp: timestamp,
            TransactionType: 'CustomerPayBillOnline',
            Amount: Math.round(amount),
            PartyA: formattedPhone,
            PartyB: shortcode,
            PhoneNumber: formattedPhone,
            CallBackURL: callbackUrl,
            AccountReference: `ABZ${Date.now()}`,
            TransactionDesc: 'Abrizak Academy Payment'
        };
        
        console.log('📤 Sending STK Push to Safaricom...');
        
        const response = await axios.post(
            'https://sandbox.safaricom.co.ke/mpesa/stkpush/v1/processrequest',
            requestBody,
            { 
                headers: { 
                    'Authorization': `Bearer ${token}`, 
                    'Content-Type': 'application/json' 
                },
                timeout: 30000
            }
        );
        
        console.log('📥 Safaricom response:', response.data);
        
        if (response.data.ResponseCode === '0') {
            // Store pending payment
            pendingPayments.set(response.data.CheckoutRequestID, {
                email, name, phone: formattedPhone, amount,
                timestamp: new Date().toISOString()
            });
            
            // Start polling for payment status
            setTimeout(async () => {
                const users = readJSON(USERS_FILE);
                const user = users.find(u => u.email === email);
                if (user && !user.paid) {
                    // Check with Safaricom
                    try {
                        const statusResult = await axios.post(
                            'https://sandbox.safaricom.co.ke/mpesa/stkpushquery/v1/query',
                            {
                                BusinessShortCode: shortcode,
                                Password: password,
                                Timestamp: timestamp,
                                CheckoutRequestID: response.data.CheckoutRequestID
                            },
                            { headers: { 'Authorization': `Bearer ${token}` } }
                        );
                        
                        if (statusResult.data.ResultCode === '0') {
                            user.paid = true;
                            user.paidAt = new Date().toISOString();
                            user.paymentMethod = 'mpesa';
                            writeJSON(USERS_FILE, users);
                            console.log(`✅ ${email} marked as paid after callback`);
                        }
                    } catch (err) {
                        console.log('Callback polling error:', err.message);
                    }
                }
            }, 10000);
            
            res.json({
                ResponseCode: response.data.ResponseCode,
                ResponseDescription: response.data.ResponseDescription,
                CustomerMessage: 'STK Push sent! Check your phone and enter PIN.',
                CheckoutRequestID: response.data.CheckoutRequestID
            });
        } else {
            res.status(400).json({
                error: response.data.ResponseDescription || 'STK Push failed',
                ResponseCode: response.data.ResponseCode
            });
        }
    } catch (error) {
        console.error('❌ M-Pesa Error:', error.response?.data || error.message);
        
        let errorMessage = 'Payment processing failed. ';
        if (error.response?.data?.errorMessage) {
            errorMessage += error.response.data.errorMessage;
        } else if (error.response?.data?.ResponseDescription) {
            errorMessage += error.response.data.ResponseDescription;
        } else if (error.code === 'ECONNABORTED') {
            errorMessage += 'Request timed out. Please try again.';
        } else {
            errorMessage += 'Please check your phone number and try again.';
        }
        
        res.status(500).json({ error: errorMessage });
    }
});

// ============ M-PESA CALLBACK ============
app.post('/api/mpesa/callback', (req, res) => {
    console.log('📞 M-Pesa Callback received');
    console.log('Callback body:', JSON.stringify(req.body, null, 2));
    
    const { Body } = req.body;
    if (Body && Body.stkCallback) {
        const { ResultCode, ResultDesc, CheckoutRequestID, CallbackMetadata } = Body.stkCallback;
        
        console.log(`Callback Result: ${ResultCode} - ${ResultDesc}`);
        
        if (ResultCode === 0) {
            const payment = pendingPayments.get(CheckoutRequestID);
            if (payment && payment.email) {
                const users = readJSON(USERS_FILE);
                const user = users.find(u => u.email === payment.email);
                if (user && !user.paid) {
                    user.paid = true;
                    user.paidAt = new Date().toISOString();
                    user.paymentMethod = 'mpesa';
                    
                    if (CallbackMetadata && CallbackMetadata.Item) {
                        const receipt = CallbackMetadata.Item.find(i => i.Name === 'MpesaReceiptNumber');
                        if (receipt) user.mpesaReceipt = receipt.Value;
                    }
                    
                    writeJSON(USERS_FILE, users);
                    console.log(`✅✅ User ${payment.email} marked as paid via M-Pesa!`);
                }
                pendingPayments.delete(CheckoutRequestID);
            }
        }
    }
    
    res.json({ ResultCode: 0, ResultDesc: 'Success' });
});

// ============ CHECK PAYMENT STATUS ============
app.get('/api/mpesa/check-status', (req, res) => {
    const { email } = req.query;
    const users = readJSON(USERS_FILE);
    const user = users.find(u => u.email === email);
    res.json({ paid: user?.paid || false });
});

// ============ ADMIN ROUTES ============
app.get('/api/admin/users', (req, res) => {
    const users = readJSON(USERS_FILE);
    res.json(users.map(u => ({ id: u.id, name: u.name, email: u.email, phone: u.phone, paid: u.paid, createdAt: u.createdAt })));
});

app.post('/api/admin/mark-paid', (req, res) => {
    const { email } = req.body;
    const users = readJSON(USERS_FILE);
    const user = users.find(u => u.email === email);
    if (user) {
        user.paid = true;
        user.paidAt = new Date().toISOString();
        writeJSON(USERS_FILE, users);
        res.json({ success: true });
    } else {
        res.status(404).json({ error: 'User not found' });
    }
});

app.get('/api/admin/videos', (req, res) => {
    res.json(readJSON(VIDEOS_FILE));
});

app.post('/api/admin/videos', (req, res) => {
    const videos = readJSON(VIDEOS_FILE);
    const newVideo = {
        id: Date.now().toString(),
        moduleId: '1',
        title: req.body.title,
        url: req.body.url,
        duration: req.body.duration || 15,
        description: req.body.description || '',
        order: videos.length + 1,
        createdAt: new Date().toISOString()
    };
    videos.push(newVideo);
    writeJSON(VIDEOS_FILE, videos);
    res.json(newVideo);
});

app.delete('/api/admin/videos/:id', (req, res) => {
    const videos = readJSON(VIDEOS_FILE);
    const filtered = videos.filter(v => v.id !== req.params.id);
    writeJSON(VIDEOS_FILE, filtered);
    res.json({ success: true });
});

app.get('/api/admin/stats', (req, res) => {
    const users = readJSON(USERS_FILE);
    const videos = readJSON(VIDEOS_FILE);
    res.json({
        totalUsers: users.length,
        paidUsers: users.filter(u => u.paid).length,
        totalVideos: videos.length,
        recentUsers: users.slice(-5).reverse()
    });
});

// ============ USER VIDEOS (PROTECTED) ============
app.get('/api/user/videos', (req, res) => {
    const token = req.headers.authorization?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Unauthorized' });
    
    try {
        const decoded = jwt.verify(token, SECRET);
        const users = readJSON(USERS_FILE);
        const user = users.find(u => u.id === decoded.id);
        if (!user || !user.paid) return res.status(403).json({ error: 'Payment required' });
        
        res.json({
            videos: readJSON(VIDEOS_FILE),
            modules: readJSON(MODULES_FILE)
        });
    } catch {
        res.status(401).json({ error: 'Invalid token' });
    }
});

// ============ ADMIN AUTH ============
const ADMIN_EMAIL = 'admin@abrizakacademy.com';
const ADMIN_PASSWORD_HASH = bcrypt.hashSync('admin123', 10);

app.post('/api/admin/login', async (req, res) => {
    const { email, password } = req.body;
    if (email !== ADMIN_EMAIL) return res.status(401).json({ error: 'Invalid credentials' });
    const valid = await bcrypt.compare(password, ADMIN_PASSWORD_HASH);
    if (!valid) return res.status(401).json({ error: 'Invalid credentials' });
    const token = jwt.sign({ role: 'admin', email }, SECRET);
    res.json({ token });
});

app.get('/api/admin/verify', (req, res) => {
    const token = req.headers.authorization?.split(' ')[1];
    if (!token) return res.status(401).json({ valid: false });
    try {
        jwt.verify(token, SECRET);
        res.json({ valid: true });
    } catch {
        res.status(401).json({ valid: false });
    }
});

// ============ START SERVER ============
app.listen(PORT, () => {
    console.log('');
    console.log('========================================');
    console.log('✅ Abrizak Academy Backend Running!');
    console.log('========================================');
    console.log(`📍 URL: http://localhost:${PORT}`);
    console.log(`🧪 Test: http://localhost:${PORT}/test_full.html`);
    console.log(`🔐 Admin: http://localhost:${PORT}/admin-login.html`);
    console.log('========================================');
    
    const hasRealCreds = process.env.MPESA_CONSUMER_KEY && 
                         process.env.MPESA_CONSUMER_KEY !== 'YOUR_ACTUAL_CONSUMER_KEY_HERE' &&
                         process.env.MPESA_CONSUMER_KEY !== 'YOUR_CONSUMER_KEY_HERE';
    
    if (hasRealCreds) {
        console.log('💚 M-Pesa: REAL API MODE (Live payments)');
        console.log('📱 Test with: 254708374149 (PIN: 123456)');
    } else {
        console.log('💛 M-Pesa: SIMULATION MODE (Auto-confirms in 3 seconds)');
        console.log('📝 Add your M-Pesa credentials to .env for real payments');
    }
    console.log('========================================\n');
});