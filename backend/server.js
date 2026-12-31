const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
require("dotenv").config();

const User = require("./User");

const app = express();

app.use(cors());
app.use(express.json());
app.use("/api/contacts", require("./contactRoutes"));
// Trusted contacts API: see contactRoutes.js

// Home route
app.get("/", (req, res) => {
    res.send("Suraksha Kavach Backend Running!");
});

// Signup API
app.post("/api/signup", async (req, res) => {
    try {
        const { name, email, phone, password } = req.body;

        if (!name || !email || !phone || !password) {
            return res.status(400).json({
                message: "All fields are required"
            });
        }

        if (password.length < 8) {
            return res.status(400).json({
                message: "Password must be at least 8 characters"
            });
        }

        const existingUser = await User.findOne({
            email: email.toLowerCase()
        });

        if (existingUser) {
            return res.status(409).json({
                message: "Email already registered"
            });
        }

        const hashedPassword = await bcrypt.hash(password, 12);

        const newUser = new User({
            name,
            email: email.toLowerCase(),
            phone,
            password: hashedPassword
        });

        await newUser.save();

        res.status(201).json({
            message: "Signup successful"
        });

    } catch (error) {
        console.log("Signup Error:", error.message);
        res.status(500).json({
            message: "Signup failed"
        });
    }
});

// Login API
app.post("/api/login", async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({
                message: "Email and password required"
            });
        }

        const user = await User.findOne({
            email: email.toLowerCase()
        });

        if (!user) {
            return res.status(401).json({
                message: "Invalid email or password"
            });
        }

        const isMatch = await bcrypt.compare(
            password,
            user.password
        );

        if (!isMatch) {
            return res.status(401).json({
                message: "Invalid email or password"
            });
        }

        const token = jwt.sign(
            { userId: user._id },
            process.env.JWT_SECRET,
            { expiresIn: "7d" }
        );

        res.json({
            message: "Login successful",
            token,
            user: {
                id: user._id,
                name: user.name,
                email: user.email,
                phone: user.phone
            }
        });

    } catch (error) {
        console.log("Login Error:", error.message);
        res.status(500).json({
            message: "Login failed"
        });
    }
});

// ===== OTP password reset =====
const crypto = require("crypto");
const auth = require("./authMiddleware");

const Otp = mongoose.model("Otp", new mongoose.Schema({
    email: { type: String, unique: true },
    hash: String,
    tries: Number,
    createdAt: { type: Date, expires: 600 } // deleted after 10 minutes
}));

async function sendOtp(channel, user, code) {
    const text = `Suraksha Kavach OTP: ${code}. It is valid for 10 minutes. Do not share it with anyone.`;
    const r = channel === "sms"
        ? await fetch("https://www.fast2sms.com/dev/bulkV2", {
            method: "POST",
            headers: { authorization: process.env.FAST2SMS_KEY, "Content-Type": "application/json" },
            body: JSON.stringify({ route: "otp", variables_values: code, numbers: String(user.phone).replace(/\D/g, "").slice(-10) })
        })
        : await fetch("https://api.brevo.com/v3/smtp/email", {
            method: "POST",
            headers: { "api-key": process.env.BREVO_API_KEY, "Content-Type": "application/json" },
            body: JSON.stringify({
                sender: { name: "Suraksha Kavach", email: process.env.SENDER_EMAIL },
                to: [{ email: user.email }],
                subject: "Password reset OTP",
                textContent: text
            })
        });
    if (!r.ok) throw new Error(`${channel} send failed: ${r.status} ${await r.text()}`);
}

app.post("/api/forgot", async (req, res) => {
    try {
        const email = String(req.body.email || "").toLowerCase().trim();
        const channel = req.body.channel === "sms" ? "sms" : "email";
        const ready = channel === "sms" ? process.env.FAST2SMS_KEY : process.env.BREVO_API_KEY && process.env.SENDER_EMAIL;
        if (!ready) return res.status(503).json({ message: `${channel.toUpperCase()} OTP is not available yet` });

        const done = { message: "If an account exists, an OTP has been sent" };
        const user = await User.findOne({ email });
        if (!user) return res.json(done);

        const old = await Otp.findOne({ email });
        if (old && Date.now() - old.createdAt < 60000) {
            return res.status(429).json({ message: "Please wait 1 minute before requesting another OTP" });
        }

        const code = String(crypto.randomInt(100000, 1000000));
        await sendOtp(channel, user, code);
        await Otp.findOneAndUpdate({ email }, { hash: await bcrypt.hash(code, 10), tries: 0, createdAt: new Date() }, { upsert: true });
        res.json(done);
    } catch (error) {
        console.log("OTP Error:", error.message);
        res.status(500).json({ message: "Could not send the OTP" });
    }
});

app.post("/api/reset", async (req, res) => {
    try {
        const email = String(req.body.email || "").toLowerCase().trim();
        const password = String(req.body.password || "");
        if (password.length < 8) return res.status(400).json({ message: "Password must be at least 8 characters" });

        const otp = await Otp.findOneAndUpdate({ email, tries: { $lt: 5 }, createdAt: { $gt: new Date(Date.now() - 600000) } }, { $inc: { tries: 1 } });
        if (!otp || !(await bcrypt.compare(String(req.body.otp || ""), otp.hash))) {
            return res.status(400).json({ message: "The OTP is wrong or has expired" });
        }

        await User.updateOne({ email }, { password: await bcrypt.hash(password, 12) });
        await Otp.deleteOne({ email });
        res.json({ message: "Password changed" });
    } catch (error) {
        console.log("Reset Error:", error.message);
        res.status(500).json({ message: "Password reset failed" });
    }
});

app.post("/api/change-password", auth, async (req, res) => {
    try {
        const { oldPassword, password } = req.body;
        const user = await User.findById(req.userId);
        if (!user || !(await bcrypt.compare(String(oldPassword || ""), user.password))) {
            return res.status(400).json({ message: "Current password is wrong" });
        }
        if (String(password || "").length < 8) return res.status(400).json({ message: "Password must be at least 8 characters" });
        user.password = await bcrypt.hash(password, 12);
        await user.save();
        res.json({ message: "Password changed" });
    } catch (error) {
        console.log("Change Password Error:", error.message);
        res.status(500).json({ message: "Password change failed" });
    }
});

// ===== Live location =====
const Live = mongoose.model("Live", new mongoose.Schema({
    key: { type: String, unique: true },
    owner: String,
    lat: Number,
    lon: Number,
    updatedAt: Date,
    createdAt: { type: Date, default: Date.now, expires: 7200 } // link ends after 2 hours
}));

const okPos = (b) => Number.isFinite(b.lat) && Number.isFinite(b.lon) && Math.abs(b.lat) <= 90 && Math.abs(b.lon) <= 180;

app.post("/api/live", require("./authMiddleware"), async (req, res) => {
    try {
        if (!okPos(req.body)) return res.status(400).json({ message: "Location required" });
        await Live.deleteMany({ owner: req.userId });
        const key = require("crypto").randomBytes(16).toString("hex");
        await Live.create({ key, owner: req.userId, lat: req.body.lat, lon: req.body.lon, updatedAt: new Date() });
        res.json({ key });
    } catch (error) {
        console.log("Live Error:", error.message);
        res.status(500).json({ message: "Could not start live location" });
    }
});

app.put("/api/live", require("./authMiddleware"), async (req, res) => {
    try {
        if (!okPos(req.body)) return res.status(400).json({ message: "Location required" });
        await Live.updateOne({ owner: req.userId }, { lat: req.body.lat, lon: req.body.lon, updatedAt: new Date() });
        res.json({ ok: true });
    } catch (error) {
        res.status(500).json({ message: "Update failed" });
    }
});

app.delete("/api/live", require("./authMiddleware"), async (req, res) => {
    try {
        await Live.deleteMany({ owner: req.userId });
        res.json({ ok: true });
    } catch (error) {
        res.status(500).json({ message: "Stop failed" });
    }
});

// Public page opened by trusted contacts
app.get("/live/:key", async (req, res) => {
    try {
        const d = await Live.findOne({ key: String(req.params.key) });
        const head = '<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Live location</title><body style="font-family:sans-serif;margin:16px">';
        if (!d) return res.send(head + "<h2>Live location has ended</h2><p>The user stopped sharing or the link expired.</p>");
        const q = d.lat + "," + d.lon;
        const age = Math.round((Date.now() - d.updatedAt) / 1000);
        res.set("Cache-Control", "no-store").send(head +
            '<meta http-equiv="refresh" content="20"><h2>Suraksha Kavach live location</h2>' +
            `<p>Last updated ${age} seconds ago. This page refreshes every 20 seconds.</p>` +
            `<iframe src="https://maps.google.com/maps?q=${q}&z=16&output=embed" style="width:100%;height:65vh;border:0"></iframe>` +
            `<p><a href="https://www.google.com/maps/dir/?api=1&destination=${q}">Get directions</a> | <a href="tel:112">Call 112</a></p>`);
    } catch (error) {
        res.status(500).send("Could not load location");
    }
});

// ===== Automatic SOS email =====
const lastAlert = new Map();

app.post("/api/alert", require("./authMiddleware"), async (req, res) => {
    try {
        if (!process.env.BREVO_API_KEY || !process.env.SENDER_EMAIL) {
            return res.status(503).json({ message: "Email is not set up" });
        }
        if (Date.now() - (lastAlert.get(req.userId) || 0) < 60000) {
            return res.status(429).json({ message: "An alert email was tried less than 1 minute ago" });
        }

        const user = await User.findById(req.userId);
        const doc = await require("./TrustedContact").findOne({ owner: req.userId });
        const to = (doc ? doc.contacts : [])
            .filter((c) => c.alert !== false && /^\S+@\S+\.\S+$/.test(c.email));
        if (!user || !to.length) return res.status(400).json({ message: "No contact has an email address" });

        lastAlert.set(req.userId, Date.now());
        const text = `${user.name} (${user.phone}) sent an SOS from Suraksha Kavach.\n\n` +
            String(req.body.message || "").slice(0, 1000) +
            "\n\nPlease call them now. In an emergency call 112.";

        const results = await Promise.all(to.map((c) => fetch("https://api.brevo.com/v3/smtp/email", {
            method: "POST",
            headers: { "api-key": process.env.BREVO_API_KEY, "Content-Type": "application/json" },
            body: JSON.stringify({
                sender: { name: "Suraksha Kavach", email: process.env.SENDER_EMAIL },
                to: [{ email: c.email }],
                subject: "SOS ALERT from " + user.name,
                textContent: text
            })
        }).then((r) => r.ok).catch(() => false)));

        const sent = results.filter(Boolean).length;
        if (!sent) {
            lastAlert.delete(req.userId);
            return res.status(502).json({ message: "Email could not be sent" });
        }
        res.json({ sent, total: to.length });
    } catch (error) {
        console.log("Alert Error:", error.message);
        res.status(500).json({ message: "Email could not be sent" });
    }
});

// MongoDB connection
mongoose.connect(process.env.MONGO_URI)
.then(() => {
    console.log("MongoDB Connected Successfully!");

    app.listen(process.env.PORT || 5000, () => {
        console.log("Server running on port 5000");
    });
})
.catch((error) => {
    console.log("MongoDB Error:", error.message);
});