const express = require("express");
const auth = require("./authMiddleware");
const TrustedContact = require("./TrustedContact");

const router = express.Router();

router.get("/", auth, async (req, res) => {
    try {
        const doc = await TrustedContact.findOne({ owner: req.userId });
        res.json({ contacts: doc ? doc.contacts : [] });
    } catch (error) {
        console.log("Get Contacts Error:", error.message);
        res.status(500).json({ message: "Could not load contacts" });
    }
});

router.put("/", auth, async (req, res) => {
    try {
        const list = req.body && req.body.contacts;

        if (!Array.isArray(list) || list.length > 10) {
            return res.status(400).json({ message: "Send up to 10 contacts" });
        }

        const contacts = list.map((c) => ({
            name: String((c && c.name) || "").trim(),
            rel: String((c && c.rel) || "").trim(),
            phone: String((c && c.phone) || "").replace(/\D/g, "").slice(-10),
            email: String((c && c.email) || "").trim().toLowerCase(),
            alert: !c || c.alert !== false
        }));

        if (contacts.some((c) => !c.name || c.phone.length !== 10)) {
            return res.status(400).json({ message: "Each contact needs a name and 10 digit number" });
        }

        const doc = await TrustedContact.findOneAndUpdate(
            { owner: req.userId },
            { contacts },
            { upsert: true, returnDocument: "after", runValidators: true }
        );

        res.json({ contacts: doc.contacts });
    } catch (error) {
        console.log("Save Contacts Error:", error.message);
        res.status(500).json({ message: "Could not save contacts" });
    }
});

module.exports = router;