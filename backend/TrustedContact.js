const mongoose = require("mongoose");

const contactSchema = new mongoose.Schema({
    name: { type: String, required: true, trim: true },
    rel: { type: String, default: "", trim: true },
    phone: { type: String, required: true, match: /^\d{10}$/ },
    email: { type: String, default: "", trim: true },
    alert: { type: Boolean, default: true }
}, { _id: false });

const trustedContactSchema = new mongoose.Schema({
    owner: {
        type: mongoose.Schema.Types.ObjectId,
        ref: "User",
        required: true,
        unique: true
    },
    contacts: [contactSchema]
}, { timestamps: true });

module.exports = mongoose.model("TrustedContact", trustedContactSchema);