const express = require("express");
const crypto = require("crypto");

const app = express();
app.use(express.json());

// store issued nonces in memory
const nonces = new Map();

// STEP 1: client requests challenge
app.get("/attest/start", (req, res) => {
    const nonce = crypto.randomBytes(16).toString("hex");

    nonces.set(nonce, Date.now());

    res.json({ nonce });
});

// STEP 2: client verifies
app.post("/attest/verify", (req, res) => {
    const { device, version, nonce } = req.body;

    if (!nonces.has(nonce)) {
        return res.status(403).send("");
    }

    // consume nonce (prevents reuse)
    nonces.delete(nonce);

    // OPTIONAL: basic version check
    if (version !== "1.0") {
        return res.status(403).send("");
    }

    // create token
    const token = crypto
        .createHash("sha256")
        .update(device + nonce + Date.now())
        .digest("hex");

    res.send(token);
});

app.listen(3000, () => {
    console.log("Attestation server running on port 3000");
});