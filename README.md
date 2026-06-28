Video Demo: https://youtu.be/BBF-jfanZFM

# Identity-Blinded Cryptographic Portal

An open-source, client-side cryptographic tool leveraging **Public Key Infrastructure (PKI)** to solve real-world confidentiality, integrity, and sender anonymity challenges.

Designed specifically for high-risk data submission scenarios (e.g., whistleblowers submitting leaks to journalists), this portal runs **entirely in the browser** (client-side). No data or private keys are ever uploaded to a server, making it fully compatible with the Tor Browser and offline use.

---

## 🚀 Key Features

*   **Identity Blinding (Metadata Removal):** Automatically strips camera tags, GPS coords, and system info from JPEGs (EXIF stripping) and randomizes filenames.
*   **Traffic Analysis Countermeasure (Size Padding):** Appends a cryptographically secure random number of noise bytes to payloads, preventing eavesdroppers from identifying files based on exact byte size.
*   **Secure Key Management (PKCS#12 Keystores):** Generates 2048-bit RSA key pairs, issues X.509 certificates (CA + Client), and packages them into password-protected `.p12` keystores.
*   **Hybrid Encryption:** Combines high-speed **AES-256-GCM** (for file encryption and integrity check) with **RSA-OAEP (SHA-256)** (for secure session key distribution).
*   **Digital Signatures (RSA-PSS):** Signs the encrypted payload hash, guaranteeing sender authenticity and non-repudiation while verifying the trust chain.
*   **Certificate Revocation List (CRL):** A built-in validation engine checks incoming certificate serials against a revocation list.
*   **Interactive Attack Simulator:** Real-time simulations demonstrate how the portal detects and blocks **Man-in-the-Middle (MITM)**, **Payload Tampering**, and **Revoked Key** attacks.

---

## 🏗️ Cryptographic Architecture

```
                  SENDER NODE (Whistleblower)
                     [ Raw File Input ]
                             │
                             ▼
                    [ Metadata Stripper ]  <── Strips JPEG EXIF
                             │
                             ▼
                    [ Traffic Size Padding ] <── Appends random noise
                             │
                             ▼
     ┌───────────────────────┴───────────────────────┐
     │ (Symmetric)                                   │ (Asymmetric)
     ▼                                               ▼
[ AES-256-GCM Encrypt ]                     [ RSA-OAEP Encrypt ]
  - Generates Random Session Key              - Seals Session Key with
  - Produces Ciphertext & Tag                   Recipient's Public Key
     │                                               │
     ▼                                               ▼
[ Encrypted Data ]                              [ Sealed Key ]
     │                                               │
     └───────────────────────┬───────────────────────┘
                             │
                             ▼
                    [ RSA-PSS Signer ] <── Signs ciphertext with Sender Private Key
                             │
                             ▼
                  [ Secure Package File ] (.secure)
```

---

## 🛠️ Getting Started

### Prerequisites

*   [Node.js](https://nodejs.org/) (v18 or higher recommended)
*   npm (v9 or higher)

### Setup & Installation

1. Clone this repository (or download the source):
   ```bash
   git clone https://github.com/yourusername/identity-blinded-crypto.git
   cd identity-blinded-crypto
   ```

2. Install dependencies:
   ```bash
   npm install
   ```

3. Launch the development server locally:
   ```bash
   npm run dev
   ```
   Open your browser and navigate to `http://localhost:5173`.

### Running the Automated Unit Test Suite

We have written a comprehensive, native unit test suite verifying the cryptographic engines, metadata stripping, padding, and simulated attacks.

To execute the tests:
```bash
npm run test
```
*(Alternative: `node src/utils/testCrypto.js`)*

---

## 🔍 Use Case Demonstrations

### 1. Anonymous Whistleblowing (e.g. Press Leaks)
*   **The Problem:** Whistleblowers face extreme danger when submitting documents to journalists. Files contain hidden tracking metadata (EXIF/GPS in photos, username properties in Word documents), and network eavesdroppers can track uploads by matching the exact file size (Traffic Analysis).
*   **The Solution:** The portal strips all metadata and embeds randomized padding, making all submissions look like generic, padded binary blobs. Files are encrypted for the journalist's public certificate and signed by the whistleblower's key, guaranteeing authenticity to the receiver without exposing identifiers to network monitors.

### 2. Classified State Communications (Embassy Telegrams)
*   **The Problem:** Wiretappers intercept diplomatic communication to steal state secrets or alter them in transit. Attacker-controlled routers could spoof keys (MITM) to redirect communications.
*   **The Solution:** Embassies generate client certificates signed by their State Department CA. When telegrams are sent, the system uses RSA-OAEP + AES-GCM to prevent eavesdropping and verify that the telegram was signed by a credentialed diplomat. MITM attempts are immediately blocked when the sender's signature chain fails CA validation.

### 3. High-Security Contract Signoff
*   **The Problem:** Signing and encrypting critical legal briefs or intellectual property. If a key is compromised or a legal counsel is fired, their old signature must no longer be validated as active.
*   **The Solution:** The system verifies certificate validity windows and enforces a local Certificate Revocation List (CRL). If a certificate is marked as revoked, all subsequent decryptions using that key are rejected, protecting the contract's integrity.

---

## 🤝 Community Contributions & Extension

We welcome community extensions to the portal. Common areas for contributions include:
*   Adding support for ECC (ECDSA/ECDH) hybrid encryption.
*   Extending metadata stripping to PDF and docx structures.
*   Building a CLI client to encrypt and decrypt files directly from bash scripts.

### Contribution Guidelines
1.  Fork the repository and create your feature branch: `git checkout -b feature/cool-feature`.
2.  Add proper JSDoc comments to all cryptographic methods.
3.  Write corresponding tests in `src/utils/testCrypto.js` for any new utility.
4.  Run `npm run test` and `npm run build` to verify no warnings or errors occur.
5.  Submit a Pull Request with details of your changes.

---

## 📄 License

This project is licensed under the **MIT License** - see the LICENSE file for details.
