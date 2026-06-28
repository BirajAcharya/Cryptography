# Real-World Deployment Guide: Secure File Exchange over Tor

This guide explains how to set up and demonstrate this cryptographic tool in a realistic, multi-user environment using two different computers communicating over the **Tor network (Onion Routing)**.

By combining the **Tor network** (which hides *who* is communicating) with our **Identity-Blinded Cryptographic Portal** (which hides *what* is being sent, strips metadata, and prevents tampering), you achieve a secure whistleblowing or high-security intelligence channel.

---

## 🌐 The Exchange Flow

```
   SENDER COMPUTER                                      RECIPIENT COMPUTER
┌────────────────────┐                               ┌────────────────────┐
│ 1. Open Tor Browser│                               │ 1. Open Tor Browser│
│ 2. Load .onion URL │                               │ 2. Load .onion URL │
│ 3. Encrypt File    │                               │ 3. Upload .secure  │
│ 4. Get .secure pkg │                               │ 4. Decrypt & Read  │
└─────────┬──────────┘                               └─────────▲──────────┘
          │                                                    │
          │             UNTRUSTED INTERMEDIARY                 │
          └───────────> [ 5. Send .secure file ] ───────────────┘
                        - via OnionShare Link
                        - via Tor File Drop
```

---

## 🛠️ Step 1: Host the Portal as a Tor Onion Service (.onion Site)

You can host this static portal from any computer (even a basic laptop) and expose it as a `.onion` hidden service. Because the application is **100% client-side**, the host computer does not need a database or complex backend—it just serves the HTML/JS/CSS files.

### 1. Build the production files
On the host machine, compile the optimized static bundles:
```bash
npm run build
```
This outputs the build files to the `dist/` directory.

### 2. Install Tor
*   **Windows:** Download the Tor Expert Bundle or install Tor via scoop/chocolatey.
*   **macOS:** Run `brew install tor`.
*   **Linux (Debian/Ubuntu):** Run `sudo apt install tor`.

### 3. Configure the Tor Daemon
Open your Tor configuration file (usually `torrc` or `/etc/tor/torrc`) and add the following lines to map port `80` (standard web) to a local static file server:

```text
# Expose the client-side cryptographic portal
HiddenServiceDir /var/lib/tor/crypto_portal/
HiddenServicePort 80 127.0.0.1:8080
```
*(On Windows, replace `/var/lib/tor/crypto_portal/` with a local directory path like `C:\tor\services\crypto_portal\`).*

### 4. Start your local server and Tor
1.  Launch a simple, lightweight static server inside your compiled `dist/` folder on port `8080`:
    ```bash
    # Go to your project folder
    cd dist
    # Run a simple Python server
    python -m http.server 8080
    ```
2.  Start the Tor service:
    ```bash
    tor
    ```

### 5. Get your private Onion URL
Open the directory `/var/lib/tor/crypto_portal/` (or `C:\tor\services\crypto_portal\`) and read the file named `hostname`. It will look something like this:
```text
3g2upl4pq6kufc4m.onion
```
This is your private, anonymous address! Anyone in the world running the Tor Browser can now access your cryptographic portal using this URL.

---

## 📦 Step 2: The Easiest Way to Exchange the `.secure` File

Since our portal output is a standard encrypted JSON package (`.secure` extension), the sender can transmit this package to the recipient over **any untrusted medium** without risking data leakage or identity exposure.

### Option A: OnionShare (Easiest and Most Secure P2P)
[OnionShare](https://onionshare.org/) is a free, open-source tool endorsed by journalists and security agencies.
1.  **Recipient** opens OnionShare and clicks **"Receive"**. It generates a temporary, private `.onion` link.
2.  **Sender** opens our portal, encrypts and signs the file, downloads the `.secure` file, and uploads it to the recipient's OnionShare link.
3.  **Recipient** downloads the `.secure` file from their OnionShare dashboard, loads it into the portal, and decrypts it.

### Option B: Free Anonymous File Drop (Wormhole / Send)
1.  **Sender** encrypts the file on the portal, getting the `.secure` file.
2.  **Sender** uploads the `.secure` file to an anonymous file hosting service (like `wormhole.app` or `send.vis.ee`).
3.  **Sender** shares the download link with the recipient via an encrypted chat (like Signal or Session).
4.  **Recipient** downloads the `.secure` file and decrypts it on the portal.
> [!NOTE]
> Even though public servers are hosting the file in Option B, they **cannot read the contents** because the file is securely encrypted locally with the recipient's public key (RSA-OAEP) before uploading, and they **cannot tamper with it** because the AES-GCM tags would invalidate the check.

---

## 🔬 How to Demo This with Two Laptops

For a university demonstration, lab assignment, or video walkthrough:

1.  **Setup PKI (Recipient Laptop):**
    *   Open the portal on **Laptop B** (Recipient).
    *   Generate the CA Root and the Recipient Keypair.
    *   Export the Recipient Public Certificate (`recipient.crt` or `.pem`).
    *   Transmit the public certificate to **Laptop A** (Sender) via email, chat, or flash drive. *(Public certificates are safe to share publicly!)*

2.  **Encrypt & Sign (Sender Laptop):**
    *   Open the portal on **Laptop A** (Sender).
    *   Load your private key (to sign the document).
    *   Load the Recipient's public certificate (to encrypt the session key).
    *   Select a file (e.g., an image), check "Metadata Stripping" and "Padding", and click **Encrypt & Sign**.
    *   Download the resulting `.secure` file.

3.  **Transmit & Decrypt:**
    *   Send the `.secure` file from **Laptop A** to **Laptop B** using Tor, OnionShare, or an email attachment.
    *   On **Laptop B**, load the `.secure` package and click **Decrypt & Verify**.
    *   Observe the activity log: it will verify that the signature matches, the certificate chain is valid, the metadata is stripped, and the original file is fully restored!
