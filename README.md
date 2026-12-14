<div align="center">

# 🔐 LockTalk

### End-to-End Encrypted Secure Messaging with AI Threat Detection
**Information Security PBL · National University of Technology (NUTECH), Islamabad**

A browser-based secure chat application built with **real, browser-native cryptography** (X25519, Ed25519, AES-256-GCM, RSA-2048) and a **Random Forest** model that flags phishing messages on the reader's own device. Plain HTML, CSS and JavaScript: no framework, no backend, no build step.

<img src="https://img.shields.io/badge/HTML5-E34F26?style=for-the-badge&logo=html5&logoColor=white" alt="HTML5"> <img src="https://img.shields.io/badge/CSS3-1572B6?style=for-the-badge&logo=css3&logoColor=white" alt="CSS3"> <img src="https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black" alt="JavaScript"> <img src="https://img.shields.io/badge/WEB_CRYPTO_API-7030A0?style=for-the-badge" alt="Web Crypto API"> <img src="https://img.shields.io/badge/X25519_+_Ed25519-005A9E?style=for-the-badge" alt="X25519 and Ed25519"> <img src="https://img.shields.io/badge/AES--256--GCM_+_RSA--2048-1E90D8?style=for-the-badge" alt="AES-256-GCM and RSA-2048"> <img src="https://img.shields.io/badge/PYTHON-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python"> <img src="https://img.shields.io/badge/SCIKIT--LEARN-F7931E?style=for-the-badge&logo=scikitlearn&logoColor=white" alt="scikit-learn"> <img src="https://img.shields.io/badge/GIT-F05033?style=for-the-badge&logo=git&logoColor=white" alt="Git"> <img src="https://img.shields.io/badge/GITHUB-181717?style=for-the-badge&logo=github&logoColor=white" alt="GitHub">

[🌐 Live Demo](https://shehla-codex.github.io/locktalk-pbl/) · [✨ Features](#-features) · [📷 Screenshots](#-screenshots) · [🔒 Security Design](#-security-design) · [🚀 Getting Started](#-getting-started) · [👩‍💻 Authors](#-authors)

</div>

---

## 📖 About the Project

Most chat applications either trust the server with your messages or do not encrypt at all, and almost none of them warn you about phishing. **LockTalk** solves both problems together:

- Messages are **encrypted and signed on the sender's device**. Only ciphertext is ever stored or relayed.
- After decryption, a **locally running AI model** checks the message for phishing patterns. No plaintext is sent anywhere for analysis.
- A **Security Inspector** and **Security Reports** make every guarantee visible, instead of hiding the cryptography behind a plain chat screen.

> **Live demo:** https://shehla-codex.github.io/locktalk-pbl/ (use a current Chrome or Edge browser)

---

## ✨ Features

| Feature | What it does |
|---|---|
| **Real key generation** | X25519 + Ed25519 + RSA-2048 key pairs are generated in the browser at registration, with a visible identity fingerprint |
| **Password-protected keys** | Private keys are wrapped with an AES-256-GCM key derived from the password (PBKDF2, 210,000 iterations). A wrong password fails through a real AES-GCM authentication failure |
| **End-to-end encryption** | X25519 key exchange gives a shared secret, AES-256-GCM encrypts, Ed25519 signs. The recipient verifies the signature before decrypting |
| **Tamper demonstration** | The *Simulate Tamper Attack* button flips one byte of stored ciphertext and shows AES-GCM rejecting it (a real authentication-tag failure, not a scripted message) |
| **AI threat detection** | A scikit-learn Random Forest (15 trees) ported to JavaScript classifies each message as Safe, Suspicious or Malicious, with a confidence score and a readable reason |
| **Security Inspector** | Click any message to see sender, recipient, timestamp, encryption details, plaintext, raw ciphertext, signature result and the AI verdict |
| **Security Reports** | Account and key status, encryption status, AI detection summary, signature verification counts and a log of recent security events |
| **Architecture page** | Interactive explanation of the protocol stack and the server's role (contributed module) |

---

## 📷 Screenshots

### Dashboard
<img src="screenshots/01-dashboard.png" alt="Dashboard" width="100%">

### Registration: real key generation and identity fingerprint
<p align="center"><img src="screenshots/02-registration.png" alt="Registration" width="45%"></p>

### Login: keys unwrapped locally with PBKDF2 + AES-GCM
<img src="screenshots/03-login.png" alt="Login" width="100%">

### A message sent by one user and decrypted in the other user's session
<img src="screenshots/04-message-decrypted.png" alt="Decrypted message" width="100%">

### Simulate Tamper Attack: AES-GCM rejects the modified ciphertext
<img src="screenshots/05-tamper-attack.png" alt="Tamper attack" width="100%">

### AI Threat Detection: phishing message flagged as Malicious
<img src="screenshots/06-ai-threat-detection.png" alt="AI threat detection" width="100%">

### Security Inspector
<img src="screenshots/07-security-inspector.png" alt="Security Inspector" width="100%">

### Security Reports
<img src="screenshots/08-security-reports.png" alt="Security Reports" width="100%">

---

## 🔒 Security Design

All cryptography uses the browser's native **Web Crypto API** (`window.crypto.subtle`). No cipher was written from scratch, and each primitive does only one job.

| Primitive | Used for | Why this one |
|---|---|---|
| **X25519 (ECDH)** | Shared secret for each pair of users | Fast elliptic-curve exchange; the secret is never transmitted |
| **AES-256-GCM** | Encrypting each message | Authenticated encryption: confidentiality and tamper detection in one step |
| **Ed25519** | Signing each message | Proves who sent it and that the ciphertext was not swapped |
| **RSA-2048** | Long-term identity key | Kept separate from the session keys (reserved for future identity use) |
| **PBKDF2-SHA256** | Key derived from the password | High iteration count (210,000) makes brute-forcing a stolen key file expensive |

**Message flow:** `type message → X25519 shared key → AES-256-GCM encrypt → Ed25519 sign → store ciphertext → verify signature → decrypt → AI threat check`

The AI step runs **after** decryption, on the recipient's device only. It is not part of the encryption or signature path and cannot weaken it.

### 🤖 AI model

| Property | Value |
|---|---|
| Algorithm | `RandomForestClassifier` (scikit-learn), 15 trees, max depth 4 |
| Classes | Safe, Suspicious, Malicious |
| Features | Message length, URL count, exclamation marks, digit count, money flag, urgency / reward / credential word counts, capital-letter ratio, "click here" flag |
| Training data | 53 hand-labelled demonstration messages (`ml/dataset.py`) |
| Validation | 5-fold stratified cross-validation: **96.2% ± 4.7%** accuracy |
| Deployment | Trees exported to `js/model-data.js` and run by a tree-walker in `js/threat-detector.js` |

> ⚠️ The model is trained on a **small demonstration dataset**. The accuracy is a small-sample result, not a production benchmark.

---

## 🚀 Getting Started

No installation and no build step are needed.

**Option 1: Live demo**
Open https://shehla-codex.github.io/locktalk-pbl/

**Option 2: Run locally**
```bash
git clone https://github.com/shehla-codex/locktalk-pbl.git
cd locktalk-pbl
# open index.html in Chrome or Edge
```

**Try it (two users on one device)**
1. Open the app in **two tabs of the same browser**.
2. In tab 1, register user *Alice*. In tab 2, register user *Bob* (each registration generates real keys).
3. Log in on both tabs and send messages between them.
4. Click a message bubble to open the **Security Inspector**.
5. Click **Simulate Tamper Attack** to watch AES-GCM reject a modified message.
6. Send a message such as *"You won a gift card, click here to claim now!"* to see the AI warning.
7. Open **Security Reports** from the sidebar.

**Optional: retrain the AI model** (not needed to run the app)
```bash
pip install scikit-learn numpy
python ml/train.py     # trains the Random Forest and rewrites js/model-data.js
```

### 📁 Project structure
```
locktalk-pbl/
├── index.html                 Landing page
├── register.html              Key generation and registration
├── login.html                 Login entry
├── dashboard.html             Main app: chat, Security Inspector, Reports
├── css/style.css              Styling
├── js/
│   ├── crypto-lib.js          All Web Crypto calls
│   ├── threat-detector.js     In-browser AI inference (tree-walker)
│   ├── model-data.js          Trained Random Forest exported to JS
│   └── app.js                 Dashboard logic
├── ml/
│   ├── dataset.py             53 labelled demo messages
│   ├── features.py            Feature extraction
│   └── train.py               Training and export
├── screenshots/               Images used in this README
└── friend-contribution/
    └── security-architecture/ Security Architecture module (Manhal Fida)
```

---

## ⚠️ Known Limitations

- **No real backend.** Accounts and messages live in the browser's local storage, so "two users" means two tabs on one device, not two devices over the internet. A real deployment would add a small relay server that stores only public keys and ciphertext.
- **Browser support.** X25519 and Ed25519 in the Web Crypto API are recent. The app checks for support and warns you. Tested mainly on current Chrome and Edge.
- **Small AI dataset.** See the note above.
- **RSA-2048** identity key is generated and stored but not yet used in the message path.
- **Future work:** cross-device relay server, ephemeral keys for forward secrecy, a larger threat dataset.

---

## 👩‍💻 Authors

| Name | Student ID | GitHub | Contribution |
|---|---|---|---|
| **Shehla Bibi** | F25608069 | [@shehla-codex](https://github.com/shehla-codex) | Full application: registration, login, cryptography, AI threat detection, Security Inspector and Reports, testing |
| **Manhal Fida** | F25608057 | [@manhalcodes-bytes](https://github.com/manhalcodes-bytes) | Security Architecture and Core Protocol Stack module (`friend-contribution/security-architecture/`) |

**Course:** Information Security · **Instructor:** Lec. Sajid Ali · **Class:** SE-25 · **Program:** SE 2025
**Department of Software Engineering, National University of Technology (NUTECH), Islamabad**

---

<div align="center">

Made for the Information Security PBL · December 2026

</div>
