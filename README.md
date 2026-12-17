# Cipher Darkroom · Zero-Server Steganography Vault

Hide encrypted secret notes or small files directly inside the pixels of ordinary PNG images — running **100% locally in your browser** with zero servers, zero tracking, and zero external dependencies.

## Features

- **AES-256-GCM + PBKDF2 Encryption:** Derives a 256-bit key from your passphrase (100,000 SHA-256 iterations, 16-byte random salt, 12-byte random IV) via the browser's native Web Crypto API.
- **Lossless RGB LSB Embedding:** Embeds encrypted packets into the Least Significant Bits (bit `0`) of opaque RGB pixels (`±1` max channel shift), completely invisible to the human eye.
- **Text Notes & Hidden Files:** Bury either plain text notes or small binary files (`.pdf`, `.txt`, `.json`, `.zip`, etc.) and extract them back with their original filename and MIME type.
- **Self-Destruct Expiry Timer:** Optional time-lock (`1h`, `24h`, `7d`) embedded inside the authenticated ciphertext envelope.
- **Darkroom Optical & Forensics Stage:**
  - **Original vs Encoded PNG** comparison
  - **LSB X-Ray:** Magnifies bit-0 of every RGB channel to visualize the hidden cryptographic band
  - **Diff ×64:** Amplified pixel difference map showing exact modified pixels
- **Procedural Cover Photo Generator:** Generate an 800×520 carrier PNG on the fly without needing external test images.
- **Passphrase Dice Generator & Entropy Meter:** Generate strong memorable keys (`word-word-NN-word`) using `crypto.getRandomValues`.

## How It Works

1. Plaintext (or file bytes + metadata + optional expiry timestamp) is serialized into a versioned envelope (`CDR2`).
2. The envelope is encrypted using **AES-256-GCM** with a PBKDF2-derived key.
3. The binary packet (`[4B Magic][16B Salt][12B IV][4B Length][Ciphertext + Auth Tag]`) is written bit-by-bit into the RGB LSBs of opaque pixels (`alpha === 255`, avoiding premultiplied-alpha corruption).
4. Exported as a lossless PNG.

> **Important:** Messaging apps that apply lossy JPEG photo compression will destroy hidden LSB bits. Always share encoded PNGs as a **Document / File** attachment.

## Usage

Open `index.html` directly in any modern browser (Chrome, Edge, Firefox) or serve the folder via any static web server:

```bash
npx serve .
```

## Tech Stack

- Vanilla JavaScript (ES6+)
- Web Crypto API (`PBKDF2`, `AES-GCM`)
- HTML5 Canvas API (`ImageData` pixel manipulation)
- Zero external libraries or backend services

## License

MIT License — see [LICENSE](LICENSE).
