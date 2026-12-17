(function () {
  'use strict';

  const MAGIC_V1 = [0x43, 0x44, 0x52, 0x31]; // "CDR1"
  const MAGIC_V2 = [0x43, 0x44, 0x52, 0x32]; // "CDR2"
  const HEADER_BYTES = 36; // 4 magic + 16 salt + 12 iv + 4 length
  const STORAGE_THEME = 'cipher_darkroom_theme_v1';

  const DICE_WORDS = [
    'amber', 'vault', 'prism', 'cobalt', 'cipher', 'timber', 'orchid', 'velvet',
    'quartz', 'harbor', 'lantern', 'shadow', 'copper', 'beacon', 'granite', 'frost',
    'cedar', 'cinder', 'falcon', 'atlas', 'cobalt', 'vector', 'mosaic', 'horizon'
  ];

  const state = {
    mode: 'encode',
    stage: 'original',
    payloadType: 'text', // 'text' | 'file'
    secretFile: null, // { name, mime, size, b64 }
    originalImageData: null,
    encodedImageData: null,
    encodedBlobUrl: null,
    encodedPngName: 'secret-vault.png',
    opaqueCount: 0,
    capacityBytes: 0,
    bitsModified: 0,
    decodeImageData: null,
    extractedFileUrl: null,
    extractedFileName: null
  };

  // ================= CRYPTO (PBKDF2 + AES-256-GCM) =================
  async function deriveAesKey(passphrase, salt, usage) {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error('Web Crypto API requires HTTPS, localhost, or file:// in a modern browser.');
    }
    const baseKey = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(passphrase),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      [usage]
    );
  }

  async function encryptPayload(plaintext, passphrase) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveAesKey(passphrase, salt, 'encrypt');
    const plainBytes = new TextEncoder().encode(plaintext);
    const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plainBytes);
    const cipherBytes = new Uint8Array(cipherBuf);

    const packet = new Uint8Array(HEADER_BYTES + cipherBytes.length);
    packet.set(MAGIC_V2, 0);
    packet.set(salt, 4);
    packet.set(iv, 20);
    new DataView(packet.buffer).setUint32(32, cipherBytes.length, false);
    packet.set(cipherBytes, HEADER_BYTES);
    return packet;
  }

  async function decryptPayload(packet, passphrase) {
    const salt = packet.slice(4, 20);
    const iv = packet.slice(20, 32);
    const cipherBytes = packet.slice(HEADER_BYTES);
    const key = await deriveAesKey(passphrase, salt, 'decrypt');
    const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipherBytes);
    return new TextDecoder().decode(plainBuf);
  }

  function bytesToBase64(bytes) {
    let bin = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function base64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  // ================= PIXEL LSB STEGANOGRAPHY =================
  function countOpaquePixels(imgData) {
    const d = imgData.data;
    let count = 0;
    for (let i = 0; i < d.length; i += 4) {
      if (d[i + 3] === 255) count++;
    }
    return count;
  }

  function embedPacketInImageData(sourceImgData, packet) {
    const out = new ImageData(
      new Uint8ClampedArray(sourceImgData.data),
      sourceImgData.width,
      sourceImgData.height
    );
    const d = out.data;
    const totalBits = packet.length * 8;
    let bitIdx = 0;
    let changedBits = 0;

    for (let i = 0; i < d.length && bitIdx < totalBits; i += 4) {
      if (d[i + 3] !== 255) continue;
      for (let c = 0; c < 3 && bitIdx < totalBits; c++) {
        const byteIdx = bitIdx >> 3;
        const bitPos = 7 - (bitIdx & 7);
        const bit = (packet[byteIdx] >> bitPos) & 1;
        if ((d[i + c] & 1) !== bit) changedBits++;
        d[i + c] = (d[i + c] & 0xfe) | bit;
        bitIdx++;
      }
    }

    if (bitIdx < totalBits) {
      throw new Error('Image capacity exceeded while embedding payload.');
    }
    return { imageData: out, changedBits, totalBits };
  }

  function extractBytesFromImageData(imgData, byteOffset, byteCount) {
    const d = imgData.data;
    const result = new Uint8Array(byteCount);
    const startBit = byteOffset * 8;
    const endBit = startBit + byteCount * 8;
    let curBit = 0;

    for (let i = 0; i < d.length && curBit < endBit; i += 4) {
      if (d[i + 3] !== 255) continue;
      for (let c = 0; c < 3 && curBit < endBit; c++) {
        if (curBit >= startBit) {
          const outByte = (curBit - startBit) >> 3;
          result[outByte] = (result[outByte] << 1) | (d[i + c] & 1);
        }
        curBit++;
      }
    }

    if (curBit < endBit) {
      throw new Error('Image ended unexpectedly while reading hidden packet.');
    }
    return result;
  }

  function matchesMagic(header, magic) {
    for (let i = 0; i < 4; i++) {
      if (header[i] !== magic[i]) return false;
    }
    return true;
  }

  function inspectHeader(imgData) {
    const capBytes = Math.floor((countOpaquePixels(imgData) * 3) / 8);
    if (capBytes < HEADER_BYTES + 16) {
      return { valid: false, reason: 'Image too small to hold a Cipher Darkroom packet.' };
    }
    const header = extractBytesFromImageData(imgData, 0, HEADER_BYTES);
    const isV2 = matchesMagic(header, MAGIC_V2);
    const isV1 = matchesMagic(header, MAGIC_V1);
    if (!isV1 && !isV2) {
      return { valid: false, reason: 'No Cipher Darkroom payload signature found in this image.' };
    }
    const cipherLen = new DataView(header.buffer).getUint32(32, false);
    if (cipherLen < 16 || HEADER_BYTES + cipherLen > capBytes) {
      return { valid: false, reason: 'Packet header length invalid or image was compressed/re-encoded.' };
    }
    return { valid: true, version: isV2 ? 'CDR2' : 'CDR1', cipherLen, totalBytes: HEADER_BYTES + cipherLen };
  }

  function buildLsbXrayImageData(imgData) {
    const out = new ImageData(imgData.width, imgData.height);
    const src = imgData.data;
    const dst = out.data;
    for (let i = 0; i < src.length; i += 4) {
      dst[i] = (src[i] & 1) * 255;
      dst[i + 1] = (src[i + 1] & 1) * 255;
      dst[i + 2] = (src[i + 2] & 1) * 255;
      dst[i + 3] = 255;
    }
    return out;
  }

  function buildDiffAmplifiedImageData(origData, encData) {
    const out = new ImageData(origData.width, origData.height);
    const a = origData.data;
    const b = encData.data;
    const dst = out.data;
    for (let i = 0; i < a.length; i += 4) {
      dst[i] = Math.min(255, Math.abs(a[i] - b[i]) * 96);
      dst[i + 1] = Math.min(255, Math.abs(a[i + 1] - b[i + 1]) * 96);
      dst[i + 2] = Math.min(255, Math.abs(a[i + 2] - b[i + 2]) * 96);
      dst[i + 3] = 255;
    }
    return out;
  }

  // ================= PROCEDURAL CARRIER PHOTO GENERATOR =================
  function generateProceduralCover() {
    const w = 800;
    const h = 520;
    const off = document.createElement('canvas');
    off.width = w;
    off.height = h;
    const ctx = off.getContext('2d');

    const sky = ctx.createLinearGradient(0, 0, 0, h * 0.72);
    sky.addColorStop(0, '#0b1420');
    sky.addColorStop(0.5, '#1d3247');
    sky.addColorStop(0.85, '#6a4b45');
    sky.addColorStop(1, '#c67d4c');
    ctx.fillStyle = sky;
    ctx.fillRect(0, 0, w, h);

    const sun = ctx.createRadialGradient(w * 0.68, h * 0.56, 8, w * 0.68, h * 0.56, 210);
    sun.addColorStop(0, 'rgba(255, 224, 166, 0.92)');
    sun.addColorStop(0.35, 'rgba(229, 146, 82, 0.35)');
    sun.addColorStop(1, 'rgba(229, 146, 82, 0)');
    ctx.fillStyle = sun;
    ctx.fillRect(0, 0, w, h);

    const ridges = [
      { baseY: 310, amp: 55, freq: 0.011, phase: 0.4, color: '#1b242c' },
      { baseY: 365, amp: 48, freq: 0.015, phase: 2.1, color: '#12191f' },
      { baseY: 425, amp: 32, freq: 0.022, phase: 4.2, color: '#0a0e12' }
    ];
    ridges.forEach((r) => {
      ctx.beginPath();
      ctx.moveTo(0, h);
      for (let x = 0; x <= w; x += 6) {
        const y = r.baseY + Math.sin(x * r.freq + r.phase) * r.amp + Math.cos(x * r.freq * 2.1) * (r.amp * 0.4);
        ctx.lineTo(x, y);
      }
      ctx.lineTo(w, h);
      ctx.closePath();
      ctx.fillStyle = r.color;
      ctx.fill();
    });

    const imgData = ctx.getImageData(0, 0, w, h);
    const d = imgData.data;
    for (let i = 0; i < d.length; i += 4) {
      const grain = ((Math.random() - 0.5) * 14) | 0;
      d[i] = Math.max(0, Math.min(255, d[i] + grain));
      d[i + 1] = Math.max(0, Math.min(255, d[i + 1] + grain));
      d[i + 2] = Math.max(0, Math.min(255, d[i + 2] + grain));
      d[i + 3] = 255;
    }
    return imgData;
  }

  // ================= UI HELPERS =================
  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function showStatus(elId, type, msg) {
    const el = document.getElementById(elId);
    el.className = `status-banner show ${type}`;
    el.textContent = msg;
  }

  function clearStatus(elId) {
    const el = document.getElementById(elId);
    el.className = 'status-banner';
    el.textContent = '';
  }

  function loadImageFileToImageData(file) {
    return new Promise((resolve, reject) => {
      const url = URL.createObjectURL(file);
      const img = new Image();
      img.onload = () => {
        const off = document.createElement('canvas');
        off.width = img.naturalWidth || img.width;
        off.height = img.naturalHeight || img.height;
        const ctx = off.getContext('2d');
        ctx.drawImage(img, 0, 0);
        const imgData = ctx.getImageData(0, 0, off.width, off.height);
        URL.revokeObjectURL(url);
        resolve(imgData);
      };
      img.onerror = () => {
        URL.revokeObjectURL(url);
        reject(new Error('Could not decode image file.'));
      };
      img.src = url;
    });
  }

  function drawToCanvas(canvasEl, emptyEl, imgData) {
    if (!imgData) {
      canvasEl.classList.remove('visible');
      emptyEl.style.display = '';
      return;
    }
    canvasEl.width = imgData.width;
    canvasEl.height = imgData.height;
    canvasEl.getContext('2d').putImageData(imgData, 0, 0);
    canvasEl.classList.add('visible');
    emptyEl.style.display = 'none';
  }

  function updateStrengthMeter() {
    const pass = document.getElementById('encPass').value;
    const lbl = document.getElementById('strengthLabel');
    const fill = document.getElementById('strengthFill');
    if (!pass) {
      lbl.textContent = 'Empty';
      fill.style.width = '0%';
      return;
    }
    let score = Math.min(40, pass.length * 3);
    if (/[a-z]/.test(pass)) score += 12;
    if (/[A-Z]/.test(pass)) score += 16;
    if (/[0-9]/.test(pass)) score += 16;
    if (/[^a-zA-Z0-9]/.test(pass)) score += 16;
    const pct = Math.min(100, score);
    fill.style.width = `${pct}%`;

    if (pct < 40) {
      lbl.textContent = 'Weak';
      fill.style.background = 'var(--crimson)';
    } else if (pct < 70) {
      lbl.textContent = 'Moderate';
      fill.style.background = 'var(--signal)';
    } else {
      lbl.textContent = 'Vault-Grade';
      fill.style.background = 'var(--emerald)';
    }
  }

  function generateDicePassphrase() {
    const buf = crypto.getRandomValues(new Uint32Array(4));
    const pick = (i) => DICE_WORDS[buf[i] % DICE_WORDS.length];
    const num = (buf[3] % 90) + 10;
    return `${pick(0)}-${pick(1)}-${num}-${pick(2)}`;
  }

  // ================= ENCODE VIEW LOGIC =================
  function buildPayloadJsonString() {
    const ttlSec = Number(document.getElementById('expirySelect').value) || 0;
    const now = Date.now();
    const expiresAt = ttlSec > 0 ? now + ttlSec * 1000 : null;

    if (state.payloadType === 'file') {
      if (!state.secretFile) return null;
      return JSON.stringify({
        v: 2,
        kind: 'file',
        createdAt: now,
        expiresAt,
        name: state.secretFile.name,
        mime: state.secretFile.mime,
        size: state.secretFile.size,
        b64: state.secretFile.b64
      });
    }

    const text = document.getElementById('secretInput').value;
    if (!text.trim()) return null;
    return JSON.stringify({
      v: 2,
      kind: 'text',
      createdAt: now,
      expiresAt,
      text
    });
  }

  function setCarrierImageData(imgData, filenameLabel) {
    state.originalImageData = imgData;
    state.encodedImageData = null;
    state.bitsModified = 0;
    if (state.encodedBlobUrl) {
      URL.revokeObjectURL(state.encodedBlobUrl);
      state.encodedBlobUrl = null;
    }

    const baseName = filenameLabel.replace(/\.[^.]+$/, '');
    state.encodedPngName = `${baseName}-vault.png`;
    state.opaqueCount = countOpaquePixels(imgData);
    state.capacityBytes = Math.floor((state.opaqueCount * 3) / 8);

    document.getElementById('encFileLabel').textContent = `Loaded: ${filenameLabel}`;
    document.getElementById('specDims').textContent = `${imgData.width}×${imgData.height}`;
    document.getElementById('specCap').textContent = formatBytes(Math.max(0, state.capacityBytes - 96));
    document.getElementById('specDelta').textContent = '0 bits';
    document.getElementById('downloadBtn').disabled = true;
    document.getElementById('sendToDecodeBtn').disabled = true;

    state.stage = 'original';
    syncStageTabs();
    renderEncodeStage();
    updateCapacityMeter();
    clearStatus('encStatus');
  }

  function updateCapacityMeter() {
    const capText = document.getElementById('capText');
    const capFill = document.getElementById('capFill');
    if (!state.originalImageData) {
      capText.textContent = 'Load a cover photo first';
      capFill.style.width = '0%';
      capFill.classList.remove('warn');
      return;
    }

    const jsonStr = buildPayloadJsonString() || '';
    const payloadBytes = new TextEncoder().encode(jsonStr).length;
    const neededBytes = HEADER_BYTES + payloadBytes + 16;
    const pct = state.capacityBytes > 0 ? Math.min(100, (neededBytes / state.capacityBytes) * 100) : 100;
    const over = neededBytes > state.capacityBytes;

    capText.textContent = over
      ? `TOO LARGE (${formatBytes(neededBytes)} / ${formatBytes(state.capacityBytes)})`
      : `${formatBytes(neededBytes)} / ${formatBytes(state.capacityBytes)} (${pct.toFixed(2)}%)`;
    capFill.style.width = `${Math.max(payloadBytes ? 2 : 0, pct)}%`;
    capFill.classList.toggle('warn', over);
  }

  function syncStageTabs() {
    document.querySelectorAll('#stageTabs .stage-tab').forEach((tab) => {
      tab.classList.toggle('active', tab.dataset.stage === state.stage);
    });
  }

  function renderEncodeStage() {
    const canvas = document.getElementById('encCanvas');
    const empty = document.getElementById('encTrayEmpty');
    const caption = document.getElementById('stageCaption');

    if (!state.originalImageData) {
      drawToCanvas(canvas, empty, null);
      return;
    }

    if (state.stage === 'original') {
      drawToCanvas(canvas, empty, state.originalImageData);
      caption.innerHTML = '<strong>Original View:</strong> Unmodified carrier image. Ready for AES-256-GCM + LSB embedding.';
    } else if (state.stage === 'encoded') {
      const target = state.encodedImageData || state.originalImageData;
      drawToCanvas(canvas, empty, target);
      caption.innerHTML = state.encodedImageData
        ? '<strong>Encoded PNG:</strong> Visually identical to the original (±1 max color shift), carrying your encrypted vault.'
        : '<strong>Encoded PNG:</strong> Click <strong>Encrypt &amp; Embed in Pixels</strong> to generate the stego PNG.';
    } else if (state.stage === 'xray') {
      const source = state.encodedImageData || state.originalImageData;
      drawToCanvas(canvas, empty, buildLsbXrayImageData(source));
      caption.innerHTML = state.encodedImageData
        ? '<strong>LSB X-Ray:</strong> Magnified bit-0 plane — notice the uniform cryptographic band at the top where your encrypted bytes live.'
        : '<strong>LSB X-Ray (Original):</strong> Natural least-significant bit noise before embedding.';
    } else if (state.stage === 'diff') {
      if (!state.encodedImageData) {
        drawToCanvas(canvas, empty, null);
        empty.textContent = 'Encode a secret first to view the ×64 amplified pixel difference map.';
        caption.innerHTML = '<strong>Diff ×64:</strong> Waiting for encoded image.';
      } else {
        drawToCanvas(canvas, empty, buildDiffAmplifiedImageData(state.originalImageData, state.encodedImageData));
        caption.innerHTML = '<strong>Diff ×64:</strong> Only the highlighted pixels changed by ±1 bit; all black pixels are 100% untouched.';
      }
    }
  }

  async function handleEncode() {
    clearStatus('encStatus');
    if (!state.originalImageData) {
      showStatus('encStatus', 'err', 'Load a cover photo or click "Generate Cover Photo" first.');
      return;
    }

    const payloadJson = buildPayloadJsonString();
    const pass = document.getElementById('encPass').value;
    if (!payloadJson) {
      showStatus('encStatus', 'err', state.payloadType === 'file' ? 'Select a secret file to hide.' : 'Enter a secret note or message to hide.');
      return;
    }
    if (pass.length < 4) {
      showStatus('encStatus', 'err', 'Use a passphrase of at least 4 characters.');
      return;
    }

    const encodeBtn = document.getElementById('encodeBtn');
    encodeBtn.disabled = true;
    encodeBtn.textContent = 'Encrypting...';

    try {
      const packet = await encryptPayload(payloadJson, pass);
      if (packet.length > state.capacityBytes) {
        throw new Error(`Payload (${formatBytes(packet.length)}) exceeds photo capacity (${formatBytes(state.capacityBytes)}).`);
      }
      const { imageData, changedBits, totalBits } = embedPacketInImageData(state.originalImageData, packet);
      state.encodedImageData = imageData;
      state.bitsModified = changedBits;

      const off = document.createElement('canvas');
      off.width = imageData.width;
      off.height = imageData.height;
      off.getContext('2d').putImageData(imageData, 0, 0);

      const blob = await new Promise((resolve) => off.toBlob(resolve, 'image/png'));
      if (state.encodedBlobUrl) URL.revokeObjectURL(state.encodedBlobUrl);
      state.encodedBlobUrl = URL.createObjectURL(blob);

      document.getElementById('specDelta').textContent = `${changedBits} / ${totalBits} bits`;
      document.getElementById('downloadBtn').disabled = false;
      document.getElementById('sendToDecodeBtn').disabled = false;

      state.stage = 'encoded';
      syncStageTabs();
      renderEncodeStage();
      showStatus(
        'encStatus',
        'ok',
        `Encrypted (${packet.length} bytes) & embedded cleanly. Export size: ${formatBytes(blob.size)} PNG.`
      );
    } catch (err) {
      showStatus('encStatus', 'err', err.message || 'Encryption failed.');
    } finally {
      encodeBtn.disabled = false;
      encodeBtn.textContent = 'Encrypt & Embed in Pixels';
    }
  }

  // ================= DECODE VIEW LOGIC =================
  function clearDecodedOutputs() {
    if (state.extractedFileUrl) {
      URL.revokeObjectURL(state.extractedFileUrl);
      state.extractedFileUrl = null;
      state.extractedFileName = null;
    }
    document.getElementById('decodedOutput').value = '';
    document.getElementById('decByteInfo').textContent = '0 bytes';
    document.getElementById('extractedFileBox').classList.add('hidden');
    document.getElementById('extractedTextGroup').classList.remove('hidden');
    document.getElementById('copySecretBtn').disabled = true;
    document.getElementById('burnSecretBtn').disabled = true;
  }

  function loadDecodeImageData(imgData, label) {
    state.decodeImageData = imgData;
    drawToCanvas(document.getElementById('decCanvas'), document.getElementById('decTrayEmpty'), imgData);
    document.getElementById('decFileLabel').textContent = `Loaded: ${label}`;
    document.getElementById('decDims').textContent = `${imgData.width}×${imgData.height}`;
    document.getElementById('decHeaderStatus').textContent = 'IMAGE LOADED';
    clearDecodedOutputs();
    clearStatus('decStatus');

    const headerInfo = inspectHeader(imgData);
    document.getElementById('decMagic').textContent = headerInfo.valid ? `${headerInfo.version} · VALID` : 'NOT FOUND';
    document.getElementById('decAuth').textContent = headerInfo.valid ? 'LOCKED' : 'NO VAULT';
    if (!headerInfo.valid) {
      showStatus('decStatus', 'err', headerInfo.reason);
    }
  }

  async function handleDecode() {
    clearStatus('decStatus');
    clearDecodedOutputs();

    if (!state.decodeImageData) {
      showStatus('decStatus', 'err', 'Drop an encoded PNG image first.');
      return;
    }

    const headerInfo = inspectHeader(state.decodeImageData);
    if (!headerInfo.valid) {
      showStatus('decStatus', 'err', headerInfo.reason);
      return;
    }

    const pass = document.getElementById('decPass').value;
    if (!pass) {
      showStatus('decStatus', 'err', 'Enter the decryption passphrase.');
      return;
    }

    const btn = document.getElementById('decodeBtn');
    btn.disabled = true;
    btn.textContent = 'Decrypting...';

    try {
      const packet = extractBytesFromImageData(state.decodeImageData, 0, headerInfo.totalBytes);
      const rawPlain = await decryptPayload(packet, pass);

      if (headerInfo.version === 'CDR1') {
        document.getElementById('decodedOutput').value = rawPlain;
        document.getElementById('decByteInfo').textContent = `${new TextEncoder().encode(rawPlain).length} bytes`;
        document.getElementById('decAuth').textContent = 'VERIFIED';
        document.getElementById('copySecretBtn').disabled = false;
        document.getElementById('burnSecretBtn').disabled = false;
        showStatus('decStatus', 'ok', 'AES-256-GCM authentication passed. Secret extracted cleanly.');
        return;
      }

      const env = JSON.parse(rawPlain);
      if (env.expiresAt && Date.now() > env.expiresAt) {
        document.getElementById('decAuth').textContent = 'EXPIRED';
        showStatus('decStatus', 'err', 'Self-destruct timer expired — payload refused to unlock.');
        return;
      }

      const ttlNote = env.expiresAt
        ? ` (expires ${new Date(env.expiresAt).toLocaleString()})`
        : '';

      if (env.kind === 'file') {
        const bytes = base64ToBytes(env.b64);
        const blob = new Blob([bytes], { type: env.mime || 'application/octet-stream' });
        state.extractedFileUrl = URL.createObjectURL(blob);
        state.extractedFileName = env.name || 'extracted.bin';

        document.getElementById('extractedFileName').textContent = state.extractedFileName;
        document.getElementById('extractedFileMeta').textContent = `${formatBytes(bytes.length)} · ${env.mime || 'binary'}${ttlNote}`;
        document.getElementById('extractedFileBox').classList.remove('hidden');
        document.getElementById('extractedTextGroup').classList.add('hidden');
        document.getElementById('burnSecretBtn').disabled = false;
        document.getElementById('decAuth').textContent = 'VERIFIED';
        showStatus('decStatus', 'ok', `AES-256-GCM verified. Hidden file "${state.extractedFileName}" unlocked.`);
      } else {
        document.getElementById('decodedOutput').value = env.text;
        document.getElementById('decByteInfo').textContent = `${new TextEncoder().encode(env.text).length} bytes${ttlNote}`;
        document.getElementById('decAuth').textContent = 'VERIFIED';
        document.getElementById('copySecretBtn').disabled = false;
        document.getElementById('burnSecretBtn').disabled = false;
        showStatus('decStatus', 'ok', 'AES-256-GCM authentication passed. Secret extracted cleanly.');
      }
    } catch {
      document.getElementById('decAuth').textContent = 'AUTH FAILED';
      showStatus('decStatus', 'err', 'Wrong passphrase or image pixels were altered/compressed.');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Extract & Decrypt Secret';
    }
  }

  // ================= MODE, DROPZONE & EVENTS =================
  function switchMode(mode) {
    state.mode = mode;
    document.querySelectorAll('.mode-tab').forEach((t) => t.classList.toggle('active', t.dataset.mode === mode));
    document.getElementById('encodeView').classList.toggle('hidden', mode !== 'encode');
    document.getElementById('decodeView').classList.toggle('hidden', mode !== 'decode');
  }

  function switchPayloadType(ptype) {
    state.payloadType = ptype;
    document.querySelectorAll('.payload-btn').forEach((b) => b.classList.toggle('active', b.dataset.ptype === ptype));
    document.getElementById('secretInput').classList.toggle('hidden', ptype !== 'text');
    document.getElementById('secretFileZone').classList.toggle('hidden', ptype !== 'file');
    document.getElementById('sampleSecretBtn').classList.toggle('hidden', ptype !== 'text');
    updateCapacityMeter();
  }

  function wireDropzone(zoneId, inputId, onFile) {
    const zone = document.getElementById(zoneId);
    const input = document.getElementById(inputId);

    zone.addEventListener('click', () => input.click());
    zone.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        input.click();
      }
    });
    zone.addEventListener('dragover', (e) => {
      e.preventDefault();
      zone.classList.add('drag-over');
    });
    zone.addEventListener('dragleave', () => zone.classList.remove('drag-over'));
    zone.addEventListener('drop', (e) => {
      e.preventDefault();
      zone.classList.remove('drag-over');
      if (e.dataTransfer.files && e.dataTransfer.files[0]) onFile(e.dataTransfer.files[0]);
    });
    input.addEventListener('change', () => {
      if (input.files && input.files[0]) onFile(input.files[0]);
      input.value = '';
    });
  }

  function applyTheme() {
    const saved = localStorage.getItem(STORAGE_THEME) || 'darkroom';
    document.body.classList.toggle('drafting-light', saved === 'light');
    document.getElementById('themeBtn').textContent = saved === 'light' ? 'Darkroom Mode' : 'Drafting Light';
  }

  function bindEvents() {
    document.querySelectorAll('.mode-tab').forEach((tab) => {
      tab.addEventListener('click', () => switchMode(tab.dataset.mode));
    });

    document.querySelectorAll('.payload-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchPayloadType(btn.dataset.ptype));
    });

    document.querySelectorAll('#stageTabs .stage-tab').forEach((tab) => {
      tab.addEventListener('click', () => {
        state.stage = tab.dataset.stage;
        syncStageTabs();
        renderEncodeStage();
      });
    });

    wireDropzone('encDropzone', 'encFileInput', async (file) => {
      try {
        const imgData = await loadImageFileToImageData(file);
        setCarrierImageData(imgData, file.name);
      } catch (err) {
        showStatus('encStatus', 'err', err.message);
      }
    });

    wireDropzone('secretFileZone', 'secretFileInput', async (file) => {
      if (file.size > 512 * 1024) {
        showStatus('encStatus', 'err', 'Secret file is larger than 512 KB — pick a smaller file or larger cover image.');
        return;
      }
      const buf = new Uint8Array(await file.arrayBuffer());
      state.secretFile = {
        name: file.name,
        mime: file.type || 'application/octet-stream',
        size: file.size,
        b64: bytesToBase64(buf)
      };
      document.getElementById('secretFileLabel').textContent = `Ready to hide: ${file.name} (${formatBytes(file.size)})`;
      updateCapacityMeter();
      clearStatus('encStatus');
    });

    wireDropzone('decDropzone', 'decFileInput', async (file) => {
      try {
        const imgData = await loadImageFileToImageData(file);
        loadDecodeImageData(imgData, file.name);
      } catch (err) {
        showStatus('decStatus', 'err', err.message);
      }
    });

    document.getElementById('genCoverBtn').addEventListener('click', () => {
      const imgData = generateProceduralCover();
      setCarrierImageData(imgData, 'twilight-horizon.png');
    });

    document.getElementById('sampleSecretBtn').addEventListener('click', () => {
      document.getElementById('secretInput').value =
        'FIELD DEAD-DROP // BRIEFING 04\n' +
        '- Coordinates: 28.6139 N, 77.2090 E\n' +
        '- Cipher Key Checksum: 7391-ALPHA-04\n' +
        '- Transfer protocol: Send PNG as Document only.';
      updateCapacityMeter();
    });

    document.getElementById('secretInput').addEventListener('input', updateCapacityMeter);
    document.getElementById('expirySelect').addEventListener('change', updateCapacityMeter);
    document.getElementById('encPass').addEventListener('input', updateStrengthMeter);

    document.getElementById('genPassBtn').addEventListener('click', () => {
      const inp = document.getElementById('encPass');
      inp.value = generateDicePassphrase();
      inp.type = 'text';
      document.getElementById('toggleEncPass').textContent = 'Hide';
      updateStrengthMeter();
    });

    document.getElementById('encodeBtn').addEventListener('click', handleEncode);

    document.getElementById('downloadBtn').addEventListener('click', () => {
      if (!state.encodedBlobUrl) return;
      const a = document.createElement('a');
      a.href = state.encodedBlobUrl;
      a.download = state.encodedPngName;
      a.click();
    });

    document.getElementById('sendToDecodeBtn').addEventListener('click', () => {
      if (!state.encodedImageData) return;
      loadDecodeImageData(state.encodedImageData, state.encodedPngName);
      switchMode('decode');
    });

    document.getElementById('decodeBtn').addEventListener('click', handleDecode);

    document.getElementById('downloadExtractedBtn').addEventListener('click', () => {
      if (!state.extractedFileUrl) return;
      const a = document.createElement('a');
      a.href = state.extractedFileUrl;
      a.download = state.extractedFileName || 'extracted.bin';
      a.click();
    });

    document.getElementById('copySecretBtn').addEventListener('click', async () => {
      const val = document.getElementById('decodedOutput').value;
      if (!val) return;
      try {
        await navigator.clipboard.writeText(val);
        showStatus('decStatus', 'ok', 'Decrypted text copied to clipboard.');
      } catch {
        showStatus('decStatus', 'err', 'Clipboard access blocked; select text manually.');
      }
    });

    document.getElementById('burnSecretBtn').addEventListener('click', () => {
      clearDecodedOutputs();
      document.getElementById('decPass').value = '';
      showStatus('decStatus', 'ok', 'Extracted secret cleared from screen.');
    });

    document.getElementById('toggleEncPass').addEventListener('click', (e) => {
      const inp = document.getElementById('encPass');
      const show = inp.type === 'password';
      inp.type = show ? 'text' : 'password';
      e.target.textContent = show ? 'Hide' : 'Show';
    });

    document.getElementById('toggleDecPass').addEventListener('click', (e) => {
      const inp = document.getElementById('decPass');
      const show = inp.type === 'password';
      inp.type = show ? 'text' : 'password';
      e.target.textContent = show ? 'Hide' : 'Show';
    });

    document.getElementById('themeBtn').addEventListener('click', () => {
      const next = document.body.classList.contains('drafting-light') ? 'darkroom' : 'light';
      localStorage.setItem(STORAGE_THEME, next);
      applyTheme();
    });
  }

  applyTheme();
  updateStrengthMeter();
  bindEvents();
})();
