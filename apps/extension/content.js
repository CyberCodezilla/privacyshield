/**
 * Privacy Shield — Universal AI Privacy Guard Content Script v2.6
 * Features:
 * - document_start Capture-Phase Interception (File Picker, Clipboard Paste, Drag & Drop)
 * - Zero-Leak Synchronous Event Freezing before site upload handlers fire
 * - MV3 Offscreen Neural ONNX PP-OCRv4 Engine (bypasses target site CSP/CORS 100%)
 * - Visual Canvas Pixel Redaction + Clean Text Prompt Substitution + Audio/Desktop Alerts
 */

(function () {
  'use strict';

  // Announce extension presence to Web Application immediately
  try {
    document.documentElement.setAttribute('data-privacy-shield-installed', 'true');
    window.postMessage({ type: 'PRIVACY_SHIELD_EXTENSION_ACTIVE', version: '2.6' }, '*');
  } catch (e) {}

  window.addEventListener('message', (event) => {
    if (event.data && event.data.type === 'PRIVACY_SHIELD_PING_REQUEST') {
      window.postMessage({ type: 'PRIVACY_SHIELD_EXTENSION_ACTIVE', version: '2.6' }, '*');
    }
  });

  let config = {
    enabled: true,
    apiUrl: 'https://privacyshield-flax.vercel.app',
    selectedLanguage: 'auto',
    autoRedactOnPaste: true,
    autoRedactOnSubmit: true
  };

  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.sync) {
    try {
      chrome.storage.sync.get(config, (items) => {
        if (items) config = { ...config, ...items };
        refreshBadgeVisibility();
      });
      chrome.storage.onChanged?.addListener((changes, area) => {
        if (area === 'sync') {
          Object.keys(changes).forEach((k) => {
            config[k] = changes[k].newValue;
          });
          refreshBadgeVisibility();
        }
      });
    } catch (e) {}
  }

  const AI_INPUT_SELECTORS = [
    '#prompt-textarea',
    'div[contenteditable="true"][data-id]',
    'textarea[tabindex="0"]',
    'div.ProseMirror[contenteditable="true"]',
    'rich-textarea div[contenteditable="true"]',
    'div.textarea[contenteditable="true"]',
    'textarea[placeholder*="Ask"]',
    'textarea[placeholder*="Search"]',
    'textarea#chat-input',
    'div[contenteditable="true"]',
    'textarea'
  ];

  const SEND_BUTTON_SELECTORS = [
    'button[data-testid="send-button"]',
    'button[aria-label*="Send"]',
    'button[aria-label*="send"]',
    'button[aria-label*="Submit"]',
    'button.send-button',
    'button[type="submit"]',
    'form button'
  ];

  let shieldBadge = null;
  let redactionCount = 0;
  let activeModal = null;
  let latestTxId = null;

  let isScanningImage = false;
  let activeImageThreats = new Map();
  let isBypassingLock = false;
  let isReinjecting = false;
  const bypassEvents = new WeakSet();

  function whenBodyReady(fn) {
    if (document.body) {
      fn();
    } else {
      document.addEventListener('DOMContentLoaded', () => fn(), { once: true });
    }
  }

  function isKnownAiSite() {
    const host = (window.location && window.location.hostname || '').toLowerCase();
    return /(openai|chatgpt|claude|anthropic|gemini|perplexity|deepseek|copilot\.microsoft|grok|poe\.com|huggingface\.co\/chat|privacyshield)/i.test(host);
  }

  function isOwnDashboardOcrControl(target) {
    if (!target || typeof target.closest !== 'function') return false;
    return Boolean(target.closest('#ocrDropzone, #ocrFileInput, .ocr-upload-panel'));
  }

  function refreshBadgeVisibility() {
    if (!shieldBadge) return;
    const show = isKnownAiSite() || redactionCount > 0 || isScanningImage;
    shieldBadge.style.display = show ? 'block' : 'none';
  }

  function createFloatingBadge(forceShow = false) {
    if (!document.body) return;
    if (document.getElementById('privacy-shield-badge')) {
      shieldBadge = document.getElementById('privacy-shield-badge');
      if (forceShow) shieldBadge.style.display = 'block';
      return;
    }

    shieldBadge = document.createElement('div');
    shieldBadge.id = 'privacy-shield-badge';
    shieldBadge.className = 'ps-badge';
    shieldBadge.title = 'Click to open Privacy Shield Threat Analytics & Audit Ledger';
    shieldBadge.innerHTML = `
      <div class="ps-badge-content">
        <span class="ps-led"></span>
        <span class="ps-title">PRIVACY SHIELD ACTIVE</span>
        <span class="ps-count" id="ps-redact-count">${redactionCount} REDACTED</span>
      </div>
    `;

    shieldBadge.addEventListener('click', () => {
      const targetUrl = latestTxId
        ? `${config.apiUrl}/?txId=${latestTxId}`
        : config.apiUrl;
      window.open(targetUrl, '_blank');
    });

    document.body.appendChild(shieldBadge);
    if (forceShow || isKnownAiSite() || redactionCount > 0) {
      shieldBadge.style.display = 'block';
    } else {
      shieldBadge.style.display = 'none';
    }
  }

  function updateBadgeCount(count, txId) {
    redactionCount += count;
    if (txId) latestTxId = txId;
    whenBodyReady(() => {
      createFloatingBadge(true);
      const countEl = document.getElementById('ps-redact-count');
      if (countEl) {
        countEl.textContent = `${redactionCount} REDACTED`;
        countEl.classList.add('ps-pulse');
        setTimeout(() => countEl.classList.remove('ps-pulse'), 1200);
      }
    });
  }

  function showToast(message, variant = 'safe') {
    whenBodyReady(() => {
      const existing = document.getElementById('ps-status-toast');
      if (existing) existing.remove();
      const toast = document.createElement('div');
      toast.id = 'ps-status-toast';
      toast.className = `ps-ocr-scanning-hud ps-toast-${variant}`;
      toast.innerHTML = `
        <div class="ps-toast-dot ${variant}"></div>
        <div class="ps-ocr-hud-text">
          <span class="ps-ocr-hud-title">${variant === 'safe' ? 'PRIVACY SHIELD VERIFIED' : 'PRIVACY SHIELD NOTICE'}</span>
          <span class="ps-ocr-hud-sub">${escapeHtml(message)}</span>
        </div>
      `;
      document.body.appendChild(toast);
      setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transition = 'opacity 0.25s ease';
        setTimeout(() => toast.remove(), 260);
      }, 2200);
    });
  }

  function showOcrScanningHud(fileName) {
    whenBodyReady(() => {
      let hud = document.getElementById('ps-ocr-scanning-hud');
      if (!hud) {
        hud = document.createElement('div');
        hud.id = 'ps-ocr-scanning-hud';
        hud.className = 'ps-ocr-scanning-hud';
        document.body.appendChild(hud);
      }
      hud.style.opacity = '1';
      hud.innerHTML = `
        <div class="ps-ocr-radar"></div>
        <div class="ps-ocr-hud-text">
          <span class="ps-ocr-hud-title">ZERO-TRUST IMAGE SCAN ACTIVE</span>
          <span class="ps-ocr-hud-sub">Upload paused — scanning "${escapeHtml(fileName || 'image')}" locally...</span>
        </div>
      `;
      hud.style.display = 'flex';
    });
  }

  function hideOcrScanningHud() {
    const hud = document.getElementById('ps-ocr-scanning-hud');
    if (hud) {
      hud.style.opacity = '0';
      hud.style.transition = 'opacity 0.25s ease';
      setTimeout(() => {
        if (hud && hud.parentNode) hud.parentNode.removeChild(hud);
      }, 260);
    }
  }

  function redactTextLocally(text, options = {}) {
    const engine = (typeof PrivacyShieldRuleEngine !== 'undefined')
      ? PrivacyShieldRuleEngine
      : (typeof window !== 'undefined' ? window.PrivacyShieldRuleEngine : null);

    if (engine && typeof engine.evaluateAndSanitize === 'function') {
      const normalized = (options.isOcr && typeof engine.disambiguateOcrText === 'function')
        ? engine.disambiguateOcrText(text || '')
        : (text || '');
      const res = engine.evaluateAndSanitize(normalized, options);
      return {
        normalizedText: normalized,
        sanitized: res.sanitizedText,
        count: res.totalRedacted,
        detectedTokens: res.tokensMap.map(t => ({
          name: t.type,
          label: t.replacement,
          original: t.original,
          risk: t.risk,
          validationMethods: t.validationMethods
        }))
      };
    }

    return { normalizedText: text || '', sanitized: text || '', count: 0, detectedTokens: [] };
  }

  function getElementText(el) {
    if (!el) return '';
    if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {
      return el.value || '';
    }
    return el.innerText || el.textContent || '';
  }

  function setElementText(el, newText) {
    if (!el) return;
    if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {
      el.value = newText;
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
    } else {
      el.focus();
      const selection = window.getSelection();
      if (selection) {
        const range = document.createRange();
        range.selectNodeContents(el);
        selection.removeAllRanges();
        selection.addRange(range);
      }
      try {
        document.execCommand('insertText', false, newText);
      } catch (err) {
        el.innerText = newText;
      }
      el.dispatchEvent(new Event('input', { bubbles: true }));
    }
  }

  function findActiveInput() {
    for (const selector of AI_INPUT_SELECTORS) {
      const el = document.querySelector(selector);
      if (el && (document.activeElement === el || el.contains(document.activeElement) || getElementText(el).trim().length > 0)) {
        return el;
      }
    }
    return document.querySelector('#prompt-textarea, div.ProseMirror[contenteditable="true"], textarea, div[contenteditable="true"]');
  }

  function clearComposerFileInputs(targetInput) {
    if (targetInput && targetInput.tagName === 'INPUT' && targetInput.type === 'file') {
      try { targetInput.value = ''; } catch (e) {}
    }
    const composerSelectors = [
      '.composer-attachment button',
      '[data-testid*="attachment"] button',
      '[data-testid*="remove-file"]',
      'button[aria-label*="Remove file"]',
      'button[aria-label*="Remove image"]',
      'button[aria-label*="Remove attachment"]'
    ];
    composerSelectors.forEach(sel => {
      document.querySelectorAll(sel).forEach(btn => {
        try { btn.click(); } catch (e) {}
      });
    });
  }

  function playThreatAudioChime() {
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      if (ctx.state === 'suspended') ctx.resume();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(587.33, ctx.currentTime);
      osc.frequency.setValueAtTime(880.00, ctx.currentTime + 0.08);
      gain.gain.setValueAtTime(0.16, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.35);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.35);
    } catch (e) {}
  }

  function maskSnippetForUi(str) {
    if (!str) return '';
    if (str.length <= 6) return '••••••';
    return `${str.slice(0, 4)}••••${str.slice(-3)}`;
  }

  function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  // Threat Detection Modal for Text Prompts
  function showThreatWarningModal(targetElement, rawText, sanitizedText, detectedTokens, onConfirmRedact, onBypass) {
    whenBodyReady(() => {
      if (activeModal) activeModal.remove();

      const modal = document.createElement('div');
      modal.className = 'ps-threat-modal-overlay';

      const tokenChipsHtml = detectedTokens.map(t => `
        <div class="ps-token-chip">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
            <span class="ps-chip-type">${escapeHtml(t.name)}</span>
            <span class="ps-chip-risk ${escapeHtml(t.risk)}">${escapeHtml(t.risk)}</span>
          </div>
          <div class="ps-chip-label">REPLACEMENT: <code>${escapeHtml(t.label)}</code></div>
        </div>
      `).join('');

      modal.innerHTML = `
        <div class="ps-modal-card">
          <div class="ps-modal-header">
            <div class="ps-modal-title">
              <span class="ps-alert-icon">⚠️</span>
              <h3>PRIVACY SHIELD THREAT DETECTION ALERT</h3>
            </div>
            <span class="ps-badge-danger">${detectedTokens.length} SENSITIVE ENTITIES FOUND</span>
          </div>

          <div class="ps-modal-body">
            <p class="ps-modal-desc">
              Privacy Shield intercepted sensitive credentials or PII before transmission to <strong>${escapeHtml(getPlatformName())}</strong>.
            </p>

            <div class="ps-detected-box">
              <div class="ps-box-header">FLAGGED SENSITIVE TOKENS:</div>
              <div class="ps-chips-container">${tokenChipsHtml}</div>
            </div>

            <div class="ps-reasoning-box">
              <strong>ZERO-TRUST COMPLIANCE:</strong>
              <p>Our gateway substitutes sensitive tokens with immutable placeholders while preserving AI prompt reasoning fidelity.</p>
            </div>
          </div>

          <div class="ps-modal-footer">
            <button id="ps-btn-redact" class="ps-btn ps-btn-primary">
              REDACT & SECURE PROMPT
            </button>
            <button id="ps-btn-bypass" class="ps-btn ps-btn-ghost">
              PROCEED ANYWAY
            </button>
          </div>
        </div>
      `;

      document.body.appendChild(modal);
      activeModal = modal;

      document.getElementById('ps-btn-redact').addEventListener('click', () => {
        modal.remove();
        activeModal = null;
        onConfirmRedact();
      });

      document.getElementById('ps-btn-bypass').addEventListener('click', () => {
        modal.remove();
        activeModal = null;
        onBypass();
      });
    });
  }

  // Interactive Threat Interception Modal for Uploaded / Pasted / Dropped Images
  function showImageThreatModal(fileName, threatRecord, handlers) {
    whenBodyReady(() => {
      if (activeModal) activeModal.remove();

      const modal = document.createElement('div');
      modal.className = 'ps-threat-modal-overlay';

      const { detectedTokens, sanitizedExtractedText, sensitiveBoxes } = threatRecord;
      const hasVisualBoxes = Array.isArray(sensitiveBoxes) && sensitiveBoxes.length > 0;

      const tokenChipsHtml = detectedTokens.map(t => {
        const methodsHtml = Array.isArray(t.validationMethods) && t.validationMethods.length > 0
          ? `<span class="ps-chip-validation">🛡️ ${escapeHtml(t.validationMethods.join(' • '))}</span>`
          : '';
        return `
          <div class="ps-token-chip">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
              <span class="ps-chip-type">${escapeHtml(t.name)}</span>
              <span class="ps-chip-risk ${escapeHtml(t.risk)}">${escapeHtml(t.risk)}</span>
            </div>
            ${methodsHtml}
            <div class="ps-chip-label">FLAGGED: <code>${escapeHtml(maskSnippetForUi(t.original))}</code></div>
          </div>
        `;
      }).join('');

      modal.innerHTML = `
        <div class="ps-modal-card">
          <div class="ps-modal-header">
            <div class="ps-modal-title">
              <span class="ps-alert-icon">🛡️</span>
              <h3>IMAGE UPLOAD BLOCKED — SENSITIVE DATA FOUND</h3>
            </div>
            <span class="ps-badge-danger">${detectedTokens.length} SENSITIVE ${detectedTokens.length === 1 ? 'ENTITY' : 'ENTITIES'}</span>
          </div>

          <div class="ps-modal-body">
            <p class="ps-modal-desc">
              Privacy Shield paused upload of <strong>"${escapeHtml(fileName)}"</strong> BEFORE it reached <strong>${escapeHtml(getPlatformName())}</strong> and detected confidential credentials or PII inside the image pixels.
            </p>

            <div class="ps-detected-box">
              <div class="ps-box-header">DETECTED IN IMAGE PIXELS:</div>
              <div class="ps-chips-container">${tokenChipsHtml}</div>
            </div>

            <div class="ps-box-header" style="margin-top: 4px;">SANITIZED EXTRACTION PREVIEW:</div>
            <div class="ps-image-preview-extract">${escapeHtml(sanitizedExtractedText)}</div>
          </div>

          <div class="ps-modal-footer ps-modal-footer-wrap">
            <button id="ps-img-abort-btn" class="ps-btn ps-btn-danger">
              ABORT UPLOAD
            </button>
            ${hasVisualBoxes ? `
            <button id="ps-img-visual-redact-btn" class="ps-btn ps-btn-primary">
              REDACT IMAGE & UPLOAD
            </button>` : ''}
            <button id="ps-img-insert-btn" class="ps-btn ${hasVisualBoxes ? 'ps-btn-secondary' : 'ps-btn-primary'}">
              INSERT REDACTED TEXT
            </button>
            <button id="ps-img-bypass-btn" class="ps-btn ps-btn-ghost">
              BYPASS (ALLOW RAW)
            </button>
          </div>
        </div>
      `;

      document.body.appendChild(modal);
      activeModal = modal;

      document.getElementById('ps-img-abort-btn').addEventListener('click', () => {
        modal.remove();
        activeModal = null;
        handlers.onAbort();
      });

      const visualBtn = document.getElementById('ps-img-visual-redact-btn');
      if (visualBtn && typeof handlers.onUploadRedactedImage === 'function') {
        visualBtn.addEventListener('click', () => {
          visualBtn.disabled = true;
          visualBtn.textContent = 'MASKING PIXELS...';
          handlers.onUploadRedactedImage().finally(() => {
            modal.remove();
            activeModal = null;
          });
        });
      }

      document.getElementById('ps-img-insert-btn').addEventListener('click', () => {
        modal.remove();
        activeModal = null;
        handlers.onInsertRedactedText();
      });

      document.getElementById('ps-img-bypass-btn').addEventListener('click', () => {
        modal.remove();
        activeModal = null;
        handlers.onBypass();
      });
    });
  }

  // Convert File into crisp PNG Data URL for local/offscreen ONNX OCR scanning
  async function encodeFileToScanDataUrl(file) {
    let bitmap = null;
    try {
      if (typeof createImageBitmap === 'function') {
        bitmap = await createImageBitmap(file);
      }
    } catch (e) {
      bitmap = null;
    }

    if (bitmap) {
      try {
        const origW = bitmap.width || 1;
        const origH = bitmap.height || 1;
        const maxSide = Math.max(origW, origH);
        const minSide = Math.min(origW, origH);
        let scale = 1;
        if (minSide < 600) {
          scale = Math.min(2, 1200 / (maxSide || 1));
        } else if (maxSide > 1920) {
          scale = 1920 / maxSide;
        }
        const canvas = document.createElement('canvas');
        canvas.width = Math.max(32, Math.round(origW * scale));
        canvas.height = Math.max(32, Math.round(origH * scale));
        const ctx = canvas.getContext('2d');
        ctx.imageSmoothingEnabled = true;
        ctx.imageSmoothingQuality = 'high';
        ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
        return canvas.toDataURL('image/png');
      } finally {
        if (typeof bitmap.close === 'function') bitmap.close();
      }
    }

    // Fallback via FileReader
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = (e) => resolve(e.target.result);
      reader.onerror = reject;
      reader.readAsDataURL(file);
    });
  }

  // Paint opaque zero-trust shields over sensitive pixel coordinates on the image
  async function createVisuallyRedactedImageFile(originalFile, sensitiveBoxes) {
    const imgDataUrl = await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = (e) => resolve(e.target.result);
      reader.onerror = reject;
      reader.readAsDataURL(originalFile);
    });

    const img = await new Promise((resolve, reject) => {
      const i = new Image();
      i.onload = () => resolve(i);
      i.onerror = reject;
      i.src = imgDataUrl;
    });

    const canvas = document.createElement('canvas');
    canvas.width = img.width;
    canvas.height = img.height;
    const ctx = canvas.getContext('2d');
    ctx.drawImage(img, 0, 0);

    sensitiveBoxes.forEach((box) => {
      ctx.fillStyle = '#04070d';
      ctx.fillRect(box.x, box.y, box.width, box.height);
      ctx.strokeStyle = '#10b981';
      ctx.lineWidth = 2;
      ctx.strokeRect(box.x, box.y, box.width, box.height);

      const fontSize = Math.max(10, Math.min(20, Math.floor(box.height * 0.52)));
      ctx.fillStyle = '#10b981';
      ctx.font = `bold ${fontSize}px monospace`;
      ctx.textBaseline = 'middle';
      ctx.textAlign = 'center';
      if (box.width >= 55) {
        ctx.fillText('[REDACTED]', box.x + box.width / 2, box.y + box.height / 2);
      }
    });

    const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
    const baseName = (originalFile.name || 'image').replace(/\.[^.]+$/, '');
    return new File([blob], `${baseName}-redacted.png`, { type: 'image/png' });
  }

  function requestOffscreenOcrScan(imageDataUrl, fileName) {
    return new Promise((resolve, reject) => {
      if (typeof chrome === 'undefined' || !chrome.runtime || typeof chrome.runtime.sendMessage !== 'function') {
        reject(new Error('Extension runtime unavailable'));
        return;
      }

      const timeout = setTimeout(() => reject(new Error('Offscreen OCR timeout')), 25000);
      try {
        chrome.runtime.sendMessage(
          { type: 'OCR_SCAN_IMAGE', imageDataUrl, fileName },
          (response) => {
            clearTimeout(timeout);
            const lastErr = chrome.runtime.lastError;
            if (lastErr) {
              reject(new Error(lastErr.message));
              return;
            }
            if (!response || !response.success) {
              reject(new Error((response && response.error) || 'Offscreen scan failed'));
              return;
            }
            resolve(response);
          }
        );
      } catch (err) {
        clearTimeout(timeout);
        reject(err);
      }
    });
  }

  async function scanSingleImageFile(file) {
    const dataUrl = await encodeFileToScanDataUrl(file);

    // 1. Primary path: Extension MV3 Offscreen Neural PP-OCRv4 Engine (CSP-immune)
    try {
      const offscreenRes = await requestOffscreenOcrScan(dataUrl, file.name);
      return offscreenRes;
    } catch (offErr) {
      console.warn('[PrivacyShield] Offscreen OCR fallback notice:', offErr.message);
    }

    // 2. Fallback (local web/test execution if extension runtime is absent)
    let extractedText = '';
    let tokens = [];
    let confidence = 0;
    let modelsLoaded = false;

    const ocrClient = (typeof PrivacyShieldOCRClient !== 'undefined')
      ? PrivacyShieldOCRClient
      : (typeof window !== 'undefined' ? window.PrivacyShieldOCRClient : null);

    if (ocrClient && typeof ocrClient.preprocessAndRecognize === 'function') {
      try {
        const res = await ocrClient.preprocessAndRecognize(file, { multiPass: true });
        extractedText = (res && res.text) ? res.text.trim() : '';
        tokens = (res && res.tokens) || [];
        confidence = (res && res.confidence) || 0;
        modelsLoaded = !!(res && res.modelsLoaded);
      } catch (e) {}
    }

    const local = redactTextLocally(extractedText, { isOcr: true });
    return {
      success: true,
      fileName: file.name,
      text: local.normalizedText,
      sanitizedText: local.sanitized,
      totalRedacted: local.count,
      detectedTokens: local.detectedTokens,
      sensitiveBoxes: [],
      confidence,
      modelsLoaded,
      tokens
    };
  }

  function extractImagesFromDataTransfer(dt) {
    if (!dt) return { imageFiles: [], allFiles: [] };
    const seen = new Set();
    const allFiles = [];
    const imageFiles = [];

    const addFile = (f) => {
      if (!f) return;
      const key = `${f.name}:${f.size}:${f.type}`;
      if (seen.has(key)) return;
      seen.add(key);
      allFiles.push(f);
      if ((f.type && f.type.startsWith('image/')) || (f.name && /\.(png|jpe?g|bmp|webp|gif|tiff|avif|svg)$/i.test(f.name))) {
        imageFiles.push(f);
      }
    };

    if (dt.files) {
      for (let i = 0; i < dt.files.length; i++) addFile(dt.files[i]);
    }
    if (dt.items) {
      for (let i = 0; i < dt.items.length; i++) {
        const item = dt.items[i];
        if (item.kind === 'file') {
          try { addFile(item.getAsFile()); } catch (e) {}
        }
      }
    }

    return { imageFiles, allFiles };
  }

  function countVisibleAttachmentsAndFiles() {
    let total = 0;
    document.querySelectorAll('input[type="file"]').forEach((inp) => {
      if (inp.files) total += inp.files.length;
    });
    total += document.querySelectorAll('.composer-attachment, [data-testid*="attachment"], [aria-label*="Remove image"], [aria-label*="Remove file"]').length;
    return total;
  }

  function setInputFilesAndNotify(fileInput, files) {
    if (!fileInput) return false;
    try {
      const dt = new DataTransfer();
      files.forEach(f => dt.items.add(f));
      fileInput.files = dt.files;

      // Reset React's internal value tracker so synthetic change triggers React onChange reliably
      if (fileInput._valueTracker && typeof fileInput._valueTracker.setValue === 'function') {
        fileInput._valueTracker.setValue('__ps_reset__');
      }

      isReinjecting = true;
      try {
        const inputEvt = new Event('input', { bubbles: true });
        const changeEvt = new Event('change', { bubbles: true });
        bypassEvents.add(inputEvt);
        bypassEvents.add(changeEvt);
        fileInput.dispatchEvent(inputEvt);
        fileInput.dispatchEvent(changeEvt);
      } finally {
        isReinjecting = false;
      }
      return true;
    } catch (e) {
      return false;
    }
  }

  function reinjectAttachment(sourceType, targetEl, filesToAttach, meta = {}) {
    if (!filesToAttach || filesToAttach.length === 0) return;

    if (sourceType === 'file-input' && targetEl && targetEl.tagName === 'INPUT') {
      setInputFilesAndNotify(targetEl, filesToAttach);
      return;
    }

    const beforeCount = countVisibleAttachmentsAndFiles();
    const dt = new DataTransfer();
    filesToAttach.forEach(f => {
      try { dt.items.add(f); } catch (e) {}
    });

    const activeTarget = (targetEl && document.contains(targetEl)) ? targetEl : (findActiveInput() || document.body);
    let dispatched = false;

    isReinjecting = true;
    try {
      if (sourceType === 'paste' && typeof ClipboardEvent === 'function') {
        const pasteEvt = new ClipboardEvent('paste', {
          clipboardData: dt,
          bubbles: true,
          cancelable: true
        });
        bypassEvents.add(pasteEvt);
        if (activeTarget && typeof activeTarget.focus === 'function') activeTarget.focus();
        activeTarget.dispatchEvent(pasteEvt);
        dispatched = true;
      } else if (sourceType === 'drop' && typeof DragEvent === 'function') {
        const dropEvt = new DragEvent('drop', {
          dataTransfer: dt,
          bubbles: true,
          cancelable: true,
          clientX: meta.clientX || 0,
          clientY: meta.clientY || 0
        });
        bypassEvents.add(dropEvt);
        activeTarget.dispatchEvent(dropEvt);
        dispatched = true;
      }
    } catch (err) {
      dispatched = false;
    } finally {
      isReinjecting = false;
    }

    // Fallback: if the web app ignored synthetic ClipboardEvent/DragEvent (e.g. checked e.isTrusted),
    // inject cleanly into the composer's hidden <input type="file">
    setTimeout(() => {
      const afterCount = countVisibleAttachmentsAndFiles();
      if (!dispatched || afterCount <= beforeCount) {
        const fileInputs = Array.from(document.querySelectorAll('input[type="file"]'))
          .filter(inp => !isOwnDashboardOcrControl(inp) && (!inp.accept || inp.accept.includes('image') || inp.accept === '*'));
        if (fileInputs.length > 0) {
          setInputFilesAndNotify(fileInputs[0], filesToAttach);
        }
      }
    }, 80);
  }

  async function handleInterceptedImages(imageFiles, allFiles, targetEl, sourceType, meta = {}) {
    if (!config.enabled || imageFiles.length === 0) return;

    isScanningImage = true;
    refreshBadgeVisibility();
    showOcrScanningHud(imageFiles.length > 1 ? `${imageFiles.length} images` : imageFiles[0].name);

    try {
      const scanResults = [];
      let firstThreat = null;

      for (const imgFile of imageFiles) {
        const res = await scanSingleImageFile(imgFile);
        scanResults.push({ file: imgFile, res });

        if (!firstThreat && ((res.totalRedacted && res.totalRedacted > 0) || (res.detectedTokens && res.detectedTokens.length > 0))) {
          firstThreat = { file: imgFile, res };
        }
      }

      hideOcrScanningHud();
      isScanningImage = false;

      if (!firstThreat) {
        refreshBadgeVisibility();
        // Image verified clean — release safely!
        reinjectAttachment(sourceType, targetEl, allFiles, meta);
        showToast(`Verified "${imageFiles[0].name}" clean (0 sensitive leaks)`, 'safe');
        return;
      }

      // THREAT DETECTED -> Keep upload BLOCKED, fire chimes & notifications, open interactive alert!
      const { file: threatFile, res: threatRes } = firstThreat;
      playThreatAudioChime();
      updateBadgeCount(threatRes.totalRedacted, null);

      const badge = document.getElementById('privacy-shield-badge');
      if (badge) {
        badge.classList.add('ps-badge-danger-glow');
        setTimeout(() => badge.classList.remove('ps-badge-danger-glow'), 4500);
      }

      // Trigger OS-level Notification via background service worker
      try {
        if (typeof chrome !== 'undefined' && chrome.runtime && typeof chrome.runtime.sendMessage === 'function') {
          chrome.runtime.sendMessage({
            type: 'SHOW_THREAT_NOTIFICATION',
            title: 'PrivacyShield: Sensitive Image Upload Blocked',
            message: `Detected ${threatRes.detectedTokens[0]?.name || 'sensitive data'} in "${threatFile.name}" on ${getPlatformName()}.`
          }, () => {
            void (chrome.runtime && chrome.runtime.lastError);
          });
        }
      } catch (e) {}

      // Fire lightweight < 2KB telemetry metadata asynchronously (NO raw secrets or raw text!)
      try {
        const telemetryPayload = {
          imageName: threatFile.name,
          source: `EXTENSION (${getPlatformName()} - ${sourceType.toUpperCase()})`,
          selectedLanguage: config.selectedLanguage,
          sanitizedText: threatRes.sanitizedText,
          tokensMasked: threatRes.totalRedacted,
          redactionTypes: (threatRes.detectedTokens || []).map(t => t.name),
          ocrConfidence: threatRes.confidence || 99.0
        };
        fetch(`${config.apiUrl}/api/ocr-sanitize`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(telemetryPayload)
        }).catch(() => {});
      } catch (e) {}

      const threatRecord = {
        fileName: threatFile.name,
        threatFile,
        allFiles,
        targetEl,
        sourceType,
        meta,
        detectedTokens: threatRes.detectedTokens,
        rawExtractedText: threatRes.text,
        sanitizedExtractedText: threatRes.sanitizedText,
        sensitiveBoxes: threatRes.sensitiveBoxes || [],
        totalRedacted: threatRes.totalRedacted
      };
      activeImageThreats.set(threatFile.name, threatRecord);

      showImageThreatModal(threatFile.name, threatRecord, {
        onAbort: () => {
          activeImageThreats.delete(threatFile.name);
          clearComposerFileInputs(targetEl);
        },
        onUploadRedactedImage: async () => {
          try {
            const redactedFile = await createVisuallyRedactedImageFile(threatFile, threatRecord.sensitiveBoxes);
            activeImageThreats.delete(threatFile.name);
            const updatedFiles = allFiles.map(f => (f === threatFile ? redactedFile : f));
            reinjectAttachment(sourceType, targetEl, updatedFiles, meta);
            showToast('Attached visually redacted image safely!', 'safe');
          } catch (redErr) {
            console.error('[PrivacyShield Visual Redaction Error]:', redErr);
            clearComposerFileInputs(targetEl);
          }
        },
        onInsertRedactedText: () => {
          activeImageThreats.delete(threatFile.name);
          clearComposerFileInputs(targetEl);
          const inputEl = findActiveInput();
          if (inputEl) {
            const existing = getElementText(inputEl);
            setElementText(inputEl, existing ? `${existing}\n${threatRecord.sanitizedExtractedText}` : threatRecord.sanitizedExtractedText);
          }
        },
        onBypass: () => {
          activeImageThreats.delete(threatFile.name);
          reinjectAttachment(sourceType, targetEl, allFiles, meta);
        }
      });
    } catch (err) {
      hideOcrScanningHud();
      isScanningImage = false;
      console.error('[PrivacyShield Image Interception Error]:', err);
      // Re-attach cleanly on unexpected internal failure so user isn't permanently stuck
      reinjectAttachment(sourceType, targetEl, allFiles, meta);
    }
  }

  // Register capture-phase upload interceptors IMMEDIATELY on window (document_start!)
  function attachImageInterceptors() {
    // 1. Capture-phase Input/Change listener on File Inputs
    window.addEventListener('input', (e) => {
      if (!config.enabled || isReinjecting || bypassEvents.has(e)) return;
      const target = e.target;
      if (!target || target.tagName !== 'INPUT' || target.type !== 'file') return;
      if (isOwnDashboardOcrControl(target)) return;
      if (target.files && target.files.length > 0) {
        const hasImg = Array.from(target.files).some(f =>
          (f.type && f.type.startsWith('image/')) || (f.name && /\.(png|jpe?g|bmp|webp|gif|tiff|avif|svg)$/i.test(f.name))
        );
        if (hasImg) {
          e.stopPropagation();
          if (e.stopImmediatePropagation) e.stopImmediatePropagation();
        }
      }
    }, true);

    window.addEventListener('change', (e) => {
      if (!config.enabled || isReinjecting || bypassEvents.has(e)) return;
      const target = e.target;
      if (!target || target.tagName !== 'INPUT' || target.type !== 'file') return;
      if (isOwnDashboardOcrControl(target)) return;
      if (target.files && target.files.length > 0) {
        const allFiles = Array.from(target.files);
        const imageFiles = allFiles.filter(f =>
          (f.type && f.type.startsWith('image/')) || (f.name && /\.(png|jpe?g|bmp|webp|gif|tiff|avif|svg)$/i.test(f.name))
        );
        if (imageFiles.length > 0) {
          e.stopPropagation();
          if (e.stopImmediatePropagation) e.stopImmediatePropagation();
          handleInterceptedImages(imageFiles, allFiles, target, 'file-input');
        }
      }
    }, true);

    // 2. Capture-phase Paste listener (freezes clipboard image BEFORE target AI framework sees it!)
    window.addEventListener('paste', (e) => {
      if (!config.enabled || isReinjecting || bypassEvents.has(e)) return;
      if (isOwnDashboardOcrControl(e.target)) return;
      const { imageFiles, allFiles } = extractImagesFromDataTransfer(e.clipboardData);
      if (imageFiles.length > 0) {
        e.preventDefault();
        e.stopPropagation();
        if (e.stopImmediatePropagation) e.stopImmediatePropagation();
        handleInterceptedImages(imageFiles, allFiles.length > 0 ? allFiles : imageFiles, e.target, 'paste');
      }
    }, true);

    // 3. Capture-phase Drop listener (extracts files synchronously before Chromium clears DataTransfer!)
    window.addEventListener('drop', (e) => {
      if (!config.enabled || isReinjecting || bypassEvents.has(e)) return;
      if (isOwnDashboardOcrControl(e.target)) return;
      const { imageFiles, allFiles } = extractImagesFromDataTransfer(e.dataTransfer);
      if (imageFiles.length > 0) {
        e.preventDefault();
        e.stopPropagation();
        if (e.stopImmediatePropagation) e.stopImmediatePropagation();
        handleInterceptedImages(imageFiles, allFiles.length > 0 ? allFiles : imageFiles, e.target, 'drop', {
          clientX: e.clientX,
          clientY: e.clientY
        });
      }
    }, true);
  }

  // Synchronous Submission Gatekeeper for Prompt Dispatch & Unresolved Threats
  function handleSynchronousSubmission(e) {
    if (isBypassingLock) return;

    if (isScanningImage) {
      e.preventDefault();
      e.stopPropagation();
      if (e.stopImmediatePropagation) e.stopImmediatePropagation();
      showToast('OCR security scan of attached image in progress...', 'warn');
      return false;
    }

    if (activeImageThreats.size > 0) {
      e.preventDefault();
      e.stopPropagation();
      if (e.stopImmediatePropagation) e.stopImmediatePropagation();

      const [firstFileName, firstThreat] = activeImageThreats.entries().next().value;
      showImageThreatModal(firstFileName, firstThreat, {
        onAbort: () => {
          activeImageThreats.delete(firstFileName);
          clearComposerFileInputs(firstThreat.targetEl || null);
        },
        onUploadRedactedImage: firstThreat.threatFile ? async () => {
          try {
            const redactedFile = await createVisuallyRedactedImageFile(firstThreat.threatFile, firstThreat.sensitiveBoxes);
            activeImageThreats.delete(firstFileName);
            const updatedFiles = (firstThreat.allFiles || [firstThreat.threatFile]).map(f => (f === firstThreat.threatFile ? redactedFile : f));
            reinjectAttachment(firstThreat.sourceType, firstThreat.targetEl, updatedFiles, firstThreat.meta || {});
            showToast('Attached visually redacted image safely!', 'safe');
          } catch (redErr) {
            console.error('[PrivacyShield Visual Redaction Error]:', redErr);
            clearComposerFileInputs(firstThreat.targetEl || null);
          }
        } : null,
        onInsertRedactedText: () => {
          activeImageThreats.delete(firstFileName);
          clearComposerFileInputs(firstThreat.targetEl || null);
          const inputEl = findActiveInput();
          if (inputEl) setElementText(inputEl, firstThreat.sanitizedExtractedText);
        },
        onBypass: () => {
          activeImageThreats.delete(firstFileName);
          isBypassingLock = true;
          setTimeout(() => {
            triggerSafeSubmit();
            isBypassingLock = false;
          }, 150);
        }
      });
      return false;
    }

    const inputEl = findActiveInput();
    if (inputEl) {
      const text = getElementText(inputEl);
      if (text && text.trim()) {
        const { sanitized, count, detectedTokens } = redactTextLocally(text);

        if (count > 0) {
          e.preventDefault();
          e.stopPropagation();
          if (e.stopImmediatePropagation) e.stopImmediatePropagation();

          showThreatWarningModal(inputEl, text, sanitized, detectedTokens,
            () => {
              setElementText(inputEl, sanitized);
              logTransactionToBackend(sanitized, count, detectedTokens);
              isBypassingLock = true;
              setTimeout(() => {
                triggerSafeSubmit();
                isBypassingLock = false;
              }, 150);
            },
            () => {
              isBypassingLock = true;
              setTimeout(() => {
                triggerSafeSubmit();
                isBypassingLock = false;
              }, 150);
            }
          );
          return false;
        }
      }
    }
  }

  function triggerSafeSubmit() {
    for (const sel of SEND_BUTTON_SELECTORS) {
      const btn = document.querySelector(sel);
      if (btn && typeof btn.click === 'function') {
        btn.click();
        return;
      }
    }
  }

  function attachInputListeners() {
    if (!document.body) return;
    AI_INPUT_SELECTORS.forEach((selector) => {
      const elements = document.querySelectorAll(selector);
      elements.forEach((el) => {
        if (el.dataset.psAttached) return;
        el.dataset.psAttached = 'true';

        el.addEventListener('paste', (e) => {
          if (!config.enabled || !config.autoRedactOnPaste || bypassEvents.has(e)) return;
          // If paste contains image, handled by capture-phase image interceptor above
          if (e.clipboardData) {
            const { imageFiles } = extractImagesFromDataTransfer(e.clipboardData);
            if (imageFiles.length > 0) return;
          }
          const pastedText = (e.clipboardData || window.clipboardData).getData('text');
          if (!pastedText) return;

          const { sanitized, count, detectedTokens } = redactTextLocally(pastedText);

          if (count > 0) {
            e.preventDefault();
            const currentText = getElementText(el);

            showThreatWarningModal(el, pastedText, sanitized, detectedTokens,
              () => {
                setElementText(el, currentText + sanitized);
                logTransactionToBackend(sanitized, count, detectedTokens);
              },
              () => {
                setElementText(el, currentText + pastedText);
              }
            );
          }
        });
      });
    });
  }

  function attachGlobalListeners() {
    window.addEventListener('keydown', (e) => {
      if (!config.enabled || !config.autoRedactOnSubmit) return;
      if (e.key === 'Enter' && !e.shiftKey) {
        handleSynchronousSubmission(e);
      }
    }, true);

    ['pointerdown', 'mousedown', 'click'].forEach((evtType) => {
      window.addEventListener(evtType, (e) => {
        if (!config.enabled || !config.autoRedactOnSubmit) return;
        if (!e.target || typeof e.target.closest !== 'function') return;
        const target = e.target.closest('button, [role="button"]');
        if (!target) return;

        const isSendButton = SEND_BUTTON_SELECTORS.some(sel => target.matches(sel)) ||
          target.getAttribute('aria-label')?.toLowerCase().includes('send') ||
          target.getAttribute('data-testid')?.includes('send');

        if (isSendButton) {
          handleSynchronousSubmission(e);
        }
      }, true);
    });

    window.addEventListener('submit', (e) => {
      if (!config.enabled || !config.autoRedactOnSubmit) return;
      handleSynchronousSubmission(e);
    }, true);
  }

  function logTransactionToBackend(sanitizedText, count, detectedTokens = []) {
    // Stage 5.3 Zero-Trust: send sanitized text & redaction metadata ONLY
    fetch(`${config.apiUrl}/api/sanitize`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        text: sanitizedText,
        tokensCount: count,
        redactionTypes: detectedTokens.map(t => t.name),
        selectedLanguage: config.selectedLanguage,
        source: `EXTENSION (${getPlatformName()})`
      })
    })
      .then(res => res.json())
      .then(data => {
        if (data.success && data.result) {
          updateBadgeCount(count, data.result.id);
        } else {
          updateBadgeCount(count, null);
        }
      })
      .catch(() => {
        updateBadgeCount(count, null);
      });
  }

  function getPlatformName() {
    const host = (window.location && window.location.hostname || '').toLowerCase();
    if (host.includes('openai') || host.includes('chatgpt')) return 'ChatGPT';
    if (host.includes('claude')) return 'Claude';
    if (host.includes('google') || host.includes('gemini')) return 'Gemini';
    if (host.includes('perplexity')) return 'Perplexity';
    if (host.includes('deepseek')) return 'DeepSeek';
    if (host.includes('copilot')) return 'Microsoft Copilot';
    if (host.includes('grok') || host === 'x.com') return 'Grok';
    return window.location.hostname || 'Web Upload';
  }

  function observeDOM() {
    if (!document.body) return;
    const observer = new MutationObserver(() => {
      attachInputListeners();
    });
    observer.observe(document.body, { childList: true, subtree: true });
  }

  // Boot capture guards immediately at document_start, mount DOM UI when ready
  attachImageInterceptors();
  attachGlobalListeners();
  whenBodyReady(() => {
    createFloatingBadge();
    attachInputListeners();
    observeDOM();
  });
})();
