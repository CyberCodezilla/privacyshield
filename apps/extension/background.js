/**
 * Privacy Shield Extension Background Service Worker (MV3)
 * Orchestrates the offscreen Neural OCR Engine so third-party CSP/CORS never block image protection.
 */

const OFFSCREEN_DOCUMENT_PATH = 'offscreen.html';
let creatingOffscreenPromise = null;

async function hasOffscreenDocument() {
  if (typeof chrome.runtime.getContexts === 'function') {
    const contexts = await chrome.runtime.getContexts({
      contextTypes: ['OFFSCREEN_DOCUMENT'],
      documentUrls: [chrome.runtime.getURL(OFFSCREEN_DOCUMENT_PATH)]
    });
    return contexts.length > 0;
  }
  if (chrome.offscreen && typeof chrome.offscreen.hasDocument === 'function') {
    return await chrome.offscreen.hasDocument();
  }
  return false;
}

async function ensureOffscreenDocument() {
  if (!chrome.offscreen || typeof chrome.offscreen.createDocument !== 'function') {
    throw new Error('chrome.offscreen API unavailable in this browser version');
  }

  if (await hasOffscreenDocument()) {
    return;
  }

  if (creatingOffscreenPromise) {
    await creatingOffscreenPromise;
    return;
  }

  creatingOffscreenPromise = chrome.offscreen.createDocument({
    url: OFFSCREEN_DOCUMENT_PATH,
    reasons: [chrome.offscreen.Reason.WORKERS || 'WORKERS'],
    justification: 'Execute local PP-OCRv4 ONNX image scanning outside webpage CSP restrictions.'
  });

  try {
    await creatingOffscreenPromise;
  } finally {
    creatingOffscreenPromise = null;
  }
}

async function forwardToOffscreen(payload) {
  await ensureOffscreenDocument();
  return await chrome.runtime.sendMessage({
    ...payload,
    target: 'offscreen'
  });
}

chrome.runtime.onInstalled.addListener(() => {
  console.log('[PRIVACY SHIELD]: MV3 Service worker & OCR coordinator initialized.');
  ensureOffscreenDocument()
    .then(() => forwardToOffscreen({ type: 'WARMUP_OCR' }))
    .catch(() => {});
});

chrome.runtime.onStartup?.addListener(() => {
  ensureOffscreenDocument()
    .then(() => forwardToOffscreen({ type: 'WARMUP_OCR' }))
    .catch(() => {});
});

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (!request || request.target === 'offscreen') return false;

  if (request.type === 'GET_SHIELD_STATUS') {
    sendResponse({ status: 'active', version: '2.6.0' });
    return true;
  }

  if (request.type === 'WARMUP_OCR') {
    forwardToOffscreen({ type: 'WARMUP_OCR' })
      .then(sendResponse)
      .catch(err => sendResponse({ success: false, error: err.message }));
    return true;
  }

  if (request.type === 'OCR_SCAN_IMAGE') {
    forwardToOffscreen({
      type: 'OCR_SCAN_IMAGE',
      imageDataUrl: request.imageDataUrl,
      fileName: request.fileName,
      options: request.options || {}
    })
      .then(res => sendResponse(res))
      .catch(err => sendResponse({ success: false, error: err.message }));
    return true;
  }

  if (request.type === 'SHOW_THREAT_NOTIFICATION') {
    try {
      if (chrome.notifications && typeof chrome.notifications.create === 'function') {
        chrome.notifications.create({
          type: 'basic',
          iconUrl: chrome.runtime.getURL('icons/icon128.png'),
          title: request.title || 'PrivacyShield: Sensitive Image Intercepted',
          message: request.message || 'Sensitive PII or credentials detected in uploaded image. Upload paused.',
          priority: 2
        });
      }
      if (sender && sender.tab && sender.tab.id && chrome.action && chrome.action.setBadgeText) {
        chrome.action.setBadgeBackgroundColor({ color: '#ef4444', tabId: sender.tab.id });
        chrome.action.setBadgeText({ text: '!', tabId: sender.tab.id });
        setTimeout(() => {
          chrome.action.setBadgeText({ text: '', tabId: sender.tab.id }).catch(() => {});
        }, 6000);
      }
      sendResponse({ ok: true });
    } catch (e) {
      sendResponse({ ok: false, error: e.message });
    }
    return true;
  }

  return false;
});
