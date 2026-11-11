/**
 * Privacy Shield — MV3 Offscreen Neural OCR & Redaction Engine
 * Executes inside extension origin (immune to target site CSP/CORS) using bundled
 * PP-OCRv4 ONNX models & official 6,623-character vocabulary + multi-pass rescue.
 */
(function () {
  'use strict';

  let ocrClientInstance = null;
  let initPromise = null;

  function getExtensionAssetUrls() {
    if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.getURL) {
      return {
        workerPath: chrome.runtime.getURL('ocr-worker.js'),
        wasmPath: chrome.runtime.getURL('vendor/'),
        models: {
          det: chrome.runtime.getURL('models/ch_PP-OCRv4_det_infer.onnx'),
          rec: chrome.runtime.getURL('models/ch_PP-OCRv4_rec_infer.onnx'),
          dict: chrome.runtime.getURL('models/ppocr_keys_v1.txt')
        }
      };
    }
    return {
      workerPath: '/ocr-worker.js',
      wasmPath: '/vendor/',
      models: {
        det: '/models/ch_PP-OCRv4_det_infer.onnx',
        rec: '/models/ch_PP-OCRv4_rec_infer.onnx',
        dict: '/models/ppocr_keys_v1.txt'
      }
    };
  }

  async function ensureOcrClient() {
    if (ocrClientInstance && ocrClientInstance.isReady) {
      return ocrClientInstance;
    }
    if (initPromise) return initPromise;

    initPromise = (async () => {
      const assets = getExtensionAssetUrls();
      const { OCRClient } = window.PrivacyShieldOCRClient;
      const client = new OCRClient({
        workerPath: assets.workerPath,
        workerType: 'classic',
        wasmPath: assets.wasmPath,
        models: assets.models
      });
      await client.init({
        preferredProviders: ['webgpu', 'wasm'],
        wasmPath: assets.wasmPath,
        models: assets.models
      });
      ocrClientInstance = client;
      return client;
    })();

    return initPromise;
  }

  function decodeDataUrlToCanvas(dataUrl) {
    return new Promise((resolve, reject) => {
      const img = new Image();
      img.onload = () => {
        const origW = img.width || 1;
        const origH = img.height || 1;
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
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        resolve({ canvas, scale, origW, origH });
      };
      img.onerror = () => reject(new Error('Failed to decode uploaded image in offscreen engine.'));
      img.src = dataUrl;
    });
  }

  /**
   * Map matched sensitive text spans back to token pixel bounding boxes in original coordinates
   */
  function findSensitiveBoundingBoxes(tokens, detectedTokens, scale) {
    if (!Array.isArray(tokens) || !Array.isArray(detectedTokens) || detectedTokens.length === 0) {
      return [];
    }
    const sensitiveValues = detectedTokens.map(t => (t.original || '').replace(/\s+/g, '').toLowerCase()).filter(v => v.length >= 3);
    const engine = window.PrivacyShieldRuleEngine;
    const boxes = [];

    for (const tok of tokens) {
      if (!tok || !tok.text || !tok.bbox) continue;
      let isSensitive = false;

      if (engine && typeof engine.evaluateAndSanitize === 'function') {
        const lineEval = engine.evaluateAndSanitize(tok.text, { isOcr: true });
        if (lineEval.totalRedacted > 0) isSensitive = true;
      }

      if (!isSensitive) {
        const cleanLine = tok.text.replace(/\s+/g, '').toLowerCase();
        for (const val of sensitiveValues) {
          if (cleanLine.includes(val) || (val.length >= 8 && cleanLine.length >= 6 && val.includes(cleanLine))) {
            isSensitive = true;
            break;
          }
        }
      }

      if (isSensitive) {
        const invScale = 1 / (scale || 1);
        boxes.push({
          x: Math.max(0, Math.floor(tok.bbox.x * invScale) - 4),
          y: Math.max(0, Math.floor(tok.bbox.y * invScale) - 3),
          width: Math.ceil(tok.bbox.width * invScale) + 8,
          height: Math.ceil(tok.bbox.height * invScale) + 6,
          text: tok.text
        });
      }
    }
    return boxes;
  }

  async function scanImageInOffscreen(message) {
    const startTime = performance.now();
    const { imageDataUrl, fileName } = message;

    const client = await ensureOcrClient();
    const { canvas, scale, origW, origH } = await decodeDataUrlToCanvas(imageDataUrl);

    const ocrResult = await client.preprocessAndRecognize(canvas, {
      multiPass: true,
      detThresh: 0.28,
      unclipRatio: 1.5
    });

    let extractedText = (ocrResult && ocrResult.text) ? ocrResult.text.trim() : '';
    const engine = window.PrivacyShieldRuleEngine;

    let sanitizedText = extractedText;
    let detectedTokens = [];
    let totalRedacted = 0;

    if (engine && typeof engine.evaluateAndSanitize === 'function') {
      const normalizedText = typeof engine.disambiguateOcrText === 'function'
        ? engine.disambiguateOcrText(extractedText)
        : extractedText;
      extractedText = normalizedText;
      const evalRes = engine.evaluateAndSanitize(normalizedText, { isOcr: true });
      sanitizedText = evalRes.sanitizedText;
      totalRedacted = evalRes.totalRedacted;
      detectedTokens = evalRes.tokensMap.map(t => ({
        name: t.type,
        label: t.replacement,
        original: t.original,
        risk: t.risk,
        validationMethods: t.validationMethods
      }));
    }

    const sensitiveBoxes = findSensitiveBoundingBoxes(ocrResult.tokens || [], detectedTokens, scale);
    const totalLatencyMs = Number((performance.now() - startTime).toFixed(2));

    return {
      success: true,
      fileName: fileName || 'image.png',
      text: extractedText,
      sanitizedText,
      totalRedacted,
      detectedTokens,
      sensitiveBoxes,
      confidence: ocrResult.confidence || 0,
      executionProvider: ocrResult.executionProvider || 'wasm',
      modelsLoaded: !!ocrResult.modelsLoaded,
      dimensions: { origW, origH, scanW: canvas.width, scanH: canvas.height },
      latencyMs: totalLatencyMs
    };
  }

  if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
      if (!message || message.target !== 'offscreen') return false;

      if (message.type === 'WARMUP_OCR') {
        ensureOcrClient()
          .then((c) => sendResponse({ success: true, ready: true, provider: c.executionProvider }))
          .catch((err) => sendResponse({ success: false, error: err.message }));
        return true;
      }

      if (message.type === 'OCR_SCAN_IMAGE') {
        scanImageInOffscreen(message)
          .then(sendResponse)
          .catch((err) => sendResponse({ success: false, error: err.message || 'Offscreen OCR error' }));
        return true;
      }

      return false;
    });
  }
})();
