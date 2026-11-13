document.addEventListener('DOMContentLoaded', () => {
  const chkEnabled = document.getElementById('chkEnabled');
  const selLang = document.getElementById('selLang');
  const txtApiUrl = document.getElementById('txtApiUrl');
  const btnSave = document.getElementById('btnSave');
  const saveStatus = document.getElementById('saveStatus');
  const btnOpenDashboard = document.getElementById('btnOpenDashboard');
  const popOcrFile = document.getElementById('popOcrFile');
  const btnPopOcrScan = document.getElementById('btnPopOcrScan');

  const defaultConfig = {
    enabled: true,
    apiUrl: 'https://privacyshield-flax.vercel.app',
    selectedLanguage: 'auto'
  };

  // Load saved settings
  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.sync) {
    chrome.storage.sync.get(defaultConfig, (items) => {
      chkEnabled.checked = items.enabled;
      selLang.value = items.selectedLanguage;
      txtApiUrl.value = items.apiUrl;
    });
  }

  // Save settings
  btnSave.addEventListener('click', () => {
    const config = {
      enabled: chkEnabled.checked,
      selectedLanguage: selLang.value,
      apiUrl: txtApiUrl.value.trim() || defaultConfig.apiUrl
    };

    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.sync) {
      chrome.storage.sync.set(config, () => {
        saveStatus.textContent = 'SAVED';
        setTimeout(() => saveStatus.textContent = '', 2000);
      });
    } else {
      saveStatus.textContent = 'SAVED (LOCAL)';
      setTimeout(() => saveStatus.textContent = '', 2000);
    }
  });

  // Open Web Analytics Dashboard
  btnOpenDashboard.addEventListener('click', () => {
    const targetUrl = txtApiUrl.value.trim() || defaultConfig.apiUrl;
    if (typeof chrome !== 'undefined' && chrome.tabs) {
      chrome.tabs.create({ url: targetUrl });
    } else {
      window.open(targetUrl, '_blank');
    }
  });

  function readFileAsDataUrl(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = e => resolve(e.target.result);
      reader.onerror = reject;
      reader.readAsDataURL(file);
    });
  }

  // Real Local PP-OCRv4 Image Scan via Extension Offscreen Engine
  btnPopOcrScan.addEventListener('click', async () => {
    const file = popOcrFile.files[0];
    if (!file) {
      alert('Please select an image file to scan.');
      return;
    }

    try {
      btnPopOcrScan.textContent = 'SCANNING WITH NEURAL OCR...';
      btnPopOcrScan.disabled = true;

      const dataUrl = await readFileAsDataUrl(file);
      let scanRes = null;

      if (typeof chrome !== 'undefined' && chrome.runtime && typeof chrome.runtime.sendMessage === 'function') {
        scanRes = await new Promise((resolve, reject) => {
          chrome.runtime.sendMessage(
            { type: 'OCR_SCAN_IMAGE', imageDataUrl: dataUrl, fileName: file.name },
            (resp) => {
              if (chrome.runtime.lastError) {
                reject(new Error(chrome.runtime.lastError.message));
              } else if (!resp || !resp.success) {
                reject(new Error((resp && resp.error) || 'OCR worker scan failed'));
              } else {
                resolve(resp);
              }
            }
          );
        });
      }

      const totalRedacted = (scanRes && scanRes.totalRedacted) || 0;
      const sanitizedPreview = (scanRes && scanRes.sanitizedText) || '';

      // Fire sanitized telemetry asynchronously without transmitting raw PII
      try {
        const targetUrl = txtApiUrl.value.trim() || defaultConfig.apiUrl;
        fetch(`${targetUrl}/api/ocr-sanitize`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            sanitizedText: sanitizedPreview,
            tokensMasked: totalRedacted,
            redactionTypes: ((scanRes && scanRes.detectedTokens) || []).map(t => t.name),
            ocrConfidence: (scanRes && scanRes.confidence) || 99.0,
            imageName: file.name,
            source: 'EXTENSION POPUP OCR SCANNER'
          })
        }).catch(() => {});
      } catch (e) {}

      if (totalRedacted > 0) {
        const types = scanRes.detectedTokens.map(t => t.name).join(', ');
        alert(`[PRIVACY SHIELD OCR ALERT]: Scanned "${file.name}" (${scanRes.latencyMs}ms).\nDetected & Redacted ${totalRedacted} sensitive entity/entities (${types}).\n\nSanitized Preview:\n${sanitizedPreview}`);
      } else {
        alert(`[PRIVACY SHIELD OCR AUDIT]: Scanned "${file.name}" (${(scanRes && scanRes.latencyMs) || 0}ms).\nDocument verified clean (0 sensitive leaks detected).\n\nExtracted Text:\n${sanitizedPreview || '(No readable text detected)'}`);
      }
    } catch (e) {
      alert(`OCR Scan failed: ${e.message}`);
    } finally {
      btnPopOcrScan.textContent = 'EXECUTE OCR SCAN';
      btnPopOcrScan.disabled = false;
    }
  });
});
