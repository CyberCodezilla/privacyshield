const fs = require('fs');
const path = require('path');

const OFFICIAL_DICT_URL = 'https://raw.githubusercontent.com/PaddlePaddle/PaddleOCR/main/ppocr/utils/ppocr_keys_v1.txt';

// Synchronize official PaddleOCR ppocr_keys_v1.txt (6,623 chars) and ONNX models
// across public/models and apps/extension/models without overwriting the trained vocab.
async function syncModelsAndDict() {
  const pubModelsDir = path.join(__dirname, 'public', 'models');
  const extModelsDir = path.join(__dirname, 'apps', 'extension', 'models');

  if (!fs.existsSync(pubModelsDir)) fs.mkdirSync(pubModelsDir, { recursive: true });
  if (!fs.existsSync(extModelsDir)) fs.mkdirSync(extModelsDir, { recursive: true });

  const pubDictPath = path.join(pubModelsDir, 'ppocr_keys_v1.txt');
  const extDictPath = path.join(extModelsDir, 'ppocr_keys_v1.txt');

  let dictContent = null;
  if (fs.existsSync(pubDictPath)) {
    const existing = fs.readFileSync(pubDictPath, 'utf8');
    const lineCount = existing.split(/\r?\n/).filter(l => l.length > 0).length;
    if (lineCount >= 6600) {
      dictContent = existing;
      console.log(`Verified official PP-OCR dictionary (${lineCount} characters) at ${pubDictPath}`);
    }
  }

  if (!dictContent && fs.existsSync(extDictPath)) {
    const existingExt = fs.readFileSync(extDictPath, 'utf8');
    const lineCount = existingExt.split(/\r?\n/).filter(l => l.length > 0).length;
    if (lineCount >= 6600) {
      dictContent = existingExt;
      fs.writeFileSync(pubDictPath, dictContent, 'utf8');
    }
  }

  if (!dictContent) {
    try {
      const res = await fetch(OFFICIAL_DICT_URL);
      if (res.ok) {
        dictContent = await res.text();
        fs.writeFileSync(pubDictPath, dictContent, 'utf8');
        console.log('Downloaded official PaddleOCR ppocr_keys_v1.txt (6623 chars).');
      }
    } catch (e) {
      console.warn('Could not download official dictionary:', e.message);
    }
  }

  if (dictContent) {
    fs.writeFileSync(extDictPath, dictContent, 'utf8');
  } else if (!fs.existsSync(pubDictPath)) {
    const chars = [];
    for (let c = 32; c <= 126; c++) chars.push(String.fromCharCode(c));
    const fallback = chars.join('\n');
    fs.writeFileSync(pubDictPath, fallback, 'utf8');
    fs.writeFileSync(extDictPath, fallback, 'utf8');
    console.warn('Warning: Wrote minimal ASCII fallback dictionary.');
  }

  // Sync ONNX detection & recognition weights to extension models folder for 100% offline extension OCR
  for (const modelFile of ['ch_PP-OCRv4_det_infer.onnx', 'ch_PP-OCRv4_rec_infer.onnx']) {
    const src = path.join(pubModelsDir, modelFile);
    const dst = path.join(extModelsDir, modelFile);
    if (fs.existsSync(src)) {
      const srcStat = fs.statSync(src);
      const needsCopy = !fs.existsSync(dst) || fs.statSync(dst).size !== srcStat.size;
      if (needsCopy) {
        fs.copyFileSync(src, dst);
        console.log(`Synced ${modelFile} (${srcStat.size} bytes) to apps/extension/models/`);
      }
    }
  }
}

syncModelsAndDict().catch(err => {
  console.error('Dictionary sync failed:', err);
  process.exit(1);
});
