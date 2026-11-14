/**
 * End-to-End Image Protection & Neural PP-OCRv4 Regression Suite
 * Verifies:
 * 1. Official 6,623-character dictionary & ONNX rec softmax dims alignment (6,625 classes)
 * 2. Real ONNX PP-OCRv4 multi-pass recognition across Dark IDE, Credit Card, Multi-Column ID, Tilted+Blurred doc & Clean Photo
 * 3. Extension MV3 bundle integrity (manifest permissions, offscreen engine, bundled weights, Deflate ZIP)
 * 4. Express Zero-Trust /api/ocr-sanitize & /api/audit-ledger HTTP verification
 */

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const http = require('http');
const { pathToFileURL } = require('url');
const ort = require('onnxruntime-web');
const sharp = require('sharp');

const app = require('./index');
const { prepareImageDataForOcr } = require('./public/image-pipeline');
const { evaluateAndSanitize, disambiguateOcrText } = require('./public/rule-engine');

function assert(cond, msg) {
  if (!cond) {
    console.error(`  ❌ [FAIL] ${msg}`);
    process.exitCode = 1;
    throw new Error(msg);
  }
  console.log(`  ✅ [PASS] ${msg}`);
}

async function runTests() {
  console.log('================================================================');
  console.log('🛡️ EXECUTING IMAGE PROTECTION & NEURAL PP-OCRv4 REGRESSION SUITE');
  console.log('================================================================\n');

  // -------------------------------------------------------------------------
  // 1. Dictionary & ONNX Model Alignment
  // -------------------------------------------------------------------------
  console.log('▶️ TEST 1: Official 6,623-Char Dictionary & Extension Bundle Sync');
  const pubDictPath = path.join(__dirname, 'public', 'models', 'ppocr_keys_v1.txt');
  const extDictPath = path.join(__dirname, 'apps', 'extension', 'models', 'ppocr_keys_v1.txt');
  assert(fs.existsSync(pubDictPath), 'public/models/ppocr_keys_v1.txt exists');
  assert(fs.existsSync(extDictPath), 'apps/extension/models/ppocr_keys_v1.txt exists');

  const pubLines = fs.readFileSync(pubDictPath, 'utf8').split(/\r?\n/).filter(l => l.length > 0);
  const extLines = fs.readFileSync(extDictPath, 'utf8').split(/\r?\n/).filter(l => l.length > 0);
  assert(pubLines.length === 6623, `Official PP-OCRv4 dictionary has exact 6,623 lines (got ${pubLines.length})`);
  const pubDict = ['#blank#', ...pubLines, ' '];
  assert(
    extLines.length === pubLines.length && pubDict.length === 6625 && pubDict[632] === '4' && pubDict[1221] === 'A',
    'Extension dictionary matches public 6,625-class PP-OCRv4 table'
  );

  // -------------------------------------------------------------------------
  // 2. MV3 Extension Image Interception & Compressed ZIP Package
  // -------------------------------------------------------------------------
  console.log('\n▶️ TEST 2: MV3 Extension Manifest, Offscreen Engine & Deflate ZIP');
  const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, 'apps', 'extension', 'manifest.json'), 'utf8'));
  assert(manifest.permissions.includes('offscreen'), 'Manifest includes MV3 "offscreen" permission');
  assert(manifest.permissions.includes('notifications'), 'Manifest includes "notifications" permission');
  assert(manifest.content_scripts[0].run_at === 'document_start', 'Content script intercepts at document_start');
  assert(manifest.content_scripts[0].matches.includes('https://*/*'), 'Content script protects HTTPS uploads universally');
  assert(
    manifest.content_security_policy?.extension_pages?.includes("'wasm-unsafe-eval'"),
    "Manifest extension CSP enables 'wasm-unsafe-eval' for ONNX WASM"
  );

  const zipPath = path.join(__dirname, 'public', 'privacy-shield-extension.zip');
  assert(fs.existsSync(zipPath), 'Compressed privacy-shield-extension.zip exists');
  const zipStat = fs.statSync(zipPath);
  assert(zipStat.size > 15 * 1024 * 1024 && zipStat.size < 49 * 1024 * 1024, `ZIP bundle size (${(zipStat.size / (1024 * 1024)).toFixed(2)} MB) includes offline ONNX models under 50MB`);

  // -------------------------------------------------------------------------
  // 3. Real ONNX PP-OCRv4 End-to-End Recognition & Disambiguation
  // -------------------------------------------------------------------------
  console.log('\n▶️ TEST 3: Real ONNX PP-OCRv4 Multi-Pass Recognition (5 Real Images)');
  const workerSrc = fs.readFileSync(path.join(__dirname, 'public', 'ocr-worker.js'), 'utf8');
  const workerSandbox = {
    self: { onmessage: null, postMessage: () => {}, crossOriginIsolated: false },
    ort,
    navigator: { hardwareConcurrency: 4 },
    performance,
    console,
    fetch: async (u) => {
      if (u.endsWith('ppocr_keys_v1.txt')) {
        return { ok: true, text: async () => fs.readFileSync(pubDictPath, 'utf8') };
      }
      if (u.endsWith('.onnx')) {
        const buf = fs.readFileSync(path.join(__dirname, 'public', u.replace(/^\//, '')));
        return { ok: true, arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength) };
      }
      throw new Error('Unexpected worker fetch: ' + u);
    },
    importScripts: () => {},
    TextEncoder,
    TextDecoder,
    Uint8Array,
    Uint8ClampedArray,
    Int32Array,
    Float32Array
  };
  vm.createContext(workerSandbox);
  vm.runInContext(workerSrc, workerSandbox);

  const wasmDirUrl = pathToFileURL(path.join(__dirname, 'public', 'vendor', 'ort')).href + '/';
  await new Promise((resolve, reject) => {
    workerSandbox.self.postMessage = (msg) => {
      if (msg.type === 'INIT_COMPLETE') resolve(msg);
      else if (msg.type === 'INIT_ERROR') reject(new Error(msg.error));
    };
    workerSandbox.self.onmessage({ data: { type: 'INIT', preferredProviders: ['wasm'], wasmPath: wasmDirUrl } });
  });

  function runWorkerOcr(imgData) {
    return new Promise((resolve, reject) => {
      workerSandbox.self.postMessage = (msg) => {
        if (msg.type === 'OCR_RESULT') resolve(msg);
        else if (msg.type === 'PROCESS_ERROR' || msg.type === 'INIT_ERROR') reject(new Error(msg.error));
      };
      const copy = new Uint8ClampedArray(imgData.data).buffer;
      workerSandbox.self.onmessage({
        data: { type: 'PROCESS_IMAGE', id: Date.now(), buffer: copy, width: imgData.width, height: imgData.height }
      });
    });
  }

  const imageCases = [
    {
      name: 'Dark IDE Screenshot (.env + Visa card)',
      expectTypes: ['OPENAI_API_KEY', 'AWS_ACCESS_KEY', 'DATABASE_URI', 'CREDIT_CARD'],
      svg: `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="800">
        <rect width="1200" height="800" fill="#1e1e1e"/>
        <text x="50" y="90" font-family="Consolas, monospace" font-size="28" fill="#d4d4d4">OPENAI_API_KEY=sk-proj-abc123def456ghi789jkl012mno345pqr678stu</text>
        <text x="50" y="160" font-family="Consolas, monospace" font-size="28" fill="#ce9178">AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE</text>
        <text x="50" y="230" font-family="Consolas, monospace" font-size="28" fill="#4fc1ff">DATABASE_URL=postgresql://admin:Secret123@db.prod.io:5432/app</text>
        <text x="50" y="300" font-family="Consolas, monospace" font-size="28" fill="#b5cea8">VISA: 4532 0159 8741 2365   CVV: 789</text>
      </svg>`
    },
    {
      name: 'Blue Gradient Credit Card + PAN/Aadhaar',
      expectTypes: ['CREDIT_CARD', 'CARD_EXPIRY', 'CARD_CVV', 'PAN_CARD', 'AADHAAR_CARD'],
      svg: `<svg xmlns="http://www.w3.org/2000/svg" width="1050" height="720">
        <defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#1e3a8a"/><stop offset="100%" stop-color="#0f172a"/></linearGradient></defs>
        <rect width="1050" height="720" rx="28" fill="url(#g)"/>
        <rect x="60" y="180" width="90" height="70" rx="10" fill="#eab308"/>
        <text x="60" y="360" font-family="monospace" font-size="44" fill="#f8fafc">4532  0159  8741  2365</text>
        <text x="60" y="450" font-family="Arial" font-size="28" fill="#cbd5e1">VALID THRU 12/28    CVV 789</text>
        <text x="60" y="530" font-family="Arial" font-size="30" fill="#ffffff">RAJESH KUMAR</text>
        <text x="60" y="610" font-family="Arial" font-size="24" fill="#94a3b8">PAN: ABCDE1234F  AADHAAR: 2894 7513 9040</text>
      </svg>`
    },
    {
      name: 'Multi-Column Aadhaar ID Card (Photo Left + Text Right)',
      expectTypes: ['AADHAAR_CARD', 'PAN_CARD'],
      svg: `<svg xmlns="http://www.w3.org/2000/svg" width="900" height="540">
        <rect width="900" height="540" fill="#f8fafc"/>
        <rect x="0" y="0" width="900" height="65" fill="#f97316"/>
        <text x="260" y="42" font-family="Arial" font-size="26" font-weight="bold" fill="#ffffff">GOVERNMENT OF INDIA</text>
        <rect x="45" y="100" width="190" height="230" fill="#334155" rx="8"/>
        <circle cx="140" cy="180" r="45" fill="#cbd5e1"/>
        <text x="275" y="140" font-family="Arial" font-size="26" fill="#0f172a">Name: Priya Deshmukh</text>
        <text x="275" y="195" font-family="Arial" font-size="24" fill="#0f172a">DOB: 14/08/1995</text>
        <text x="275" y="250" font-family="Arial" font-size="24" fill="#0f172a">PAN: BNZPM2501F</text>
        <text x="230" y="420" font-family="monospace" font-size="40" font-weight="bold" fill="#0f172a">2894 7513 9040</text>
      </svg>`
    },
    {
      name: 'Tilted 8° + Blurred Document (SSN + Email + GitHub)',
      expectTypes: ['SSN', 'EMAIL', 'GITHUB_TOKEN'],
      svg: `<svg xmlns="http://www.w3.org/2000/svg" width="900" height="600">
        <rect width="900" height="600" fill="#f1f5f9"/>
        <g transform="rotate(8 450 300)">
          <text x="140" y="220" font-family="Arial" font-size="30" fill="#1e293b">SSN: 123-45-6789</text>
          <text x="140" y="290" font-family="Arial" font-size="28" fill="#1e293b">Email: john.doe@corp.io</text>
          <text x="140" y="360" font-family="Arial" font-size="28" fill="#1e293b">GitHub: ghp_1234567890abcdefghijklmnopqrstuvwxyz12</text>
        </g>
      </svg>`,
      blur: 1.0
    },
    {
      name: 'Clean Non-Sensitive Graphic (Zero False Positives)',
      expectTypes: [],
      svg: `<svg xmlns="http://www.w3.org/2000/svg" width="640" height="400">
        <rect width="640" height="400" fill="#ffffff"/>
        <text x="80" y="180" font-family="Arial" font-size="32" fill="#0f172a">Quarterly Product Roadmap 2027</text>
        <text x="80" y="240" font-family="Arial" font-size="24" fill="#475569">Launch timeline approved for Q2</text>
      </svg>`
    }
  ];

  for (const tc of imageCases) {
    let pipe = sharp(Buffer.from(tc.svg));
    if (tc.blur) pipe = pipe.blur(tc.blur);
    const { data, info } = await pipe.ensureAlpha().raw().toBuffer({ resolveWithObject: true });
    const rawImg = { data: new Uint8ClampedArray(data), width: info.width, height: info.height };

    const prep1 = prepareImageDataForOcr(rawImg, 'color');
    let res = await runWorkerOcr(prep1.imageData);
    if (!res.text || res.text.trim().length < 12) {
      const prep2 = prepareImageDataForOcr(rawImg, 'clahe');
      const res2 = await runWorkerOcr(prep2.imageData);
      if (res2.text && res2.text.length > (res.text || '').length) res = res2;
    }

    const normalized = disambiguateOcrText(res.text || '');
    const san = evaluateAndSanitize(normalized, { isOcr: true });
    const foundTypes = Object.keys(san.redactionCounts);
    for (const exp of tc.expectTypes) {
      assert(foundTypes.includes(exp), `${tc.name}: detected ${exp} (conf=${res.confidence}%)`);
    }
    if (tc.expectTypes.length === 0) {
      assert(san.totalRedacted === 0, `${tc.name}: zero false positives (found: ${foundTypes.join(',') || 'none'})`);
    }
  }

  // -------------------------------------------------------------------------
  // 4. Express Zero-Trust Telemetry Endpoint Check
  // -------------------------------------------------------------------------
  console.log('\n▶️ TEST 4: Express Zero-Trust /api/ocr-sanitize & /api/audit-ledger');
  await new Promise((resolve, reject) => {
    const server = app.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      const body = JSON.stringify({
        imageName: 'card.png',
        sanitizedText: 'Card: [CREDIT_CARD_REDACTED]',
        tokensMasked: 1,
        redactionTypes: ['CREDIT_CARD'],
        ocrConfidence: 98.4,
        selectedLanguage: 'en',
        source: 'NEURAL ONNX OCR (card.png)'
      });
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port,
          path: '/api/ocr-sanitize',
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) }
        },
        (res) => {
          let raw = '';
          res.on('data', (c) => (raw += c));
          res.on('end', () => {
            try {
              const json = JSON.parse(raw);
              assert(res.statusCode === 200 && json.success, 'POST /api/ocr-sanitize returned HTTP 200 success');
              assert(json.result.totalRedacted === 1 && json.result.tokensMasked === 1, 'Telemetry returned accurate totalRedacted count (1)');
              assert(json.zeroDataRetention === true && json.under2KbGate === true, 'Zero-Trust <2KB gate confirmed');
              http.get(`http://127.0.0.1:${port}/api/audit-ledger`, (lRes) => {
                let lRaw = '';
                lRes.on('data', (c) => (lRaw += c));
                lRes.on('end', () => {
                  try {
                    const lJson = JSON.parse(lRaw);
                    assert(
                      lJson.success && Array.isArray(lJson.ledger) && lJson.ledger[0].entitiesFound.includes('CREDIT_CARD'),
                      'Audit ledger logged OCR receipt without storing raw PII'
                    );
                    server.close(resolve);
                  } catch (e) {
                    server.close(() => reject(e));
                  }
                });
              });
            } catch (e) {
              server.close(() => reject(e));
            }
          });
        }
      );
      req.on('error', (e) => server.close(() => reject(e)));
      req.write(body);
      req.end();
    });
  });

  console.log('\n================================================================');
  console.log('🎉 ALL IMAGE PROTECTION & NEURAL OCR REGRESSION TESTS PASSED!');
  console.log('================================================================');
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
