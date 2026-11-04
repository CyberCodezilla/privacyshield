const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

// Try loading sharp for crisp SVG-to-raster icon conversion
let sharp = null;
try {
  sharp = require('sharp');
} catch (e) {
  sharp = null;
}

// Official PrivacyShield Vector Icon matching the shield in front of "PRIVACY SHIELD"
const shieldSvg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="100%" height="100%">
  <defs>
    <linearGradient id="shieldBg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#041712"/>
      <stop offset="50%" stop-color="#051f18"/>
      <stop offset="100%" stop-color="#02141c"/>
    </linearGradient>
    <linearGradient id="shieldFill" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#10b981" stop-opacity="0.25"/>
      <stop offset="100%" stop-color="#06b6d4" stop-opacity="0.2"/>
    </linearGradient>
  </defs>
  <!-- Outer Rounded Cyber Shield Container matching .logo-shield -->
  <rect x="1" y="1" width="30" height="30" rx="7" fill="url(#shieldBg)" stroke="#10b981" stroke-width="1.3" stroke-opacity="0.9"/>
  <!-- Official Shield Path -->
  <g transform="translate(4, 4)">
    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" fill="url(#shieldFill)" stroke="#10b981" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
    <path d="M12 8v4" stroke="#10b981" stroke-width="2" stroke-linecap="round"/>
    <circle cx="12" cy="16" r="1.2" fill="#10b981"/>
  </g>
</svg>`;

// Destination directories
const publicDir = path.join(__dirname, 'public');
const extensionIconsDir = path.join(__dirname, 'apps', 'extension', 'icons');
const webPublicDir = path.join(__dirname, 'apps', 'web', 'public');

[publicDir, extensionIconsDir, webPublicDir].forEach(dir => {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
});

// Write favicon.svg to public and web
fs.writeFileSync(path.join(publicDir, 'favicon.svg'), shieldSvg, 'utf8');
fs.writeFileSync(path.join(webPublicDir, 'favicon.svg'), shieldSvg, 'utf8');
console.log('Saved favicon.svg');

// Helper to create valid ICO file from PNG buffer
function createIcoFromPng(pngBuffer) {
  const icoHeader = Buffer.alloc(6);
  icoHeader.writeUInt16LE(0, 0); // Reserved
  icoHeader.writeUInt16LE(1, 2); // Type 1 = ICO
  icoHeader.writeUInt16LE(1, 4); // 1 image

  const icoEntry = Buffer.alloc(16);
  icoEntry.writeUInt8(32, 0); // Width 32
  icoEntry.writeUInt8(32, 1); // Height 32
  icoEntry.writeUInt8(0, 2);  // Colors
  icoEntry.writeUInt8(0, 3);  // Reserved
  icoEntry.writeUInt16LE(1, 4);  // Color planes
  icoEntry.writeUInt16LE(32, 6); // Bit depth
  icoEntry.writeUInt32LE(pngBuffer.length, 8); // Size of image
  icoEntry.writeUInt32LE(22, 12); // Offset to image data (6 + 16 = 22)

  return Buffer.concat([icoHeader, icoEntry, pngBuffer]);
}

// Fallback pure JS PNG generator if sharp is unavailable
function generatePNG(width, height, r, g, b, a) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const ihdrChunk = createChunk('IHDR', ihdr);
  const lineSize = 1 + width * 4;
  const rawData = Buffer.alloc(height * lineSize);

  for (let y = 0; y < height; y++) {
    const lineOffset = y * lineSize;
    rawData[lineOffset] = 0;
    for (let x = 0; x < width; x++) {
      const pxOffset = lineOffset + 1 + x * 4;
      rawData[pxOffset] = r;
      rawData[pxOffset + 1] = g;
      rawData[pxOffset + 2] = b;
      rawData[pxOffset + 3] = a;
    }
  }

  const compressedData = zlib.deflateSync(rawData);
  const idatChunk = createChunk('IDAT', compressedData);
  const iendChunk = createChunk('IEND', Buffer.alloc(0));
  return Buffer.concat([sig, ihdrChunk, idatChunk, iendChunk]);
}

function createChunk(type, data) {
  const len = data.length;
  const buf = Buffer.alloc(8 + len + 4);
  buf.writeUInt32BE(len, 0);
  buf.write(type, 4, 4, 'ascii');
  data.copy(buf, 8);
  const crcVal = crc32(buf.slice(4, 8 + len));
  buf.writeUInt32BE(crcVal, 8 + len);
  return buf;
}

const table = [];
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
  }
  table[i] = c;
}

function crc32(buf) {
  let c = -1;
  for (let i = 0; i < buf.length; i++) {
    let b = buf[i];
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    }
    c = (c >>> 8) ^ table[(c ^ b) & 0xFF];
  }
  return (c ^ (-1)) >>> 0;
}

async function renderIcons() {
  const svgBuf = Buffer.from(shieldSvg);

  if (sharp) {
    try {
      const png16 = await sharp(svgBuf).resize(16, 16).png().toBuffer();
      const png32 = await sharp(svgBuf).resize(32, 32).png().toBuffer();
      const png48 = await sharp(svgBuf).resize(48, 48).png().toBuffer();
      const png128 = await sharp(svgBuf).resize(128, 128).png().toBuffer();
      const png180 = await sharp(svgBuf).resize(180, 180).png().toBuffer();
      const png192 = await sharp(svgBuf).resize(192, 192).png().toBuffer();

      const icoBuf = createIcoFromPng(png32);

      // Public web root icons
      fs.writeFileSync(path.join(publicDir, 'favicon.ico'), icoBuf);
      fs.writeFileSync(path.join(publicDir, 'favicon.png'), png32);
      fs.writeFileSync(path.join(publicDir, 'apple-touch-icon.png'), png180);
      fs.writeFileSync(path.join(publicDir, 'icon-192.png'), png192);

      // Web app public icons
      fs.writeFileSync(path.join(webPublicDir, 'favicon.ico'), icoBuf);
      fs.writeFileSync(path.join(webPublicDir, 'favicon.png'), png32);
      fs.writeFileSync(path.join(webPublicDir, 'apple-touch-icon.png'), png180);

      // Extension icons
      fs.writeFileSync(path.join(extensionIconsDir, 'icon16.png'), png16);
      fs.writeFileSync(path.join(extensionIconsDir, 'icon48.png'), png48);
      fs.writeFileSync(path.join(extensionIconsDir, 'icon128.png'), png128);

      console.log('Successfully rendered high-DPI raster shield icons & favicon.ico via sharp!');
      return;
    } catch (e) {
      console.warn('Sharp rendering failed, falling back to pure PNG:', e.message);
    }
  }

  // Fallback to pure green block PNGs if sharp fails
  const fb16 = generatePNG(16, 16, 16, 185, 129, 255);
  const fb32 = generatePNG(32, 32, 16, 185, 129, 255);
  const fb48 = generatePNG(48, 48, 16, 185, 129, 255);
  const fb128 = generatePNG(128, 128, 16, 185, 129, 255);

  fs.writeFileSync(path.join(publicDir, 'favicon.ico'), createIcoFromPng(fb32));
  fs.writeFileSync(path.join(publicDir, 'favicon.png'), fb32);
  fs.writeFileSync(path.join(extensionIconsDir, 'icon16.png'), fb16);
  fs.writeFileSync(path.join(extensionIconsDir, 'icon48.png'), fb48);
  fs.writeFileSync(path.join(extensionIconsDir, 'icon128.png'), fb128);
  console.log('Generated fallback icons successfully.');
}

renderIcons().catch(console.error);
