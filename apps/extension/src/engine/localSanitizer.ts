export type PIIType = 
  | 'SSN' 
  | 'CREDIT_CARD' 
  | 'SECRET_KEY' 
  | 'EMAIL' 
  | 'PHONE' 
  | 'PHI_NAME' 
  | 'DB_CONNECTION_STRING'
  | 'AADHAAR'
  | 'PAN_CARD'
  | 'IBAN'
  | 'SWIFT_BIC'
  | 'GOVT_ID'
  | 'API_KEY'
  | 'HIGH_ENTROPY_SECRET'
  | 'IP_ADDRESS';

export interface PIIMatch {
  type: PIIType;
  placeholder: string;
  originalValue: string;
  startIndex: number;
  endIndex: number;
}

export interface LocalSanitizeResult {
  sanitizedText: string;
  matches: PIIMatch[];
  tokenMap: Map<string, string>;
  detectedPiiTypes: string[];
  tokensRedactedCount: number;
}

function isValidLuhn(cardNumberStr: string): boolean {
  const digits = cardNumberStr.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;

  let sum = 0;
  let shouldDouble = false;

  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = parseInt(digits.charAt(i), 10);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

const VERHOEFF_D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]
];

const VERHOEFF_P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]
];

function isValidVerhoeff(str: string): boolean {
  const cleaned = str.replace(/[\s-]/g, '');
  if (cleaned.length !== 12 || cleaned[0] === '0' || cleaned[0] === '1') return false;
  let c = 0;
  for (let i = 0; i < 12; i++) {
    const digit = cleaned.charCodeAt(11 - i) - 48;
    if (digit < 0 || digit > 9) return false;
    c = VERHOEFF_D[c][VERHOEFF_P[i % 8][digit]];
  }
  return c === 0;
}

function isValidIBAN(input: string): boolean {
  const str = input.replace(/[\s-]/g, '').toUpperCase();
  if (str.length < 15 || str.length > 34) return false;
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(str)) return false;

  const rearranged = str.slice(4) + str.slice(0, 4);
  let remainder = 0;

  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    if (code >= 65 && code <= 90) {
      const val = code - 55;
      remainder = (remainder * 100 + val) % 97;
    } else if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else {
      return false;
    }
  }

  return remainder === 1;
}

interface InternalSpan {
  type: PIIType;
  originalValue: string;
  startIndex: number;
  endIndex: number;
}

export async function sanitizeTextClientSide(
  inputText: string,
  apiUrl: string = 'http://localhost:3000',
  profile: 'STRICT' | 'BALANCED' | 'PERMISSIVE' = 'BALANCED'
): Promise<LocalSanitizeResult> {
  if (!inputText || !inputText.trim()) {
    return {
      sanitizedText: inputText,
      matches: [],
      tokenMap: new Map(),
      detectedPiiTypes: [],
      tokensRedactedCount: 0
    };
  }

  const spans: InternalSpan[] = [];

  const addRegexSpans = (regex: RegExp, type: PIIType, validator?: (v: string) => boolean) => {
    let match: RegExpExecArray | null;
    const re = new RegExp(regex.source, regex.flags.includes('g') ? regex.flags : regex.flags + 'g');
    while ((match = re.exec(inputText)) !== null) {
      const val = match[0];
      if (validator && !validator(val)) continue;
      spans.push({
        type,
        originalValue: val,
        startIndex: match.index,
        endIndex: match.index + val.length
      });
    }
  };

  // 1. Secrets, Cryptographic Keys & AI Credentials
  addRegexSpans(/-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/gi, 'SECRET_KEY');
  addRegexSpans(/\bsk-ant-api[0-9a-zA-Z_-]{50,128}\b/g, 'SECRET_KEY');
  addRegexSpans(/\bsk-(?!ant-)(?:proj-|admin-)?[a-zA-Z0-9_-]{32,128}\b/g, 'SECRET_KEY');
  addRegexSpans(/\bpplx-[a-f0-9]{48}\b/g, 'SECRET_KEY');
  addRegexSpans(/\bhf_[a-zA-Z0-9]{34,64}\b/g, 'SECRET_KEY');
  addRegexSpans(/\bAKIA[0-9A-Z]{16}\b/g, 'SECRET_KEY');
  addRegexSpans(/\b(ghp|gho|ghu|ghs|ghr|github_pat)_[a-zA-Z0-9_]{36,255}\b/g, 'SECRET_KEY');
  addRegexSpans(/\b(sk|pk|rk)_(test|live)_[0-9a-zA-Z]{24,99}\b/g, 'SECRET_KEY');
  addRegexSpans(/\bAIza[0-9A-Za-z-_]{32,45}\b/g, 'SECRET_KEY');
  addRegexSpans(/\bxox[baprs]-[a-zA-Z0-9_-]{10,255}\b/g, 'SECRET_KEY');
  addRegexSpans(/\bSG\.[a-zA-Z0-9_-]{16,32}\.[a-zA-Z0-9_-]{32,64}\b/g, 'SECRET_KEY');
  addRegexSpans(/\beyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\b/g, 'SECRET_KEY');
  addRegexSpans(/(?:jdbc:)?(?:postgresql|postgres|mysql|mongodb|mongodb\+srv|redis|oracle|mssql):\/\/[^\s"'\<\>]+/gi, 'DB_CONNECTION_STRING');

  // 2. Financial & Banking
  addRegexSpans(/\b(?:\d[ -]*?){13,19}\b/g, 'CREDIT_CARD', isValidLuhn);
  addRegexSpans(/\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g, 'IBAN', isValidIBAN);
  addRegexSpans(/\b[A-Z]{4}(?:US|GB|IN|DE|FR|JP|CH|SG|HK|AE|CA|AU|NL|ES|IT)[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b/g, 'SWIFT_BIC');

  // 3. Government IDs (US, India, UK, Global)
  addRegexSpans(/\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g, 'SSN');
  addRegexSpans(/\b[2-9]{1}\d{3}\s?\d{4}\s?\d{4}\b/g, 'AADHAAR', isValidVerhoeff);
  addRegexSpans(/\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b/g, 'PAN_CARD');
  addRegexSpans(/\b[A-CEGHJ-PR-TW-Z]{1}[A-CEGHJ-NPR-TW-Z]{1}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]{1}\b/g, 'GOVT_ID');

  // 4. Contact & Telemetry
  addRegexSpans(/\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g, 'EMAIL');
  addRegexSpans(/(?<![a-zA-Z0-9_\-\.])(?:\+?\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]?\d{3}[-.\s]?\d{4}(?![a-zA-Z0-9_\-\.])/g, 'PHONE');
  addRegexSpans(/(?<![a-zA-Z0-9_\-\.])(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?![a-zA-Z0-9_\-\.])/g, 'IP_ADDRESS');

  // 5. Medical PHI
  if (profile === 'STRICT' || profile === 'BALANCED') {
    addRegexSpans(/\bPatient(?:\s+Name)?[:\s]+([A-Z][a-z]+(?:\s+[A-Z][a-z]+)+)\b/g, 'PHI_NAME');
    addRegexSpans(/\bMRN[-:\s]*[A-Z0-9]{6,12}\b/gi, 'PHI_NAME');
    addRegexSpans(/\b[1-9][AC-HJ-NP-RT-Y][0-9AC-HJ-NP-RT-Y]\d[AC-HJ-NP-RT-Y]\d[0-9AC-HJ-NP-RT-Y]\d{2}\b/g, 'PHI_NAME');
  }

  // 6. Optional Async Fetch to Gateway Endpoint
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2000);

    const nerResponse = await fetch(`${apiUrl}/api/scan-test`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: inputText }),
      signal: controller.signal
    });
    clearTimeout(timer);

    if (nerResponse.ok) {
      const data = await nerResponse.json();
      if (data.matches && Array.isArray(data.matches)) {
        for (const m of data.matches) {
          if (m.originalValue && m.type) {
            const idx = inputText.indexOf(m.originalValue);
            if (idx >= 0) {
              spans.push({
                type: m.type as PIIType,
                originalValue: m.originalValue,
                startIndex: idx,
                endIndex: idx + m.originalValue.length
              });
            }
          }
        }
      }
    }
  } catch {
    // Graceful offline fallback to client-side regex
  }

  // Deduplicate and resolve overlapping spans
  spans.sort((a, b) => (b.endIndex - b.startIndex) - (a.endIndex - a.startIndex));
  const merged: InternalSpan[] = [];
  for (const s of spans) {
    const overlaps = merged.some(m => !(s.endIndex <= m.startIndex || s.startIndex >= m.endIndex));
    if (!overlaps) merged.push(s);
  }

  // High-performance single-pass array builder
  merged.sort((a, b) => a.startIndex - b.startIndex);

  const tokenMap = new Map<string, string>();
  const matches: PIIMatch[] = [];
  const detectedTypesSet = new Set<string>();
  const counters: Record<string, number> = {};

  const chunks: string[] = [];
  let lastIndex = 0;

  for (const span of merged) {
    if (span.startIndex > lastIndex) {
      chunks.push(inputText.slice(lastIndex, span.startIndex));
    }

    let existingToken: string | undefined;
    for (const [token, val] of tokenMap.entries()) {
      if (val === span.originalValue) {
        existingToken = token;
        break;
      }
    }

    let placeholder: string;
    if (existingToken) {
      placeholder = existingToken;
    } else {
      counters[span.type] = (counters[span.type] || 0) + 1;
      const prefix = span.type === 'CREDIT_CARD' ? 'CARD' :
        span.type === 'DB_CONNECTION_STRING' ? 'DB_CONN' :
        span.type === 'PHI_NAME' ? 'NAME' :
        span.type;
      placeholder = `[${prefix}_REDACTED_${counters[span.type]}]`;
      tokenMap.set(placeholder, span.originalValue);
    }

    detectedTypesSet.add(span.type);
    matches.push({
      type: span.type,
      placeholder,
      originalValue: span.originalValue,
      startIndex: span.startIndex,
      endIndex: span.endIndex
    });

    chunks.push(placeholder);
    lastIndex = span.endIndex;
  }

  if (lastIndex < inputText.length) {
    chunks.push(inputText.slice(lastIndex));
  }

  const sanitized = chunks.join('');

  return {
    sanitizedText: sanitized,
    matches,
    tokenMap,
    detectedPiiTypes: Array.from(detectedTypesSet),
    tokensRedactedCount: tokenMap.size
  };
}
