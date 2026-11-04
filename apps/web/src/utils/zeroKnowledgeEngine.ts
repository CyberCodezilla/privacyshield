/**
 * PrivacyShield Client-Side Zero-Knowledge Engine
 * 
 * Runs entirely inside the client device browser / SDK before any payload is sent over the network.
 * Ensures zero raw PII ever leaves the client machine.
 */

export interface LocalSanitizeResult {
  sanitizedPrompt: string;
  localTokenMap: Record<string, string>;
  detectedPIITypes: string[];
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

interface SpanMatch {
  start: number;
  end: number;
  original: string;
  type: string;
}

/**
 * Runs locally inside the user's browser BEFORE sending any HTTP request.
 */
export function sanitizeLocally(rawText: string): LocalSanitizeResult {
  if (!rawText) {
    return { sanitizedPrompt: '', localTokenMap: {}, detectedPIITypes: [] };
  }

  const spans: SpanMatch[] = [];

  const addRegex = (regex: RegExp, type: string, validator?: (val: string) => boolean) => {
    let match: RegExpExecArray | null;
    const re = new RegExp(regex.source, regex.flags.includes('g') ? regex.flags : regex.flags + 'g');
    while ((match = re.exec(rawText)) !== null) {
      const val = match[0];
      if (validator && !validator(val)) continue;
      spans.push({
        start: match.index,
        end: match.index + val.length,
        original: val,
        type
      });
    }
  };

  // 1. Secrets, Private Keys & AI Platform API Keys
  addRegex(/-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/gi, 'PRIVATE_KEY');
  addRegex(/\bsk-ant-api[0-9a-zA-Z_-]{50,128}\b/g, 'API_KEY');
  addRegex(/\bsk-(?!ant-)(?:proj-|admin-)?[a-zA-Z0-9_-]{32,128}\b/g, 'API_KEY');
  addRegex(/\bpplx-[a-f0-9]{48}\b/g, 'API_KEY');
  addRegex(/\bhf_[a-zA-Z0-9]{34,64}\b/g, 'API_KEY');
  addRegex(/\b(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g, 'API_KEY');
  addRegex(/\b(ghp|gho|ghu|ghs|ghr|github_pat)_[a-zA-Z0-9_]{36,255}\b/g, 'API_KEY');
  addRegex(/\b(sk|pk|rk)_(test|live)_[0-9a-zA-Z]{24,99}\b/g, 'API_KEY');
  addRegex(/\bAIza[0-9A-Za-z-_]{32,45}\b/g, 'API_KEY');
  addRegex(/\bxox[baprs]-[a-zA-Z0-9_-]{10,255}\b/g, 'API_KEY');
  addRegex(/\bSG\.[a-zA-Z0-9_-]{16,32}\.[a-zA-Z0-9_-]{32,64}\b/g, 'API_KEY');
  addRegex(/\beyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\b/g, 'API_KEY');
  addRegex(/(?:jdbc:)?(?:postgresql|postgres|mysql|mongodb|mongodb\+srv|redis|oracle|mssql):\/\/[^\s"'\<\>]+/gi, 'DB_CONNECTION_STRING');

  // 2. Financial & Banking
  addRegex(/\b(?:\d[ -]*?){13,19}\b/g, 'CREDIT_CARD', isValidLuhn);
  addRegex(/\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g, 'IBAN', isValidIBAN);
  addRegex(/\b[A-Z]{4}(?:US|GB|IN|DE|FR|JP|CH|SG|HK|AE|CA|AU|NL|ES|IT)[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b/g, 'SWIFT_BIC');

  // 3. Government Identification (US, India, UK)
  addRegex(/\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g, 'SSN');
  addRegex(/\b[2-9]{1}\d{3}\s?\d{4}\s?\d{4}\b/g, 'AADHAAR', isValidVerhoeff);
  addRegex(/\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b/g, 'PAN_CARD');
  addRegex(/\b[A-CEGHJ-PR-TW-Z]{1}[A-CEGHJ-NPR-TW-Z]{1}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]{1}\b/g, 'GOVT_ID');

  // 4. Contact & Telemetry
  addRegex(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, 'EMAIL');
  addRegex(/(?<![a-zA-Z0-9_\-\.])(?:\+?\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]?\d{3}[-.\s]?\d{4}(?![a-zA-Z0-9_\-\.])/g, 'PHONE');
  addRegex(/(?<![a-zA-Z0-9_\-\.])(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?![a-zA-Z0-9_\-\.])/g, 'IP_ADDRESS');

  // 5. Medical PHI
  addRegex(/\bPatient(?:\s+Name)?[:\s]+([A-Z][a-z]+(?:\s+[A-Z][a-z]+)+)\b/g, 'PHI_NAME');
  addRegex(/\bMRN[-:\s]*[A-Z0-9]{6,12}\b/gi, 'PHI_NAME');
  addRegex(/\b[1-9][AC-HJ-NP-RT-Y][0-9AC-HJ-NP-RT-Y]\d[AC-HJ-NP-RT-Y]\d[0-9AC-HJ-NP-RT-Y]\d{2}\b/g, 'PHI_NAME');

  // Deduplicate and resolve overlapping spans (longer span takes precedence)
  spans.sort((a, b) => (b.end - b.start) - (a.end - a.start));
  const nonOverlapping: SpanMatch[] = [];
  for (const s of spans) {
    const hasConflict = nonOverlapping.some(o => s.start < o.end && s.end > o.start);
    if (!hasConflict) nonOverlapping.push(s);
  }

  // Single-pass string builder in ascending order
  nonOverlapping.sort((a, b) => a.start - b.start);

  const localTokenMap: Record<string, string> = {};
  const detectedTypes = new Set<string>();
  const counters: Record<string, number> = {};

  const chunks: string[] = [];
  let lastIndex = 0;

  for (const span of nonOverlapping) {
    if (span.start > lastIndex) {
      chunks.push(rawText.slice(lastIndex, span.start));
    }

    // Check if original value was already tokenized
    let existingToken: string | undefined;
    for (const [token, val] of Object.entries(localTokenMap)) {
      if (val === span.original) {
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
      localTokenMap[placeholder] = span.original;
    }

    detectedTypes.add(span.type);
    chunks.push(placeholder);
    lastIndex = span.end;
  }

  if (lastIndex < rawText.length) {
    chunks.push(rawText.slice(lastIndex));
  }

  return {
    sanitizedPrompt: chunks.join(''),
    localTokenMap,
    detectedPIITypes: Array.from(detectedTypes)
  };
}

/**
 * Rehydrates the response on the client device using the local memory token map.
 */
export function rehydrateLocally(sanitizedResponse: string, localTokenMap: Record<string, string>): string {
  if (!sanitizedResponse || !localTokenMap) return sanitizedResponse || '';
  let output = sanitizedResponse;
  for (const [token, originalValue] of Object.entries(localTokenMap)) {
    output = output.split(token).join(originalValue);
  }
  return output;
}
