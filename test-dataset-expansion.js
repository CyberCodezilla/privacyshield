/**
 * Privacy Shield — Dataset Expansion & High-Speed Verification Suite
 * Verifies all new sensitive data categories and high-speed screening.
 */

const assert = require('assert');
const {
  evaluateAndSanitize,
  validateLuhn,
  validateVerhoeff,
  validateIBAN,
  validateABARouting,
  RULE_DEFINITIONS
} = require('./public/rule-engine.js');

console.log('================================================================');
console.log('🧪 TESTING EXPANDED SENSITIVE DATASET PATTERNS & SPEED');
console.log('================================================================\n');

let passed = 0;
let total = 0;

function check(cond, msg) {
  total++;
  if (cond) {
    passed++;
    console.log(`  ✅ [PASS] ${msg}`);
  } else {
    console.error(`  ❌ [FAIL] ${msg}`);
    throw new Error(`Failed: ${msg}`);
  }
}

// 1. Verify Rule Count Expansion
check(RULE_DEFINITIONS.length >= 50, `Rule definitions expanded to ${RULE_DEFINITIONS.length} patterns (>= 50)`);

// 2. Mathematical Checksum Verification
console.log('\n▶️ MATHEMATICAL CHECKSUM VERIFICATION');
{
  // IBAN ISO 7064
  const validGBIBAN = 'GB29NWBK60161331926819';
  const corruptedGBIBAN = 'GB29NWBK60161331926818';
  check(validateIBAN(validGBIBAN), 'Valid UK IBAN passes ISO 7064 mod 97-10');
  check(!validateIBAN(corruptedGBIBAN), 'Corrupted IBAN fails checksum');

  // ABA Routing
  const validRouting = '021000021'; // JPMorgan Chase NY
  const invalidRouting = '021000022';
  check(validateABARouting(validRouting), 'Valid ABA routing number passes weighting checksum');
  check(!validateABARouting(invalidRouting), 'Invalid ABA routing number rejected');
}

// 3. AI Providers Sensitive Keys Dataset
console.log('\n▶️ AI PROVIDERS SENSITIVE KEYS');
{
  const testText = [
    'DeepSeek: deepseek_key = "' + 'sk-' + 'a1b2c3d4' + 'e5f6a1b2' + 'c3d4e5f6' + 'a1b2c3d4"',
    'Perplexity: ' + 'pplx-' + '1234567890abcdef' + '1234567890abcdef' + '1234567890abcdef',
    'HuggingFace: ' + 'hf_' + 'AbCdEfGhIjKlMnOpQrStUvWxYz' + '12345678',
    'Replicate: ' + 'r8_' + '1234567890abcdefghijklmnopqrstuvwxyz12',
    'Pinecone: ' + 'pcsk_' + '1234567890abcdefghijklmnopqrstuvwxyz' + '1234567890abcdefghijkl',
    'Cohere: cohere_key = "' + 'co:' + '1234567890abcdefghijklmnopqrstuvwxyz12"'
  ].join('\n');

  const res = evaluateAndSanitize(testText);
  check(res.redactionCounts['DEEPSEEK_API_KEY'] === 1, 'DeepSeek API key detected & redacted');
  check(res.redactionCounts['PERPLEXITY_API_KEY'] === 1, 'Perplexity API key detected & redacted');
  check(res.redactionCounts['HUGGINGFACE_TOKEN'] === 1, 'HuggingFace token detected & redacted');
  check(res.redactionCounts['REPLICATE_TOKEN'] === 1, 'Replicate token detected & redacted');
  check(res.redactionCounts['PINECONE_API_KEY'] === 1, 'Pinecone API key detected & redacted');
  check(res.redactionCounts['COHERE_API_KEY'] === 1, 'Cohere API key detected & redacted');
}

// 4. Cloud & DevOps Credentials Dataset
console.log('\n▶️ CLOUD & DEVOPS SECRETS');
{
  const testText = [
    'Azure Conn: DefaultEndpointsProtocol=https;AccountName=prodstorage;AccountKey=' + 'AbCdEfGhIjKlMnOpQrStUvWxYz012345678901234567890123456789012345678901234567890123==',
    'GitLab: ' + 'glpat-' + '1234567890' + 'abcdefghij',
    'Docker: ' + 'dckr' + '_pat_' + '1234567890abcdefghijklmnopq',
    'Discord: https://' + 'discord.com/api/webhooks/' + '123456789012345678/' + 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcdef',
    'Telegram: ' + '123456789' + ':' + 'ABCdefGHIjklMNOpqrsTUVwxyz1234567',
    'NPM: ' + 'npm_' + '1234567890abcdefghijklmnopqrstuvwx'
  ].join('\n');

  const res = evaluateAndSanitize(testText);
  check(res.redactionCounts['AZURE_CONNECTION_STRING'] === 1, 'Azure storage connection string redacted');
  check(res.redactionCounts['GITLAB_PAT'] === 1, 'GitLab PAT redacted');
  check(res.redactionCounts['DOCKER_HUB_TOKEN'] === 1, 'Docker Hub token redacted');
  check(res.redactionCounts['DISCORD_WEBHOOK'] === 1, 'Discord webhook URL redacted');
  check(res.redactionCounts['TELEGRAM_BOT_TOKEN'] === 1, 'Telegram bot token redacted');
  check(res.redactionCounts['NPM_ACCESS_TOKEN'] === 1, 'NPM access token redacted');
}

// 5. Government IDs & Citizen Identification
console.log('\n▶️ GOVERNMENT & CITIZEN IDENTIFICATION');
{
  const testText = `
    Indian Passport: Passport Number: A1234567
    Voter ID: ABC1234567
    Driving License: MH1220110012345
    GSTIN: 27AAPFU0939F1ZV
    UK NINO: QQ 12 34 56 A
    UK NHS: NHS Number: 123 456 7890
  `;

  const res = evaluateAndSanitize(testText);
  check(res.redactionCounts['INDIAN_PASSPORT'] === 1, 'Indian Passport detected & redacted');
  check(res.redactionCounts['INDIAN_VOTER_ID'] === 1, 'Indian Voter ID (EPIC) detected & redacted');
  check(res.redactionCounts['INDIAN_DRIVING_LICENSE'] === 1, 'Indian Driving License detected & redacted');
  check(res.redactionCounts['INDIAN_GSTIN'] === 1, 'Indian GSTIN tax identifier redacted');
  check(res.redactionCounts['UK_NINO'] === 1, 'UK National Insurance Number redacted');
  check(res.redactionCounts['UK_NHS_NUMBER'] === 1, 'UK NHS Number redacted');
}

// 6. Healthcare PHI (HIPAA)
console.log('\n▶️ HEALTHCARE PHI (HIPAA)');
{
  const testText = `
    Hospital Intake Form:
    MRN: MRN-84729104
    Medicare MBI: 1EG4-TE5-MK73
    Rx: Rx #8934710
  `;

  const res = evaluateAndSanitize(testText);
  check(res.redactionCounts['MEDICAL_RECORD_NUMBER'] === 1, 'Medical Record Number (MRN) redacted');
  check(res.redactionCounts['HEALTH_INSURANCE_MBI'] === 1, 'Medicare Beneficiary Identifier (MBI) redacted');
  check(res.redactionCounts['PRESCRIPTION_RX'] === 1, 'Prescription Rx number redacted');
}

// 7. Network & Telemetry
console.log('\n▶️ NETWORK & TELEMETRY');
{
  const testText = `
    IPv6: 2001:0db8:85a3:0000:0000:8a2e:0370:7334
    MAC: 00:1A:2B:3C:4D:5E
  `;

  const res = evaluateAndSanitize(testText);
  check(res.redactionCounts['IPV6_ADDRESS'] === 1, 'IPv6 address redacted');
  check(res.redactionCounts['MAC_ADDRESS'] === 1, 'MAC address redacted');
}

// 8. Speed Benchmark
console.log('\n▶️ SCANNING SPEED BENCHMARK');
{
  const base = 'Safe public code snippet with function calculateTax() { return 0.15; } '.repeat(100);
  const target = base + ' AKIAIOSFODNN7EXAMPLE ' + base + ' user@corp.internal ' + base;
  
  const start = performance.now();
  const iterations = 100;
  for (let i = 0; i < iterations; i++) {
    evaluateAndSanitize(target);
  }
  const totalMs = performance.now() - start;
  const avgMs = totalMs / iterations;
  console.log(`     100 Scans on ~20KB text completed in ${totalMs.toFixed(2)} ms (Average: ${avgMs.toFixed(3)} ms/scan)`);
  check(avgMs < 5.0, `Average scan time (${avgMs.toFixed(3)} ms) is well under 5.0 ms target`);
}

console.log('\n================================================================');
console.log(`🎉 ALL EXPANDED DATASET TESTS PASSED (${passed}/${total})`);
console.log('================================================================\n');

