/**
 * TraceVision — Mathematical Validators, Pre-Compiled Regex Engine & XSS Escaper
 * 100% client-side, zero external dependencies.
 */

// Verhoeff multiplication table (d)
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

// Verhoeff permutation table (p)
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

/**
 * Escapes HTML special characters to prevent XSS when rendering untrusted text.
 * @param {string} unsafe - Raw untrusted string.
 * @returns {string} HTML-safe escaped string.
 */
export function escapeHTML(unsafe) {
  if (typeof unsafe !== 'string') return '';
  return unsafe
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Validates an Indian Aadhaar number using leading-digit rules and Verhoeff checksum.
 * @param {string} raw - Candidate Aadhaar string.
 * @returns {boolean} True if valid 12-digit Aadhaar.
 */
export function isValidVerhoeffAadhaar(raw) {
  const digits = raw.replace(/[\s-]/g, '');
  if (!/^[2-9]\d{11}$/.test(digits)) {
    return false;
  }

  let c = 0;
  for (let i = 0; i < digits.length; i++) {
    const num = Number(digits[digits.length - 1 - i]);
    c = VERHOEFF_D[c][VERHOEFF_P[i % 8][num]];
  }
  return c === 0;
}

/**
 * Validates a Credit Card number (13-19 digits) using the Luhn Mod-10 algorithm.
 * @param {string} raw - Candidate card number string.
 * @returns {boolean} True if Luhn-valid and not all-same-digit.
 */
export function isValidLuhn(raw) {
  const digits = raw.replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) {
    return false;
  }
  if (/^(\d)\1+$/.test(digits)) {
    return false;
  }

  let sum = 0;
  let shouldDouble = false;

  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }

  return sum % 10 === 0;
}

/**
 * Validates an Indian PAN Card (5 uppercase letters, 4 digits, 1 uppercase letter).
 * @param {string} raw - Candidate PAN string.
 * @returns {boolean} True if valid PAN format.
 */
export function isValidPAN(raw) {
  return /^[A-Z]{5}[0-9]{4}[A-Z]$/.test(raw);
}

/**
 * Validates an IPv4 address (each octet 0-255, no leading zeros unless '0').
 * @param {string} raw - Candidate IPv4 string.
 * @returns {boolean} True if valid IPv4.
 */
export function isValidIPv4(raw) {
  const parts = raw.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return false;
    const n = Number(part);
    return n >= 0 && n <= 255;
  });
}

/**
 * Validates an IPv6 address (supports full 8-group and compressed :: notation).
 * @param {string} raw - Candidate IPv6 string.
 * @returns {boolean} True if valid IPv6.
 */
export function isValidIPv6(raw) {
  if (!raw.includes(':')) return false;
  const doubleColonCount = (raw.match(/::/g) || []).length;
  if (doubleColonCount > 1) return false;

  const [left, right] = raw.split('::');
  const leftParts = left ? left.split(':') : [];
  const rightParts = right !== undefined && right !== '' ? right.split(':') : [];
  const allParts = [...leftParts, ...rightParts];

  if (doubleColonCount === 0 && allParts.length !== 8) return false;
  if (doubleColonCount === 1 && allParts.length > 7) return false;

  return allParts.every((group) => /^[0-9a-fA-F]{1,4}$/.test(group));
}

export const PII_CATEGORIES = {
  CARD: { label: 'Credit Card', badge: 'CARD', weight: 25, regulation: 'PCI-DSS' },
  AADHAAR: { label: 'Aadhaar', badge: 'AADHAAR', weight: 25, regulation: 'DPDP' },
  PAN: { label: 'PAN Card', badge: 'PAN', weight: 20, regulation: 'DPDP' },
  PHONE: { label: 'Phone', badge: 'PHONE', weight: 10, regulation: 'DPDP' },
  EMAIL: { label: 'Email', badge: 'EMAIL', weight: 10, regulation: 'GDPR' },
  IP: { label: 'IP Address', badge: 'IP', weight: 8, regulation: 'GDPR' },
  SECRET: { label: 'API Secret', badge: 'SECRET', weight: 25, regulation: 'GDPR' },
  CUSTOM: { label: 'Custom Rule', badge: 'CUSTOM', weight: 15, regulation: 'DPDP' },
  NUMBER: { label: 'Numeric ID', badge: 'NUMBER', weight: 8, regulation: 'DPDP' }
};

const SECRET_REGEX = /\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|AIza[0-9A-Za-z_-]{35})\b/g;

/**
 * Computes Shannon entropy (bits per character) to spot high-entropy API tokens.
 * @param {string} str - Candidate token.
 * @returns {number} Entropy in bits/char.
 */
export function shannonEntropy(str) {
  if (!str) return 0;
  const freq = {};
  for (const ch of str) {
    freq[ch] = (freq[ch] || 0) + 1;
  }
  let entropy = 0;
  const len = str.length;
  for (const count of Object.values(freq)) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

// Pre-compiled regex patterns outside scanning loops for maximum performance
const PATTERN_SPECS = [
  {
    type: 'PAN',
    priority: 6,
    regex: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g,
    validate: isValidPAN
  },
  {
    type: 'AADHAAR',
    priority: 5,
    regex: /(?<![\d-])[2-9]\d{3}(?:[ -]?\d{4}){2}(?![ -]?\d)/g,
    validate: isValidVerhoeffAadhaar,
    trackDecoy: true
  },
  {
    type: 'CARD',
    priority: 4,
    regex: /(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)/g,
    validate: isValidLuhn,
    trackDecoy: true
  },
  {
    type: 'EMAIL',
    priority: 3,
    regex: /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g,
    validate: () => true
  },
  {
    type: 'IP',
    priority: 2,
    regex: /(?<![0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}|:(?::[0-9A-Fa-f]{1,4}){1,7})(?![0-9A-Fa-f:])/g,
    validate: isValidIPv6
  },
  {
    type: 'IP',
    priority: 2,
    regex: /(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)/g,
    validate: isValidIPv4
  },
  {
    type: 'PHONE',
    priority: 1,
    regex: /(?<!\d)(?:(?:\+91[ -]?|91[ -]?|0)?[6-9]\d{2}[ -]?\d{3}[ -]?\d{4}|(?:\+91[ -]?|91[ -]?|0)?[6-9]\d{4}[ -]?\d{5}|\+[1-9]\d{0,2}[ -]?\(?\d{2,4}\)?[ -]?\d{3,4}[ -]?\d{3,4})(?!\d)/g,
    validate: (m) => {
      const digits = m.replace(/\D/g, '');
      return digits.length >= 10 && digits.length <= 15;
    }
  }
];

const VERIFIED_BADGE_LABELS = {
  AADHAAR: 'AADHAAR ✓',
  CARD: 'CARD ✓',
  PAN: 'PAN ✓',
  PHONE: 'PHONE ✓'
};

const GENERIC_NUMBER_REGEX = /\b\d(?:[ -]?\d){2,}\b/g;

/**
 * Classifies an unverified numeric sequence by digit length so the UI can show
 * what it resembles after typing completes.
 * @param {string} raw - Matched numeric string.
 * @returns {string} Human-readable verification label.
 */
function classifyUnverifiedNumber(raw) {
  const digits = raw.replace(/\D/g, '');
  if (digits.length === 12) return 'AADHAAR? (UNVERIFIED)';
  if (digits.length >= 13 && digits.length <= 19) return 'CARD? (LUHN FAILED)';
  if (digits.length === 10) return 'NUMBER (10-DIGIT)';
  return 'NUMBER';
}

/**
 * Scans input text using pre-compiled regexes and mathematical validators.
 * Resolves overlapping spans by priority and returns sorted non-overlapping entities.
 * @param {string} text - Input text to scan.
 * @returns {{ entities: Array<{type: string, value: string, start: number, end: number, priority: number, badgeLabel?: string}>, decoysFiltered: number, latencyMs: number }}
 */
export function detectPII(text, options = {}) {
  const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const { scanSecrets = false, customTerms = [], maskAllNumbers = false } = options;

  if (!text || typeof text !== 'string') {
    return { entities: [], decoysFiltered: 0, latencyMs: 0 };
  }

  const candidates = [];
  let decoysFiltered = 0;

  for (const spec of PATTERN_SPECS) {
    const regex = spec.regex;
    regex.lastIndex = 0;
    let match;
    while ((match = regex.exec(text)) !== null) {
      const value = match[0];
      const start = match.index;
      const end = start + value.length;

      if (spec.validate(value)) {
        candidates.push({
          type: spec.type,
          value,
          start,
          end,
          priority: spec.priority,
          badgeLabel: VERIFIED_BADGE_LABELS[spec.type] || spec.type
        });
      } else if (spec.trackDecoy) {
        decoysFiltered++;
      }
    }
  }

  if (maskAllNumbers) {
    GENERIC_NUMBER_REGEX.lastIndex = 0;
    let m;
    while ((m = GENERIC_NUMBER_REGEX.exec(text)) !== null) {
      candidates.push({
        type: 'NUMBER',
        value: m[0],
        start: m.index,
        end: m.index + m[0].length,
        priority: 0,
        badgeLabel: classifyUnverifiedNumber(m[0])
      });
    }
  }

  if (scanSecrets) {
    SECRET_REGEX.lastIndex = 0;
    let m;
    while ((m = SECRET_REGEX.exec(text)) !== null) {
      candidates.push({
        type: 'SECRET',
        value: m[0],
        start: m.index,
        end: m.index + m[0].length,
        priority: 7
      });
    }
  }

  for (const term of customTerms) {
    if (!term || term.length < 2) continue;
    const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const customRe = new RegExp(escaped, 'gi');
    let m;
    while ((m = customRe.exec(text)) !== null) {
      candidates.push({
        type: 'CUSTOM',
        value: m[0],
        start: m.index,
        end: m.index + m[0].length,
        priority: 8
      });
    }
  }

  candidates.sort((a, b) => {
    if (b.priority !== a.priority) return b.priority - a.priority;
    if (b.end - b.start !== a.end - a.start) return (b.end - b.start) - (a.end - a.start);
    return a.start - b.start;
  });

  const accepted = [];
  for (const cand of candidates) {
    const overlaps = accepted.some((acc) => !(cand.end <= acc.start || cand.start >= acc.end));
    if (!overlaps) {
      accepted.push(cand);
    }
  }

  accepted.sort((a, b) => a.start - b.start);

  const t1 = typeof performance !== 'undefined' ? performance.now() : Date.now();
  return {
    entities: accepted,
    decoysFiltered,
    latencyMs: Number((t1 - t0).toFixed(2))
  };
}
