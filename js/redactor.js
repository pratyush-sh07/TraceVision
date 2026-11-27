/**
 * TraceVision — Redaction & Consistent Pseudonymization Engine
 * Supports: Full Mask, Partial Mask, Deterministic Session Pseudonymization,
 * and Explicit Memory Hygiene.
 */

const FULL_MASK_TAGS = {
  CARD: '[REDACTED_CARD]',
  AADHAAR: '[REDACTED_AADHAAR]',
  PAN: '[REDACTED_PAN]',
  EMAIL: '[REDACTED_EMAIL]',
  PHONE: '[REDACTED_PHONE]',
  IP: '[REDACTED_IP]',
  SECRET: '[REDACTED_SECRET]',
  CUSTOM: '[REDACTED_CUSTOM]',
  NUMBER: '[REDACTED_NUMBER]'
};

const PSEUDONYM_PREFIXES = {
  EMAIL: 'USER',
  CARD: 'CARD',
  AADHAAR: 'AADHAAR',
  PAN: 'PAN',
  PHONE: 'PHONE',
  IP: 'IP',
  SECRET: 'SECRET',
  CUSTOM: 'TERM',
  NUMBER: 'NUM'
};

/**
 * Generates a partial mask preserving minimal context for human verification.
 * @param {string} type - Entity category.
 * @param {string} value - Original matched value.
 * @returns {string} Partially masked value.
 */
function partialMaskValue(type, value) {
  switch (type) {
    case 'CARD': {
      const digits = value.replace(/[\s-]/g, '');
      const last4 = digits.slice(-4);
      return digits.length >= 16 ? `XXXX-XXXX-XXXX-${last4}` : `XXXX-XXXX-${last4}`;
    }
    case 'AADHAAR': {
      const digits = value.replace(/[\s-]/g, '');
      return `XXXX-XXXX-${digits.slice(-4)}`;
    }
    case 'PAN':
      return `${value.slice(0, 5)}****${value.slice(9)}`;
    case 'EMAIL': {
      const [local, domain] = value.split('@');
      const firstChar = local ? local[0] : 'u';
      return `${firstChar}***@${domain}`;
    }
    case 'PHONE': {
      const digits = value.replace(/\D/g, '');
      const last4 = digits.slice(-4);
      const hasPlus91 = /^\+?91/.test(value.trim());
      return hasPlus91 ? `+91 XXXXXX${last4}` : `XXXXXX${last4}`;
    }
    case 'IP': {
      if (value.includes(':')) {
        const parts = value.split(':').filter(Boolean);
        return `${parts.slice(0, 2).join(':')}:****:****`;
      }
      const octets = value.split('.');
      return `${octets[0]}.${octets[1]}.***.***`;
    }
    case 'SECRET':
    case 'CUSTOM':
      return value.length > 6 ? `${value.slice(0, 3)}***${value.slice(-2)}` : '****';
    case 'NUMBER': {
      const digits = value.replace(/\D/g, '');
      return digits.length >= 8
        ? `${'X'.repeat(Math.min(8, digits.length - 4))}-${digits.slice(-4)}`
        : '****';
    }
    default:
      return '[REDACTED]';
  }
}

/**
 * Normalizes an entity value into a canonical lookup key for deterministic pseudonymization.
 * @param {string} type - Entity category.
 * @param {string} value - Original matched value.
 * @returns {string} Canonical key.
 */
function canonicalKey(type, value) {
  switch (type) {
    case 'EMAIL':
    case 'IP':
      return `${type}:${value.trim().toLowerCase()}`;
    case 'CARD':
    case 'AADHAAR':
    case 'PHONE':
    case 'NUMBER':
      return `${type}:${value.replace(/\D/g, '')}`;
    default:
      return `${type}:${value.trim()}`;
  }
}

/**
 * Applies the selected redaction mode to text given detected entities and an allowlist.
 * @param {string} text - Original raw text.
 * @param {Array} entities - Non-overlapping entities from detectPII.
 * @param {'full'|'partial'|'pseudonym'} mode - Active redaction mode.
 * @param {Set<string>} allowlistSet - Set of entity values to leave unmasked.
 * @param {Map<string, string>} [externalSessionMap] - Optional shared pseudonym map across chunks.
 * @param {Object<string, number>} [externalCounters] - Optional shared counters across chunks.
 * @returns {{ sanitizedText: string, segments: Array, redactedCount: number, countsByType: Object, pseudonymMap: Object }}
 */
export function redactText(
  text,
  entities,
  mode = 'full',
  allowlistSet = new Set(),
  externalSessionMap = null,
  externalCounters = null
) {
  const countsByType = {
    CARD: 0,
    AADHAAR: 0,
    PAN: 0,
    EMAIL: 0,
    PHONE: 0,
    IP: 0,
    SECRET: 0,
    CUSTOM: 0,
    NUMBER: 0
  };

  if (!text) {
    return {
      sanitizedText: '',
      segments: [],
      redactedCount: 0,
      countsByType,
      pseudonymMap: {}
    };
  }

  const sessionMap = externalSessionMap || new Map();
  const typeCounters = externalCounters || {
    EMAIL: 0,
    CARD: 0,
    AADHAAR: 0,
    PAN: 0,
    PHONE: 0,
    IP: 0,
    SECRET: 0,
    CUSTOM: 0,
    NUMBER: 0
  };

  const segments = [];
  let cursor = 0;
  let redactedCount = 0;
  let sanitizedText = '';

  entities.forEach((entity, entityIdx) => {
    if (entity.start > cursor) {
      const plain = text.slice(cursor, entity.start);
      segments.push({ isRedacted: false, text: plain });
      sanitizedText += plain;
    }

    const isAllowlisted = allowlistSet.has(entity.value);

    if (isAllowlisted) {
      segments.push({ isRedacted: false, text: entity.value, entityIdx });
      sanitizedText += entity.value;
    } else {
      let replacement = '';
      if (mode === 'full') {
        replacement = FULL_MASK_TAGS[entity.type] || '[REDACTED]';
      } else if (mode === 'partial') {
        replacement = partialMaskValue(entity.type, entity.value);
      } else if (mode === 'pseudonym') {
        const key = canonicalKey(entity.type, entity.value);
        if (!sessionMap.has(key)) {
          typeCounters[entity.type] = (typeCounters[entity.type] || 0) + 1;
          const idx = String(typeCounters[entity.type]).padStart(2, '0');
          sessionMap.set(key, `${PSEUDONYM_PREFIXES[entity.type]}_${idx}`);
        }
        replacement = sessionMap.get(key);
      }

      segments.push({ isRedacted: true, text: replacement, type: entity.type, entityIdx });
      sanitizedText += replacement;
      countsByType[entity.type] = (countsByType[entity.type] || 0) + 1;
      redactedCount++;
    }

    cursor = entity.end;
  });

  if (cursor < text.length) {
    const tail = text.slice(cursor);
    segments.push({ isRedacted: false, text: tail });
    sanitizedText += tail;
  }

  const pseudonymMap = {};
  for (const [k, v] of sessionMap.entries()) {
    pseudonymMap[v] = k;
  }

  return {
    sanitizedText,
    segments,
    redactedCount,
    countsByType,
    pseudonymMap
  };
}

/**
 * Overwrites and clears in-memory state buffers, allowlists, and pseudonym maps.
 * @param {Object} state - Mutable application state object.
 */
export function wipeSessionData(state) {
  if (!state) return;
  state.rawText = '\0'.repeat(Math.min(64, (state.rawText || '').length));
  state.rawText = '';
  state.fileName = null;
  state.fileExt = 'txt';
  if (state.allowlist instanceof Set) {
    state.allowlist.clear();
  }
  state.lastDetection = { entities: [], decoysFiltered: 0, latencyMs: 0 };
  state.lastRedaction = {
    sanitizedText: '',
    segments: [],
    redactedCount: 0,
    countsByType: { CARD: 0, AADHAAR: 0, PAN: 0, EMAIL: 0, PHONE: 0, IP: 0, SECRET: 0, CUSTOM: 0, NUMBER: 0 },
    pseudonymMap: {}
  };
}
