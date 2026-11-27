/**
 * TraceVision — Built-In Browser Security & Unit Test Runner
 * Verifies Luhn, Verhoeff, PAN/IP/Phone/Email, Pseudonymization determinism, and XSS safety.
 */

import {
  isValidLuhn,
  isValidVerhoeffAadhaar,
  isValidPAN,
  isValidIPv4,
  isValidIPv6,
  detectPII,
  escapeHTML
} from './validators.js';
import { redactText } from './redactor.js';

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

/**
 * Executes all 5 automated security & unit tests live in the browser.
 * @returns {Array<{ id: string, name: string, passed: boolean, detail: string, durationMs: number }>}
 */
export function runAllSelfTests() {
  const cases = [
    {
      id: 'TEST-01',
      name: 'Luhn Credit Card Validation & 16-Digit Decoy Rejection',
      run: () => {
        assert(isValidLuhn('4532 0151 2830 0362') === true, 'Valid Visa failed Luhn');
        assert(isValidLuhn('5425-2334-3010-9903') === true, 'Valid Mastercard failed Luhn');
        assert(isValidLuhn('4532 1111 2222 3334') === false, 'Decoy 16-digit string was falsely accepted');
        assert(isValidLuhn('0000000000000000') === false, 'All-zero string was falsely accepted');
        const det = detectPII('Card 4532 0151 2830 0362 vs Decoy 9988776655443322');
        assert(det.entities.length === 1 && det.entities[0].type === 'CARD', 'Detector failed Luhn filter');
        assert(det.decoysFiltered === 1, 'Decoy counter did not increment');
        return 'Valid cards accepted; invalid 16-digit decoys rejected (decoysFiltered = 1).';
      }
    },
    {
      id: 'TEST-02',
      name: 'Verhoeff Aadhaar Validation & 0/1 Prefix Rejection',
      run: () => {
        assert(isValidVerhoeffAadhaar('2345 6789 0124') === true, 'Valid Verhoeff Aadhaar rejected');
        assert(isValidVerhoeffAadhaar('784219304514') === true, 'Valid compact Aadhaar rejected');
        assert(isValidVerhoeffAadhaar('1234 5678 9012') === false, 'Aadhaar starting with 1 was accepted');
        assert(isValidVerhoeffAadhaar('0234 5678 9012') === false, 'Aadhaar starting with 0 was accepted');
        assert(isValidVerhoeffAadhaar('2345 6789 0125') === false, 'Invalid Verhoeff checksum was accepted');
        return 'Verhoeff checksum verified; 0/1-prefixed & tampered Aadhaar IDs rejected.';
      }
    },
    {
      id: 'TEST-03',
      name: 'PAN, IPv4/IPv6, Phone & Email Edge Cases',
      run: () => {
        assert(isValidPAN('ABCDE1234F') === true, 'Valid PAN failed');
        assert(isValidPAN('ABCDE12345') === false, 'Invalid PAN accepted');
        assert(isValidIPv4('203.0.113.42') === true, 'Valid IPv4 failed');
        assert(isValidIPv4('999.10.0.1') === false, 'Out-of-range IPv4 accepted');
        assert(isValidIPv6('2001:0db8:85a3::8a2e:0370:7334') === true, 'Compressed IPv6 failed');
        const det = detectPII('PAN ABCDE1234F | +91 98765 43210 | user@corp.in | ::1 | fe80::1');
        const types = det.entities.map((e) => e.type);
        assert(types.includes('PAN') && types.includes('PHONE') && types.includes('EMAIL') && types.includes('IP'), 'Missing expected PII type');
        return 'All PAN, IPv4, compressed IPv6, +91 Phone, and RFC Email checks passed.';
      }
    },
    {
      id: 'TEST-04',
      name: 'Consistent Pseudonymization Determinism',
      run: () => {
        const sample = 'From: rahul@company.in To: priya@company.in CC: Rahul@Company.in';
        const det = detectPII(sample);
        const red = redactText(sample, det.entities, 'pseudonym');
        const user01Count = (red.sanitizedText.match(/USER_01/g) || []).length;
        const user02Count = (red.sanitizedText.match(/USER_02/g) || []).length;
        assert(user01Count === 2, `Expected USER_01 twice, got ${user01Count}`);
        assert(user02Count === 1, `Expected USER_02 once, got ${user02Count}`);
        return 'Duplicate/case-variant emails deterministically mapped to USER_01; unique email -> USER_02.';
      }
    },
    {
      id: 'TEST-05',
      name: 'XSS Payload Injection & HTML Escaping Safety',
      run: () => {
        const payload = '<script>alert(1)</script> <img src=x onerror=alert(1)> rahul@company.in';
        const escaped = escapeHTML(payload);
        assert(!escaped.includes('<script>') && !escaped.includes('<img'), 'Raw HTML tags survived escapeHTML');
        const det = detectPII(payload);
        const red = redactText(payload, det.entities, 'full');
        assert(red.sanitizedText.includes('[REDACTED_EMAIL]'), 'PII inside dirty payload was not redacted');
        return 'XSS tags safely escaped (&lt;script&gt;) and PII inside payload redacted without DOM execution.';
      }
    }
  ];

  return cases.map((tc) => {
    const t0 = performance.now();
    try {
      const detail = tc.run();
      return {
        id: tc.id,
        name: tc.name,
        passed: true,
        detail,
        durationMs: Number((performance.now() - t0).toFixed(2))
      };
    } catch (err) {
      return {
        id: tc.id,
        name: tc.name,
        passed: false,
        detail: err.message,
        durationMs: Number((performance.now() - t0).toFixed(2))
      };
    }
  });
}
