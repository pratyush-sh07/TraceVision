/**
 * TraceVision — File Parsing, Chunked Non-Blocking Processing & Export Handler
 * Handles .txt / .csv uploads via FileReader with strict error handling.
 */

import { detectPII } from './validators.js';
import { redactText } from './redactor.js';

const MAX_FILE_SIZE_BYTES = 15 * 1024 * 1024; // 15 MB safety guard
const CHUNK_LINE_SIZE = 1500;

/**
 * Reads a .txt or .csv File object in browser RAM using FileReader.
 * @param {File} file - User-selected or dropped File object.
 * @returns {Promise<{ text: string, fileName: string, fileExt: 'txt'|'csv' }>}
 */
export function readTextFile(file) {
  return new Promise((resolve, reject) => {
    try {
      if (!file) {
        reject(new Error('No file provided.'));
        return;
      }

      const name = file.name || 'document.txt';
      const lower = name.toLowerCase();
      if (!lower.endsWith('.txt') && !lower.endsWith('.csv') && file.type && !file.type.startsWith('text/')) {
        reject(new Error('Unsupported file type. Please upload a .txt or .csv file.'));
        return;
      }

      if (file.size > MAX_FILE_SIZE_BYTES) {
        reject(new Error('File exceeds 15 MB browser safety limit.'));
        return;
      }

      const fileExt = lower.endsWith('.csv') ? 'csv' : 'txt';
      const reader = new FileReader();

      reader.onload = (event) => {
        try {
          const text = String(event.target?.result ?? '');
          resolve({ text, fileName: name, fileExt });
        } catch (err) {
          reject(new Error(`Failed to decode file contents: ${err.message}`));
        }
      };

      reader.onerror = () => {
        reject(new Error('FileReader encountered an I/O error while reading the file.'));
      };

      reader.readAsText(file);
    } catch (err) {
      reject(new Error(`Unexpected file error: ${err.message}`));
    }
  });
}

/**
 * Processes large inputs in non-blocking line chunks, yielding to the main thread
 * between chunks so 50,000+ lines never freeze the UI.
 * @param {string} text - Full input text.
 * @param {'full'|'partial'|'pseudonym'} mode - Redaction mode.
 * @param {Set<string>} allowlistSet - Allowlisted values.
 * @returns {Promise<{ entities: Array, decoysFiltered: number, latencyMs: number, redaction: Object }>}
 */
export async function processLargeTextInChunks(text, mode, allowlistSet, options = {}) {
  const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const lines = text.split('\n');

  const allEntities = [];
  let totalDecoys = 0;
  let offset = 0;

  const sharedSessionMap = new Map();
  const sharedCounters = { EMAIL: 0, CARD: 0, AADHAAR: 0, PAN: 0, PHONE: 0, IP: 0, SECRET: 0, CUSTOM: 0, NUMBER: 0 };
  const totalCountsByType = { CARD: 0, AADHAAR: 0, PAN: 0, EMAIL: 0, PHONE: 0, IP: 0, SECRET: 0, CUSTOM: 0, NUMBER: 0 };
  const allSegments = [];
  let totalRedacted = 0;
  let sanitizedOutput = '';

  for (let i = 0; i < lines.length; i += CHUNK_LINE_SIZE) {
    const sliceLines = lines.slice(i, i + CHUNK_LINE_SIZE);
    const hasTrailingNewline = i + CHUNK_LINE_SIZE < lines.length;
    const chunkText = sliceLines.join('\n') + (hasTrailingNewline ? '\n' : '');

    const det = detectPII(chunkText, options);
    totalDecoys += det.decoysFiltered;

    for (const ent of det.entities) {
      allEntities.push({
        ...ent,
        start: ent.start + offset,
        end: ent.end + offset
      });
    }

    const red = redactText(chunkText, det.entities, mode, allowlistSet, sharedSessionMap, sharedCounters);
    sanitizedOutput += red.sanitizedText;
    totalRedacted += red.redactedCount;
    for (const seg of red.segments) {
      allSegments.push(seg);
    }
    for (const key of Object.keys(totalCountsByType)) {
      totalCountsByType[key] += red.countsByType[key] || 0;
    }

    offset += chunkText.length;

    // Yield to browser UI thread between chunks
    if (i + CHUNK_LINE_SIZE < lines.length) {
      await new Promise((r) => setTimeout(r, 0));
    }
  }

  const pseudonymMap = {};
  for (const [k, v] of sharedSessionMap.entries()) {
    pseudonymMap[v] = k;
  }

  const t1 = typeof performance !== 'undefined' ? performance.now() : Date.now();

  return {
    entities: allEntities,
    decoysFiltered: totalDecoys,
    latencyMs: Number((t1 - t0).toFixed(2)),
    redaction: {
      sanitizedText: sanitizedOutput,
      segments: allSegments,
      redactedCount: totalRedacted,
      countsByType: totalCountsByType,
      pseudonymMap
    }
  };
}

/**
 * Triggers a client-side Blob download without any network activity.
 * @param {string} filename - Output file name.
 * @param {string} content - Text content to download.
 * @param {string} mimeType - MIME type string.
 */
export function triggerDownload(filename, content, mimeType) {
  try {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
  } catch (err) {
    throw new Error(`Export failed: ${err.message}`);
  }
}

/**
 * Builds structured JSON and human-readable TXT audit report strings.
 * @param {Object} params - Current session metrics and metadata.
 * @returns {{ jsonReport: string, txtReport: string }}
 */
export function buildAuditReports({
  fileName,
  modeLabel,
  compliance,
  detection,
  redaction,
  allowlistSize
}) {
  const reportObj = {
    tool: 'TraceVision Privacy Firewall',
    timestamp: new Date().toISOString(),
    executionEnvironment: '100% Client-Side Browser RAM (CSP connect-src none)',
    sourceFile: fileName || 'raw-text-input',
    redactionMode: modeLabel,
    scanLatencyMs: detection.latencyMs ?? 0,
    complianceSummary: {
      riskScore: compliance.score,
      riskLevel: compliance.level,
      regulationsImpacted: compliance.regulations
    },
    statistics: {
      totalEntitiesDetected: detection.entities.length,
      totalEntitiesRedacted: redaction.redactedCount,
      allowlistedCount: allowlistSize,
      falsePositiveDecoysFiltered: detection.decoysFiltered,
      breakdownByCategory: redaction.countsByType
    }
  };

  const txtReport = [
    '====================================================',
    '            TRACEVISION PRIVACY AUDIT REPORT        ',
    '====================================================',
    `Timestamp       : ${reportObj.timestamp}`,
    `Environment     : ${reportObj.executionEnvironment}`,
    `Source          : ${reportObj.sourceFile}`,
    `Redaction Mode  : ${reportObj.redactionMode}`,
    `Scan Latency    : ${reportObj.scanLatencyMs} ms`,
    '----------------------------------------------------',
    `Risk Score      : ${reportObj.complianceSummary.riskScore}/100 (${reportObj.complianceSummary.riskLevel})`,
    `DPDP Findings   : ${reportObj.complianceSummary.regulationsImpacted.DPDP}`,
    `PCI-DSS Findings: ${reportObj.complianceSummary.regulationsImpacted['PCI-DSS']}`,
    `GDPR Findings   : ${reportObj.complianceSummary.regulationsImpacted.GDPR}`,
    '----------------------------------------------------',
    `Total Detected  : ${reportObj.statistics.totalEntitiesDetected}`,
    `Total Redacted  : ${reportObj.statistics.totalEntitiesRedacted}`,
    `Allowlisted     : ${reportObj.statistics.allowlistedCount}`,
    `Decoys Filtered : ${reportObj.statistics.falsePositiveDecoysFiltered}`,
    '----------------------------------------------------',
    'Category Breakdown:',
    ...Object.entries(reportObj.statistics.breakdownByCategory).map(
      ([k, v]) => `  - ${k.padEnd(10)}: ${v}`
    ),
    '===================================================='
  ].join('\n');

  return {
    jsonReport: JSON.stringify(reportObj, null, 2),
    txtReport
  };
}
