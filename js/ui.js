/**
 * TraceVision — UI State, Accessibility, Debounced/Chunked Pipeline & Motion Engine
 * 100% Client-Side • Zero Backend • Strict CSP & XSS Defense
 */

import { detectPII, PII_CATEGORIES, escapeHTML } from './validators.js';
import { redactText, wipeSessionData } from './redactor.js';
import { calculateComplianceMetrics } from './compliance.js';
import {
  readTextFile,
  processLargeTextInChunks,
  triggerDownload,
  buildAuditReports
} from './fileHandler.js';
import { runAllSelfTests } from './testSuite.js';
import { NOISY_SAMPLE_DATA } from './sampleData.js';
import { initAnimations } from './animations.js';

const DEBOUNCE_DELAY_MS = 90;
const CHUNK_THRESHOLD_CHARS = 50000;

const state = {
  rawText: '',
  mode: 'full', // 'full' | 'partial' | 'pseudonym'
  fileName: null,
  fileExt: 'txt',
  allowlist: new Set(),
  customTerms: [],
  scanSecrets: true,
  maskAllNumbers: true,
  lastDetection: { entities: [], decoysFiltered: 0, latencyMs: 0 },
  lastRedaction: { sanitizedText: '', segments: [], redactedCount: 0, countsByType: {}, pseudonymMap: {} },
  lastCompliance: { score: 0, level: 'SAFE', color: '#10b981', badgeClass: '', summary: '', regulations: { DPDP: 0, 'PCI-DSS': 0, GDPR: 0 } }
};

const els = {
  rawInput: document.getElementById('raw-input'),
  diffOriginal: document.getElementById('diff-original'),
  diffSanitized: document.getElementById('diff-sanitized'),
  modeButtons: document.querySelectorAll('.mode-btn'),
  btnLoadSample: document.getElementById('btn-load-sample'),
  btnHeroDemo: document.getElementById('btn-hero-demo'),
  btnClear: document.getElementById('btn-clear'),
  btnPurgeMemory: document.getElementById('btn-purge-memory'),
  fileInput: document.getElementById('file-input'),
  dropZone: document.getElementById('drop-zone'),
  fileBadge: document.getElementById('file-badge'),
  riskRing: document.getElementById('risk-ring'),
  riskScore: document.getElementById('risk-score'),
  riskBadge: document.getElementById('risk-badge'),
  riskSummary: document.getElementById('risk-summary'),
  regDpdp: document.getElementById('reg-dpdp'),
  regPcidss: document.getElementById('reg-pcidss'),
  regGdpr: document.getElementById('reg-gdpr'),
  scanLatency: document.getElementById('scan-latency'),
  decoysCount: document.getElementById('decoys-filtered-count'),
  categoryCounters: document.getElementById('category-counters'),
  allowlistTray: document.getElementById('allowlist-tray'),
  allowlistChips: document.getElementById('allowlist-chips'),
  btnResetAllowlist: document.getElementById('btn-reset-allowlist'),
  btnCopySanitized: document.getElementById('btn-copy-sanitized'),
  btnCopyGemini: document.getElementById('btn-copy-gemini'),
  copyLabel: document.getElementById('copy-label'),
  totalRedacted: document.getElementById('total-redacted'),
  activeModeLabel: document.getElementById('active-mode-label'),
  btnDownloadSanitized: document.getElementById('btn-download-sanitized'),
  downloadSanitizedLabel: document.getElementById('download-sanitized-label'),
  btnDownloadReid: document.getElementById('btn-download-reid'),
  btnDownloadAuditJson: document.getElementById('btn-download-audit-json'),
  btnDownloadAuditTxt: document.getElementById('btn-download-audit-txt'),
  customTermInput: document.getElementById('custom-term-input'),
  btnAddCustomTerm: document.getElementById('btn-add-custom-term'),
  customTermsTray: document.getElementById('custom-terms-tray'),
  toggleSecretsGuard: document.getElementById('toggle-secrets-guard'),
  toggleMaskNumbers: document.getElementById('toggle-mask-numbers'),
  btnRunTests: document.getElementById('btn-run-tests'),
  btnCloseTests: document.getElementById('btn-close-tests'),
  btnRerunTests: document.getElementById('btn-rerun-tests'),
  testModal: document.getElementById('test-modal'),
  testResultsSummary: document.getElementById('test-results-summary'),
  testResultsList: document.getElementById('test-results-list'),
  toast: document.getElementById('toast'),
  toastMessage: document.getElementById('toast-message'),
  heroTicker: document.getElementById('hero-ticker')
};

const MODE_LABELS = {
  full: 'Full Mask',
  partial: 'Partial Mask',
  pseudonym: 'Consistent Pseudonymization'
};

let toastTimer = null;
let debounceTimer = null;

/**
 * Displays a non-blocking status toast notification.
 * @param {string} message - Toast message text.
 */
function showToast(message) {
  els.toastMessage.textContent = message;
  els.toast.classList.remove('translate-y-20', 'opacity-0');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    els.toast.classList.add('translate-y-20', 'opacity-0');
  }, 2600);
}

/**
 * Runs detection, redaction, compliance scoring, and DOM updates.
 * Automatically switches to non-blocking chunked processing for 50k+ char inputs.
 */
async function runPipeline() {
  try {
    const text = state.rawText;
    const detectOpts = {
      scanSecrets: state.scanSecrets,
      customTerms: state.customTerms,
      maskAllNumbers: state.maskAllNumbers
    };

    if (text.length > CHUNK_THRESHOLD_CHARS) {
      const chunkResult = await processLargeTextInChunks(text, state.mode, state.allowlist, detectOpts);
      state.lastDetection = {
        entities: chunkResult.entities,
        decoysFiltered: chunkResult.decoysFiltered,
        latencyMs: chunkResult.latencyMs
      };
      state.lastRedaction = chunkResult.redaction;
    } else {
      state.lastDetection = detectPII(text, detectOpts);
      state.lastRedaction = redactText(text, state.lastDetection.entities, state.mode, state.allowlist);
    }

    state.lastCompliance = calculateComplianceMetrics(state.lastDetection.entities, state.allowlist);

    renderDiffOriginal(text, state.lastDetection.entities);
    renderDiffSanitized(state.lastRedaction.segments);
    renderMetrics();
    renderAllowlistTray();
    updateExportButtons();
  } catch (err) {
    showToast(`Processing error: ${err.message}`);
  }
}

/**
 * Renders original text with XSS-safe DOM nodes and keyboard-accessible allowlist badges.
 * @param {string} text - Raw input text.
 * @param {Array} entities - Detected PII entities.
 */
function renderDiffOriginal(text, entities) {
  els.diffOriginal.innerHTML = '';

  if (!text) {
    const empty = document.createElement('span');
    empty.className = 'text-slate-500 italic';
    empty.textContent = 'Detected entities will appear highlighted here with category badges...';
    els.diffOriginal.appendChild(empty);
    return;
  }

  const frag = document.createDocumentFragment();
  let cursor = 0;

  entities.forEach((entity, entityIdx) => {
    if (entity.start > cursor) {
      frag.appendChild(document.createTextNode(text.slice(cursor, entity.start)));
    }

    const isAllowlisted = state.allowlist.has(entity.value);
    const wrapper = document.createElement('span');
    wrapper.className = `pii-entity pii-${entity.type}${isAllowlisted ? ' allowlisted' : ''}`;
    wrapper.dataset.entityIdx = String(entityIdx);
    wrapper.setAttribute('tabindex', '0');
    wrapper.setAttribute('role', 'button');
    wrapper.setAttribute('aria-pressed', String(isAllowlisted));
    wrapper.setAttribute(
      'aria-label',
      `${entity.type} ${entity.value}. ${isAllowlisted ? 'Allowlisted. Press Enter to re-mask.' : 'Redacted. Press Enter to allowlist.'}`
    );
    wrapper.title = isAllowlisted
      ? 'Allowlisted (unmasked) — click or press Enter to re-mask'
      : 'Click or press Enter to allowlist (unmask)';

    const valueNode = document.createTextNode(entity.value);
    const badge = document.createElement('span');
    badge.className = 'pii-badge';
    badge.textContent = isAllowlisted ? `${entity.type}:SAFE` : (entity.badgeLabel || entity.type);

    wrapper.appendChild(valueNode);
    wrapper.appendChild(badge);

    const toggleAllowlist = () => {
      if (state.allowlist.has(entity.value)) {
        state.allowlist.delete(entity.value);
        showToast(`Re-masked "${entity.value}"`);
      } else {
        state.allowlist.add(entity.value);
        showToast(`Allowlisted "${entity.value}" (unmasked)`);
      }
      runPipeline();
    };

    wrapper.addEventListener('click', toggleAllowlist);
    wrapper.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        toggleAllowlist();
      }
    });

    wrapper.addEventListener('mouseenter', () => {
      const target = els.diffSanitized.querySelector(`[data-entity-idx="${entityIdx}"]`);
      if (target) target.classList.add('pii-linked-glow');
    });
    wrapper.addEventListener('mouseleave', () => {
      const target = els.diffSanitized.querySelector(`[data-entity-idx="${entityIdx}"]`);
      if (target) target.classList.remove('pii-linked-glow');
    });

    frag.appendChild(wrapper);
    cursor = entity.end;
  });

  if (cursor < text.length) {
    frag.appendChild(document.createTextNode(text.slice(cursor)));
  }

  els.diffOriginal.appendChild(frag);
}

/**
 * Renders sanitized output using XSS-safe text nodes.
 * @param {Array} segments - Output segments from redactText.
 */
function renderDiffSanitized(segments) {
  els.diffSanitized.innerHTML = '';

  if (!state.rawText) {
    const empty = document.createElement('span');
    empty.className = 'text-slate-500 italic';
    empty.textContent = 'Sanitized output will stream here in real time...';
    els.diffSanitized.appendChild(empty);
    return;
  }

  const frag = document.createDocumentFragment();
  for (const seg of segments) {
    if (seg.isRedacted) {
      const span = document.createElement('span');
      span.className = 'sanitized-token';
      if (seg.entityIdx !== undefined) {
        span.dataset.entityIdx = String(seg.entityIdx);
      }
      span.textContent = seg.text;
      frag.appendChild(span);
    } else {
      frag.appendChild(document.createTextNode(seg.text));
    }
  }
  els.diffSanitized.appendChild(frag);
}

/**
 * Updates a regulation count pill safely without innerHTML.
 * @param {HTMLElement} el - Target pill element.
 * @param {string} label - Regulation display prefix.
 * @param {number} count - Active finding count.
 */
function setRegPill(el, label, count) {
  el.textContent = `${label}: `;
  const strong = document.createElement('strong');
  strong.className = 'text-white';
  strong.textContent = String(count);
  el.appendChild(strong);
}

/**
 * Updates compliance gauge, regulation counts, scan latency, and category counters.
 */
function renderMetrics() {
  const { score, level, color, badgeClass, summary, regulations } = state.lastCompliance;
  const circumference = 213.6;
  const offset = circumference - (score / 100) * circumference;

  els.riskRing.style.strokeDashoffset = String(offset);
  els.riskRing.style.stroke = color;
  els.riskScore.textContent = String(score);
  els.riskBadge.textContent = level;
  els.riskBadge.className = `text-[11px] font-mono font-semibold px-2 py-0.5 rounded-md border ${badgeClass}`;
  els.riskSummary.textContent = summary;

  setRegPill(els.regDpdp, 'DPDP Act (India)', regulations.DPDP);
  setRegPill(els.regPcidss, 'PCI-DSS', regulations['PCI-DSS']);
  setRegPill(els.regGdpr, 'GDPR', regulations.GDPR);
  els.scanLatency.textContent = `${(state.lastDetection.latencyMs ?? 0).toFixed(2)} ms`;
  els.decoysCount.textContent = String(state.lastDetection.decoysFiltered);

  els.categoryCounters.innerHTML = '';
  for (const [type, meta] of Object.entries(PII_CATEGORIES)) {
    const count = state.lastRedaction.countsByType[type] || 0;
    const card = document.createElement('div');
    card.className = 'rounded-xl bg-white/[0.03] border border-white/10 px-2.5 py-2 flex items-center justify-between';

    const labelSpan = document.createElement('span');
    labelSpan.className = 'text-[11px] text-slate-300 truncate';
    labelSpan.textContent = meta.badge;

    const countSpan = document.createElement('span');
    countSpan.className = `font-mono text-xs font-bold ${count > 0 ? 'text-[#8faad5]' : 'text-slate-500'}`;
    countSpan.textContent = String(count);

    card.appendChild(labelSpan);
    card.appendChild(countSpan);
    els.categoryCounters.appendChild(card);
  }

  els.totalRedacted.textContent = String(state.lastRedaction.redactedCount);
  els.activeModeLabel.textContent = MODE_LABELS[state.mode];
}

function renderAllowlistTray() {
  if (state.allowlist.size === 0) {
    els.allowlistTray.classList.add('hidden');
    els.allowlistChips.innerHTML = '';
    return;
  }

  els.allowlistTray.classList.remove('hidden');
  els.allowlistChips.innerHTML = '';

  for (const val of state.allowlist) {
    const chip = document.createElement('button');
    chip.type = 'button';
    chip.className = 'px-2 py-0.5 rounded-md bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/30 text-amber-200 font-mono text-[11px] flex items-center gap-1';
    chip.textContent = `${val} ×`;
    chip.setAttribute('aria-label', `Remove ${val} from allowlist`);
    chip.addEventListener('click', () => {
      state.allowlist.delete(val);
      runPipeline();
    });
    els.allowlistChips.appendChild(chip);
  }
}

function updateExportButtons() {
  const hasContent = state.rawText.trim().length > 0;
  els.btnDownloadSanitized.disabled = !hasContent;
  els.btnDownloadAuditJson.disabled = !hasContent;
  els.btnDownloadAuditTxt.disabled = !hasContent;
  els.downloadSanitizedLabel.textContent = `Download Sanitized (.${state.fileExt})`;

  const showReid = state.mode === 'pseudonym' && Object.keys(state.lastRedaction.pseudonymMap || {}).length > 0;
  if (els.btnDownloadReid) {
    els.btnDownloadReid.classList.toggle('hidden', !showReid);
  }
}

function setInputText(text, fileName = null, fileExt = 'txt') {
  state.rawText = text;
  state.fileName = fileName;
  state.fileExt = fileExt;
  els.rawInput.value = text;

  if (fileName) {
    els.fileBadge.textContent = fileName;
    els.fileBadge.classList.remove('hidden');
  } else {
    els.fileBadge.classList.add('hidden');
  }

  runPipeline();
}

async function handleFileUpload(file) {
  if (!file) return;
  try {
    const { text, fileName, fileExt } = await readTextFile(file);
    setInputText(text, fileName, fileExt);
    showToast(`Loaded ${fileName} in browser RAM`);
  } catch (err) {
    showToast(err.message);
  }
}

/**
 * Opens the Built-In Self-Test Runner modal and executes all 5 test suites.
 */
function openAndRunTests() {
  const results = runAllSelfTests();
  const passedCount = results.filter((r) => r.passed).length;

  els.testResultsSummary.innerHTML = '';
  const summaryLeft = document.createElement('span');
  summaryLeft.textContent = `Executed ${results.length} Security & Unit Suites`;
  const summaryRight = document.createElement('span');
  summaryRight.className = passedCount === results.length ? 'text-emerald-400 font-bold' : 'text-rose-400 font-bold';
  summaryRight.textContent = `${passedCount} / ${results.length} PASSED`;
  els.testResultsSummary.appendChild(summaryLeft);
  els.testResultsSummary.appendChild(summaryRight);

  els.testResultsList.innerHTML = '';
  for (const res of results) {
    const row = document.createElement('div');
    row.className = `rounded-xl p-3 border ${
      res.passed ? 'bg-emerald-500/5 border-emerald-500/25' : 'bg-rose-500/10 border-rose-500/35'
    }`;

    const header = document.createElement('div');
    header.className = 'flex items-center justify-between gap-2 mb-1';

    const titleSpan = document.createElement('span');
    titleSpan.className = 'font-mono text-xs font-semibold text-[#efeee7]';
    titleSpan.textContent = `${res.id} — ${res.name}`;

    const statusSpan = document.createElement('span');
    statusSpan.className = `px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
      res.passed ? 'bg-emerald-500/20 text-emerald-300' : 'bg-rose-500/25 text-rose-200'
    }`;
    statusSpan.textContent = `${res.passed ? 'PASS' : 'FAIL'} (${res.durationMs} ms)`;

    const detailP = document.createElement('p');
    detailP.className = 'text-xs text-slate-300';
    detailP.textContent = res.detail;

    header.appendChild(titleSpan);
    header.appendChild(statusSpan);
    row.appendChild(header);
    row.appendChild(detailP);
    els.testResultsList.appendChild(row);
  }

  els.testModal.classList.remove('hidden');
  els.btnCloseTests.focus();
}

function closeTestModal() {
  els.testModal.classList.add('hidden');
  els.btnRunTests.focus();
}

// Debounced Real-Time Typing Listener (150ms)
els.rawInput.addEventListener('input', (e) => {
  state.rawText = e.target.value;
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(() => {
    runPipeline();
  }, DEBOUNCE_DELAY_MS);
});

els.modeButtons.forEach((btn) => {
  btn.addEventListener('click', () => {
    els.modeButtons.forEach((b) => {
      b.classList.remove('active');
      b.setAttribute('aria-selected', 'false');
    });
    btn.classList.add('active');
    btn.setAttribute('aria-selected', 'true');
    state.mode = btn.dataset.mode;
    runPipeline();
  });
});

function loadSampleData() {
  state.allowlist.clear();
  setInputText(NOISY_SAMPLE_DATA, 'enterprise_incident_log.txt', 'txt');
  showToast('Loaded noisy enterprise & clinical sample data');
}

els.btnLoadSample.addEventListener('click', loadSampleData);
els.btnHeroDemo.addEventListener('click', () => {
  loadSampleData();
  document.getElementById('firewall').scrollIntoView({ behavior: 'smooth' });
});

els.btnClear.addEventListener('click', () => {
  state.allowlist.clear();
  setInputText('', null, 'txt');
  showToast('Input cleared');
});

els.btnPurgeMemory.addEventListener('click', () => {
  wipeSessionData(state);
  els.rawInput.value = '';
  els.fileBadge.classList.add('hidden');
  runPipeline();
  showToast('Session purged & all in-memory PII buffers wiped');
});

els.btnResetAllowlist.addEventListener('click', () => {
  state.allowlist.clear();
  runPipeline();
  showToast('All allowlisted items re-masked');
});

els.fileInput.addEventListener('change', (e) => {
  const file = e.target.files?.[0];
  handleFileUpload(file);
  e.target.value = '';
});

// Keyboard support for Dropzone
els.dropZone.addEventListener('keydown', (e) => {
  if (e.target === els.dropZone && (e.key === 'Enter' || e.key === ' ')) {
    e.preventDefault();
    els.fileInput.click();
  }
});

['dragenter', 'dragover'].forEach((evt) => {
  els.dropZone.addEventListener(evt, (e) => {
    e.preventDefault();
    els.dropZone.classList.add('drag-over');
  });
});

['dragleave', 'drop'].forEach((evt) => {
  els.dropZone.addEventListener(evt, (e) => {
    e.preventDefault();
    els.dropZone.classList.remove('drag-over');
  });
});

els.dropZone.addEventListener('drop', (e) => {
  const file = e.dataTransfer?.files?.[0];
  handleFileUpload(file);
});

// Copy Safe Text
els.btnCopySanitized.addEventListener('click', async () => {
  if (!state.lastRedaction.sanitizedText) return;
  try {
    await navigator.clipboard.writeText(state.lastRedaction.sanitizedText);
    els.copyLabel.textContent = 'Copied!';
    showToast('Sanitized output copied to clipboard');
    setTimeout(() => {
      els.copyLabel.textContent = 'Copy Safe Text';
    }, 1800);
  } catch {
    showToast('Clipboard permission denied');
  }
});

// Copy Safe Prompt for Google Gemini (Zero-Outbound Bridge)
els.btnCopyGemini.addEventListener('click', async () => {
  if (!state.lastRedaction.sanitizedText) {
    showToast('Enter or load text first before copying for Gemini');
    return;
  }
  const safePrompt = `Analyze the following privacy-sanitized data (all PII redacted locally by TraceVision):\n\n${state.lastRedaction.sanitizedText}`;
  try {
    await navigator.clipboard.writeText(safePrompt);
    showToast('Sanitized prompt copied — safe to paste into Google Gemini');
  } catch {
    showToast('Clipboard permission denied');
  }
});

// Exports
els.btnDownloadSanitized.addEventListener('click', () => {
  try {
    const base = state.fileName ? state.fileName.replace(/\.(txt|csv)$/i, '') : 'tracevision_output';
    const outName = `${base}_sanitized.${state.fileExt}`;
    const mime = state.fileExt === 'csv' ? 'text/csv;charset=utf-8' : 'text/plain;charset=utf-8';
    triggerDownload(outName, state.lastRedaction.sanitizedText, mime);
    showToast(`Downloaded ${outName}`);
  } catch (err) {
    showToast(err.message);
  }
});

els.btnDownloadAuditJson.addEventListener('click', () => {
  try {
    const { jsonReport } = buildAuditReports({
      fileName: state.fileName,
      modeLabel: MODE_LABELS[state.mode],
      compliance: state.lastCompliance,
      detection: state.lastDetection,
      redaction: state.lastRedaction,
      allowlistSize: state.allowlist.size
    });
    triggerDownload('tracevision_audit_report.json', jsonReport, 'application/json');
    showToast('Downloaded JSON Audit Report');
  } catch (err) {
    showToast(err.message);
  }
});

els.btnDownloadAuditTxt.addEventListener('click', () => {
  try {
    const { txtReport } = buildAuditReports({
      fileName: state.fileName,
      modeLabel: MODE_LABELS[state.mode],
      compliance: state.lastCompliance,
      detection: state.lastDetection,
      redaction: state.lastRedaction,
      allowlistSize: state.allowlist.size
    });
    triggerDownload('tracevision_audit_report.txt', txtReport, 'text/plain;charset=utf-8');
    showToast('Downloaded TXT Audit Report');
  } catch (err) {
    showToast(err.message);
  }
});

// Self-Test Modal Listeners
els.btnRunTests.addEventListener('click', openAndRunTests);
els.btnRerunTests.addEventListener('click', openAndRunTests);
els.btnCloseTests.addEventListener('click', closeTestModal);
els.testModal.addEventListener('click', (e) => {
  if (e.target === els.testModal) closeTestModal();
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !els.testModal.classList.contains('hidden')) {
    closeTestModal();
  }
});

// Mouse Spotlight Effect on Bento Cards
document.querySelectorAll('.spotlight-card').forEach((card) => {
  card.addEventListener('mousemove', (e) => {
    const rect = card.getBoundingClientRect();
    card.style.setProperty('--mouse-x', `${e.clientX - rect.left}px`);
    card.style.setProperty('--mouse-y', `${e.clientY - rect.top}px`);
  });
});

// Hero Animated Status Ticker
const tickerMessages = [
  'Verifying Verhoeff checksum on Aadhaar numbers...',
  'Filtering 16-digit decoys via Luhn Mod-10...',
  'Mapping recurring emails to deterministic USER_01 tokens...',
  'Enforcing strict CSP connect-src none in browser RAM...'
];
let tickerIdx = 0;
setInterval(() => {
  tickerIdx = (tickerIdx + 1) % tickerMessages.length;
  if (els.heroTicker) {
    els.heroTicker.textContent = tickerMessages[tickerIdx];
  }
}, 3200);

// Initial render & motion bootstrap
runPipeline();
initAnimations(() => state.lastRedaction.redactedCount || 0);

// ============================================================================
// Smart Firewall Rules, Hover-Trace Sync-Scroll & Ephemeral Re-ID Key Export
// ============================================================================
(function initAdvancedFirewallControls() {
  const customInput = els.customTermInput;
  const btnAdd = els.btnAddCustomTerm;
  const tray = els.customTermsTray;
  const secretsToggle = els.toggleSecretsGuard;
  const btnReid = els.btnDownloadReid;

  function renderCustomTerms() {
    if (!tray) return;
    tray.innerHTML = '';
    if (state.customTerms.length === 0) {
      tray.classList.add('hidden');
      return;
    }
    tray.classList.remove('hidden');
    for (const term of state.customTerms) {
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'px-2 py-0.5 rounded-md bg-[#42699e]/25 hover:bg-[#42699e]/45 border border-[#8faad5]/35 text-[#efeee7] font-mono text-[11px] flex items-center gap-1';
      chip.textContent = `${term} ×`;
      chip.setAttribute('aria-label', `Remove custom redaction rule ${term}`);
      chip.addEventListener('click', () => {
        state.customTerms = state.customTerms.filter((t) => t !== term);
        renderCustomTerms();
        runPipeline();
      });
      tray.appendChild(chip);
    }
  }

  function addCustomTerm() {
    const val = (customInput?.value || '').trim();
    if (val.length < 2) {
      showToast('Enter at least 2 characters for a custom rule');
      return;
    }
    if (!state.customTerms.includes(val)) {
      state.customTerms.push(val);
      renderCustomTerms();
      runPipeline();
      showToast(`Added custom redaction rule: "${val}"`);
    }
    customInput.value = '';
  }

  btnAdd?.addEventListener('click', addCustomTerm);
  customInput?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      addCustomTerm();
    }
  });

  secretsToggle?.addEventListener('change', (e) => {
    state.scanSecrets = Boolean(e.target.checked);
    runPipeline();
    showToast(state.scanSecrets ? 'AI-Safe Secrets Guard enabled' : 'AI-Safe Secrets Guard paused');
  });

  els.toggleMaskNumbers?.addEventListener('change', (e) => {
    state.maskAllNumbers = Boolean(e.target.checked);
    runPipeline();
    showToast(state.maskAllNumbers ? 'Mask All Numbers & Verify Type enabled' : 'Strict Checksum-Only Mode enabled');
  });

  btnReid?.addEventListener('click', () => {
    const map = state.lastRedaction.pseudonymMap || {};
    if (Object.keys(map).length === 0) return;
    const payload = {
      warning: 'CONFIDENTIAL — EPHEMERAL RE-IDENTIFICATION KEY. Store offline securely.',
      generatedAt: new Date().toISOString(),
      mappings: map
    };
    triggerDownload('tracevision_reid_key.json', JSON.stringify(payload, null, 2), 'application/json');
    showToast('Downloaded ephemeral Re-ID Key (.json)');
  });

  // Synchronized Scrolling between Left & Right Diff Panels
  let syncingLeft = false;
  let syncingRight = false;

  els.diffOriginal?.addEventListener('scroll', () => {
    if (syncingLeft) return;
    syncingRight = true;
    els.diffSanitized.scrollTop = els.diffOriginal.scrollTop;
    requestAnimationFrame(() => {
      syncingRight = false;
    });
  });

  els.diffSanitized?.addEventListener('scroll', () => {
    if (syncingRight) return;
    syncingLeft = true;
    els.diffOriginal.scrollTop = els.diffSanitized.scrollTop;
    requestAnimationFrame(() => {
      syncingLeft = false;
    });
  });
})();

// End of TraceVision UI module
