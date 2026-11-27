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

  els.regDpdp.innerHTML = `DPDP Act (India): <strong class="text-white">${regulations.DPDP}</strong>`;
  els.regPcidss.innerHTML = `PCI-DSS: <strong class="text-white">${regulations['PCI-DSS']}</strong>`;
  els.regGdpr.innerHTML = `GDPR: <strong class="text-white">${regulations.GDPR}</strong>`;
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
    row.innerHTML = `
      <div class="flex items-center justify-between gap-2 mb-1">
        <span class="font-mono text-xs font-semibold text-[#efeee7]">${escapeHTML(res.id)} — ${escapeHTML(res.name)}</span>
        <span class="px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
          res.passed ? 'bg-emerald-500/20 text-emerald-300' : 'bg-rose-500/25 text-rose-200'
        }">${res.passed ? 'PASS' : 'FAIL'} (${res.durationMs} ms)</span>
      </div>
      <p class="text-xs text-slate-300">${escapeHTML(res.detail)}</p>
    `;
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

// Scroll-Driven Motion Engine, Parallax & Cyber Particle Canvas
(function initScrollAndMotion() {
  const scrollProgress = document.getElementById('scroll-progress');
  const heroParallax = document.getElementById('hero-bg-parallax');
  const vaultParallax = document.getElementById('vault-bg-parallax');
  const firewallShell = document.getElementById('firewall-shell');
  const firewallScanline = document.getElementById('firewall-scanline');

  let scanlineTriggered = false;

  const revealObserver = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          const delay = Number(entry.target.dataset.delay || 0);
          setTimeout(() => {
            entry.target.classList.add('is-visible');
          }, delay);
          revealObserver.unobserve(entry.target);
        }
      });
    },
    { threshold: 0.15 }
  );

  document.querySelectorAll('.scroll-reveal').forEach((el) => revealObserver.observe(el));

  let ticking = false;

  function updateOnScroll() {
    const scrollY = window.scrollY;
    const docHeight = document.documentElement.scrollHeight - window.innerHeight;
    const progress = docHeight > 0 ? Math.min(100, (scrollY / docHeight) * 100) : 0;

    if (scrollProgress) {
      scrollProgress.style.width = `${progress}%`;
    }

    if (heroParallax) {
      heroParallax.style.transform = `translate3d(0, ${scrollY * 0.22}px, 0)`;
    }

    if (vaultParallax) {
      const rect = vaultParallax.parentElement.getBoundingClientRect();
      vaultParallax.style.transform = `translate3d(0, ${rect.top * -0.12}px, 0)`;
    }

    document.querySelectorAll('.scroll-float.is-visible').forEach((box) => {
      const speed = Number(box.dataset.floatSpeed || 0);
      const rect = box.getBoundingClientRect();
      const centerOffset = rect.top + rect.height / 2 - window.innerHeight / 2;
      box.style.setProperty('--float-y', `${(centerOffset * speed).toFixed(1)}px`);
    });

    if (firewallShell) {
      const rect = firewallShell.getBoundingClientRect();
      const vh = window.innerHeight;
      const ratio = Math.max(0, Math.min(1, (vh - rect.top) / (vh * 0.65)));
      const scale = 0.93 + ratio * 0.07;
      const tilt = (1 - ratio) * 3.5;

      firewallShell.style.transform = `perspective(1200px) rotateX(${tilt.toFixed(2)}deg) scale(${scale.toFixed(4)})`;

      if (ratio >= 0.85) {
        firewallShell.classList.add('locked-in');
        if (!scanlineTriggered && firewallScanline) {
          scanlineTriggered = true;
          firewallScanline.classList.add('sweep-active');
        }
      } else {
        firewallShell.classList.remove('locked-in');
      }
    }

    ticking = false;
  }

  window.addEventListener(
    'scroll',
    () => {
      if (!ticking) {
        window.requestAnimationFrame(updateOnScroll);
        ticking = true;
      }
    },
    { passive: true }
  );

  updateOnScroll();

  const canvas = document.getElementById('cyber-canvas');
  if (canvas && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    const ctx = canvas.getContext('2d');
    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);

    const nodeCount = Math.min(38, Math.floor(width / 38));
    const nodes = Array.from({ length: nodeCount }, () => ({
      x: Math.random() * width,
      y: Math.random() * height,
      vx: (Math.random() - 0.5) * 0.35,
      vy: (Math.random() - 0.5) * 0.35,
      r: Math.random() * 1.6 + 0.8
    }));

    window.addEventListener('resize', () => {
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    });

    let lastParticleFrame = 0;
    function drawParticles(now) {
      window.requestAnimationFrame(drawParticles);
      if (document.hidden || (now && now - lastParticleFrame < 33)) return;
      lastParticleFrame = now || performance.now();

      ctx.clearRect(0, 0, width, height);

      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        a.x += a.vx;
        a.y += a.vy;

        if (a.x < 0 || a.x > width) a.vx *= -1;
        if (a.y < 0 || a.y > height) a.vy *= -1;

        ctx.beginPath();
        ctx.arc(a.x, a.y, a.r, 0, Math.PI * 2);
        ctx.fillStyle = i % 4 === 0 ? 'rgba(239, 238, 231, 0.55)' : 'rgba(143, 170, 213, 0.55)';
        ctx.fill();

        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const dist = Math.hypot(dx, dy);
          if (dist < 145) {
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.strokeStyle = `rgba(143, 170, 213, ${(1 - dist / 145) * 0.2})`;
            ctx.lineWidth = 0.8;
            ctx.stroke();
          }
        }
      }
    }

    window.requestAnimationFrame(drawParticles);
  }
})();

// Initial render
runPipeline();

// ============================================================================
// Interactive Scroll-Assembled & Continuous Mouse-Reactive Cyber-Galaxy Engine
// ============================================================================
(function initInteractiveGalaxy() {
  const stage = document.getElementById('galaxy-stage');
  const canvas = document.getElementById('galaxy-canvas');
  const core = document.getElementById('galaxy-core');
  if (!stage || !canvas || !core) return;

  const ctx = canvas.getContext('2d');
  let w = 0;
  let h = 0;

  function resizeGalaxy() {
    const rect = stage.getBoundingClientRect();
    w = canvas.width = Math.max(300, rect.width);
    h = canvas.height = Math.max(300, rect.height);
  }
  resizeGalaxy();
  window.addEventListener('resize', resizeGalaxy);

  // 220 multi-depth stars grouped into 3 spiral arms with natural Keplerian velocity
  const starCount = 220;
  const stars = Array.from({ length: starCount }, (_, idx) => {
    const arm = idx % 3;
    const baseAngle = (arm * (Math.PI * 2)) / 3 + Math.random() * 1.5;
    const radius = 45 + Math.pow(Math.random(), 0.85) * 290;
    // Inner stars orbit faster, outer stars drift gracefully
    const orbitalSpeed = (0.0018 + (1 / Math.sqrt(Math.max(radius, 30))) * 0.08) * (idx % 2 === 0 ? 1 : 0.9);
    return {
      angle: baseAngle,
      radius,
      speed: orbitalSpeed,
      baseSpeed: orbitalSpeed,
      size: Math.random() * 2.2 + 0.7,
      twinkleSpeed: 0.02 + Math.random() * 0.03,
      twinklePhase: Math.random() * Math.PI * 2,
      scatterX: (Math.random() - 0.5) * 550,
      scatterY: (Math.random() - 0.5) * 350,
      color: idx % 6 === 0 ? '#efeee7' : idx % 3 === 0 ? '#8faad5' : idx % 7 === 0 ? '#fbbf24' : '#42699e'
    };
  });

  const pointer = { x: 0, y: 0, active: false };
  let hoverIntensity = 0;
  let scrollAssembly = 0;
  let rippleRadius = 0;

  stage.addEventListener('mousemove', (e) => {
    const rect = stage.getBoundingClientRect();
    pointer.x = e.clientX - rect.left;
    pointer.y = e.clientY - rect.top;
    pointer.active = true;

    // 3D Parallax Tilt on central Shield Core
    const nx = (pointer.x / rect.width - 0.5) * 18;
    const ny = (pointer.y / rect.height - 0.5) * -18;
    core.style.transform = `perspective(900px) rotateY(${nx.toFixed(1)}deg) rotateX(${ny.toFixed(1)}deg) scale(${(0.92 + scrollAssembly * 0.1).toFixed(3)})`;
  });

  stage.addEventListener('mouseenter', () => {
    pointer.active = true;
    rippleRadius = 10;
  });

  stage.addEventListener('mouseleave', () => {
    pointer.active = false;
    core.style.transform = `perspective(900px) rotateY(0deg) rotateX(0deg) scale(${(0.9 + scrollAssembly * 0.1).toFixed(3)})`;
  });

  let isGalaxyVisible = true;
  const galaxyObserver = new IntersectionObserver(
    (entries) => {
      isGalaxyVisible = entries[0]?.isIntersecting ?? true;
    },
    { threshold: 0.02 }
  );
  galaxyObserver.observe(stage);

  function renderGalaxy(timestamp) {
    window.requestAnimationFrame(renderGalaxy);
    if (document.hidden || !isGalaxyVisible) return;

    const rect = stage.getBoundingClientRect();
    const vh = window.innerHeight;
    const targetAssembly = Math.max(0, Math.min(1, (vh - rect.top) / (vh * 0.65)));
    scrollAssembly += (targetAssembly - scrollAssembly) * 0.08;

    // Smooth hover intensity blend (0 to 1)
    const targetHover = pointer.active ? 1.0 : 0.0;
    hoverIntensity += (targetHover - hoverIntensity) * 0.07;

    if (!pointer.active) {
      core.style.transform = `perspective(900px) scale(${(0.88 + scrollAssembly * 0.12).toFixed(3)})`;
    }

    ctx.clearRect(0, 0, w, h);
    const cx = w / 2;
    const cy = h / 2;

    // Computed coordinates of all stars for constellation lines
    const renderedCoords = [];

    // Continuous dynamic star orbits + Hover Gravitational Vortex
    for (let i = 0; i < stars.length; i++) {
      const s = stars[i];

      // Accelerate orbit on hover
      const speedBoost = 1.0 + hoverIntensity * 1.5;
      s.angle += s.speed * speedBoost;

      const orbitX = cx + Math.cos(s.angle) * s.radius * 1.38;
      const orbitY = cy + Math.sin(s.angle) * s.radius * 0.76;

      let x = orbitX + s.scatterX * (1 - scrollAssembly);
      let y = orbitY + s.scatterY * (1 - scrollAssembly);

      // Gravitational Vortex & Swirl towards cursor on hover
      if (hoverIntensity > 0.01) {
        const dx = pointer.x - x;
        const dy = pointer.y - y;
        const dist = Math.hypot(dx, dy);

        if (dist < 180 && dist > 1) {
          const factor = (1 - dist / 180) * hoverIntensity;
          // Inward gravitational pull + tangential vortex swirl
          const pull = factor * 35;
          const swirl = factor * 22;
          const angle = Math.atan2(dy, dx);
          x += Math.cos(angle) * pull - Math.sin(angle) * swirl;
          y += Math.sin(angle) * pull + Math.cos(angle) * swirl;
        }
      }

      renderedCoords.push({ x, y, color: s.color, size: s.size });

      // Twinkle & Pulsing glow
      const twinkle = Math.sin((timestamp || 0) * s.twinkleSpeed + s.twinklePhase) * 0.35 + 0.65;
      const alpha = (0.3 + scrollAssembly * 0.55 + hoverIntensity * 0.25) * twinkle;

      ctx.beginPath();
      ctx.arc(x, y, s.size * (0.7 + scrollAssembly * 0.4), 0, Math.PI * 2);
      ctx.fillStyle = s.color;
      ctx.globalAlpha = Math.min(1.0, alpha);
      ctx.fill();
    }

    // Interactive Constellation Energy Filaments on Hover
    if (hoverIntensity > 0.05) {
      ctx.lineWidth = 0.8;
      // Connect nearby stars in proximity to cursor
      for (let i = 0; i < renderedCoords.length; i += 2) {
        const p1 = renderedCoords[i];
        const distToMouse = Math.hypot(p1.x - pointer.x, p1.y - pointer.y);
        if (distToMouse > 160) continue;

        // Connect to cursor
        ctx.beginPath();
        ctx.moveTo(p1.x, p1.y);
        ctx.lineTo(pointer.x, pointer.y);
        ctx.strokeStyle = `rgba(143, 170, 213, ${(0.32 * (1 - distToMouse / 160) * hoverIntensity).toFixed(3)})`;
        ctx.stroke();

        // Connect to nearest neighbor stars
        for (let j = i + 1; j < Math.min(i + 8, renderedCoords.length); j++) {
          const p2 = renderedCoords[j];
          const distBetween = Math.hypot(p1.x - p2.x, p1.y - p2.y);
          if (distBetween < 58) {
            ctx.beginPath();
            ctx.moveTo(p1.x, p1.y);
            ctx.lineTo(p2.x, p2.y);
            ctx.strokeStyle = `rgba(239, 238, 231, ${(0.22 * (1 - distBetween / 58) * hoverIntensity).toFixed(3)})`;
            ctx.stroke();
          }
        }
      }

      // Radiant Gravitational Wave Ring around cursor
      rippleRadius = (rippleRadius + 1.2) % 110;
      const rippleAlpha = (1 - rippleRadius / 110) * 0.45 * hoverIntensity;
      ctx.beginPath();
      ctx.arc(pointer.x, pointer.y, rippleRadius, 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(143, 170, 213, ${rippleAlpha.toFixed(3)})`;
      ctx.lineWidth = 1.2;
      ctx.stroke();

      // Soft ambient cursor aura
      const auraGrad = ctx.createRadialGradient(pointer.x, pointer.y, 0, pointer.x, pointer.y, 140);
      auraGrad.addColorStop(0, `rgba(143, 170, 213, ${(0.18 * hoverIntensity).toFixed(3)})`);
      auraGrad.addColorStop(0.5, `rgba(66, 105, 158, ${(0.08 * hoverIntensity).toFixed(3)})`);
      auraGrad.addColorStop(1, 'rgba(0, 0, 0, 0)');
      ctx.fillStyle = auraGrad;
      ctx.beginPath();
      ctx.arc(pointer.x, pointer.y, 140, 0, Math.PI * 2);
      ctx.fill();
    }

    ctx.globalAlpha = 1;
  }

  if (!window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    window.requestAnimationFrame(renderGalaxy);
  }
})();

// ============================================================================
// Moving Starfield Canvas Inside Every HUD Box (.hud-card)
// ============================================================================
(function initBoxStarfields() {
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

  const cards = Array.from(document.querySelectorAll('.hud-card')).filter(
    (card) => !card.closest('#test-modal') && card.id !== 'galaxy-stage'
  );

  const activeCards = new Set();
  const cardObserver = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          activeCards.add(entry.target);
        } else {
          activeCards.delete(entry.target);
        }
      });
    },
    { threshold: 0.05 }
  );

  const states = cards.map((card) => {
    const canvas = document.createElement('canvas');
    canvas.className = 'box-stars-canvas';
    canvas.setAttribute('aria-hidden', 'true');
    card.prepend(canvas);

    const ctx = canvas.getContext('2d');
    const isLarge = card.id === 'firewall-shell';
    const starCount = isLarge ? 36 : 14;

    const stateObj = {
      card,
      canvas,
      ctx,
      hovered: false,
      w: 300,
      h: 160,
      stars: Array.from({ length: starCount }, (_, i) => ({
        x: Math.random(),
        y: Math.random(),
        vx: (Math.random() - 0.5) * 0.0014,
        vy: (Math.random() - 0.5) * 0.0014,
        r: Math.random() * 1.4 + 0.6,
        alpha: 0.25 + Math.random() * 0.55,
        color: i % 3 === 0 ? '#efeee7' : '#8faad5'
      }))
    };

    function syncSize() {
      const rect = card.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        stateObj.w = canvas.width = Math.floor(rect.width);
        stateObj.h = canvas.height = Math.floor(rect.height);
      }
    }

    syncSize();
    window.addEventListener('resize', syncSize);
    card.addEventListener('mouseenter', () => {
      stateObj.hovered = true;
    });
    card.addEventListener('mouseleave', () => {
      stateObj.hovered = false;
    });
    cardObserver.observe(card);

    return stateObj;
  });

  let lastBoxFrame = 0;
  function animateBoxes(now) {
    window.requestAnimationFrame(animateBoxes);
    if (document.hidden || (now && now - lastBoxFrame < 42)) return;
    lastBoxFrame = now || performance.now();

    for (const s of states) {
      if (!activeCards.has(s.card)) continue;

      const { ctx, w, h, stars, hovered } = s;
      const speedMult = hovered ? 2.0 : 1;
      ctx.clearRect(0, 0, w, h);

      for (const st of stars) {
        st.x += st.vx * speedMult;
        st.y += st.vy * speedMult;
        if (st.x < 0) st.x = 1;
        if (st.x > 1) st.x = 0;
        if (st.y < 0) st.y = 1;
        if (st.y > 1) st.y = 0;

        ctx.beginPath();
        ctx.arc(st.x * w, st.y * h, st.r, 0, Math.PI * 2);
        ctx.fillStyle = st.color;
        ctx.globalAlpha = hovered ? Math.min(1, st.alpha + 0.25) : st.alpha;
        ctx.fill();
      }
      ctx.globalAlpha = 1;
    }
  }

  window.requestAnimationFrame(animateBoxes);
})();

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

// ============================================================================
// Virus Particle Emitter Following Default Cursor Movement
// ============================================================================
(function initVirusCursorTrail() {
  if (!window.matchMedia('(pointer: fine)').matches) return;
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

  let lastSpawn = 0;
  let activeParticles = 0;
  const VIRUS_SVG = `<svg viewBox="0 0 36 36" width="16" height="16" fill="none">
    <path stroke="#8faad5" stroke-width="2" stroke-linecap="round" d="M18 3v4M18 29v4M3 18h4M29 18h4M7.5 7.5l3 3M25.5 25.5l3 3M28.5 7.5l-3 3M10.5 25.5l-3 3"/>
    <circle cx="18" cy="18" r="7.5" fill="#0a0f18" stroke="#efeee7" stroke-width="1.8"/>
    <circle cx="15.5" cy="16.8" r="1.3" fill="#f43f5e"/>
    <circle cx="20.5" cy="16.8" r="1.3" fill="#f43f5e"/>
  </svg>`;

  document.addEventListener('mousemove', (e) => {
    const now = performance.now();
    if (now - lastSpawn < 95 || activeParticles >= 8) return;
    lastSpawn = now;
    activeParticles++;

    const virus = document.createElement('span');
    virus.className = 'virus-burst';
    virus.setAttribute('aria-hidden', 'true');
    virus.style.left = `${e.clientX}px`;
    virus.style.top = `${e.clientY}px`;
    virus.style.setProperty('--vx', `${((Math.random() - 0.5) * 52).toFixed(1)}px`);
    virus.style.setProperty('--vy', `${((Math.random() - 0.5) * 52).toFixed(1)}px`);
    virus.style.setProperty('--rot', `${((Math.random() - 0.5) * 200).toFixed(0)}deg`);
    virus.innerHTML = VIRUS_SVG;

    document.body.appendChild(virus);
    setTimeout(() => {
      virus.remove();
      activeParticles = Math.max(0, activeParticles - 1);
    }, 700);
  }, { passive: true });
})();

// ============================================================================
// 3D Holographic Gyro Parallax Tilt Engine (Pinterest Digital Studio Style)
// ============================================================================
(function init3DHologramTilt() {
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  if (!window.matchMedia('(pointer: fine)').matches) return;

  // Only tilt compact Bento cards (never the giant firewall shell, to keep typing & scrolling 60fps smooth)
  const tiltElements = document.querySelectorAll('.tilt-card');

  tiltElements.forEach((el) => {
    let bounds = null;
    let isHovered = false;

    el.addEventListener('mouseenter', () => {
      isHovered = true;
      bounds = el.getBoundingClientRect();
    });

    el.addEventListener('mousemove', (e) => {
      if (!isHovered || !bounds) return;
      const x = e.clientX - bounds.left;
      const y = e.clientY - bounds.top;
      const centerX = bounds.width / 2;
      const centerY = bounds.height / 2;

      // Subtle rotation limits: max 7deg for cards, 3.5deg for large screen
      const maxAngle = el.classList.contains('holo-screen-frame') ? 3.5 : 7.5;
      const rotateX = (((y - centerY) / centerY) * -maxAngle).toFixed(2);
      const rotateY = (((x - centerX) / centerX) * maxAngle).toFixed(2);

      el.style.transform = `perspective(1200px) rotateX(${rotateX}deg) rotateY(${rotateY}deg) scale3d(1.015, 1.015, 1.015)`;
    });

    el.addEventListener('mouseleave', () => {
      isHovered = false;
      el.style.transform = 'perspective(1200px) rotateX(0deg) rotateY(0deg) scale3d(1, 1, 1)';
    });
  });
})();

// ============================================================================
// Persistent Floating Sentinel Drone Monitor & Telemetry
// ============================================================================
(function initLivingSentinelDrone() {
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

  const miniCanvas = document.getElementById('sentinel-fiber-canvas');
  const droneEl = document.getElementById('living-sentinel-drone');
  const scrollBadge = document.getElementById('drone-scroll-badge');
  const scrubBadge = document.getElementById('drone-scrub-count');

  // Jump to Firewall on Drone Click
  droneEl?.addEventListener('click', () => {
    document.getElementById('firewall')?.scrollIntoView({ behavior: 'smooth' });
  });

  // Track Drone Telemetry on Scroll
  window.addEventListener('scroll', () => {
    const scrollY = window.scrollY;
    const docHeight = document.documentElement.scrollHeight - window.innerHeight;
    const pct = docHeight > 0 ? Math.min(100, Math.round((scrollY / docHeight) * 100)) : 0;
    if (scrollBadge) scrollBadge.textContent = `${pct}%`;
    if (scrubBadge) scrubBadge.textContent = `${state.lastRedaction.redactedCount || 0} PII SCRUBBED`;
  }, { passive: true });

  // Mini Canvas inside Persistent Floating Sentinel Drone
  if (miniCanvas) {
    const mctx = miniCanvas.getContext('2d');
    const mw = miniCanvas.width;
    const mh = miniCanvas.height;

    let lastMiniFrame = 0;
    function renderMiniDrone(now) {
      requestAnimationFrame(renderMiniDrone);
      if (document.hidden || (now && now - lastMiniFrame < 42)) return;
      lastMiniFrame = now || performance.now();

      mctx.clearRect(0, 0, mw, mh);
      const cx = mw / 2;
      const cy = mh * 0.45;

      for (let i = 0; i < 9; i++) {
        const spread = ((i - 4) / 4) * 0.8;
        const wave = Math.sin(now * 0.003 + i * 0.4) * 4;
        const len = 14 + Math.sin(now * 0.002 + i) * 3;

        const tipX = cx + spread * 12 + wave;
        const tipY = cy + len;

        mctx.beginPath();
        mctx.moveTo(cx, cy);
        mctx.quadraticCurveTo(cx + spread * 6, cy + len * 0.5, tipX, tipY);
        mctx.strokeStyle = i % 2 === 0 ? 'rgba(245, 158, 11, 0.75)' : 'rgba(143, 170, 213, 0.75)';
        mctx.lineWidth = 1.2;
        mctx.stroke();

        mctx.beginPath();
        mctx.arc(tipX, tipY, 1.8, 0, Math.PI * 2);
        mctx.fillStyle = i % 2 === 0 ? '#fbbf24' : '#efeee7';
        mctx.fill();
      }
    }

    requestAnimationFrame(renderMiniDrone);
  }
})();
