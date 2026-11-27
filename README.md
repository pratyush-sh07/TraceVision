# TraceVision — Zero-Trust Client-Side PII Privacy Firewall

**Live App:** [https://tracevision-dun.vercel.app/](https://tracevision-dun.vercel.app/)  
**Repository:** [https://github.com/pratyush-sh07/TraceVision](https://github.com/pratyush-sh07/TraceVision)  

Built for the **Google Prompt Wars Hackathon**, **TraceVision** is a 100% browser-based, zero-trust PII Data Sanitization & Privacy Firewall that detects, mathematically validates, and redacts sensitive data inside browser RAM before it ever leaves your device.

---

## Core Features

- **Strict Zero-Trust Execution**: Enforces `Content-Security-Policy` with `connect-src 'none'`. Zero backend servers, zero cloud telemetry, and zero persistence.
- **Mathematical Detection & Verification**:
  - **Aadhaar**: Validates 12-digit IDs using the **Verhoeff checksum** algorithm and leading-digit rules (`2–9`).
  - **Credit Cards**: Validates 13–19 digit cards via **Luhn Mod-10**, filtering out invalid 16-digit decoys.
  - **Mask All Numbers (& Verify)**: Immediately hides any 3+ digit number while typing and classifies it afterward (`AADHAAR ✓`, `AADHAAR? (UNVERIFIED)`, `CARD ✓`, `CARD? (LUHN FAILED)`, or `NUMBER`).
  - **Multi-Pattern + AI-Safe Secrets Guard**: Detects Indian PAN (`[A-Z]{5}[0-9]{4}[A-Z]`), Indian & international phone numbers, RFC emails, IPv4/IPv6 addresses, AWS/GitHub/JWT secrets, and custom user-defined rules.
- **3 Real-Time Redaction Modes**:
  - **Full Mask** (`[REDACTED_AADHAAR]`, `[REDACTED_CARD]`, `[REDACTED_NUMBER]`)
  - **Partial Mask** (`XXXX-XXXX-0124`, `a***@domain.com`, `ABCDE****F`)
  - **Consistent Pseudonymization** (`USER_01`, `CARD_01` deterministic session mapping + offline Re-ID Key `.json` export)
- **Compliance & Audit Readiness**:
  - Live risk gauge across **DPDP Act (India)**, **PCI-DSS**, and **GDPR**.
  - Non-blocking chunked processing for `50,000+` character `.txt`/`.csv` files.
  - 1-click **Copy Safe Prompt for Gemini**, Click-to-Allowlist entity overrides, **Purge Session & Wipe Memory**, and downloadable `.json`/`.txt` audit reports.
  - Built-in **Run Security Tests** modal executing 5 live automated browser tests (`TEST-01` through `TEST-05`).

---

## Architecture

| Module | Responsibility |
| :--- | :--- |
| [index.html](index.html) | Semantic layout, strict CSP header, and Privacy Firewall workspace |
| [styles.css](styles.css) | Obsidian dark-mode glassmorphism, HUD accents, and responsive layout |
| [js/validators.js](js/validators.js) | Verhoeff, Luhn, PAN, IPv4/IPv6, Secrets, Number classification, and `escapeHTML` |
| [js/redactor.js](js/redactor.js) | Full, Partial, and Deterministic Pseudonymization + RAM wipe |
| [js/compliance.js](js/compliance.js) | DPDP / PCI-DSS / GDPR risk scoring |
| [js/fileHandler.js](js/fileHandler.js) | `FileReader` parsing, non-blocking chunked pipeline, and audit report builders |
| [js/testSuite.js](js/testSuite.js) | 5 automated in-browser security & unit tests |
| [js/ui.js](js/ui.js) | State orchestration, XSS-safe DOM diff rendering, and firewall controls |
| [js/animations.js](js/animations.js) | Scroll reveals, Cyber-Galaxy canvas, HUD starfields, and telemetry drone |

---

## Running Locally

Because TraceVision uses native ES Modules (`type="module"`), serve it over any local static HTTP server:

```bash
python -m http.server 8080
```

Then open `http://localhost:8080` in your browser.
