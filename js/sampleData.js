/**
 * TraceVision — Realistic Noisy Enterprise Sample Data
 * Includes Verhoeff-valid Aadhaar, Luhn-valid Cards, Luhn-invalid 16-digit decoys,
 * Indian PANs, recurring emails, Indian/international phones, and IPv4/IPv6 logs.
 */

export const NOISY_SAMPLE_DATA = `[2026-11-27 10:14:22] [SUPPORT-TICKET #TK-8841] [AUTH-GATEWAY]
Reporter: rahul.sharma@fintech-corp.in | Escalated to: priya.nair@fintech-corp.in
Client IPv4: 203.0.113.42 | Internal Healthcheck: 127.0.0.1 | Edge IPv6: 2001:0db8:85a3::8a2e:0370:7334

--- KYC & BILLING PAYLOAD ---
Customer Name: Rahul Sharma
PAN Card: ABCDE1234F
Aadhaar (Verhoeff Valid): 2345 6789 0124
Primary Phone: +91 98765 43210 | US Callback: +1 415 555 2671
Card on File (Luhn Valid): 4532 0151 2830 0362
Secondary Card (Luhn Valid): 5425-2334-3010-9903

--- SYSTEM TRACE / DECOY IDS (SHOULD NOT BE FLAGGED AS CARDS) ---
Batch Trace ID: 4532 1111 2222 3334 (Luhn-invalid decoy)
Telemetry Correlation: 9988776655443322 (Luhn-invalid 16-digit string)
Invalid Aadhaar Test (Starts with 1): 1234 5678 9012

--- CLINICAL / AUDIT FOLLOW-UP ---
Follow-up confirmation sent to rahul.sharma@fintech-corp.in and secondary backup PAN XYZPQ9876K.
Patient Guardian Aadhaar: 784219304514 | Nurse Desk: +91 91234 56789
Audit Note: Re-verify rahul.sharma@fintech-corp.in from IP 203.0.113.42 before closing ticket.`;
