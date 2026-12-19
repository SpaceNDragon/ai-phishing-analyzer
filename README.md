# AI Phishing Email & URL Analyzer

An automated SOC L1/L2 phishing triage tool that inspects raw `.eml` emails and suspicious URLs—checking **SPF/DKIM/DMARC** headers, live DNS authentication policies, spoofing and hidden link mismatches, VirusTotal/URLScan reputation, and generating a **MITRE ATT&CK**-mapped report plus a ready-to-send user reply.

## Why I Built This
Phishing reports make up a huge share of daily Tier-1 SOC tickets. Analysts spend significant time manually reading raw email headers, verifying `Reply-To`/`Return-Path` spoofing, inspecting deceptive `<a href>` links, running URL reputation checks, and replying to employees. This tool automates end-to-end phishing triage safely without ever visiting malicious links directly.

## Architecture
`Raw .eml / URL` → `Email Header & HTML Link Forensics` → `Live DNS (SPF/DMARC) + URL Heuristics + VirusTotal / URLScan` → `Gemini AI SOC Triage` → `Streamlit Dashboard + User Reply + Markdown Report`

## Key Features
- **Header & Spoofing Forensics:** Parses `From`, `Reply-To`, `Return-Path`, `Received` hops, and `Authentication-Results` (`SPF`, `DKIM`, `DMARC`) to catch impersonation and Business Email Compromise (BEC).
- **Deceptive Hyperlink Detection:** Compares visible link text against the underlying HTML `href` attribute to expose masked phishing URLs.
- **Live DNS SPF & DMARC Verification:** Queries real TXT records via `dnspython` (works with zero API keys).
- **Heuristic + Threat Intel URL Scanner:** Flags typosquatting, high-abuse TLDs, IP literals, Punycode (`xn--`), and queries VirusTotal v3 & URLScan.io.
- **SOC-Ready Output:** Generates a risk score (0–100), MITRE ATT&CK mapping (`T1566`), containment checklist, a polite draft reply for the reporting employee, and an exportable `.md` incident report.

## Demo Screenshots

### 1. Email Header Forensics & Spoofing Detection (BEC Triage)
![Email Header Forensics](screenshots/email-forensics.png)

### 2. MITRE ATT&CK Mapping, Containment Playbook & User Reply Draft
![MITRE Mapping and Containment](screenshots/mitre-containment.png)

### 3. Standalone Suspicious URL Scanner (Typosquatting Detection)
![Standalone URL Scanner](screenshots/url-scanner.png)

## Quick Start

```bash
git clone https://github.com/SpaceNDragon/ai-phishing-analyzer.git
cd ai-phishing-analyzer
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Add GEMINI_API_KEY (and optional VIRUSTOTAL_API_KEY, URLSCAN_API_KEY) to .env
python -m streamlit run app.py
```

## Sample Emails Included
- `sample_emails/microsoft_credential_phish.eml` — Classic O365 credential harvester with SPF/DKIM/DMARC failures, `Reply-To` mismatch, and deceptive HTML link.
- `sample_emails/bec_invoice_scam.eml` — CEO impersonation / Business Email Compromise (BEC) urgent wire-transfer scam with no links or attachments.
- `sample_emails/legitimate_newsletter.eml` — Clean GitHub security digest with valid SPF/DKIM/DMARC (for verifying benign/false-positive triage).
