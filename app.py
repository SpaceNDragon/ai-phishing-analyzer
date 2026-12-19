from pathlib import Path
import streamlit as st
from dotenv import load_dotenv

from src.email_parser import parse_eml
from src.url_enrichment import check_domain_dns_auth, enrich_urls
from src.ai_analyzer import run_phishing_triage, run_url_triage

load_dotenv()

st.set_page_config(page_title="AI Phishing Email & URL Analyzer", layout="wide")
st.title("AI Phishing Email & URL Analyzer")
st.caption(
    "Automated .eml header forensics (SPF/DKIM/DMARC), spoof & link-mismatch detection, DNS/VirusTotal/URLScan enrichment, and AI SOC triage"
)

sample_dir = Path("sample_emails")
sample_files = sorted(sample_dir.glob("*.eml")) if sample_dir.exists() else []


def build_phishing_report(parsed: dict, dns_auth: dict, urls: list, triage: dict) -> str:
    headers = parsed.get("headers", {})
    auth = parsed.get("auth_results", {})
    mitre = "\n".join(
        f"- **{m.get('technique_id', 'N/A')}** ({m.get('tactic', 'N/A')}): {m.get('technique_name', 'N/A')}"
        for m in triage.get("mitre_attack", [])
    )
    flags = "\n".join(f"- {f}" for f in triage.get("technical_red_flags", []))
    actions = "\n".join(f"- [ ] {a}" for a in triage.get("recommended_actions", []))
    url_lines = "\n".join(
        f"- `{u['url']}` (Heuristic Risk: {u['heuristic_risk']} / {u['heuristic_score']})"
        for u in urls
    )

    return f"""# SOC Phishing Investigation Report
- **Verdict:** {triage.get('verdict')}
- **Risk Score:** {triage.get('risk_score')}/100 ({triage.get('severity')})
- **Category:** {triage.get('phishing_category')}

## Email Metadata & Authentication
- **From:** `{headers.get('from')}`
- **Reply-To:** `{headers.get('reply_to') or 'None'}`
- **Return-Path:** `{headers.get('return_path') or 'None'}`
- **Subject:** {headers.get('subject')}
- **Header Auth:** SPF={auth.get('spf')} | DKIM={auth.get('dkim')} | DMARC={auth.get('dmarc')}
- **Live DNS SPF:** `{dns_auth.get('spf_record')}`
- **Live DNS DMARC:** `{dns_auth.get('dmarc_record')}`

## Executive Summary
{triage.get('executive_summary')}

## Technical Red Flags
{flags or '- None detected'}

## Extracted URLs
{url_lines or '- None extracted'}

## MITRE ATT&CK Mapping
{mitre or '- None mapped'}

## Recommended SOC Containment Actions
{actions or '- None required'}

## Draft Reply to Reporting User
> {triage.get('user_response_draft', '')}
"""


tab1, tab2 = st.tabs(["Email (.eml) Analyzer", "Quick URL Scanner"])

with tab1:
    with st.sidebar:
        st.header("Email Input")
        input_mode = st.radio(
            "Choose email source:", ["Sample .eml File", "Upload .eml", "Paste Raw Email"]
        )

        raw_email_bytes = b""
        if input_mode == "Sample .eml File" and sample_files:
            selected_sample = st.selectbox(
                "Select a sample email:", sample_files, format_func=lambda p: p.name
            )
            raw_email_bytes = selected_sample.read_bytes()
            with st.expander("Preview raw .eml"):
                st.code(raw_email_bytes.decode("utf-8", errors="replace"), language="text")
        elif input_mode == "Upload .eml":
            uploaded = st.file_uploader("Upload an .eml file", type=["eml", "txt"])
            if uploaded:
                raw_email_bytes = uploaded.read()
        else:
            default_raw = (
                sample_files[0].read_text(encoding="utf-8", errors="replace")
                if sample_files
                else ""
            )
            pasted = st.text_area("Paste raw email (headers + body):", value=default_raw, height=340)
            raw_email_bytes = pasted.encode("utf-8")

        analyze_email_btn = st.button("Analyze Email", type="primary", use_container_width=True)

    if analyze_email_btn:
        if not raw_email_bytes.strip():
            st.warning("Please select, upload, or paste an email first.")
            st.stop()

        with st.spinner("Parsing headers, checking DNS SPF/DMARC, and enriching URLs..."):
            parsed = parse_eml(raw_email_bytes)
            dns_auth = check_domain_dns_auth(parsed.get("sender_domain", ""))
            url_results = enrich_urls(parsed.get("urls", []))

        with st.spinner("Running AI SOC Phishing Triage..."):
            try:
                triage = run_phishing_triage(parsed, dns_auth, url_results)
            except Exception as exc:
                st.error(f"AI Analysis failed: {exc}")
                st.stop()

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Verdict", triage.get("verdict", "Unknown"))
        c2.metric("Risk Score", f"{triage.get('risk_score', 'N/A')} / 100")
        c3.metric("Severity", triage.get("severity", "Unknown"))
        c4.metric("Category", triage.get("phishing_category", "Unknown"))

        st.subheader("Executive Summary")
        st.info(triage.get("executive_summary", ""))

        st.subheader("Email Authentication & Header Forensics")
        auth = parsed.get("auth_results", {})
        a1, a2, a3 = st.columns(3)
        a1.metric("SPF", auth.get("spf", "NOT FOUND"))
        a2.metric("DKIM", auth.get("dkim", "NOT FOUND"))
        a3.metric("DMARC", auth.get("dmarc", "NOT FOUND"))

        if parsed.get("spoofing_flags"):
            for flag in parsed["spoofing_flags"]:
                st.error(flag)
        else:
            st.success("No header spoofing or link mismatch anomalies detected.")

        left, right = st.columns(2)
        with left:
            st.subheader("Technical Red Flags")
            for item in triage.get("technical_red_flags", []):
                st.markdown(f"- {item}")

            st.subheader("Social Engineering Tactics")
            for tactic in triage.get("social_engineering_tactics", []):
                st.markdown(f"- {tactic}")

            st.subheader("MITRE ATT&CK Mapping")
            for m in triage.get("mitre_attack", []):
                st.markdown(
                    f"- **`{m.get('technique_id', 'N/A')}`** — {m.get('technique_name', 'N/A')} *({m.get('tactic', 'N/A')})*"
                )

        with right:
            st.subheader("SOC Containment Checklist")
            for idx, step in enumerate(triage.get("recommended_actions", [])):
                st.checkbox(step, value=False, key=f"phish_act_{idx}")

            st.subheader("Ready-to-Send Reply for Reporting Employee")
            st.text_area(
                "Copy and send back to user:",
                value=triage.get("user_response_draft", ""),
                height=140,
            )

        if url_results:
            st.subheader("Extracted URLs & Enrichment")
            st.table(
                [
                    {
                        "URL": u["url"],
                        "Heuristic Risk": f"{u['heuristic_risk']} ({u['heuristic_score']}/100)",
                        "Flags": "; ".join(u["flags"]) or "None",
                        "VirusTotal": (
                            f"{u['virustotal'].get('malicious', 0)} malicious"
                            if u["virustotal"].get("status") == "ok"
                            else u["virustotal"].get("status", "N/A")
                        ),
                    }
                    for u in url_results
                ]
            )

        with st.expander("View Raw Parsed Headers, Live DNS Records & JSON Enrichment"):
            st.json(
                {
                    "headers": parsed.get("headers"),
                    "live_dns_auth": dns_auth,
                    "attachments": parsed.get("attachments"),
                    "url_enrichment": url_results,
                }
            )

        report_md = build_phishing_report(parsed, dns_auth, url_results, triage)
        st.download_button(
            label="Download Phishing Triage Report (.md)",
            data=report_md,
            file_name="phishing_triage_report.md",
            mime="text/markdown",
        )

with tab2:
    st.subheader("Standalone Suspicious URL Scanner")
    single_url = st.text_input(
        "Enter a suspicious URL to inspect (never opens or fetches the target site directly):",
        value="http://micros0ft-verify-portal.xyz/o365/login?verify=user@company.com",
    )
    if st.button("Scan URL", type="primary"):
        if not single_url.strip().startswith(("http://", "https://")):
            st.error("Please enter a valid URL starting with http:// or https://")
        else:
            with st.spinner("Running URL heuristics, VirusTotal, URLScan, and AI triage..."):
                enriched_single = enrich_urls([single_url.strip()])[0]
                try:
                    url_verdict = run_url_triage(enriched_single)
                except Exception as exc:
                    st.error(f"AI URL Triage failed: {exc}")
                    st.stop()

            u1, u2 = st.columns(2)
            u1.metric("Verdict", url_verdict.get("verdict", "Unknown"))
            u2.metric("Risk Score", f"{url_verdict.get('risk_score', 'N/A')} / 100")
            st.info(url_verdict.get("summary", ""))

            st.markdown("**Key Indicators:**")
            for ind in url_verdict.get("key_indicators", []):
                st.markdown(f"- {ind}")

            st.markdown("**Recommended Actions:**")
            for act in url_verdict.get("recommended_actions", []):
                st.markdown(f"- {act}")

            with st.expander("Raw Heuristic & Threat Intel Data"):
                st.json(enriched_single)
