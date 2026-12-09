🛡️ privacy-compliance-agent



An AI agent skill and automated compliance scanner that audits codebases, cloud infrastructure, and LLM pipelines against multi-jurisdiction privacy regulations — generating actionable reports, a Cross-Border Conflict Matrix, and one-click code remediation.

🌍 Supported & Upcoming Jurisdictions

• 🇪🇺 European Union (Active): EU GDPR, ePrivacy Directive (Cookie consent), and EU AI Act guardrails.
• 🇺🇸 United States & California (Active): CCPA / CPRA ("Do Not Sell/Share" & GPC signals), HIPAA, and COPPA.
• 🇸🇦 Saudi Arabia (Active): Personal Data Protection Law (PDPL), SDAIA Transfer Regulations, and NCA Cybersecurity Controls (ECC / CCC).
• 🔜 Upcoming Expansion (Roadmap):
	• 🇬🇧 United Kingdom: UK GDPR & Data Protection Act 2018.
	• 🇦🇺 Australia: Privacy Act 1988 & Australian Privacy Principles (APPs).
	• 🇨🇳 China: Personal Information Protection Law (PIPL).

🚀 Key Differentiators (Built for Modern Engineering)

1. ⚖️ Multi-Jurisdiction Conflict Matrix: Cross-references code findings across EU, US/California, and Saudi laws simultaneously to highlight conflicting rules (e.g., Opt-out in California vs. strict Opt-in in EU & Saudi Arabia).
2. 🤖 AI & LLM Privacy Guardrails (For AI Engineers): Scans OpenAI, Anthropic, Bedrock, and RAG pipelines to prevent unmasked PII leakage into external LLM APIs and verifies Zero-Data-Retention (ZDR) configurations.
3. ☁️ Cloud & Sovereign Residency Auditor (For Cloud Engineers): Inspects Terraform, Kubernetes, and AWS/OCI configs to ensure data stays in compliant regions (e.g., me-central-1 / Riyadh for Saudi workloads, eu-central-1 for EU) with CMK encryption enforced.
4. 🔍 Deep PII & Secret Scanner: Scans source code, data dumps (CSV/JSON/SQL), and Git history for Saudi National IDs/Iqama, US SSNs, EU IBANs, and exposed API keys.

🎯 Enterprise Use Cases

• MENA-to-Global Expansion (Outbound): Helps Saudi and regional tech enterprises scaling into European, US, and Asian markets align their products with GDPR and CCPA before launch.
• Global-to-Saudi Market Entry (Inbound): Helps global SaaS, Cloud, and AI companies entering Saudi Arabia adapt their infrastructure to meet SDAIA data residency and NCA cybersecurity requirements.

⚡ Quick Start


Installation

Install directly into Claude Code or compatible AI coding agents:
bash
npx skills add PYTHON01100100/privacy-compliance-agent
Use code with caution.
Or clone manually into your agent skills directory:
bash
git clone https://github.com/PYTHON01100100/privacy-compliance-agent.git ~/.claude/skills/privacy-compliance-agent
Use code with caution.

Usage

Inside your project root, run:
text
/privacy-audit
Use code with caution.
Or ask your AI agent naturally:
"Audit this repository for GDPR, California CCPA, and Saudi PDPL compliance, and check our Terraform files for data residency."

🗺️ Roadmap

Check out IDEAS.md for upcoming features including CI/CD GitHub Actions Privacy Gates, Automated Privacy Policy generation, and UK/Australia/China modules.

⚠️ Disclaimer

This tool is for educational and engineering assistance purposes only. It does not constitute formal legal advice or official regulatory certification. Always consult qualified legal counsel before production deployment.

🙏 Acknowledgments

The agent-skill architecture of this project was inspired by AliCreating/PDPL. Building upon that foundation, privacy-compliance-agent expands the engine into a multi-jurisdiction compliance suite covering EU, US/California, and Saudi regulations alongside AI and Cloud infrastructure guardrails.

📄 License

MIT License — see LICENSE for details.
