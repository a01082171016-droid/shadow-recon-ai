"""
Report generation module (Markdown, HTML, JSON).
"""

import json
from datetime import datetime
from typing import Dict, Any
from .models import ScanResult, Severity


class ReportGenerator:
    def __init__(self, result: ScanResult):
        self.res = result

    def generate_json(self) -> str:
        return self.res.model_dump_json(indent=2)

    def generate_markdown(self) -> str:
        md = []
        md.append(f"# 🛡️ ShadowRecon-AI Security Report: `{self.res.target_domain}`\n")
        md.append(f"- **Scan Date:** {self.res.started_at.strftime('%Y-%m-%d %H:%M:%S UTC')}")
        md.append(f"- **Risk Score:** **{self.res.risk_score} / 10.0**")
        md.append(f"- **Subdomains Discovered:** {len(self.res.subdomains_found)}")
        md.append(f"- **Endpoints Probed:** {len(self.res.endpoints_probed)}")
        md.append(f"- **Total Security Findings:** {len(self.res.findings)}\n")

        md.append("## 🤖 Executive Summary & AI Triage\n")
        md.append(f"{self.res.ai_summary or 'No AI summary generated.'}\n")

        md.append("## 📊 Findings Breakdown\n")
        if not self.res.findings:
            md.append("*No vulnerabilities or misconfigurations discovered during scan.* 🎉\n")
        else:
            md.append("| ID | Severity | Type | Target URL | Description |")
            md.append("| :--- | :--- | :--- | :--- | :--- |")
            for f in self.res.findings:
                sev_badge = f"**{f.severity.value}**"
                md.append(f"| `{f.id}` | {sev_badge} | {f.vuln_type.value} | `{f.url}` | {f.description} |")

            md.append("\n## 🔍 Detailed Vulnerability Analysis\n")
            for f in self.res.findings:
                md.append(f"### [{f.severity.value}] {f.vuln_type.value} (`{f.id}`)")
                md.append(f"- **URL:** `{f.url}`")
                md.append(f"- **Description:** {f.description}")
                if f.evidence:
                    md.append(f"- **Evidence:**\n```\n{f.evidence}\n```")
                if f.remediation:
                    md.append(f"- **Remediation:** {f.remediation}")
                md.append("")

        md.append("## 🌐 Discovered Assets\n")
        for sub in self.res.subdomains_found:
            md.append(f"- `{sub}`")

        md.append("\n---\n*Report generated automatically by ShadowRecon-AI.*")
        return "\n".join(md)
