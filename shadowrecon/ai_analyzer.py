"""
AI-assisted anomaly & heuristic vulnerability analyzer.
"""

import json
import re
from typing import List, Dict, Any
from .models import Finding, EndpointProbe, Severity, VulnerabilityType


class AIHeuristicAnalyzer:
    """
    Performs AI-assisted triage and risk assessment on reconnaissance findings.
    Supports offline heuristics and pluggable LLM APIs (OpenAI / Claude / Gemini).
    """

    def __init__(self, api_key: str = None, model: str = "heuristic-v2"):
        self.api_key = api_key
        self.model = model

    def analyze_findings(self, probes: List[EndpointProbe], findings: List[Finding]) -> Dict[str, Any]:
        """Calculates risk score and generates AI-driven triage advice."""
        
        # Calculate composite risk score (0.0 to 10.0)
        score = 0.0
        severity_weights = {
            Severity.CRITICAL: 3.5,
            Severity.HIGH: 2.0,
            Severity.MEDIUM: 1.0,
            Severity.LOW: 0.3,
            Severity.INFO: 0.1
        }

        for f in findings:
            score += severity_weights.get(f.severity, 0.0)

        risk_score = min(10.0, round(score, 1))

        # Identify key attack paths
        attack_paths = []
        has_cors = any(f.vuln_type == VulnerabilityType.CORS_MISCONFIGURATION for f in findings)
        has_debug = any(f.vuln_type == VulnerabilityType.EXPOSED_DEBUG_ENDPOINT for f in findings)
        has_env = any(f.vuln_type == VulnerabilityType.INFORMATION_DISCLOSURE for f in findings)

        if has_env:
            attack_paths.append("🔥 **Critical Vector**: Exposed `.env` file allows direct credential takeover of database/cloud infra.")
        if has_cors and has_debug:
            attack_paths.append("⚠️ **Chained Vector**: Overly permissive CORS paired with exposed API documentation allows cross-origin data exfiltration.")

        # Heuristic AI summary
        summary = (
            f"Automated recon identified {len(findings)} potential security findings across {len(probes)} probed endpoints. "
            f"The overall attack surface risk score is evaluated as {risk_score}/10.0. "
        )
        if risk_score >= 7.0:
            summary += "Immediate remediation is recommended for high/critical exposures before public deployment."
        elif risk_score >= 4.0:
            summary += "Moderate security posture. Hardening security headers and restricting internal API paths is advised."
        else:
            summary += "Strong baseline security posture observed with standard perimeter defenses."

        return {
            "risk_score": risk_score,
            "summary": summary,
            "attack_paths": attack_paths,
            "recommendations": [
                "Implement strict Content-Security-Policy (CSP) and HSTS.",
                "Ensure administrative and debugging endpoints are routed behind an authenticated VPN or API Gateway.",
                "Enforce rate-limiting and zero-trust schema validation across all REST endpoints."
            ]
        }
