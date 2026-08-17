import pytest
from shadowrecon.models import Finding, Severity, VulnerabilityType
from shadowrecon.ai_analyzer import AIHeuristicAnalyzer

def test_ai_analyzer_risk_calculation():
    analyzer = AIHeuristicAnalyzer()
    findings = [
        Finding(
            id="TEST-1",
            vuln_type=VulnerabilityType.INFORMATION_DISCLOSURE,
            severity=Severity.CRITICAL,
            url="https://example.com/.env",
            description="Exposed env file"
        ),
        Finding(
            id="TEST-2",
            vuln_type=VulnerabilityType.SECURITY_HEADERS_MISSING,
            severity=Severity.LOW,
            url="https://example.com",
            description="Missing headers"
        )
    ]
    res = analyzer.analyze_findings([], findings)
    assert res["risk_score"] > 3.0
    assert len(res["attack_paths"]) > 0
