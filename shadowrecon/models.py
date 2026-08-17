"""
Pydantic data models for ShadowRecon-AI.
"""

from enum import Enum
from typing import List, Dict, Optional, Any
from pydantic import BaseModel, Field
from datetime import datetime


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class VulnerabilityType(str, Enum):
    CORS_MISCONFIGURATION = "CORS Misconfiguration"
    SECURITY_HEADERS_MISSING = "Missing Security Headers"
    OPEN_REDIRECT = "Open Redirect"
    SSTI_PROBE = "Server-Side Template Injection Indicator"
    SQLI_ERROR_LEAK = "Database Error / SQLi Indicator"
    INFORMATION_DISCLOSURE = "Information Disclosure"
    EXPOSED_DEBUG_ENDPOINT = "Exposed Debug / Admin Endpoint"
    ANOMALOUS_RESPONSE = "Anomalous Server Response (AI Flagged)"


class Finding(BaseModel):
    id: str
    vuln_type: VulnerabilityType
    severity: Severity
    url: str
    parameter: Optional[str] = None
    description: str
    evidence: Optional[str] = None
    remediation: Optional[str] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class EndpointProbe(BaseModel):
    url: str
    status_code: int
    content_length: int
    title: Optional[str] = None
    server_header: Optional[str] = None
    technologies: List[str] = Field(default_factory=list)
    response_time_ms: float
    headers: Dict[str, str] = Field(default_factory=dict)


class ScanResult(BaseModel):
    target_domain: str
    started_at: datetime
    finished_at: Optional[datetime] = None
    subdomains_found: List[str] = Field(default_factory=list)
    endpoints_probed: List[EndpointProbe] = Field(default_factory=list)
    findings: List[Finding] = Field(default_factory=list)
    ai_summary: Optional[str] = None
    risk_score: float = 0.0
