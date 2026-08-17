"""
Interactive Rich Command-Line Interface for ShadowRecon-AI.
"""

import asyncio
import sys
import os
import argparse
from datetime import datetime
from .scanner import AsyncReconScanner
from .ai_analyzer import AIHeuristicAnalyzer
from .reporter import ReportGenerator
from .models import ScanResult

BANNER = """
\033[1;31m
   _____ _                 _                 _____                             ___  _____ 
  / ____| |               | |               |  __ \                           / _ \|_   _|
 | (___ | |__   __ _  __| | _____      __ | |__) |___  ___ ___  _ __       / /_\ \ | |  
  \___ \| '_ \ / _` |/ _` |/ _ \ \ /\ / / |  _  // _ \/ __/ _ \| '_ \ ____ |  _  | | |  
  ____) | | | | (_| | (_| | (_) \ V  V /  | | \ \  __/ (_| (_) | | | |____|| | | |_| |_ 
 |_____/|_| |_|\__,_|\__,_|\___/ \_/\_/   |_|  \_\___|\___\___/|_| |_|     \_| |_/_____|
\033[0m
 \033[1;37m[>] AI-Augmented Attack Surface Recon & Vulnerability Discovery Engine\033[0m
 \033[1;30m[>] Author: Red Team & AppSec Engineering | Version 1.0.0\033[0m
"""

def print_banner():
    print(BANNER)

async def async_main():
    parser = argparse.ArgumentParser(description="ShadowRecon-AI: Intelligent Attack Surface Reconnaissance Engine")
    parser.add_argument("-t", "--target", required=True, help="Target domain (e.g. example.com)")
    parser.add_argument("-c", "--concurrency", type=int, default=20, help="Concurrent async workers (default: 20)")
    parser.add_argument("-o", "--output", help="Output file path (supports .md and .json)")
    parser.add_argument("--timeout", type=int, default=6, help="HTTP request timeout in seconds")

    args = parser.parse_args()

    print_banner()
    print(f"\033[1;34m[*] Initiating reconnaissance on target:\033[0m \033[1;37m{args.target}\033[0m")
    print(f"\033[1;34m[*] Concurrency: {args.concurrency} | Timeout: {args.timeout}s\033[0m\n")

    t_start = datetime.utcnow()
    scanner = AsyncReconScanner(args.target, concurrency=args.concurrency, timeout=args.timeout)

    print("\033[1;33m[~] Probing subdomains, active services, and endpoints...\033[0m")
    subdomains, probes, findings = await scanner.run()

    print(f"\033[1;32m[+] Discovery Complete!\033[0m Found {len(subdomains)} subdomains and probed {len(probes)} endpoints.")

    # AI Analysis & Triage
    print("\033[1;35m[*] Running AI-Assisted Risk Analysis & Heuristics...\033[0m")
    analyzer = AIHeuristicAnalyzer()
    ai_res = analyzer.analyze_findings(probes, findings)

    scan_result = ScanResult(
        target_domain=args.target,
        started_at=t_start,
        finished_at=datetime.utcnow(),
        subdomains_found=subdomains,
        endpoints_probed=probes,
        findings=findings,
        ai_summary=ai_res["summary"],
        risk_score=ai_res["risk_score"]
    )

    # Print Summary Table
    print("\n" + "="*70)
    print(f"\033[1;37m🎯 TARGET: {args.target} | 🛡️ RISK SCORE: {scan_result.risk_score}/10.0\033[0m")
    print("="*70)
    print(f"\033[1;36mAI Summary:\033[0m {scan_result.ai_summary}\n")

    if scan_result.findings:
        print("\033[1;31m[!] Discovered Security Findings:\033[0m")
        for f in scan_result.findings:
            print(f"  \033[1;33m[{f.severity.value}]\033[0m \033[1;37m{f.vuln_type.value}\033[0m -> {f.url}")
            print(f"      \033[1;30m{f.description}\033[0m")
    else:
        print("\033[1;32m[✓] No critical perimeter vulnerabilities discovered.\033[0m")

    # Output generation
    if args.output:
        rep = ReportGenerator(scan_result)
        out_content = rep.generate_json() if args.output.endswith(".json") else rep.generate_markdown()
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(out_content)
        print(f"\n\033[1;32m[✓] Report exported successfully to:\033[0m {args.output}")

def main():
    asyncio.run(async_main())

if __name__ == "__main__":
    main()
