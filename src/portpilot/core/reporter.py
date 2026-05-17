"""
Reporter - Formats and outputs scan and audit results
"""

import json
import os
import sys
from typing import List, Dict, Any, Optional
from datetime import datetime
from .scanner import ScanResult, PortInfo, PortStatus, ScanType
from .auditor import SecurityReport, SecurityFinding, RiskLevel


class TerminalColors:
    """ANSI color codes"""
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"


class Reporter:
    """Formats and outputs scan/audit results"""

    def __init__(self, no_color: bool = False):
        self.no_color = no_color
        self.c = TerminalColors()

    def _color(self, text: str, color: str) -> str:
        if self.no_color:
            return text
        return f"{color}{text}{self.c.RESET}"

    def _bold(self, text: str) -> str:
        return self._color(text, self.c.BOLD)

    def _red(self, text: str) -> str:
        return self._color(text, self.c.RED)

    def _green(self, text: str) -> str:
        return self._color(text, self.c.GREEN)

    def _yellow(self, text: str) -> str:
        return self._color(text, self.c.YELLOW)

    def _blue(self, text: str) -> str:
        return self._color(text, self.c.BLUE)

    def _cyan(self, text: str) -> str:
        return self._color(text, self.c.CYAN)

    def _dim(self, text: str) -> str:
        return self._color(text, self.c.DIM)

    def print_scan_report(self, result: ScanResult, show_closed: bool = False):
        """Print formatted scan report"""
        lines = []
        lines.append("")
        lines.append(self._bold("╔══════════════════════════════════════════════════════════╗"))
        lines.append(self._bold("║") + self._bold("          🚀 PortPilot - Port Scan Report             ") + self._bold("║"))
        lines.append(self._bold("╚══════════════════════════════════════════════════════════╝"))
        lines.append("")

        # Host info
        lines.append(f"  🎯 {self._bold('Target')}: {self._cyan(result.host)} ({result.ip_address})")
        lines.append(f"  📡 {self._bold('Scan Type')}: {result.scan_type.value}")
        lines.append(f"  🔢 {self._bold('Ports Scanned')}: {result.ports_scanned}")
        lines.append(f"  ⏱️  {self._bold('Duration')}: {result.duration_seconds}s")
        lines.append("")

        # Summary
        open_count = len(result.open_ports)
        closed_count = len(result.closed_ports)
        filtered_count = len(result.filtered_ports)

        lines.append(f"  📊 {self._bold('Summary')}")
        lines.append(f"     {self._green('🟢 Open:     ' + str(open_count))}")
        if show_closed:
            lines.append(f"     {self._red('🔴 Closed:   ' + str(closed_count))}")
        if filtered_count > 0:
            lines.append(f"     {self._yellow('🟡 Filtered: ' + str(filtered_count))}")
        lines.append("")

        # Open ports detail
        if result.open_ports:
            lines.append(f"  🔓 {self._bold('Open Ports')}")
            lines.append(f"  {'─' * 55}")
            lines.append(f"  {'PORT':>6}  {'STATE':>8}  {'SERVICE':<20}  {'RISK':<10}  {'TIME'}")
            lines.append(f"  {'─' * 55}")

            for p in result.open_ports:
                risk_color = {
                    "critical": self._red, "high": self._red,
                    "medium": self._yellow, "low": self._green,
                    "info": self._dim,
                }.get(p.risk_level, self._dim)

                lines.append(
                    f"  {self._bold(str(p.port)):>6}  "
                    f"{self._green('open'):>8}  "
                    f"{p.service:<20}  "
                    f"{risk_color(p.risk_level):<10}  "
                    f"{self._dim(str(p.response_time_ms) + 'ms')}"
                )

                if p.banner:
                    banner_preview = p.banner[:80].replace('\n', ' ')
                    lines.append(f"         {self._dim('Banner: ' + banner_preview)}")

            lines.append("")

        # Closed ports (optional)
        if show_closed and result.closed_ports:
            lines.append(f"  🔒 {self._bold('Closed Ports')} ({len(result.closed_ports)} total)")
            closed_ports_str = ", ".join(str(p.port) for p in result.closed_ports[:50])
            lines.append(f"  {self._dim(closed_ports_str)}")
            if len(result.closed_ports) > 50:
                lines.append(f"  {self._dim(f'... and {len(result.closed_ports) - 50} more')}")
            lines.append("")

        lines.append(f"  {self._dim('Scan completed: ' + datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}")
        lines.append("")
        print("\n".join(lines))

    def print_security_report(self, report: SecurityReport):
        """Print formatted security audit report"""
        lines = []
        lines.append("")
        lines.append(self._bold("╔══════════════════════════════════════════════════════════╗"))
        lines.append(self._bold("║") + self._bold("       🛡️ PortPilot - Security Audit Report           ") + self._bold("║"))
        lines.append(self._bold("╚══════════════════════════════════════════════════════════╝"))
        lines.append("")

        # Risk score
        risk_color = (
            self._green if report.overall_risk_grade in ('A', 'B')
            else self._yellow if report.overall_risk_grade == 'C'
            else self._red
        )
        grade_emoji = {'A': '🟢', 'B': '🟢', 'C': '🟡', 'D': '🟠', 'F': '🔴'}
        lines.append(f"  🎯 {self._bold('Target')}: {self._cyan(report.host)}")
        lines.append(f"  🔓 {self._bold('Open Ports')}: {report.total_open_ports}")
        lines.append(f"  🛡️ {self._bold('Risk Score')}: {risk_color(self._bold(str(report.overall_risk_score) + '/100'))} "
                     f"{grade_emoji.get(report.overall_risk_grade, '⚪')} Grade {report.overall_risk_grade}")
        lines.append("")

        # Risk summary
        lines.append(f"  📊 {self._bold('Risk Summary')}")
        if report.critical_count > 0:
            lines.append(f"     {self._red('🔴 Critical: ' + str(report.critical_count))}")
        if report.high_count > 0:
            lines.append(f"     {self._red('🟠 High:     ' + str(report.high_count))}")
        if report.medium_count > 0:
            lines.append(f"     {self._yellow('🟡 Medium:   ' + str(report.medium_count))}")
        if report.low_count > 0:
            lines.append(f"     {self._green('🔵 Low:      ' + str(report.low_count))}")
        lines.append("")

        # Findings
        if report.findings:
            lines.append(f"  🔍 {self._bold('Security Findings')}")
            lines.append(f"  {'─' * 55}")

            severity_order = [RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW, RiskLevel.INFO]
            severity_icons = {
                RiskLevel.CRITICAL: "🔴",
                RiskLevel.HIGH: "🟠",
                RiskLevel.MEDIUM: "🟡",
                RiskLevel.LOW: "🔵",
                RiskLevel.INFO: "⚪",
            }
            severity_colors = {
                RiskLevel.CRITICAL: self._red,
                RiskLevel.HIGH: self._red,
                RiskLevel.MEDIUM: self._yellow,
                RiskLevel.LOW: self._green,
                RiskLevel.INFO: self._dim,
            }

            for severity in severity_order:
                findings = [f for f in report.findings if f.risk_level == severity]
                if not findings:
                    continue

                icon = severity_icons[severity]
                color = severity_colors[severity]
                lines.append(f"  {icon} {color(self._bold(severity.value.upper()))} ({len(findings)})")

                for finding in findings:
                    port_str = f"Port {finding.port}" if finding.port > 0 else "Combination"
                    lines.append(f"     {self._bold(finding.title)}")
                    lines.append(f"       {self._dim(port_str + ' | ' + finding.service)}")
                    lines.append(f"       {color(finding.description)}")
                    lines.append(f"       {self._green('→ ' + finding.recommendation)}")
                    lines.append("")

        if not report.findings:
            lines.append(f"  {self._green('✅ No significant security findings detected!')}")

        lines.append(f"  {self._dim('Audit completed: ' + datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}")
        lines.append("")
        print("\n".join(lines))

    def print_json(self, scan_result: Optional[ScanResult] = None,
                   security_report: Optional[SecurityReport] = None):
        """Output results as JSON"""
        output = {
            "portpilot_version": "1.0.0",
            "timestamp": datetime.now().isoformat(),
        }

        if scan_result:
            output["scan"] = {
                "host": scan_result.host,
                "ip": scan_result.ip_address,
                "scan_type": scan_result.scan_type.value,
                "duration_seconds": scan_result.duration_seconds,
                "ports_scanned": scan_result.ports_scanned,
                "open_ports": [
                    {
                        "port": p.port,
                        "status": p.status.value,
                        "service": p.service,
                        "banner": p.banner,
                        "risk_level": p.risk_level,
                        "response_time_ms": p.response_time_ms,
                    }
                    for p in scan_result.open_ports
                ],
                "summary": {
                    "open": len(scan_result.open_ports),
                    "closed": len(scan_result.closed_ports),
                    "filtered": len(scan_result.filtered_ports),
                }
            }

        if security_report:
            output["security"] = {
                "host": security_report.host,
                "risk_score": security_report.overall_risk_score,
                "risk_grade": security_report.overall_risk_grade,
                "open_ports": security_report.total_open_ports,
                "findings": [
                    {
                        "port": f.port,
                        "service": f.service,
                        "risk_level": f.risk_level.value,
                        "title": f.title,
                        "description": f.description,
                        "recommendation": f.recommendation,
                    }
                    for f in security_report.findings
                ],
                "risk_summary": security_report.risk_summary,
            }

        print(json.dumps(output, indent=2, ensure_ascii=False))

    def print_compact(self, result: ScanResult):
        """Print compact one-line result"""
        open_count = len(result.open_ports)
        parts = [
            f"PortPilot: {result.host}",
            f"{self._green(str(open_count) + ' open')}",
            f"{result.ports_scanned} scanned",
            f"{result.duration_seconds}s",
        ]
        print(" | ".join(parts))
