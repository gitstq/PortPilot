"""
Security Auditor - Analyzes scan results for security risks
"""

import socket
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Tuple
from enum import Enum
from .scanner import PortInfo, PortStatus, ScanResult, PORT_RISK_MAP


class RiskLevel(Enum):
    """Risk severity levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class SecurityFinding:
    """A single security finding"""
    port: int
    service: str
    risk_level: RiskLevel
    title: str
    description: str
    recommendation: str
    cve_related: bool = False
    cvss_score: float = 0.0


@dataclass
class SecurityReport:
    """Complete security audit report"""
    host: str
    total_open_ports: int = 0
    findings: List[SecurityFinding] = field(default_factory=list)
    risk_summary: Dict[str, int] = field(default_factory=dict)
    overall_risk_score: float = 0.0  # 0-100, higher = more risky
    overall_risk_grade: str = "A"

    @property
    def critical_count(self) -> int:
        return self.risk_summary.get("critical", 0)

    @property
    def high_count(self) -> int:
        return self.risk_summary.get("high", 0)

    @property
    def medium_count(self) -> int:
        return self.risk_summary.get("medium", 0)

    @property
    def low_count(self) -> int:
        return self.risk_summary.get("low", 0)


# Security knowledge base
SECURITY_RULES = {
    21: {
        "title": "FTP Service Exposed",
        "description": "FTP transmits credentials in plaintext. Consider using SFTP or FTPS.",
        "recommendation": "Replace FTP with SFTP (port 22) or FTPS (port 990). If FTP is required, enforce TLS encryption.",
        "risk": RiskLevel.MEDIUM,
    },
    23: {
        "title": "Telnet Service Exposed",
        "description": "Telnet transmits all data including credentials in plaintext. This is a significant security risk.",
        "recommendation": "Disable Telnet immediately. Use SSH (port 22) for remote access.",
        "risk": RiskLevel.HIGH,
    },
    25: {
        "title": "SMTP Service Exposed",
        "description": "SMTP port is open. Ensure it's not an open relay.",
        "recommendation": "Configure SMTP authentication and prevent open relay. Consider TLS encryption (port 465/587).",
        "risk": RiskLevel.LOW,
    },
    53: {
        "title": "DNS Service Exposed",
        "description": "DNS port is open to the network. Could be used for DNS amplification attacks.",
        "recommendation": "Restrict DNS access to trusted networks. Implement rate limiting.",
        "risk": RiskLevel.MEDIUM,
    },
    135: {
        "title": "Windows RPC Exposed",
        "description": "Windows RPC endpoint mapper is exposed. Common target for exploitation.",
        "recommendation": "Restrict RPC access with firewall rules. Block from external networks.",
        "risk": RiskLevel.HIGH,
    },
    139: {
        "title": "NetBIOS Session Service Exposed",
        "description": "NetBIOS can leak system information and is commonly exploited.",
        "recommendation": "Disable NetBIOS over TCP/IP if not needed. Restrict with firewall.",
        "risk": RiskLevel.MEDIUM,
    },
    445: {
        "title": "SMB/CIFS Service Exposed",
        "description": "SMB port is exposed. Target for ransomware (WannaCry, NotPetya) and other attacks.",
        "recommendation": "Block port 445 from external access. Ensure SMB signing is enabled. Update to SMBv3.",
        "risk": RiskLevel.HIGH,
    },
    1433: {
        "title": "Microsoft SQL Server Exposed",
        "description": "Database port is directly accessible from the network.",
        "recommendation": "Restrict database access to application servers only. Use VPN or SSH tunnel.",
        "risk": RiskLevel.HIGH,
    },
    1521: {
        "title": "Oracle Database Exposed",
        "description": "Oracle database port is directly accessible.",
        "recommendation": "Restrict database access. Use firewall rules and VPN tunnels.",
        "risk": RiskLevel.HIGH,
    },
    3306: {
        "title": "MySQL/MariaDB Exposed",
        "description": "MySQL database port is directly accessible from the network.",
        "recommendation": "Restrict database access to application servers. Use SSL/TLS for connections.",
        "risk": RiskLevel.HIGH,
    },
    3389: {
        "title": "Remote Desktop Protocol (RDP) Exposed",
        "description": "RDP is exposed and is a prime target for brute-force attacks and ransomware.",
        "recommendation": "Block RDP from external access. Use VPN or RD Gateway. Enable NLA.",
        "risk": RiskLevel.HIGH,
    },
    5432: {
        "title": "PostgreSQL Exposed",
        "description": "PostgreSQL port is directly accessible from the network.",
        "recommendation": "Restrict database access. Use SSL connections and strong authentication.",
        "risk": RiskLevel.HIGH,
    },
    5900: {
        "title": "VNC Remote Desktop Exposed",
        "description": "VNC is exposed. VNC often uses weak or no encryption.",
        "recommendation": "Block VNC from external access. Use SSH tunneling. Set strong password.",
        "risk": RiskLevel.HIGH,
    },
    6379: {
        "title": "Redis Exposed Without Authentication",
        "description": "Redis is exposed. Default Redis has no authentication and can be exploited for RCE.",
        "recommendation": "Bind Redis to localhost. Enable authentication. Use firewall rules. Never expose to internet.",
        "risk": RiskLevel.CRITICAL,
    },
    8080: {
        "title": "HTTP Alternate Port Exposed",
        "description": "HTTP service running on non-standard port. May be an admin panel or proxy.",
        "recommendation": "Ensure proper authentication. Consider using HTTPS. Review if this service needs to be public.",
        "risk": RiskLevel.LOW,
    },
    9200: {
        "title": "Elasticsearch Exposed",
        "description": "Elasticsearch is exposed. Default installations have no authentication.",
        "recommendation": "Enable X-Pack security. Restrict access with firewall. Never expose to internet.",
        "risk": RiskLevel.CRITICAL,
    },
    11211: {
        "title": "Memcached Exposed",
        "description": "Memcached is exposed. Can be abused for DDoS amplification attacks.",
        "recommendation": "Bind to localhost. Enable SASL authentication. Use firewall rules.",
        "risk": RiskLevel.HIGH,
    },
    27017: {
        "title": "MongoDB Exposed",
        "description": "MongoDB is exposed. Default installations have no authentication.",
        "recommendation": "Enable authentication. Bind to localhost. Use firewall rules.",
        "risk": RiskLevel.CRITICAL,
    },
}

# High-risk port combinations
DANGEROUS_COMBINATIONS = [
    {
        "ports": [3389, 445],
        "title": "RDP + SMB Both Exposed",
        "description": "Both RDP and SMB are exposed, significantly increasing attack surface for Windows systems.",
        "recommendation": "Restrict both ports. Use VPN for RDP access. Block SMB from external networks.",
        "risk": RiskLevel.CRITICAL,
    },
    {
        "ports": [6379, 27017],
        "title": "Redis + MongoDB Both Exposed",
        "description": "Multiple databases exposed without authentication. Extremely high risk of data breach.",
        "recommendation": "Immediately restrict access to both services. Enable authentication.",
        "risk": RiskLevel.CRITICAL,
    },
    {
        "ports": [22, 23],
        "title": "SSH + Telnet Both Exposed",
        "description": "Both SSH and Telnet are running. Telnet should be disabled when SSH is available.",
        "recommendation": "Disable Telnet immediately. Use SSH exclusively for remote access.",
        "risk": RiskLevel.HIGH,
    },
]


class SecurityAuditor:
    """Analyzes port scan results for security risks"""

    def audit(self, scan_result: ScanResult) -> SecurityReport:
        """Perform security audit on scan results"""
        report = SecurityReport(host=scan_result.host)
        open_ports = scan_result.open_ports
        report.total_open_ports = len(open_ports)

        # Analyze individual ports
        for port_info in open_ports:
            findings = self._analyze_port(port_info)
            report.findings.extend(findings)

        # Check for dangerous combinations
        combo_findings = self._check_combinations(open_ports)
        report.findings.extend(combo_findings)

        # Calculate risk summary
        self._calculate_risk_summary(report)

        # Calculate overall risk score
        self._calculate_overall_risk(report)

        return report

    def _analyze_port(self, port_info: PortInfo) -> List[SecurityFinding]:
        """Analyze a single port for security issues"""
        findings = []

        # Check against security rules
        if port_info.port in SECURITY_RULES:
            rule = SECURITY_RULES[port_info.port]
            findings.append(SecurityFinding(
                port=port_info.port,
                service=port_info.service,
                risk_level=rule["risk"],
                title=rule["title"],
                description=rule["description"],
                recommendation=rule["recommendation"],
            ))

        # Check for high-numbered ports that shouldn't be open
        if port_info.port > 49152 and port_info.service == "unknown":
            findings.append(SecurityFinding(
                port=port_info.port,
                service=port_info.service,
                risk_level=RiskLevel.INFO,
                title=f"Unknown Service on Ephemeral Port {port_info.port}",
                description="An unknown service is running on a high ephemeral port.",
                recommendation="Investigate the service. Consider closing if not needed.",
            ))

        return findings

    def _check_combinations(self, open_ports: List[PortInfo]) -> List[SecurityFinding]:
        """Check for dangerous port combinations"""
        findings = []
        open_port_nums = {p.port for p in open_ports}

        for combo in DANGEROUS_COMBINATIONS:
            if all(p in open_port_nums for p in combo["ports"]):
                findings.append(SecurityFinding(
                    port=0,
                    service="combination",
                    risk_level=combo["risk"],
                    title=combo["title"],
                    description=combo["description"],
                    recommendation=combo["recommendation"],
                ))

        return findings

    def _calculate_risk_summary(self, report: SecurityReport):
        """Calculate risk summary counts"""
        report.risk_summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for finding in report.findings:
            level = finding.risk_level.value
            if level in report.risk_summary:
                report.risk_summary[level] += 1

    def _calculate_overall_risk(self, report: SecurityReport):
        """Calculate overall risk score and grade"""
        # Weight-based risk calculation
        weights = {
            "critical": 25,
            "high": 15,
            "medium": 8,
            "low": 3,
            "info": 1,
        }

        score = 0
        for level, count in report.risk_summary.items():
            score += weights.get(level, 0) * count

        # Bonus risk for too many open ports
        if report.total_open_ports > 20:
            score += 10
        elif report.total_open_ports > 10:
            score += 5

        report.overall_risk_score = min(100, score)

        # Grade: A (safe) to F (critical)
        if score <= 5:
            report.overall_risk_grade = "A"
        elif score <= 15:
            report.overall_risk_grade = "B"
        elif score <= 30:
            report.overall_risk_grade = "C"
        elif score <= 50:
            report.overall_risk_grade = "D"
        else:
            report.overall_risk_grade = "F"
