"""
PortPilot CLI - Main entry point for the Port Management & Security Audit Engine
"""

import sys
import os
import argparse
from typing import List, Optional

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from portpilot import __version__
from portpilot.core.scanner import PortScanner, ScanType
from portpilot.core.auditor import SecurityAuditor
from portpilot.core.reporter import Reporter


def create_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser"""
    parser = argparse.ArgumentParser(
        prog="portpilot",
        description="🚀 PortPilot - Lightweight Port Management & Security Audit Engine CLI",
        epilog="Examples:\n"
               "  portpilot scan localhost              Scan top 100 ports\n"
               "  portpilot scan localhost --top 20     Quick scan top 20 ports\n"
               "  portpilot scan localhost --range 1-1024  Scan port range\n"
               "  portpilot scan localhost --ports 22,80,443,3306  Scan specific ports\n"
               "  portpilot scan localhost --audit      Scan + security audit\n"
               "  portpilot scan localhost --json       JSON output\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Scan command
    scan_parser = subparsers.add_parser("scan", help="Scan ports on a target host")
    scan_parser.add_argument(
        "host",
        help="Target hostname or IP address"
    )
    scan_parser.add_argument(
        "--top", type=int, default=100,
        help="Scan top N most common ports (default: 100, use 20 for quick scan)"
    )
    scan_parser.add_argument(
        "--range", type=str, default=None,
        help="Port range to scan (e.g., 1-1024)"
    )
    scan_parser.add_argument(
        "--ports", type=str, default=None,
        help="Comma-separated list of ports (e.g., 22,80,443,3306)"
    )
    scan_parser.add_argument(
        "--timeout", type=float, default=1.0,
        help="Connection timeout in seconds (default: 1.0)"
    )
    scan_parser.add_argument(
        "--threads", type=int, default=100,
        help="Maximum concurrent threads (default: 100)"
    )
    scan_parser.add_argument(
        "--no-banner", action="store_true",
        help="Disable banner grabbing"
    )
    scan_parser.add_argument(
        "--audit", action="store_true",
        help="Run security audit after scan"
    )
    scan_parser.add_argument(
        "--show-closed", action="store_true",
        help="Show closed ports in output"
    )
    scan_parser.add_argument(
        "--json", action="store_true", dest="json_output",
        help="Output results in JSON format"
    )
    scan_parser.add_argument(
        "--compact", action="store_true",
        help="Output compact one-line result"
    )
    scan_parser.add_argument(
        "--no-color", action="store_true",
        help="Disable colored output"
    )

    # Audit command (alias for scan --audit)
    audit_parser = subparsers.add_parser("audit", help="Scan and run security audit")
    audit_parser.add_argument("host", help="Target hostname or IP address")
    audit_parser.add_argument("--top", type=int, default=100)
    audit_parser.add_argument("--range", type=str, default=None)
    audit_parser.add_argument("--ports", type=str, default=None)
    audit_parser.add_argument("--timeout", type=float, default=1.0)
    audit_parser.add_argument("--threads", type=int, default=100)
    audit_parser.add_argument("--json", action="store_true", dest="json_output")
    audit_parser.add_argument("--no-color", action="store_true")

    # Version
    parser.add_argument("--version", action="version", version=f"PortPilot v{__version__}")

    return parser


def parse_port_range(range_str: str) -> List[int]:
    """Parse port range string like '1-1024' or '22,80,443'"""
    ports = []
    for part in range_str.split(','):
        part = part.strip()
        if '-' in part:
            start, end = part.split('-', 1)
            try:
                start_port = int(start.strip())
                end_port = int(end.strip())
                if 1 <= start_port <= 65535 and 1 <= end_port <= 65535:
                    ports.extend(range(start_port, end_port + 1))
            except ValueError:
                pass
        else:
            try:
                port = int(part)
                if 1 <= port <= 65535:
                    ports.append(port)
            except ValueError:
                pass
    return sorted(set(ports))


def main(argv: Optional[List[str]] = None) -> int:
    """Main entry point"""
    parser = create_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    reporter = Reporter(no_color=getattr(args, 'no_color', False))

    # Determine scan parameters
    host = args.host
    timeout = getattr(args, 'timeout', 1.0)
    threads = getattr(args, 'threads', 100)
    grab_banner = not getattr(args, 'no_banner', False)

    # Create scanner
    scanner = PortScanner(timeout=timeout, max_threads=threads)

    # Determine ports to scan
    if getattr(args, 'range', None):
        ports = parse_port_range(args.range)
        if not ports:
            print("❌ Invalid port range specified")
            return 1
        result = scanner.scan_custom(host, ports, grab_banner)
    elif getattr(args, 'ports', None):
        ports = parse_port_range(args.ports)
        if not ports:
            print("❌ Invalid port list specified")
            return 1
        result = scanner.scan_custom(host, ports, grab_banner)
    else:
        top_n = getattr(args, 'top', 100)
        result = scanner.scan_top_ports(host, top_n, grab_banner)

    # Determine if audit is needed
    run_audit = getattr(args, 'audit', False) or args.command == 'audit'

    if getattr(args, 'json_output', False):
        sec_report = None
        if run_audit:
            auditor = SecurityAuditor()
            sec_report = auditor.audit(result)
        reporter.print_json(scan_result=result, security_report=sec_report)
    elif getattr(args, 'compact', False):
        reporter.print_compact(result)
    else:
        show_closed = getattr(args, 'show_closed', False)
        reporter.print_scan_report(result, show_closed=show_closed)

        if run_audit:
            auditor = SecurityAuditor()
            sec_report = auditor.audit(result)
            reporter.print_security_report(sec_report)

    return 0


if __name__ == "__main__":
    sys.exit(main())
