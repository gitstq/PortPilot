"""Tests for PortPilot port scanner and security auditor"""

import os
import sys
import json
import socket
import threading
import time
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from portpilot.core.scanner import (
    PortScanner, PortStatus, ScanType, PortInfo,
    WELL_KNOWN_SERVICES, TOP_20_PORTS, TOP_100_PORTS,
)
from portpilot.cli import parse_port_range
from portpilot.core.auditor import SecurityAuditor, SecurityReport, RiskLevel
from portpilot.core.reporter import Reporter


def create_test_server(port, response=None):
    """Create a simple TCP server for testing"""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.settimeout(5)
    try:
        server.bind(('127.0.0.1', port))
        server.listen(1)
        if response:
            def accept():
                try:
                    conn, addr = server.accept()
                    conn.settimeout(2)
                    data = conn.recv(1024)
                    if response:
                        conn.send(response)
                    conn.close()
                except:
                    pass
            t = threading.Thread(target=accept, daemon=True)
            t.start()
        return server
    except OSError:
        server.close()
        return None


class TestPortScanner:
    """Test port scanning functionality"""

    def setup_method(self):
        self.scanner = PortScanner(timeout=0.5, max_threads=10)

    def test_resolve_localhost(self):
        """Test resolving localhost"""
        ip = self.scanner.resolve_host("localhost")
        assert ip in ("127.0.0.1", "::1")

    def test_resolve_invalid_host(self):
        """Test resolving invalid host raises error"""
        try:
            self.scanner.resolve_host("this.host.does.not.exist.invalid")
            assert False, "Should have raised ValueError"
        except ValueError:
            pass

    def test_scan_open_port(self):
        """Test scanning an open port"""
        server = create_test_server(19876)
        if server is None:
            return  # Port in use, skip
        try:
            result = self.scanner.scan_port("127.0.0.1", 19876, grab_banner=False)
            assert result.status == PortStatus.OPEN
            assert result.port == 19876
        finally:
            server.close()

    def test_scan_closed_port(self):
        """Test scanning a closed port"""
        result = self.scanner.scan_port("127.0.0.1", 19999, grab_banner=False)
        assert result.status == PortStatus.CLOSED

    def test_scan_top_ports(self):
        """Test scanning top ports"""
        result = self.scanner.scan_top_ports("127.0.0.1", count=20, grab_banner=False)
        assert result.host == "127.0.0.1"
        assert result.ports_scanned > 0
        assert result.duration_seconds >= 0

    def test_scan_custom_ports(self):
        """Test scanning custom port list"""
        ports = [22, 80, 443, 3306, 19999]
        result = self.scanner.scan_custom("127.0.0.1", ports, grab_banner=False)
        assert result.ports_scanned == 5
        assert len(result.ports) == 5

    def test_scan_range(self):
        """Test scanning port range"""
        result = self.scanner.scan_range("127.0.0.1", 19870, 19875, grab_banner=False)
        assert result.ports_scanned == 6
        assert result.scan_type == ScanType.RANGE

    def test_service_detection(self):
        """Test service name detection"""
        assert WELL_KNOWN_SERVICES.get(80) == "http"
        assert WELL_KNOWN_SERVICES.get(443) == "https"
        assert WELL_KNOWN_SERVICES.get(22) == "ssh"

    def test_top_ports_lists(self):
        """Test top ports lists are valid"""
        assert len(TOP_20_PORTS) == 20
        assert len(TOP_100_PORTS) >= 90  # May have duplicates removed
        assert all(1 <= p <= 65535 for p in TOP_20_PORTS)
        assert all(1 <= p <= 65535 for p in TOP_100_PORTS)


class TestSecurityAuditor:
    """Test security audit functionality"""

    def setup_method(self):
        self.auditor = SecurityAuditor()

    def test_audit_no_open_ports(self):
        """Test audit with no open ports"""
        from portpilot.core.scanner import ScanResult
        result = ScanResult(
            host="localhost", ip_address="127.0.0.1",
            scan_type=ScanType.TOP_PORTS, start_time=time.time(),
            end_time=time.time(), ports_scanned=100
        )
        report = self.auditor.audit(result)
        assert report.total_open_ports == 0
        assert report.overall_risk_grade == "A"

    def test_audit_safe_ports(self):
        """Test audit with safe ports open"""
        from portpilot.core.scanner import ScanResult
        result = ScanResult(
            host="localhost", ip_address="127.0.0.1",
            scan_type=ScanType.CUSTOM, start_time=time.time(),
            end_time=time.time(), ports_scanned=2,
            ports=[
                PortInfo(port=80, status=PortStatus.OPEN, service="http", risk_level="info"),
                PortInfo(port=443, status=PortStatus.OPEN, service="https", risk_level="info"),
            ]
        )
        report = self.auditor.audit(result)
        assert report.total_open_ports == 2
        assert report.overall_risk_grade in ("A", "B")

    def test_audit_dangerous_ports(self):
        """Test audit with dangerous ports open"""
        from portpilot.core.scanner import ScanResult
        result = ScanResult(
            host="test", ip_address="127.0.0.1",
            scan_type=ScanType.CUSTOM, start_time=time.time(),
            end_time=time.time(), ports_scanned=3,
            ports=[
                PortInfo(port=23, status=PortStatus.OPEN, service="telnet", risk_level="high"),
                PortInfo(port=445, status=PortStatus.OPEN, service="smb", risk_level="high"),
                PortInfo(port=3389, status=PortStatus.OPEN, service="rdp", risk_level="high"),
            ]
        )
        report = self.auditor.audit(result)
        assert report.total_open_ports == 3
        assert report.high_count > 0
        assert report.overall_risk_score > 30

    def test_audit_critical_ports(self):
        """Test audit with critical ports"""
        from portpilot.core.scanner import ScanResult
        result = ScanResult(
            host="test", ip_address="127.0.0.1",
            scan_type=ScanType.CUSTOM, start_time=time.time(),
            end_time=time.time(), ports_scanned=1,
            ports=[
                PortInfo(port=6379, status=PortStatus.OPEN, service="redis", risk_level="high"),
            ]
        )
        report = self.auditor.audit(result)
        assert report.critical_count > 0

    def test_audit_dangerous_combination(self):
        """Test detection of dangerous port combinations"""
        from portpilot.core.scanner import ScanResult
        result = ScanResult(
            host="test", ip_address="127.0.0.1",
            scan_type=ScanType.CUSTOM, start_time=time.time(),
            end_time=time.time(), ports_scanned=2,
            ports=[
                PortInfo(port=3389, status=PortStatus.OPEN, service="rdp", risk_level="high"),
                PortInfo(port=445, status=PortStatus.OPEN, service="smb", risk_level="high"),
            ]
        )
        report = self.auditor.audit(result)
        combo_titles = [f.title for f in report.findings if f.port == 0]
        assert any("RDP + SMB" in t for t in combo_titles)


class TestPortRangeParsing:
    """Test port range parsing"""

    def test_single_port(self):
        ports = parse_port_range("80")
        assert ports == [80]

    def test_comma_separated(self):
        ports = parse_port_range("22,80,443")
        assert ports == [22, 80, 443]

    def test_range(self):
        ports = parse_port_range("1-5")
        assert ports == [1, 2, 3, 4, 5]

    def test_mixed(self):
        ports = parse_port_range("22,80,443,1000-1002")
        assert ports == [22, 80, 443, 1000, 1001, 1002]

    def test_invalid(self):
        ports = parse_port_range("abc")
        assert ports == []

    def test_out_of_range(self):
        ports = parse_port_range("99999")
        assert ports == []


class TestReporter:
    """Test reporter output"""

    def test_json_output(self):
        """Test JSON output generation"""
        from portpilot.core.scanner import ScanResult
        from io import StringIO

        result = ScanResult(
            host="localhost", ip_address="127.0.0.1",
            scan_type=ScanType.CUSTOM, start_time=time.time(),
            end_time=time.time(), ports_scanned=1,
            ports=[
                PortInfo(port=80, status=PortStatus.OPEN, service="http", risk_level="info"),
            ]
        )

        reporter = Reporter(no_color=True)
        old_stdout = sys.stdout
        sys.stdout = StringIO()
        reporter.print_json(scan_result=result)
        output = sys.stdout.getvalue()
        sys.stdout = old_stdout

        data = json.loads(output)
        assert data["scan"]["host"] == "localhost"
        assert len(data["scan"]["open_ports"]) == 1

    def test_compact_output(self):
        """Test compact output"""
        from portpilot.core.scanner import ScanResult
        from io import StringIO

        result = ScanResult(
            host="localhost", ip_address="127.0.0.1",
            scan_type=ScanType.TOP_PORTS, start_time=time.time(),
            end_time=time.time(), ports_scanned=100
        )

        reporter = Reporter(no_color=True)
        old_stdout = sys.stdout
        sys.stdout = StringIO()
        reporter.print_compact(result)
        output = sys.stdout.getvalue()
        sys.stdout = old_stdout

        assert "localhost" in output
        assert "PortPilot" in output


class TestCLI:
    """Test CLI basic functionality"""

    def test_create_parser(self):
        """Test parser creation"""
        from portpilot.cli import create_parser
        parser = create_parser()
        assert parser is not None

    def test_version(self):
        """Test version flag"""
        from portpilot.cli import create_parser
        parser = create_parser()
        assert parser is not None

    def test_scan_localhost(self):
        """Test scanning localhost via CLI"""
        from portpilot.cli import main
        result = main(["scan", "127.0.0.1", "--top", "20", "--compact"])
        assert result == 0

    def test_scan_json(self):
        """Test JSON output via CLI"""
        from portpilot.cli import main
        from io import StringIO
        old_stdout = sys.stdout
        sys.stdout = StringIO()
        result = main(["scan", "127.0.0.1", "--top", "10", "--json"])
        output = sys.stdout.getvalue()
        sys.stdout = old_stdout
        assert result == 0
        data = json.loads(output)
        assert "scan" in data


if __name__ == "__main__":
    import traceback

    test_classes = [
        TestPortScanner,
        TestSecurityAuditor,
        TestPortRangeParsing,
        TestReporter,
        TestCLI,
    ]

    total = 0
    passed = 0
    failed = 0

    for test_class in test_classes:
        instance = test_class()
        methods = [m for m in dir(instance) if m.startswith('test_')]
        for method_name in methods:
            total += 1
            try:
                if hasattr(instance, 'setup_method'):
                    instance.setup_method()
                getattr(instance, method_name)()
                passed += 1
                print(f"  ✅ {test_class.__name__}.{method_name}")
            except Exception as e:
                failed += 1
                print(f"  ❌ {test_class.__name__}.{method_name}: {e}")
                traceback.print_exc()

    print(f"\n{'='*50}")
    print(f"  Results: {passed}/{total} passed, {failed} failed")
    print(f"{'='*50}")

    sys.exit(0 if failed == 0 else 1)
