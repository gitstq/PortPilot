"""
Port Scanner - Network port scanning engine
Supports TCP connect scan, service detection, and banner grabbing
"""

import socket
import struct
import sys
import os
import time
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Tuple, Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from enum import Enum


class PortStatus(Enum):
    """Port status"""
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


class ScanType(Enum):
    """Scan types"""
    CONNECT = "connect"
    TOP_PORTS = "top-ports"
    RANGE = "range"
    CUSTOM = "custom"


@dataclass
class PortInfo:
    """Information about a scanned port"""
    port: int
    status: PortStatus
    service: str = ""
    banner: str = ""
    protocol: str = "tcp"
    response_time_ms: float = 0.0
    risk_level: str = "info"  # info, low, medium, high, critical

    @property
    def status_icon(self) -> str:
        icons = {
            PortStatus.OPEN: "🟢",
            PortStatus.CLOSED: "🔴",
            PortStatus.FILTERED: "🟡",
        }
        return icons.get(self.status, "⚪")


@dataclass
class ScanResult:
    """Complete scan result"""
    host: str
    ip_address: str
    scan_type: ScanType
    start_time: float
    end_time: float = 0.0
    ports_scanned: int = 0
    ports: List[PortInfo] = field(default_factory=list)

    @property
    def duration_seconds(self) -> float:
        return round(self.end_time - self.start_time, 2)

    @property
    def open_ports(self) -> List[PortInfo]:
        return [p for p in self.ports if p.status == PortStatus.OPEN]

    @property
    def closed_ports(self) -> List[PortInfo]:
        return [p for p in self.ports if p.status == PortStatus.CLOSED]

    @property
    def filtered_ports(self) -> List[PortInfo]:
        return [p for p in self.ports if p.status == PortStatus.FILTERED]


# Well-known ports and services database
WELL_KNOWN_SERVICES = {
    7: "echo", 9: "discard", 11: "systat", 13: "daytime", 17: "qotd",
    19: "chargen", 20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet",
    25: "smtp", 37: "time", 42: "nameserver", 43: "whois", 49: "tacacs",
    53: "dns", 67: "dhcp-server", 68: "dhcp-client", 69: "tftp",
    70: "gopher", 79: "finger", 80: "http", 88: "kerberos",
    110: "pop3", 111: "rpcbind", 113: "ident", 119: "nntp",
    123: "ntp", 135: "msrpc", 137: "netbios-ns", 138: "netbios-dgm",
    139: "netbios-ssn", 143: "imap", 161: "snmp", 162: "snmptrap",
    179: "bgp", 194: "irc", 199: "smux", 264: "bgmp",
    389: "ldap", 443: "https", 445: "microsoft-ds", 465: "smtps",
    500: "isakmp", 502: "modbus", 512: "exec", 513: "login",
    514: "syslog", 515: "printer", 520: "rip", 521: "ripng",
    523: "ibm-db2", 530: "courier", 543: "klogin", 544: "kshell",
    548: "afp", 554: "rtsp", 587: "submission", 631: "ipp",
    636: "ldaps", 646: "ldp", 873: "rsync", 902: "vmware",
    990: "ftps", 993: "imaps", 995: "pop3s", 1025: "microsoft-rpc",
    1080: "socks", 1099: "rmiregistry", 1158: "lancelot",
    1194: "openvpn", 1234: "vpn3", 1311: "rtsp-alt", 1337: "waste",
    1433: "mssql", 1434: "mssql-s", 1521: "oracle", 1581: "vmware",
    1723: "pptp", 1863: "msnp", 1900: "upnp", 2000: "cisco-sccp",
    2049: "nfs", 2082: "infowave", 2083: "radsec", 2086: "gnunet",
    2087: "eli", 2095: "nbx-ser", 2096: "nbx-dir", 2100: "amiganet",
    2222: "ssh-mgmt", 2375: "docker", 2376: "docker-ssl",
    2483: "oracle-tns", 2484: "oracle-tns-ssl",
    3000: "nodejs", 3128: "squid", 3306: "mysql", 3389: "rdp",
    3690: "svn", 4000: "terabase", 4369: "epmd", 5000: "upnp",
    5009: "airport", 5060: "sip", 5061: "sips", 5222: "xmpp-client",
    5223: "xmpp-server", 5269: "xmpp-server", 5432: "postgresql",
    5631: "pcanywhere", 5632: "pcanywhere-data", 5666: "nrpe",
    5800: "vnc-http", 5900: "vnc", 5938: "teamviewer",
    6000: "x11", 6001: "x11-1", 6379: "redis", 6443: "kubernetes-api",
    6646: "unknown", 7000: "cassandra", 7070: "realserver",
    8000: "http-alt", 8008: "http-alt", 8009: "ajp13",
    8080: "http-proxy", 8443: "https-alt", 8888: "sun-answerbook",
    9000: "cslistener", 9042: "cassandra", 9090: "zeus-admin",
    9100: "jetdirect", 9200: "elasticsearch", 9300: "elasticsearch-transport",
    9443: " tungsten-https", 10000: "webmin", 10050: "zabbix-agent",
    10051: "zabbix-trapper", 11211: "memcached", 11300: "vmware",
    12000: "ibm-db2", 12345: "netbus", 15672: "rabbitmq",
    16001: "unknown", 16992: "amt-soap-http", 17185: "unknown",
    19150: "unknown", 20000: "dnp", 21212: "unknown",
    22222: "unknown", 27017: "mongodb", 27018: "mongodb",
    27117: "mongodb", 28017: "mongodb-web", 30000: "unknown",
    30718: "unknown", 32768: "unknown", 32769: "unknown",
    32770: "unknown", 32771: "unknown", 32772: "unknown",
    32773: "unknown", 32774: "unknown", 32775: "unknown",
    32776: "unknown", 32777: "unknown", 32778: "unknown",
    32779: "unknown", 32780: "unknown", 32781: "unknown",
    32782: "unknown", 32783: "unknown", 32784: "unknown",
    32785: "unknown", 49152: "unknown", 49153: "unknown",
    49154: "unknown", 49155: "unknown", 49156: "unknown",
    49157: "unknown", 50000: "unknown", 50001: "unknown",
    50002: "unknown", 50003: "unknown", 50004: "unknown",
    50005: "unknown", 50006: "unknown", 50007: "unknown",
    50008: "unknown", 50009: "unknown", 50010: "unknown",
    50011: "unknown", 50012: "unknown", 50013: "unknown",
    50014: "unknown", 50015: "unknown", 50016: "unknown",
    50017: "unknown", 50018: "unknown", 50019: "unknown",
    50020: "unknown", 50021: "unknown", 50022: "unknown",
    50023: "unknown", 50024: "unknown", 50025: "unknown",
    50026: "unknown", 50027: "unknown", 50028: "unknown",
    50029: "unknown", 50030: "unknown", 50031: "unknown",
    50032: "unknown", 50033: "unknown", 50034: "unknown",
    50035: "unknown", 50036: "unknown", 50037: "unknown",
    50038: "unknown", 50039: "unknown", 50040: "unknown",
    50041: "unknown", 50042: "unknown", 50043: "unknown",
    50044: "unknown", 50045: "unknown", 50046: "unknown",
    50047: "unknown", 50048: "unknown", 50049: "unknown",
    50050: "unknown", 50051: "unknown", 50052: "unknown",
    50053: "unknown", 50054: "unknown", 50055: "unknown",
    50056: "unknown", 50057: "unknown", 50058: "unknown",
    50059: "unknown", 50060: "unknown", 50061: "unknown",
    50062: "unknown", 50063: "unknown", 50064: "unknown",
    50065: "unknown", 50066: "unknown", 50067: "unknown",
    50068: "unknown", 50069: "unknown", 50070: "unknown",
    50071: "unknown", 50072: "unknown", 50073: "unknown",
    50074: "unknown", 50075: "unknown", 50076: "unknown",
    50077: "unknown", 50078: "unknown", 50079: "unknown",
    50080: "unknown", 50081: "unknown", 50082: "unknown",
    50083: "unknown", 50084: "unknown", 50085: "unknown",
    50086: "unknown", 50087: "unknown", 50088: "unknown",
    50089: "unknown", 50090: "unknown", 50091: "unknown",
    50092: "unknown", 50093: "unknown", 50094: "unknown",
    50095: "unknown", 50096: "unknown", 50097: "unknown",
    50098: "unknown", 50099: "unknown",
}

# Top 100 most commonly scanned ports
TOP_100_PORTS = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111,
    113, 119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445,
    465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990,
    993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723,
    1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389,
    3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631,
    5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080,
    8443, 8888, 9100, 9999, 10000, 27017, 32768, 49152, 49153, 49154,
]

# Top 20 most common ports (quick scan)
TOP_20_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
]

# Risk assessment for common services
PORT_RISK_MAP = {
    21: ("ftp", "medium"), 22: ("ssh", "info"), 23: ("telnet", "high"),
    25: ("smtp", "info"), 53: ("dns", "info"), 80: ("http", "info"),
    110: ("pop3", "low"), 111: ("rpcbind", "medium"), 135: ("msrpc", "high"),
    139: ("netbios", "medium"), 143: ("imap", "low"), 443: ("https", "info"),
    445: ("smb", "high"), 993: ("imaps", "low"), 995: ("pop3s", "low"),
    1433: ("mssql", "medium"), 1521: ("oracle", "medium"),
    1723: ("pptp", "medium"), 3306: ("mysql", "medium"),
    3389: ("rdp", "high"), 5432: ("postgresql", "medium"),
    5900: ("vnc", "high"), 6379: ("redis", "high"),
    8080: ("http-proxy", "info"), 8443: ("https-alt", "info"),
    9200: ("elasticsearch", "medium"), 27017: ("mongodb", "high"),
    11211: ("memcached", "high"),
}


class PortScanner:
    """TCP port scanner with service detection and banner grabbing"""

    def __init__(self, timeout: float = 1.0, max_threads: int = 100,
                 progress_callback: Optional[Callable] = None):
        self.timeout = timeout
        self.max_threads = max_threads
        self.progress_callback = progress_callback

    def resolve_host(self, host: str) -> str:
        """Resolve hostname to IP address"""
        try:
            return socket.gethostbyname(host)
        except socket.gaierror:
            raise ValueError(f"Cannot resolve host: {host}")

    def scan_port(self, host: str, port: int, grab_banner: bool = True) -> PortInfo:
        """Scan a single port"""
        port_info = PortInfo(port=port, status=PortStatus.CLOSED)
        start_time = time.time()

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((host, port))

            if result == 0:
                port_info.status = PortStatus.OPEN
                port_info.service = WELL_KNOWN_SERVICES.get(port, "unknown")

                # Risk assessment
                if port in PORT_RISK_MAP:
                    _, risk = PORT_RISK_MAP[port]
                    port_info.risk_level = risk
                elif port >= 49152:
                    port_info.risk_level = "low"
                else:
                    port_info.risk_level = "info"

                # Banner grabbing
                if grab_banner:
                    try:
                        sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                        banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                        if banner:
                            port_info.banner = banner[:200]  # Limit banner length
                    except (socket.timeout, OSError, UnicodeDecodeError):
                        pass

            sock.close()

        except socket.timeout:
            port_info.status = PortStatus.FILTERED
        except OSError:
            port_info.status = PortStatus.CLOSED

        port_info.response_time_ms = round((time.time() - start_time) * 1000, 1)
        return port_info

    def scan_ports(self, host: str, ports: List[int],
                   scan_type: ScanType = ScanType.CUSTOM,
                   grab_banner: bool = True) -> ScanResult:
        """Scan multiple ports concurrently"""
        ip = self.resolve_host(host)
        start_time = time.time()

        result = ScanResult(
            host=host,
            ip_address=ip,
            scan_type=scan_type,
            start_time=start_time,
            ports_scanned=len(ports)
        )

        scanned = 0
        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            future_to_port = {
                executor.submit(self.scan_port, ip, port, grab_banner): port
                for port in ports
            }

            for future in as_completed(future_to_port):
                port_info = future.result()
                result.ports.append(port_info)
                scanned += 1

                if self.progress_callback:
                    self.progress_callback(scanned, len(ports), port_info)

        result.end_time = time.time()
        result.ports.sort(key=lambda p: p.port)
        return result

    def scan_top_ports(self, host: str, count: int = 100,
                       grab_banner: bool = True) -> ScanResult:
        """Scan top N most common ports"""
        if count <= 20:
            ports = TOP_20_PORTS
            scan_type = ScanType.TOP_PORTS
        elif count <= 100:
            ports = TOP_100_PORTS
            scan_type = ScanType.TOP_PORTS
        else:
            ports = list(set(TOP_100_PORTS + list(range(1, count + 1))))
            ports = sorted(set(ports))
            scan_type = ScanType.RANGE

        return self.scan_ports(host, ports, scan_type, grab_banner)

    def scan_range(self, host: str, start_port: int, end_port: int,
                   grab_banner: bool = True) -> ScanResult:
        """Scan a range of ports"""
        ports = list(range(start_port, end_port + 1))
        return self.scan_ports(host, ports, ScanType.RANGE, grab_banner)

    def scan_custom(self, host: str, ports: List[int],
                    grab_banner: bool = True) -> ScanResult:
        """Scan custom list of ports"""
        return self.scan_ports(host, ports, ScanType.CUSTOM, grab_banner)
