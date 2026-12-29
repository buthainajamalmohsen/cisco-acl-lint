"""Parser for Cisco IOS / Catalyst running-config ACL, interface, VLAN, and Trunk blocks."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Optional

PORT_NAMES: dict[str, int] = {
    "ftp-data": 20,
    "ftp": 21,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "domain": 53,
    "bootps": 67,
    "bootpc": 68,
    "tftp": 69,
    "www": 80,
    "http": 80,
    "pop3": 110,
    "ntp": 123,
    "netbios-ns": 137,
    "netbios-dgm": 138,
    "netbios-ss": 139,
    "imap": 143,
    "snmp": 161,
    "snmptrap": 162,
    "https": 443,
    "smb": 445,
    "syslog": 514,
    "ldaps": 636,
    "mssql": 1433,
    "oracle": 1521,
    "rdp": 3389,
}


@dataclass
class Endpoint:
    kind: str  # "any", "host", "network", "object-group"
    raw: str
    network: Optional[ipaddress.IPv4Network] = None

    def is_any(self) -> bool:
        return self.kind == "any"

    def covers(self, other: "Endpoint") -> bool:
        """Return True if this endpoint matches a superset of `other`."""
        if self.kind == "any":
            return True
        if other.kind == "any":
            return False
        if self.kind == "object-group" or other.kind == "object-group":
            return self.raw == other.raw
        if self.network is None or other.network is None:
            return self.raw == other.raw
        return other.network.subnet_of(self.network)


@dataclass
class Ace:
    acl_name: str
    acl_type: str  # "extended" | "standard"
    line_no: int
    raw: str
    action: str  # "permit" | "deny"
    protocol: str  # "ip", "tcp", "udp", "icmp", etc.
    src: Endpoint
    dst: Endpoint
    dst_port: Optional[int] = None
    dst_port_op: Optional[str] = None
    dst_port_raw: Optional[str] = None
    has_log: bool = False
    has_established: bool = False

    def semantic_key(self) -> tuple:
        return (
            self.action,
            self.protocol,
            self.src.raw,
            self.dst.raw,
            self.dst_port_op,
            self.dst_port,
            self.has_established,
        )

    def covers(self, other: "Ace") -> bool:
        """Return True if this ACE strictly matches all packets matched by `other`."""
        if self.protocol != "ip" and self.protocol != other.protocol:
            return False
        if not self.src.covers(other.src):
            return False
        if not self.dst.covers(other.dst):
            return False
        # Destination port comparison
        if self.dst_port is None and self.dst_port_op is None:
            # Matches all destination ports
            return True
        if self.dst_port_op == other.dst_port_op and self.dst_port == other.dst_port:
            return True
        return False


@dataclass
class AclBlock:
    name: str
    acl_type: str  # "extended" | "standard"
    line_no: int
    aces: list[Ace] = field(default_factory=list)


@dataclass
class InterfaceConfig:
    name: str
    line_no: int
    mode: Optional[str] = None  # "trunk" | "access" | "dynamic"
    native_vlan: Optional[int] = None
    native_vlan_line: Optional[int] = None
    allowed_vlans_raw: Optional[str] = None
    allowed_vlans: set[int] = field(default_factory=set)
    allowed_vlans_line: Optional[int] = None
    access_vlan: Optional[int] = None
    access_vlan_line: Optional[int] = None
    port_security: bool = False
    shutdown: bool = False
    access_groups: list[str] = field(default_factory=list)


@dataclass
class ParsedConfig:
    path: str
    acls: dict[str, AclBlock] = field(default_factory=dict)
    interfaces: list[InterfaceConfig] = field(default_factory=list)
    referenced_acls: set[str] = field(default_factory=set)


def _wildcard_to_network(ip_str: str, wildcard_str: str) -> Optional[ipaddress.IPv4Network]:
    try:
        ip_int = int(ipaddress.IPv4Address(ip_str))
        wc_int = int(ipaddress.IPv4Address(wildcard_str))
        mask_int = (~wc_int) & 0xFFFFFFFF
        mask_str = str(ipaddress.IPv4Address(mask_int))
        return ipaddress.IPv4Network(f"{ip_str}/{mask_str}", strict=False)
    except (ValueError, ipaddress.AddressValueError):
        return None


def _parse_endpoint(tokens: list[str], idx: int) -> tuple[Endpoint, int]:
    if idx >= len(tokens):
        return Endpoint("any", "any"), idx
    tok = tokens[idx].lower()
    if tok == "any":
        return Endpoint("any", "any"), idx + 1
    if tok == "host" and idx + 1 < len(tokens):
        ip_str = tokens[idx + 1]
        try:
            net = ipaddress.IPv4Network(f"{ip_str}/32", strict=False)
        except ValueError:
            net = None
        return Endpoint("host", f"host {ip_str}", net), idx + 2
    if tok == "object-group" and idx + 1 < len(tokens):
        og = tokens[idx + 1]
        return Endpoint("object-group", f"object-group {og}"), idx + 2
    if idx + 1 < len(tokens) and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", tok):
        wc = tokens[idx + 1]
        net = _wildcard_to_network(tok, wc)
        if net is not None:
            return Endpoint("network", f"{tok} {wc}", net), idx + 2
    # Standard ACL single IP or fallback
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", tok):
        try:
            net = ipaddress.IPv4Network(f"{tok}/32", strict=False)
        except ValueError:
            net = None
        return Endpoint("host", f"host {tok}", net), idx + 1
    return Endpoint("other", tokens[idx]), idx + 1


def _resolve_port(token: str) -> Optional[int]:
    t = token.lower()
    if t.isdigit():
        p = int(t)
        return p if 0 <= p <= 65535 else None
    return PORT_NAMES.get(t)


def _parse_ace_body(acl_name: str, acl_type: str, line_no: int, raw: str, body: str) -> Optional[Ace]:
    # Strip optional leading sequence number (e.g. "10 permit ip any any")
    tokens = body.strip().split()
    if not tokens:
        return None
    if tokens[0].isdigit():
        tokens = tokens[1:]
    if not tokens:
        return None

    action = tokens[0].lower()
    if action not in ("permit", "deny"):
        return None

    if acl_type == "standard":
        src, idx = _parse_endpoint(tokens, 1)
        has_log = any(t.lower() in ("log", "log-input") for t in tokens[idx:])
        return Ace(
            acl_name=acl_name,
            acl_type="standard",
            line_no=line_no,
            raw=raw.strip(),
            action=action,
            protocol="ip",
            src=src,
            dst=Endpoint("any", "any"),
            has_log=has_log,
        )

    if len(tokens) < 3:
        return None
    protocol = tokens[1].lower()
    src, idx = _parse_endpoint(tokens, 2)
    dst, idx = _parse_endpoint(tokens, idx)

    dst_port: Optional[int] = None
    dst_port_op: Optional[str] = None
    dst_port_raw: Optional[str] = None
    has_log = False
    has_established = False

    rest = tokens[idx:]
    i = 0
    while i < len(rest):
        tok = rest[i].lower()
        if tok in ("eq", "gt", "lt", "neq") and i + 1 < len(rest):
            dst_port_op = tok
            dst_port_raw = rest[i + 1].lower()
            dst_port = _resolve_port(dst_port_raw)
            i += 2
            continue
        if tok == "range" and i + 2 < len(rest):
            dst_port_op = "range"
            dst_port_raw = f"{rest[i + 1]}-{rest[i + 2]}"
            i += 3
            continue
        if tok in ("log", "log-input"):
            has_log = True
        elif tok == "established":
            has_established = True
        i += 1

    return Ace(
        acl_name=acl_name,
        acl_type="extended",
        line_no=line_no,
        raw=raw.strip(),
        action=action,
        protocol=protocol,
        src=src,
        dst=dst,
        dst_port=dst_port,
        dst_port_op=dst_port_op,
        dst_port_raw=dst_port_raw,
        has_log=has_log,
        has_established=has_established,
    )


def _expand_vlan_list(raw: str) -> set[int]:
    vlans: set[int] = set()
    cleaned = raw.lower().replace("add ", "").replace("except ", "").replace("remove ", "").strip()
    if cleaned in ("all", "none"):
        return vlans
    for part in cleaned.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-", 1)
            if bounds[0].strip().isdigit() and bounds[1].strip().isdigit():
                lo, hi = int(bounds[0].strip()), int(bounds[1].strip())
                if lo <= hi and (hi - lo) <= 4096:
                    vlans.update(range(lo, hi + 1))
        elif part.isdigit():
            vlans.add(int(part))
    return vlans


def parse_config(text: str, path: str = "<stdin>") -> ParsedConfig:
    cfg = ParsedConfig(path=path)
    current_acl: Optional[AclBlock] = None
    current_iface: Optional[InterfaceConfig] = None

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("!"):
            if stripped == "!":
                current_acl = None
                current_iface = None
            continue

        is_indented = raw_line[:1] in (" ", "\t")
        low = stripped.lower()

        # Named ACL header
        m_acl = re.match(r"^ip\s+access-list\s+(extended|standard)\s+(\S+)", stripped, re.IGNORECASE)
        if m_acl:
            acl_type = m_acl.group(1).lower()
            acl_name = m_acl.group(2)
            current_acl = cfg.acls.setdefault(acl_name, AclBlock(acl_name, acl_type, line_no))
            current_iface = None
            continue

        # Interface header
        m_iface = re.match(r"^interface\s+(\S+)", stripped, re.IGNORECASE)
        if m_iface:
            current_iface = InterfaceConfig(name=m_iface.group(1), line_no=line_no)
            cfg.interfaces.append(current_iface)
            current_acl = None
            continue

        # Numbered ACL line (global)
        m_num = re.match(r"^access-list\s+(\d+)\s+(.+)$", stripped, re.IGNORECASE)
        if m_num:
            num = int(m_num.group(1))
            acl_name = m_num.group(1)
            acl_type = "standard" if (1 <= num <= 99 or 1300 <= num <= 1999) else "extended"
            block = cfg.acls.setdefault(acl_name, AclBlock(acl_name, acl_type, line_no))
            ace = _parse_ace_body(acl_name, acl_type, line_no, stripped, m_num.group(2))
            if ace:
                block.aces.append(ace)
            current_acl = None
            current_iface = None
            continue

        # Global ACL reference (e.g. snmp-server, ip nat, line vty access-class)
        m_ref = re.match(r"^(?:ip\s+)?access-class\s+(\S+)", stripped, re.IGNORECASE)
        if m_ref:
            cfg.referenced_acls.add(m_ref.group(1))
            continue

        # Inside named ACL block
        if current_acl is not None and is_indented:
            if low.startswith("remark "):
                continue
            ace = _parse_ace_body(current_acl.name, current_acl.acl_type, line_no, stripped, stripped)
            if ace:
                current_acl.aces.append(ace)
            continue

        # Inside interface block
        if current_iface is not None and is_indented:
            if low == "shutdown":
                current_iface.shutdown = True
            elif low == "switchport mode trunk":
                current_iface.mode = "trunk"
            elif low == "switchport mode access":
                current_iface.mode = "access"
            elif low.startswith("switchport trunk native vlan "):
                parts = stripped.split()
                if parts[-1].isdigit():
                    current_iface.native_vlan = int(parts[-1])
                    current_iface.native_vlan_line = line_no
            elif low.startswith("switchport trunk allowed vlan "):
                raw_vlans = stripped.split("vlan", 1)[1].strip()
                current_iface.allowed_vlans_raw = raw_vlans
                current_iface.allowed_vlans.update(_expand_vlan_list(raw_vlans))
                current_iface.allowed_vlans_line = line_no
            elif low.startswith("switchport access vlan "):
                parts = stripped.split()
                if parts[-1].isdigit():
                    current_iface.access_vlan = int(parts[-1])
                    current_iface.access_vlan_line = line_no
            elif low.startswith("switchport port-security"):
                current_iface.port_security = True
            else:
                m_grp = re.match(r"^ip\s+access-group\s+(\S+)\s+(in|out)", stripped, re.IGNORECASE)
                if m_grp:
                    grp_name = m_grp.group(1)
                    current_iface.access_groups.append(grp_name)
                    cfg.referenced_acls.add(grp_name)
            continue

        # Leaving indented section
        if not is_indented:
            current_acl = None
            current_iface = None

    return cfg
