"""Security & hygiene rules for Cisco IOS ACL, VLAN, and Trunk configurations."""

from __future__ import annotations

from dataclasses import dataclass

from .parser import ParsedConfig

SEVERITY_ORDER: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

SENSITIVE_PORTS: dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    161: "SNMP",
    162: "SNMP Trap",
    445: "SMB",
    1433: "SQL Server",
    1521: "Oracle DB",
    3389: "RDP",
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    message: str
    hint: str
    snippet: str = ""

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "hint": self.hint,
            "snippet": self.snippet,
        }


def run_checks(cfg: ParsedConfig, ignore: set[str] | None = None) -> list[Finding]:
    ignored = {r.upper() for r in (ignore or set())}
    findings: list[Finding] = []

    def add(rule_id: str, severity: str, line: int, message: str, hint: str, snippet: str = "") -> None:
        if rule_id.upper() in ignored:
            return
        findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity,
                file=cfg.path,
                line=line,
                message=message,
                hint=hint,
                snippet=snippet,
            )
        )

    # ── ACL Rules ──────────────────────────────────────────────────────────
    for acl in cfg.acls.values():
        seen_keys: dict[tuple, int] = {}
        prior_aces = []

        for ace in acl.aces:
            # ACL001: permit ip any any
            if ace.acl_type == "extended" and ace.action == "permit" and ace.protocol == "ip" and ace.src.is_any() and ace.dst.is_any():
                add(
                    "ACL001",
                    "critical",
                    ace.line_no,
                    f"ACL '{acl.name}' permits all IP traffic (any -> any).",
                    "Restrict source, destination, protocol, and ports to least privilege.",
                    ace.raw,
                )

            # ACL002: permit any to sensitive admin/DB ports
            if ace.acl_type == "extended" and ace.action == "permit" and ace.src.is_any() and ace.dst_port in SENSITIVE_PORTS:
                svc = SENSITIVE_PORTS[ace.dst_port]
                add(
                    "ACL002",
                    "high",
                    ace.line_no,
                    f"ACL '{acl.name}' permits 'any' to sensitive service {svc} (port {ace.dst_port}).",
                    "Restrict access to an explicit management subnet or jump host.",
                    ace.raw,
                )

            # ACL003: cleartext Telnet / HTTP permitted
            if ace.acl_type == "extended" and ace.action == "permit" and ace.dst_port in (23, 80):
                proto_name = "Telnet (23)" if ace.dst_port == 23 else "HTTP (80)"
                add(
                    "ACL003",
                    "high",
                    ace.line_no,
                    f"ACL '{acl.name}' permits unencrypted {proto_name}.",
                    "Prefer SSH (22) or HTTPS (443) and remove cleartext services.",
                    ace.raw,
                )

            # ACL004: exact duplicate ACE
            key = ace.semantic_key()
            if key in seen_keys:
                add(
                    "ACL004",
                    "medium",
                    ace.line_no,
                    f"Duplicate rule in ACL '{acl.name}' (already defined on line {seen_keys[key]}).",
                    "Remove the redundant ACE to keep the ACL maintainable.",
                    ace.raw,
                )
            else:
                seen_keys[key] = ace.line_no
                # ACL005: shadowed ACE covered by an earlier broader rule
                for prev in prior_aces:
                    if prev.covers(ace):
                        add(
                            "ACL005",
                            "medium",
                            ace.line_no,
                            f"Rule in ACL '{acl.name}' is shadowed by earlier rule on line {prev.line_no}.",
                            "Reorder more specific rules before broader rules or remove dead entries.",
                            ace.raw,
                        )
                        break

            # ACL007: explicit deny ip any any without log
            if (
                ace.acl_type == "extended"
                and ace.action == "deny"
                and ace.protocol == "ip"
                and ace.src.is_any()
                and ace.dst.is_any()
                and not ace.has_log
            ):
                add(
                    "ACL007",
                    "low",
                    ace.line_no,
                    f"Explicit 'deny ip any any' in ACL '{acl.name}' has no 'log' keyword.",
                    "Append 'log' for incident visibility (use rate-limiting on high-traffic links).",
                    ace.raw,
                )

            # ACL008: standard ACL with permit any
            if ace.acl_type == "standard" and ace.action == "permit" and ace.src.is_any():
                add(
                    "ACL008",
                    "low",
                    ace.line_no,
                    f"Standard ACL '{acl.name}' contains an unrestricted 'permit any'.",
                    "Use specific source subnets or migrate to an extended ACL.",
                    ace.raw,
                )

            prior_aces.append(ace)

        # ACL006: defined ACL never applied anywhere in config
        if acl.name not in cfg.referenced_acls:
            add(
                "ACL006",
                "medium",
                acl.line_no,
                f"ACL '{acl.name}' is defined but never referenced by any interface or VTY line.",
                "Apply it with 'ip access-group' / 'access-class' or remove unused ACLs.",
            )

    # ── Interface / VLAN / Trunk Rules ─────────────────────────────────────
    for iface in cfg.interfaces:
        if iface.shutdown:
            continue

        if iface.mode == "trunk":
            # VLAN001: native VLAN left on default 1 (explicitly or implicitly)
            if iface.native_vlan is None or iface.native_vlan == 1:
                add(
                    "VLAN001",
                    "high",
                    iface.native_vlan_line or iface.line_no,
                    f"Trunk interface '{iface.name}' uses default native VLAN 1.",
                    "Set a dedicated unused native VLAN (e.g. 'switchport trunk native vlan 999').",
                )

            # VLAN002: trunk without allowed VLAN pruning
            if iface.allowed_vlans_raw is None or iface.allowed_vlans_raw.lower() == "all":
                add(
                    "VLAN002",
                    "medium",
                    iface.allowed_vlans_line or iface.line_no,
                    f"Trunk interface '{iface.name}' allows all VLANs without pruning.",
                    "Restrict explicitly with 'switchport trunk allowed vlan <list>'.",
                )
            elif 1 in iface.allowed_vlans:
                # VLAN005: allowed list explicitly includes VLAN 1
                add(
                    "VLAN005",
                    "medium",
                    iface.allowed_vlans_line or iface.line_no,
                    f"Trunk interface '{iface.name}' explicitly includes default VLAN 1 in allowed VLANs.",
                    "Remove VLAN 1 from trunk allowed VLANs when not required.",
                )

        if iface.mode == "access":
            # VLAN003: active access port on default VLAN 1
            if iface.access_vlan is None or iface.access_vlan == 1:
                add(
                    "VLAN003",
                    "low",
                    iface.access_vlan_line or iface.line_no,
                    f"Access interface '{iface.name}' is assigned to default VLAN 1.",
                    "Assign access ports to a dedicated data/voice VLAN instead of VLAN 1.",
                )

            # VLAN004: access port without port-security
            if not iface.port_security:
                add(
                    "VLAN004",
                    "low",
                    iface.line_no,
                    f"Access interface '{iface.name}' does not enable port-security.",
                    "Add 'switchport port-security' to mitigate MAC flooding / rogue devices.",
                )

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.line, f.rule_id))
    return findings
