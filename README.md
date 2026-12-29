# cisco-acl-lint

Fast, offline, **zero-dependency** Python security & hygiene linter for Cisco IOS / Catalyst ACL, VLAN, and Trunk configurations. Emits human-readable text, JSON, or **SARIF 2.1.0** for GitHub Code Scanning.

> Built from hands-on enterprise banking network experience (Cisco Catalyst 1000 / Nexus / 1100, Extended ACLs, VLANs, 802.1Q Trunks).

## Quick Start

```bash
# Run directly from source (no external dependencies)
PYTHONPATH=src python3 -m cisco_acl_lint examples/insecure_branch.cfg

# Output JSON or SARIF
PYTHONPATH=src python3 -m cisco_acl_lint examples/insecure_branch.cfg --format sarif > results.sarif

# Install as a CLI command
pip install .
cisco-acl-lint path/to/configs/ --fail-on high --ignore VLAN004
```

## Rules

| Rule | Severity | Description |
|---|---|---|
| `ACL001` | `critical` | Extended ACL permits all IP traffic (`permit ip any any`) |
| `ACL002` | `high` | Permits `any` to sensitive ports (SSH, Telnet, SNMP, SMB, SQL Server, Oracle, RDP) |
| `ACL003` | `high` | Permits unencrypted cleartext Telnet (23) or HTTP (80) |
| `ACL004` | `medium` | Duplicate ACE inside the same ACL |
| `ACL005` | `medium` | Shadowed / unreachable ACE covered by an earlier broader rule |
| `ACL006` | `medium` | Defined ACL never referenced by any interface or VTY `access-class` |
| `ACL007` | `low` | Explicit `deny ip any any` missing the `log` keyword |
| `ACL008` | `low` | Standard ACL containing unrestricted `permit any` |
| `VLAN001` | `high` | Active trunk uses default native VLAN `1` |
| `VLAN002` | `medium` | Active trunk has no `switchport trunk allowed vlan` pruning |
| `VLAN003` | `low` | Active access port assigned to default VLAN `1` |
| `VLAN004` | `low` | Active access port missing `switchport port-security` |
| `VLAN005` | `medium` | Trunk `allowed vlan` list explicitly includes VLAN `1` |

## GitHub Action Usage

```yaml
- uses: buthainajamalmohsen/cisco-acl-lint@main
  with:
    paths: configs/
    format: text
    fail-on: high
```

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT © 2026 [Buthaina Mohsen](https://github.com/buthainajamalmohsen)
