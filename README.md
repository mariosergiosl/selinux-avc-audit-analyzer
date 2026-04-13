# selinux-avc-audit-analyzer

SELinux AVC denial analyzer for any Linux distribution running SELinux.

Parses `/var/log/audit/audit.log`, groups denials by process domain, generates
a self-contained HTML report and terminal output, proposes categorized
corrections, and applies them interactively with explicit sudo elevation.

---

## Features

- **Distro-agnostic parser** -- targets the Linux kernel AVC format (LSA
  subsystem), not any distribution-specific wrapper.
- **Grouped output** -- denials aggregated by `(stype, ttype, tclass, perms)`
  with occurrence counts, process names, affected paths and destination ports.
- **Self-contained HTML report** -- single file, inline CSS/JS, dark theme,
  full-text search, collapsible per-domain sections, one-click copy of commands.
  Offline-friendly and portable across machines.
- **Terminal output** -- ANSI-colored, structured summary with all corrections
  visible without a browser.
- **Categorized corrections**, ordered from most targeted to most permissive:
  1. `setsebool -P` -- enable a known SELinux boolean
  2. `semanage port` -- label a port with the correct SELinux type
  3. `chcon` -- temporary file relabel
  4. `semanage fcontext` + `restorecon` -- permanent file relabel
  5. `audit2allow` -- generate a custom `.te` policy module (fallback)
- **Interactive mode** -- numbered list of all corrections across all groups;
  user selects by number, range, or `all`; each fix applied via explicit sudo.
  The tool never auto-elevates silently.
- **JSON export** -- structured, versioned output as an integration hook for
  `sys-inspector` (integration planned, not yet implemented).
- **Filtering** -- `--filter-domain`, `--filter-ttype`, `--min-count`, `--top N`.
- **Zero dependencies** -- Python 3.6+ standard library only. No pip, no venv,
  no network access required.

---

## Requirements

| Component | Required | Notes |
|---|---|---|
| Python 3.6+ | Yes | stdlib only |
| `/var/log/audit/audit.log` | Yes | readable by current user or root |
| `audit2allow` | No | for applying audit2allow corrections |
| `semanage` | No | for semanage port / fcontext corrections |
| `setsebool` | No | for boolean corrections |
| `chcon`, `restorecon` | No | for file context corrections |

**RHEL / Fedora / CentOS:**
```bash
dnf install policycoreutils policycoreutils-python-utils
```

**SLES / openSUSE:**
```bash
zypper install policycoreutils
```

**Debian / Ubuntu:**
```bash
apt install policycoreutils python3-policycoreutils
```

---

## Installation

```bash
git clone https://github.com/mariosergiosl/selinux-avc-audit-analyzer.git
cd selinux-avc-audit-analyzer
chmod +x selinux-avc-audit-analyzer selinux_avc_audit_analyzer.py
```

Optional -- install to PATH:
```bash
sudo ln -sf "$(pwd)/selinux-avc-audit-analyzer" /usr/local/bin/
```

---

## Usage

```
selinux-avc-audit-analyzer [OPTIONS]
```

### Options

| Option | Description |
|---|---|
| `--log PATH` | Path to audit.log (default: `/var/log/audit/audit.log`) |
| `--html [OUTPUT]` | Generate HTML report (default: `selinux-avc-report.html`) |
| `--json [OUTPUT]` | Export JSON (default: `selinux-avc-report.json`) |
| `--interactive, -i` | Apply corrections interactively via sudo |
| `--dry-run` | Print commands without executing (use with `--interactive`) |
| `--include-permissive` | Include `permissive=1` AVC entries |
| `--include-granted` | Include `granted` AVC entries |
| `--filter-domain PATTERN` | Filter source domain by regex |
| `--filter-ttype PATTERN` | Filter target type by regex |
| `--min-count N` | Only show groups with >= N occurrences |
| `--top N, -n N` | Show only top N groups by count |
| `--verbose, -v` | Include raw AVC sample lines in terminal output |
| `--no-color` | Disable ANSI color output |
| `--version, -V` | Show version |
| `--help, -h` | Show help |

### Examples

```bash
# Analyze default log, terminal output only
selinux-avc-audit-analyzer

# Generate HTML report
selinux-avc-audit-analyzer --html

# Custom log path and custom report name
selinux-avc-audit-analyzer --log /var/log/audit/audit.log.1 --html /tmp/report.html

# Filter to httpd_t domain only
selinux-avc-audit-analyzer --filter-domain httpd_t --html

# Interactive mode (preview without executing)
selinux-avc-audit-analyzer --interactive --dry-run

# Interactive mode (real execution -- will prompt for sudo)
sudo selinux-avc-audit-analyzer --interactive

# Show only top 10 groups with at least 5 occurrences
selinux-avc-audit-analyzer --top 10 --min-count 5 --verbose

# Export for sys-inspector integration
selinux-avc-audit-analyzer --json /var/tmp/selinux-avc.json
```

---

## Correction Categories

### 1. setsebool (lowest risk, most targeted)

Enables a known SELinux boolean that grants the specific access pattern.
Matched against a curated database of common domain/boolean mappings.

```bash
setsebool -P httpd_can_network_connect 1
```

### 2. semanage port

Labels a network port with the correct SELinux type so the source domain
can connect or bind without a custom policy module.

```bash
semanage port -a -t http_port_t -p tcp 8080
```

### 3. chcon (temporary)

Relabels a file or directory to a type the source domain can access.
Lost on `restorecon` or system relabel. Use semanage fcontext for persistence.

```bash
chcon -t httpd_sys_content_t /srv/myapp
```

### 4. semanage fcontext + restorecon (permanent)

Updates the SELinux file context database and relabels the path.
Survives reboots and system relabels.

```bash
semanage fcontext -a -t httpd_sys_content_t '/srv/myapp(/.*)?'
restorecon -Rv /srv/myapp
```

### 5. audit2allow (most permissive, last resort)

Generates a custom `.te` policy module from the raw AVC lines.
Always review the generated `.te` file before loading with `semodule`.

```bash
grep 'avc:.*denied.*httpd_t' /var/log/audit/audit.log \
  | audit2allow -M local_httpd_t && semodule -i local_httpd_t.pp
```

---

## Privilege Model

| Operation | Root required? |
|---|---|
| Read `/var/log/audit/audit.log` | Only if file is not world-readable |
| Terminal and HTML analysis output | No |
| Applying any correction | Yes -- explicit sudo per action |

The tool never auto-elevates. Each correction in interactive mode requires
the user to type `yes` after seeing the exact `sudo` command to be executed.
`sudo` records each invocation in the system audit log (pam_unix).

---

## JSON Schema

```json
{
  "schema_version": "1.0",
  "tool": "selinux-avc-audit-analyzer",
  "tool_version": "1.0.0",
  "generated_at": "2026-04-13T10:00:00",
  "hostname": "server01",
  "groups": [
    {
      "stype": "httpd_t",
      "ttype": "user_home_t",
      "tclass": "file",
      "perms": ["read", "open"],
      "count": 42,
      "comms": ["httpd"],
      "paths": ["/home/user/public_html/index.php"],
      "dests": [],
      "permissive": "0",
      "first_ts": "1713000000.123:100",
      "last_ts": "1713086400.456:200",
      "corrections": [
        {
          "category": "setsebool",
          "command": "setsebool -P httpd_enable_homedirs 1",
          "description": "Enable boolean: httpd_enable_homedirs",
          "risk": "medium",
          "requires_root": true,
          "explanation": "Allow httpd to access user home directories"
        }
      ]
    }
  ]
}
```

---

## Planned Integration: sys-inspector

This tool is designed for future integration into
[sys-inspector](https://github.com/mariosergiosl/sys-inspector),
which supports standalone, online, and client-server deployment modes.

The JSON export (`--json`) is the stable integration hook. The schema is
versioned (`schema_version`) for forward compatibility.

No sys-inspector code is present in this repository yet.

---

## File Structure

```
selinux-avc-audit-analyzer/
|- selinux_avc_audit_analyzer.py   # Python 3 main tool (stdlib only)
|- selinux-avc-audit-analyzer      # Bash wrapper with pre-flight checks
|- README.md                       # This file (en-US)
|- README.pt-BR.md                 # Portuguese documentation
|- ARCHITECTURE.md                 # Design decisions (en-US)
|- ARCHITECTURE.pt-BR.md           # Design decisions (pt-BR)
|- requirements.txt                # Empty -- stdlib only
```

---

## Author

Mario Luz
[https://github.com/mariosergiosl/selinux-avc-audit-analyzer](https://github.com/mariosergiosl/selinux-avc-audit-analyzer)
