# ARCHITECTURE.md -- selinux-avc-audit-analyzer

Design decisions, data model, and integration architecture.
All decisions documented here were made during the initial design session
and are reflected directly in the implementation.

---

## 1. Dependency Philosophy: stdlib only

**Decision:** Zero external Python dependencies. Standard library (Python 3.6+) only.

**Rationale:**
- This tool targets environments where SELinux is active and potentially
  misconfigured -- these are often servers without internet access, minimal
  package installations, or air-gapped environments.
- Requiring `pip install` creates a bootstrap problem: you need a working
  Python environment to fix the system, but the system may be locked down.
- `re`, `collections`, `argparse`, `html`, `json`, `subprocess`, `datetime`,
  `pathlib` cover all required functionality without compromise.
- No virtual environment management, no `requirements-*.txt` variants,
  no dependency conflicts between distros.
- Compatible with: RHEL 7+, SLES 15+, Fedora, Debian, Ubuntu, Arch --
  any distro shipping Python 3.6+ and SELinux.

**Trade-offs accepted:**
- No rich terminal UI (tables, progress bars). ANSI codes used manually.
- HTML templating done with f-strings instead of Jinja2. This is verbose
  but fully transparent and avoids template security concerns.

---

## 2. HTML Report: Self-Contained Single File

**Decision:** HTML report is a single file with all CSS and JS inline.
No external CDN references, no separate stylesheet or script files.

**Rationale:**
- This tool is commonly used in forensic and incident response workflows
  where the report must be copied to another machine for analysis.
- Servers running SELinux in enforcing mode are frequently hardened and
  have no outbound internet access.
- A single portable file is the correct artifact for a security report:
  it can be attached to a ticket, stored in a case management system,
  or opened offline without any dependency.
- Consistent with the `sys-inspector` standalone mode, which also uses
  self-contained output artifacts.
- The base64-encoded copy buttons (for clipboard) work without any CDN.

**Trade-offs accepted:**
- HTML file size is larger than a CDN-linked version (~50KB vs ~5KB bare HTML).
- CSS and JS are embedded verbatim; not minified. Readability over size.

---

## 3. Privilege Model: Explicit Sudo per Action

**Decision:**
- Analysis (parsing, reporting) requires no root if `audit.log` is readable.
- Applying any correction requires explicit sudo confirmation per action.
- The tool never auto-elevates. It never calls `sudo` without the user typing `yes`.

**Rationale:**
- Security tools that silently elevate are a privilege escalation risk.
  Even for "safe" operations like `setsebool`, the user must be aware of
  every system change being made.
- An explicit sudo per action creates a natural audit trail:
  each `sudo` call is logged by pam_unix in the system audit log.
  This is especially important in regulated environments (PCI-DSS, SOX).
- Users in restricted environments may have `sudo` access to specific
  commands only. The per-action model respects this granularity.
- Separating read (no root) from write (explicit sudo) follows the
  principle of least privilege.

**Implementation:**
- `_run_with_sudo()` always prints the exact command before asking.
- User must type `yes` (not just Enter) to confirm.
- `--dry-run` prints commands without executing -- safe for review in CI
  or when building runbooks.
- `--interactive` with `--dry-run` is the recommended workflow for
  generating a shell script of all approved corrections.

---

## 4. Parser Design: Distro-Agnostic Kernel AVC Format

**Decision:** Parser targets the Linux kernel LSA (Linux Security Audit)
AVC format directly, not any distribution-specific audit daemon wrapper.

**Rationale:**
- The AVC format is defined by the kernel and is identical across all
  distributions. The audit daemon (auditd) writes it verbatim.
- Distribution-specific parsers would need per-distro maintenance.
- The regex `type=AVC msg=audit(...): avc: denied { perms } for fields`
  is stable across kernel versions 2.6.x to 6.x+.

**AVC line structure parsed:**
```
type=AVC msg=audit(TIMESTAMP:SERIAL): avc: denied { PERMS } for
  pid=N comm="NAME" [path="PATH"] [dest=PORT]
  scontext=USER:ROLE:TYPE:LEVEL
  tcontext=USER:ROLE:TYPE:LEVEL
  tclass=CLASS permissive=0|1
```

**Key parsing notes:**
- `path=` and `name=` are both captured (network denials use `dest=`).
- `scontext` and `tcontext` are split on `:` to extract the type component
  (field index 2), which is the primary grouping key.
- `permissive=1` entries are excluded by default but included with
  `--include-permissive`.

---

## 5. Correction Categories and Ordering

**Decision:** Corrections are proposed in a fixed priority order, from most
targeted to most permissive. The user always sees the safest option first.

**Order and rationale:**

| Priority | Category | Risk | Rationale |
|---|---|---|---|
| 1 | `setsebool -P` | medium | Named boolean -- well-defined, reversible, documented |
| 2 | `semanage port` | low | Port label -- narrow scope, no policy rewrite |
| 3 | `chcon` | low | Temp file relabel -- visible, easy to revert |
| 4 | `semanage fcontext` | low | Permanent file relabel -- scoped to path |
| 5 | `audit2allow` | medium | Custom module -- opaque, grants exact denied access |

**Boolean hint database (`BOOLEAN_HINTS`):**
- Curated list of `(stype_re, ttype_re, tclass_re, perm_re, [booleans], desc)` tuples.
- All pattern matching uses `re.search` (substring match) for flexibility.
- Covers: httpd, nginx, ftpd, samba, ssh, containers, NFS, MySQL, PostgreSQL,
  rsync, NIS.
- Patterns are ordered from most specific (exact domain) to most general.
- When a hint matches, one `setsebool -P boolean 1` correction is generated
  per boolean in the list.

**File context inference (`_STYPE_TO_FTYPE`):**
- Maps `(stype_pattern, tclass_pattern)` to a suggested SELinux file type.
- Used for `chcon` and `semanage fcontext` corrections.
- Only generates these corrections if a path is recorded in the group
  AND a suitable target type can be inferred.
- Example: `httpd_t` + `file` -> `httpd_sys_content_t`.

**audit2allow fallback:**
- Always generated last for every group.
- Uses a grep pattern on the audit.log to feed the correct AVC lines
  to `audit2allow -M module_name`.
- Module name derived from the source type: `local_<stype>`.
- The explanation explicitly warns to review the `.te` file before loading.

---

## 6. Data Model

```
audit.log lines
      |
      v
[parse_audit_log()] --> list of AVCEntry
                              |
                              v
                      [group_entries()] --> list of AVCGroup (sorted by count)
                                                |
                                                v
                                       [propose_corrections()] --> dict{key: [Correction]}
                                                |
                              +-----------------+-----------------+
                              |                 |                 |
                    [print_groups()]  [generate_html_report()]  [export_json()]
                    Terminal output   Self-contained HTML        JSON file
                              |
                    [interactive_mode()]
                    Numbered list + sudo
```

### AVCEntry

Raw parsed line. Fields mirror the AVC line format:
`timestamp, action, perms, pid, comm, path, name, dest, scontext, tcontext,
tclass, permissive, raw, stype, ttype`.

`stype` and `ttype` are the extracted type components of scontext/tcontext.

### AVCGroup

Aggregated set of AVCEntries sharing the same `group_key()`:
`(stype, ttype, tclass, tuple(sorted(perms)))`.

Tracks: `count`, `comms` (set), `paths` (set), `dests` (set),
`first_ts`, `last_ts`, up to 10 `raw_entries` for display.

### Correction

A proposed fix for a group:
`category, command, description, risk, requires_root, explanation`.

`command` is always a directly executable shell string.
In interactive mode it is passed to `sudo sh -c "command"`.

---

## 7. Interactive Mode Design

**Flow:**
1. Build a flat indexed list of all `(group, correction)` pairs.
2. Print numbered list with domain context, category, risk, command.
3. Accept selection: numbers, comma-separated, ranges (`1-4`), or `all`.
4. For each selected: print command, ask `yes/no`, run via `sudo sh -c`.
5. Report success/failure per action. Print GRAND FINALE summary.

**Selection parsing:**
- Input is split on `,`.
- Each token is either a plain integer or a range `lo-hi`.
- Invalid tokens are skipped with a warning, not an error.
- Deduplication preserves order.

**sudo invocation:**
```python
subprocess.run(["sudo", "sh", "-c", command], check=False)
```
- `sh -c` handles pipeline commands (e.g., `grep ... | audit2allow ...`).
- `check=False` so a failed command does not abort the entire session.
- Return code is reported to the user.

---

## 8. JSON Export and sys-inspector Integration

**Decision:** JSON export is the primary integration hook for sys-inspector.
No sys-inspector code is present in this repository.

**Schema version:** `"1.0"` -- included in every export.

**Planned integration points (future):**
- `sys-inspector` standalone mode: embed `selinux-avc-audit-analyzer` as a
  plugin, ingest its JSON output, display denials in the unified report.
- `sys-inspector` client-server mode: ship JSON from remote agents,
  aggregate denial data centrally.
- `sys-inspector` online mode: compare denial fingerprints against a
  known-good baseline fetched from the server.

**Why JSON and not a Python module import?**
- Loose coupling: `selinux-avc-audit-analyzer` remains a standalone tool.
- Language-agnostic: `sys-inspector` can be rewritten or extended without
  changing the parser.
- Versioned schema: breaking changes are detectable by consumers.

---

## 9. Filtering Design

Filters are applied post-grouping, pre-reporting. This means the parser
always reads the full log; filters affect only what is displayed/reported.

| Filter | Applied against |
|---|---|
| `--filter-domain PATTERN` | `group.stype` (regex search) |
| `--filter-ttype PATTERN` | `group.ttype` (regex search) |
| `--min-count N` | `group.count` |
| `--top N` | groups list after count sort, before correction proposal |

Corrections are only proposed for groups that pass all filters.

---

## 10. Color and No-Color Mode

ANSI codes are disabled automatically when stdout is not a terminal
(`not sys.stdout.isatty()`). This ensures clean output when piped to
`grep`, `less`, log files, or CI systems.

`--no-color` forces disable explicitly regardless of terminal detection.

---

## Versioning

Both the wrapper and the Python tool carry independent `VERSION` constants.
The JSON export includes `tool_version` and `schema_version` separately.
This allows the schema to evolve independently of the tool version.

Current versions:
- Wrapper: `1.0.0`
- Python tool: `1.0.0`
- JSON schema: `1.0`
