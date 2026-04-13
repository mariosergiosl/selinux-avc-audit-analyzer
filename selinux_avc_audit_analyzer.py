#!/usr/bin/env python3
# =============================================================================
# FILE        : selinux_avc_audit_analyzer.py
# USAGE       : python3 selinux_avc_audit_analyzer.py [OPTIONS]
# DESCRIPTION : Parses SELinux AVC denial entries from audit.log.
#               Groups denials by process domain, generates a self-contained
#               offline-friendly HTML report and terminal output.
#               Proposes categorized fixes: setsebool, semanage port,
#               semanage fcontext, chcon, and audit2allow (.te module).
#               Interactive mode lets the user select and apply corrections
#               with explicit sudo elevation per action -- never auto-elevates.
# AUTHOR      : Mario Luz
# VERSION     : 1.0.0
# CREATED     : 2026-04-13
# REVISION    : 2026-04-13 - Initial release
# =============================================================================
# DESIGN DECISIONS
# ----------------
# stdlib-only      : Zero external dependencies. Works on RHEL, SLES, Fedora,
#                    Debian, Arch -- any distro with Python 3.6+ and SELinux.
#                    Avoids pip, venv, and network access requirements.
#
# self-contained   : HTML report is a single file with inline CSS/JS.
#                    Portable, offline-friendly, safe to copy across machines.
#                    Compatible with the sys-inspector standalone mode.
#
# sudo model       : Analysis and reading require no root if audit.log is
#                    readable. Applying fixes always requires explicit sudo
#                    per action. The tool never auto-elevates silently.
#                    sudo records the action in the system audit log (pam).
#
# distro-agnostic  : Parser targets the Linux kernel AVC format defined in
#                    the Linux Security Audit (LSA) subsystem, not any
#                    distro-specific wrapper format.
#
# correction order : setsebool (most targeted) -> semanage port -> chcon ->
#                    semanage fcontext -> audit2allow (most permissive, last).
#
# json export      : Structured JSON output for future sys-inspector integration.
#                    Format is stable and versioned.
#
# future           : sys-inspector integration planned. JSON export serves as
#                    the integration hook. No sys-inspector code here yet.
# =============================================================================

import argparse
import collections
import datetime
import html as html_module
import json
import os
import re
import subprocess
import sys
from pathlib import Path


# =============================================================================
# SECTION: Constants
# =============================================================================

TOOL_NAME = "selinux-avc-audit-analyzer"
VERSION   = "1.0.0"
AUTHOR    = "Mario Luz"
REPO_URL  = "https://github.com/mariosergiosl/selinux-avc-audit-analyzer"

DEFAULT_AUDIT_LOG = "/var/log/audit/audit.log"
DEFAULT_HTML_OUT  = "selinux-avc-report.html"
DEFAULT_JSON_OUT  = "selinux-avc-report.json"

# ANSI terminal color codes
C_RESET  = "\033[0m"
C_BOLD   = "\033[1m"
C_DIM    = "\033[2m"
C_RED    = "\033[31m"
C_GREEN  = "\033[32m"
C_YELLOW = "\033[33m"
C_CYAN   = "\033[36m"
C_WHITE  = "\033[37m"

SEP72 = "-" * 72

# Correction category identifiers
CAT_SETSEBOOL         = "setsebool"
CAT_SEMANAGE_PORT     = "semanage_port"
CAT_SEMANAGE_FCONTEXT = "semanage_fcontext"
CAT_CHCON             = "chcon"
CAT_AUDIT2ALLOW       = "audit2allow"

# =============================================================================
# SECTION: Boolean Hints Database
# Each entry: (stype_re, ttype_re, tclass_re, perm_re, [booleans], description)
# All patterns use re.search against the respective field.
# Ordered from most specific to most general.
# =============================================================================

BOOLEAN_HINTS = [
    # --- httpd / Apache / Nginx ---
    (r"httpd_t|nginx_t",
     r".*",
     r"tcp_socket|udp_socket",
     r"name_connect",
     ["httpd_can_network_connect"],
     "Allow httpd/nginx to make outbound network connections"),

    (r"httpd_t|nginx_t",
     r".*",
     r"tcp_socket",
     r"name_bind",
     ["httpd_can_network_connect"],
     "Allow httpd/nginx to bind to network ports"),

    (r"httpd_t",
     r".*sendmail.*|.*postfix.*|.*exim.*|.*qmail.*",
     r"file|lnk_file",
     r"execute|read|open",
     ["httpd_can_sendmail"],
     "Allow Apache to send mail via sendmail/postfix/exim"),

    (r"httpd_t|nginx_t",
     r"user_home_t|user_home_dir_t",
     r"file|dir",
     r"read|write|open|getattr|search",
     ["httpd_enable_homedirs", "httpd_read_user_content"],
     "Allow httpd to access user home directories"),

    (r"httpd_t|nginx_t",
     r"nfs_t",
     r"file|dir",
     r".*",
     ["httpd_use_nfs"],
     "Allow httpd to serve files from NFS-mounted directories"),

    (r"httpd_t|nginx_t",
     r"cifs_t",
     r"file|dir",
     r".*",
     ["httpd_use_cifs"],
     "Allow httpd to serve files from CIFS/Samba-mounted directories"),

    # --- ftpd ---
    (r"ftpd_t",
     r"user_home_t|user_home_dir_t",
     r"file|dir",
     r".*",
     ["ftp_home_dir"],
     "Allow FTP daemon to access user home directories"),

    (r"ftpd_t",
     r".*",
     r"tcp_socket",
     r"name_connect",
     ["ftpd_connect_all_unreserved"],
     "Allow FTP daemon to connect to unreserved ports"),

    # --- Samba / SMB ---
    (r"smbd_t|winbind_t",
     r"user_home_t|user_home_dir_t",
     r"file|dir",
     r".*",
     ["samba_enable_home_dirs"],
     "Allow Samba to share user home directories"),

    (r"smbd_t",
     r".*",
     r"tcp_socket",
     r"name_connect|name_bind",
     ["samba_export_all_rw"],
     "Allow Samba to export directories read-write"),

    # --- SSH ---
    (r"sshd_t",
     r".*",
     r"tcp_socket",
     r"name_bind",
     ["ssh_sysadm_login"],
     "Allow SSH to bind to non-standard ports (also consider semanage port)"),

    # --- Containers (Docker, Podman) ---
    (r"container_t|svirt_lxc_net_t|podman_t",
     r".*",
     r"tcp_socket|udp_socket",
     r"name_connect",
     ["container_connect_any"],
     "Allow containers to make network connections to any port"),

    # --- NFS ---
    (r"nfsd_t",
     r".*",
     r"tcp_socket|udp_socket",
     r"name_bind",
     ["nfs_export_all_rw"],
     "Allow NFS to export directories read-write"),

    (r".*",
     r"nfs_t",
     r"file|dir",
     r".*",
     ["use_nfs_home_dirs"],
     "Allow use of NFS-mounted home directories"),

    # --- MySQL / MariaDB ---
    (r"mysqld_t",
     r".*",
     r"tcp_socket",
     r"name_connect",
     ["mysql_connect_any"],
     "Allow MySQL/MariaDB to make outbound network connections"),

    # --- PostgreSQL ---
    (r"postgresql_t",
     r".*",
     r"tcp_socket",
     r"name_connect",
     ["postgresql_can_rsync"],
     "Allow PostgreSQL to make outbound network connections"),

    # --- rsync ---
    (r"rsync_t",
     r".*",
     r"file|dir",
     r".*",
     ["rsync_full_access"],
     "Allow rsync to access all files and directories"),

    # --- NIS ---
    (r".*",
     r".*",
     r"udp_socket",
     r"name_connect",
     ["nis_enabled"],
     "Enable NIS (Network Information Service) -- apply only if NIS is in use"),
]


# Mapping: (stype_pattern, tclass_pattern) -> suggested relabel type
# Used when proposing chcon / semanage fcontext fixes.
_STYPE_TO_FTYPE = [
    (r"httpd_t|nginx_t",    r"file|dir",    "httpd_sys_content_t"),
    (r"mysqld_t",           r"file|dir",    "mysqld_db_t"),
    (r"postgresql_t",       r"file|dir",    "postgresql_db_t"),
    (r"named_t",            r"file|dir",    "named_cache_t"),
    (r"sshd_t",             r"file",        "sshd_key_t"),
    (r"rsync_t",            r"file|dir",    "public_content_rw_t"),
    (r"smbd_t",             r"file|dir",    "samba_share_t"),
    (r"nfsd_t",             r"file|dir",    "public_content_t"),
    (r"container_t|podman_t|svirt_lxc_net_t", r"file|dir", "container_file_t"),
    (r"ftpd_t",             r"file|dir",    "public_content_t"),
]


# =============================================================================
# SECTION: Data Model -- AVCEntry and AVCGroup
# =============================================================================

class AVCEntry:
    """Represents a single parsed AVC denial line from audit.log."""

    __slots__ = [
        "timestamp", "action", "perms", "pid", "comm",
        "path", "name", "dev", "dest",
        "scontext", "tcontext", "tclass", "permissive",
        "raw", "stype", "ttype",
    ]

    def __init__(self):
        self.timestamp  = ""
        self.action     = "denied"
        self.perms      = []
        self.pid        = ""
        self.comm       = ""
        self.path       = ""
        self.name       = ""
        self.dev        = ""
        self.dest       = ""
        self.scontext   = ""
        self.tcontext   = ""
        self.tclass     = ""
        self.permissive = "0"
        self.raw        = ""
        self.stype      = ""
        self.ttype      = ""

    def group_key(self):
        """Return a hashable key for grouping equivalent denials."""
        return (self.stype, self.ttype, self.tclass, tuple(sorted(self.perms)))


class AVCGroup:
    """Aggregated set of equivalent AVC entries sharing the same group_key."""

    def __init__(self, key, first_entry):
        self.key         = key
        self.stype       = first_entry.stype
        self.ttype       = first_entry.ttype
        self.tclass      = first_entry.tclass
        self.perms       = list(first_entry.perms)
        self.count       = 1
        self.comms       = {first_entry.comm} if first_entry.comm else set()
        self.paths       = set()
        self.dests       = set()
        self.permissive  = first_entry.permissive
        self.first_ts    = first_entry.timestamp
        self.last_ts     = first_entry.timestamp
        self.raw_entries = [first_entry.raw]

        if first_entry.path:
            self.paths.add(first_entry.path)
        elif first_entry.name:
            self.paths.add(first_entry.name)
        if first_entry.dest:
            self.dests.add(first_entry.dest)

    def add_entry(self, entry):
        self.count += 1
        if entry.comm:
            self.comms.add(entry.comm)
        if entry.path:
            self.paths.add(entry.path)
        elif entry.name:
            self.paths.add(entry.name)
        if entry.dest:
            self.dests.add(entry.dest)
        if entry.timestamp > self.last_ts:
            self.last_ts = entry.timestamp
        if entry.timestamp < self.first_ts:
            self.first_ts = entry.timestamp
        if len(self.raw_entries) < 10:
            self.raw_entries.append(entry.raw)


# =============================================================================
# SECTION: Audit Log Parser
# =============================================================================

# Main AVC line pattern -- matches the kernel LSA AVC format
_AVC_LINE_RE = re.compile(
    r"type=AVC\s+msg=audit\((?P<timestamp>[^)]+)\):\s+"
    r"avc:\s+(?P<action>denied|granted)\s+"
    r"\{\s*(?P<perms>[^}]+?)\s*\}\s+for\s+"
    r"(?P<fields>.+)$"
)

# key=value or key="quoted value" extractor
_FIELD_RE = re.compile(r'(\w+)=(?:"([^"]*)"|([\S]*))')


def _parse_context_type(context):
    """
    NAME        : _parse_context_type
    DESCRIPTION : Extract the SELinux type from a security context string.
                  Standard format: user:role:type:level
                  Example: system_u:system_r:httpd_t:s0 -> httpd_t
    PARAMETER   : context (str) - full SELinux security context string
    RETURNS     : str - the type component, or the original string if unparseable
    """
    parts = context.split(":")
    if len(parts) >= 3:
        return parts[2]
    return context


def parse_audit_log(log_path, only_denied=True, include_permissive=False):
    """
    NAME        : parse_audit_log
    DESCRIPTION : Read and parse an audit log file, returning AVCEntry objects.
                  Uses the kernel LSA AVC format -- distro-agnostic.
    PARAMETER   : log_path          (str)  - path to the audit log file
                  only_denied       (bool) - skip 'granted' entries if True
                  include_permissive (bool) - include permissive=1 entries if True
    RETURNS     : list of AVCEntry
    """
    entries = []

    try:
        with open(log_path, "r", errors="replace") as fh:
            for line in fh:
                line = line.rstrip()
                if "avc:" not in line:
                    continue

                m = _AVC_LINE_RE.search(line)
                if not m:
                    continue

                entry           = AVCEntry()
                entry.raw       = line
                entry.timestamp = m.group("timestamp")
                entry.action    = m.group("action")
                entry.perms     = m.group("perms").split()

                if only_denied and entry.action != "denied":
                    continue

                fields = {}
                for fm in _FIELD_RE.finditer(m.group("fields")):
                    key = fm.group(1)
                    val = fm.group(2) if fm.group(2) is not None else fm.group(3)
                    fields[key] = val

                entry.pid        = fields.get("pid", "")
                entry.comm       = fields.get("comm", "")
                entry.path       = fields.get("path", "")
                entry.name       = fields.get("name", "")
                entry.dev        = fields.get("dev", "")
                entry.dest       = fields.get("dest", "")
                entry.scontext   = fields.get("scontext", "")
                entry.tcontext   = fields.get("tcontext", "")
                entry.tclass     = fields.get("tclass", "")
                entry.permissive = fields.get("permissive", "0")

                if not include_permissive and entry.permissive == "1":
                    continue

                entry.stype = _parse_context_type(entry.scontext)
                entry.ttype = _parse_context_type(entry.tcontext)

                entries.append(entry)

    except PermissionError:
        _err(
            "Cannot read {0}. "
            "Try running with: sudo {1} --log {0}".format(
                log_path, TOOL_NAME
            )
        )
        sys.exit(1)
    except FileNotFoundError:
        _err("File not found: {0}".format(log_path))
        sys.exit(1)

    return entries


def group_entries(entries):
    """
    NAME        : group_entries
    DESCRIPTION : Aggregate AVCEntry objects into AVCGroup objects.
                  Groups share the same (stype, ttype, tclass, perms) key.
    PARAMETER   : entries (list of AVCEntry)
    RETURNS     : list of AVCGroup sorted by occurrence count, descending
    """
    groups = {}
    for entry in entries:
        key = entry.group_key()
        if key in groups:
            groups[key].add_entry(entry)
        else:
            groups[key] = AVCGroup(key, entry)

    return sorted(groups.values(), key=lambda g: g.count, reverse=True)


# =============================================================================
# SECTION: Correction Proposer
# =============================================================================

class Correction:
    """A proposed fix for an AVC group."""

    def __init__(self, category, command, description,
                 risk="low", requires_root=True, explanation=""):
        self.category      = category
        self.command       = command
        self.description   = description
        self.risk          = risk          # low | medium | high
        self.requires_root = requires_root
        self.explanation   = explanation


def _propose_setsebool(group):
    """
    NAME        : _propose_setsebool
    DESCRIPTION : Match the AVC group against BOOLEAN_HINTS and produce
                  setsebool -P corrections for each matching boolean.
    PARAMETER   : group (AVCGroup)
    RETURNS     : list of Correction
    """
    results  = []
    perm_str = " ".join(group.perms)
    seen     = set()

    for (stype_pat, ttype_pat, tclass_pat, perm_pat,
         booleans, desc) in BOOLEAN_HINTS:
        if not re.search(stype_pat, group.stype):
            continue
        if not re.search(ttype_pat, group.ttype):
            continue
        if not re.search(tclass_pat, group.tclass):
            continue
        if not re.search(perm_pat, perm_str):
            continue

        if not booleans:
            results.append(Correction(
                category=CAT_SETSEBOOL,
                command="# {0}".format(desc),
                description=desc,
                risk="low",
                requires_root=False,
                explanation="Informational hint -- no single boolean covers this case. "
                            "Consider semanage port or audit2allow."
            ))
            continue

        for b in booleans:
            if b in seen:
                continue
            seen.add(b)
            results.append(Correction(
                category=CAT_SETSEBOOL,
                command="setsebool -P {0} 1".format(b),
                description="Enable boolean: {0}".format(b),
                risk="medium",
                requires_root=True,
                explanation=desc
            ))

    return results


def _propose_semanage_port(group):
    """
    NAME        : _propose_semanage_port
    DESCRIPTION : Generate semanage port corrections when the denial
                  involves a socket class and a destination port is known.
    PARAMETER   : group (AVCGroup)
    RETURNS     : list of Correction
    """
    results   = []
    is_socket = bool(re.search(r"tcp_socket|udp_socket", group.tclass))
    has_port  = bool(group.dests)

    if not (is_socket and has_port):
        return results

    proto = "tcp" if "tcp" in group.tclass else "udp"

    for port in sorted(group.dests):
        if not port.isdigit():
            continue
        results.append(Correction(
            category=CAT_SEMANAGE_PORT,
            command="semanage port -a -t {ttype} -p {proto} {port}".format(
                ttype=group.ttype, proto=proto, port=port
            ),
            description="Label port {0}/{1} with type {2}".format(
                port, proto, group.ttype),
            risk="low",
            requires_root=True,
            explanation=(
                "Permanently label port {port}/{proto} as '{ttype}' so that "
                "'{stype}' can connect to it without a custom policy module. "
                "Survives reboots."
            ).format(
                port=port, proto=proto,
                ttype=group.ttype, stype=group.stype
            )
        ))

    return results


def _infer_target_ftype(stype, tclass):
    """
    NAME        : _infer_target_ftype
    DESCRIPTION : Infer a plausible SELinux file type for relabeling
                  based on the source domain and target object class.
    PARAMETER   : stype  (str) - source SELinux type
                  tclass (str) - target object class
    RETURNS     : str or None - suggested type, or None if unknown
    """
    for (s_pat, c_pat, suggested) in _STYPE_TO_FTYPE:
        if re.search(s_pat, stype) and re.search(c_pat, tclass):
            return suggested
    return None


def _propose_fcontext(group):
    """
    NAME        : _propose_fcontext
    DESCRIPTION : Generate chcon (temporary) and semanage fcontext (permanent)
                  corrections when the denial involves a file/dir class and
                  specific paths are recorded in the group.
    PARAMETER   : group (AVCGroup)
    RETURNS     : list of Correction
    """
    results  = []
    is_file  = bool(re.search(
        r"file|dir|lnk_file|sock_file|fifo_file", group.tclass))

    if not is_file:
        return results

    suggested = _infer_target_ftype(group.stype, group.tclass)
    if not suggested:
        return results

    for path in sorted(group.paths)[:3]:
        if not path:
            continue

        results.append(Correction(
            category=CAT_CHCON,
            command="chcon -t {ftype} {path}".format(
                ftype=suggested, path=path),
            description="Temporarily relabel {0} to {1}".format(
                path, suggested),
            risk="low",
            requires_root=True,
            explanation=(
                "Temporary relabel -- lost on restorecon or full system relabel. "
                "Use semanage fcontext below for a permanent fix. "
                "If write access is needed, consider httpd_sys_rw_content_t instead."
            )
        ))

        results.append(Correction(
            category=CAT_SEMANAGE_FCONTEXT,
            command=(
                "semanage fcontext -a -t {ftype} '{path}(/.*)?'; "
                "restorecon -Rv {path}"
            ).format(ftype=suggested, path=path),
            description="Permanently relabel {0} as {1}".format(
                path, suggested),
            risk="low",
            requires_root=True,
            explanation=(
                "Updates the SELinux file context database and relabels the path. "
                "Survives restorecon and system relabels."
            )
        ))

    return results


def _propose_audit2allow(group):
    """
    NAME        : _propose_audit2allow
    DESCRIPTION : Generate an audit2allow-based correction as the fallback.
                  Always appended last because it is the most permissive option.
                  The grep pattern targets the source type to extract relevant lines.
    PARAMETER   : group (AVCGroup)
    RETURNS     : list of Correction (single item)
    """
    module_name = "local_{0}".format(
        re.sub(r"[^a-z0-9]", "_", group.stype.lower().rstrip("_"))
    )

    grep_pat = "avc:.*denied.*{0}".format(re.escape(group.stype))

    cmd = (
        "grep '{pat}' /var/log/audit/audit.log | "
        "audit2allow -M {mod} && "
        "semodule -i {mod}.pp"
    ).format(pat=grep_pat, mod=module_name)

    explanation = (
        "Generate a custom policy module '{mod}' that allows the denied access. "
        "audit2allow produces a .te source and compiles it to a binary .pp package. "
        "Review '{mod}.te' BEFORE loading with semodule to understand what is permitted. "
        "This is the most permissive fix -- prefer setsebool or semanage when available."
    ).format(mod=module_name)

    return [Correction(
        category=CAT_AUDIT2ALLOW,
        command=cmd,
        description="Generate and install policy module: {0}".format(module_name),
        risk="medium",
        requires_root=True,
        explanation=explanation
    )]


def propose_corrections(group):
    """
    NAME        : propose_corrections
    DESCRIPTION : Build a prioritized list of Correction proposals for an
                  AVCGroup. Order: setsebool -> semanage_port -> chcon ->
                  semanage_fcontext -> audit2allow (fallback, most permissive).
    PARAMETER   : group (AVCGroup)
    RETURNS     : list of Correction
    """
    corrections = []
    corrections.extend(_propose_setsebool(group))
    corrections.extend(_propose_semanage_port(group))
    corrections.extend(_propose_fcontext(group))
    corrections.extend(_propose_audit2allow(group))
    return corrections


# =============================================================================
# SECTION: Terminal Reporter
# =============================================================================

def _err(msg):
    """Print a bold red error to stderr."""
    print("{0}{1}ERROR{2}: {3}".format(
        C_BOLD, C_RED, C_RESET, msg), file=sys.stderr)


def _cat_color(cat):
    return {
        CAT_SETSEBOOL:         C_GREEN,
        CAT_SEMANAGE_PORT:     C_CYAN,
        CAT_SEMANAGE_FCONTEXT: C_CYAN,
        CAT_CHCON:             C_YELLOW,
        CAT_AUDIT2ALLOW:       C_RED,
    }.get(cat, C_WHITE)


def _risk_color(risk):
    return {
        "low":    C_GREEN,
        "medium": C_YELLOW,
        "high":   C_RED,
    }.get(risk, C_WHITE)


def print_summary(groups, log_path):
    """
    NAME        : print_summary
    DESCRIPTION : Print the analysis summary header to the terminal.
    PARAMETER   : groups   (list of AVCGroup)
                  log_path (str)
    """
    total     = sum(g.count for g in groups)
    domains   = len(set(g.stype for g in groups))
    permissive = sum(g.count for g in groups if g.permissive == "1")
    now       = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print()
    print("{b}{sep}{r}".format(b=C_BOLD, sep=SEP72, r=C_RESET))
    print("{b}{c}  {tool}  v{ver}{r}".format(
        b=C_BOLD, c=C_CYAN, tool=TOOL_NAME, ver=VERSION, r=C_RESET))
    print("{b}{sep}{r}".format(b=C_BOLD, sep=SEP72, r=C_RESET))
    print("  Log source   : {0}".format(log_path))
    print("  Analyzed at  : {0}".format(now))
    print("  Total denials: {b}{n}{r}".format(b=C_BOLD, n=total, r=C_RESET))
    print("  Unique groups: {b}{n}{r}".format(b=C_BOLD, n=len(groups), r=C_RESET))
    print("  Source domains: {0}".format(domains))
    print("  Permissive   : {0}".format(permissive))
    print("{b}{sep}{r}".format(b=C_BOLD, sep=SEP72, r=C_RESET))


def print_groups(groups, corrections_map, verbose=False):
    """
    NAME        : print_groups
    DESCRIPTION : Print each AVC group with its proposed corrections.
    PARAMETER   : groups          (list of AVCGroup)
                  corrections_map (dict: group_key -> list of Correction)
                  verbose         (bool) - include raw AVC entries if True
    """
    for i, group in enumerate(groups, start=1):
        perm_tag = ""
        if group.permissive == "1":
            perm_tag = "  {d}[PERMISSIVE]{r}".format(d=C_DIM, r=C_RESET)

        print()
        print("{b}[{i}] {src} -> {tgt} ({cls}){r}{pt}".format(
            b=C_BOLD, i=i,
            src=group.stype, tgt=group.ttype, cls=group.tclass,
            r=C_RESET, pt=perm_tag
        ))
        print("    Permissions : {0}".format(" ".join(group.perms)))
        print("    Count       : {0}".format(group.count))
        print("    Processes   : {0}".format(
            ", ".join(sorted(group.comms)[:5])))
        if group.paths:
            print("    Paths       : {0}".format(
                ", ".join(sorted(group.paths)[:3])))
        if group.dests:
            print("    Dest ports  : {0}".format(
                ", ".join(sorted(group.dests)[:5])))

        corrs = corrections_map.get(group.key, [])
        if corrs:
            print("    {b}Proposed fixes:{r}".format(b=C_BOLD, r=C_RESET))
            for j, c in enumerate(corrs, start=1):
                print("      [{j}] {cc}[{cat}]{r} [{rc}{risk}{r}]  {desc}".format(
                    j=j,
                    cc=_cat_color(c.category), cat=c.category.upper(), r=C_RESET,
                    rc=_risk_color(c.risk), risk=c.risk,
                    desc=c.description
                ))
                print("            {d}$ {cmd}{r}".format(
                    d=C_DIM, cmd=c.command, r=C_RESET))

        if verbose and group.raw_entries:
            print("    {d}Raw samples:{r}".format(d=C_DIM, r=C_RESET))
            for raw in group.raw_entries[:3]:
                print("      {d}{line}{r}".format(
                    d=C_DIM, line=raw[:120], r=C_RESET))

    print()
    print("{b}{sep}{r}".format(b=C_BOLD, sep=SEP72, r=C_RESET))


# =============================================================================
# SECTION: HTML Report Generator
# =============================================================================

_HTML_CSS = """
:root {
    --bg:        #0f1117;
    --bg2:       #1a1d27;
    --bg3:       #22263a;
    --border:    #2e3350;
    --text:      #c9d1d9;
    --muted:     #6e7681;
    --accent:    #58a6ff;
    --green:     #3fb950;
    --yellow:    #d29922;
    --red:       #f85149;
    --cyan:      #39c5cf;
    --purple:    #bc8cff;
    --badge-bg:  #21262d;
    --code-bg:   #0d1117;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
    background: var(--bg);
    color: var(--text);
    font-family: 'Segoe UI', system-ui, sans-serif;
    font-size: 14px;
    line-height: 1.6;
}
a { color: var(--accent); }
header {
    background: var(--bg2);
    border-bottom: 1px solid var(--border);
    padding: 14px 28px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    position: sticky;
    top: 0;
    z-index: 100;
    gap: 12px;
}
header h1 { font-size: 1.1rem; color: var(--accent); white-space: nowrap; }
header .meta { color: var(--muted); font-size: 0.82rem; text-align: right; }
.searchbar {
    background: var(--bg2);
    border-bottom: 1px solid var(--border);
    padding: 8px 28px;
    position: sticky;
    top: 51px;
    z-index: 99;
    display: flex;
    align-items: center;
    gap: 10px;
}
#searchInput {
    flex: 1;
    background: var(--bg3);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--text);
    padding: 5px 12px;
    font-size: 14px;
    outline: none;
}
#searchInput:focus { border-color: var(--accent); }
.search-label { color: var(--muted); font-size: 0.82rem; white-space: nowrap; }
.statsrow {
    display: flex;
    gap: 16px;
    padding: 14px 28px;
    background: var(--bg2);
    border-bottom: 1px solid var(--border);
    flex-wrap: wrap;
}
.stat-card {
    background: var(--bg3);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 16px;
    text-align: center;
    min-width: 110px;
}
.stat-card .val {
    font-size: 1.6rem;
    font-weight: bold;
    color: var(--accent);
    line-height: 1.2;
}
.stat-card .lbl {
    font-size: 0.72rem;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.05em;
}
main { padding: 20px 28px; }
.group-card {
    background: var(--bg2);
    border: 1px solid var(--border);
    border-radius: 10px;
    margin-bottom: 12px;
    overflow: hidden;
}
.group-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 10px 16px;
    cursor: pointer;
    user-select: none;
    gap: 12px;
}
.group-header:hover { background: var(--bg3); }
.group-title {
    font-family: 'Cascadia Code', 'Fira Code', monospace;
    font-size: 0.92rem;
    color: var(--accent);
    word-break: break-all;
}
.group-meta { display: flex; gap: 6px; align-items: center; flex-wrap: wrap; }
.badge {
    background: var(--badge-bg);
    border: 1px solid var(--border);
    border-radius: 20px;
    padding: 2px 9px;
    font-size: 0.72rem;
    white-space: nowrap;
}
.badge.cnt        { color: var(--accent);  }
.badge.permissive { color: var(--yellow);  }
.chevron { color: var(--muted); transition: transform 0.2s; font-size: 1rem; }
.chevron.open { transform: rotate(90deg); }
.group-body { display: none; padding: 0 16px 16px; border-top: 1px solid var(--border); }
.group-body.open { display: block; }
.info-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
    gap: 8px;
    margin: 12px 0;
}
.info-item label {
    display: block;
    font-size: 0.7rem;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin-bottom: 1px;
}
.info-item span {
    font-family: monospace;
    font-size: 0.85rem;
    word-break: break-all;
}
.section-title {
    font-size: 0.75rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
    border-top: 1px solid var(--border);
    padding-top: 10px;
    margin: 12px 0 8px;
}
.correction {
    background: var(--bg3);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px;
    margin-bottom: 7px;
}
.corr-header {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 5px;
    flex-wrap: wrap;
}
.cat-badge {
    font-size: 0.7rem;
    padding: 2px 7px;
    border-radius: 4px;
    font-weight: bold;
    text-transform: uppercase;
    white-space: nowrap;
}
.cat-setsebool         { background:#1a3a1a; color:var(--green);  border:1px solid var(--green);  }
.cat-semanage_port     { background:#0d2a3a; color:var(--cyan);   border:1px solid var(--cyan);   }
.cat-semanage_fcontext { background:#0d2a3a; color:var(--cyan);   border:1px solid var(--cyan);   }
.cat-chcon             { background:#3a2a00; color:var(--yellow); border:1px solid var(--yellow); }
.cat-audit2allow       { background:#3a0a0a; color:var(--red);    border:1px solid var(--red);    }
.risk-low    { color: var(--green);  font-size: 0.78rem; }
.risk-medium { color: var(--yellow); font-size: 0.78rem; }
.risk-high   { color: var(--red);    font-size: 0.78rem; }
.corr-desc { font-size: 0.85rem; }
.cmd-block {
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 5px;
    padding: 6px 10px;
    font-family: monospace;
    font-size: 0.84rem;
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 8px;
    margin-top: 5px;
}
.cmd-text { flex: 1; color: #e2e8f0; word-break: break-all; }
.copy-btn {
    background: var(--bg3);
    border: 1px solid var(--border);
    border-radius: 4px;
    color: var(--muted);
    cursor: pointer;
    font-size: 0.72rem;
    padding: 2px 7px;
    white-space: nowrap;
    flex-shrink: 0;
}
.copy-btn:hover { color: var(--accent); border-color: var(--accent); }
.corr-expl { font-size: 0.8rem; color: var(--muted); margin-top: 4px; }
.raw-toggle {
    background: none;
    border: none;
    color: var(--muted);
    cursor: pointer;
    font-size: 0.78rem;
    padding: 4px 0 0;
    text-decoration: underline;
}
.raw-toggle:hover { color: var(--accent); }
.raw-block {
    display: none;
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 5px;
    padding: 6px 10px;
    font-family: monospace;
    font-size: 0.76rem;
    color: var(--muted);
    white-space: pre-wrap;
    word-break: break-all;
    margin-top: 6px;
    max-height: 180px;
    overflow-y: auto;
}
.no-results { text-align: center; padding: 48px; color: var(--muted); }
footer {
    border-top: 1px solid var(--border);
    padding: 14px 28px;
    color: var(--muted);
    font-size: 0.76rem;
    text-align: center;
    margin-top: 24px;
}
"""

_HTML_JS = """
(function() {
    // Collapse/expand group cards
    document.querySelectorAll('.group-header').forEach(function(hdr) {
        hdr.addEventListener('click', function() {
            var body    = hdr.nextElementSibling;
            var chevron = hdr.querySelector('.chevron');
            body.classList.toggle('open');
            chevron.classList.toggle('open');
        });
    });

    // Raw entries toggle
    document.querySelectorAll('.raw-toggle').forEach(function(btn) {
        btn.addEventListener('click', function(e) {
            e.stopPropagation();
            var block = btn.nextElementSibling;
            var open  = block.style.display === 'block';
            block.style.display = open ? 'none' : 'block';
            btn.textContent     = open ? 'show raw entries' : 'hide raw entries';
        });
    });

    // Copy command to clipboard
    window.copyCmd = function(b64, btn) {
        var text = atob(b64);
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(function() {
                var orig = btn.textContent;
                btn.textContent = 'copied!';
                setTimeout(function() { btn.textContent = orig; }, 1500);
            });
        } else {
            var ta = document.createElement('textarea');
            ta.value = text; ta.style.cssText = 'position:fixed;opacity:0';
            document.body.appendChild(ta);
            ta.select();
            document.execCommand('copy');
            document.body.removeChild(ta);
            var orig = btn.textContent;
            btn.textContent = 'copied!';
            setTimeout(function() { btn.textContent = orig; }, 1500);
        }
    };

    // Full-text search / filter
    var searchInput = document.getElementById('searchInput');
    if (searchInput) {
        searchInput.addEventListener('input', function() {
            var q = searchInput.value.toLowerCase();
            var visible = 0;
            document.querySelectorAll('.group-card').forEach(function(card) {
                var match = card.textContent.toLowerCase().includes(q);
                card.style.display = match ? '' : 'none';
                if (match) visible++;
            });
            var nr = document.getElementById('noResults');
            if (nr) nr.style.display = (visible === 0) ? '' : 'none';
        });
    }

    // Open first card by default
    var firstBody    = document.querySelector('.group-body');
    var firstChevron = document.querySelector('.chevron');
    if (firstBody)    firstBody.classList.add('open');
    if (firstChevron) firstChevron.classList.add('open');
})();
"""


def _h(text):
    """HTML-escape a value."""
    return html_module.escape(str(text))


def _b64(text):
    """Base64-encode a string for safe embedding in HTML onclick attributes."""
    import base64
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def generate_html_report(groups, corrections_map, log_path, output_path):
    """
    NAME        : generate_html_report
    DESCRIPTION : Write a self-contained, offline-friendly HTML report.
                  All CSS and JS are inline. No external resources required.
    PARAMETER   : groups          (list of AVCGroup)
                  corrections_map (dict: group_key -> list of Correction)
                  log_path        (str)
                  output_path     (str)
    """
    total      = sum(g.count for g in groups)
    domains    = len(set(g.stype for g in groups))
    now        = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    hostname   = _get_hostname()

    cards = []
    for i, group in enumerate(groups, start=1):
        corrs = corrections_map.get(group.key, [])
        perm_badge = (
            '<span class="badge permissive">PERMISSIVE</span>'
            if group.permissive == "1" else ""
        )

        info_grid = """<div class="info-grid">
            <div class="info-item"><label>Source type (scontext)</label>
                <span>{stype}</span></div>
            <div class="info-item"><label>Target type (tcontext)</label>
                <span>{ttype}</span></div>
            <div class="info-item"><label>Target class</label>
                <span>{tclass}</span></div>
            <div class="info-item"><label>Permissions denied</label>
                <span>{perms}</span></div>
            <div class="info-item"><label>Processes (comm)</label>
                <span>{comms}</span></div>
            <div class="info-item"><label>Paths</label>
                <span>{paths}</span></div>
            <div class="info-item"><label>Dest ports</label>
                <span>{dests}</span></div>
            <div class="info-item"><label>First seen</label>
                <span>{first}</span></div>
            <div class="info-item"><label>Last seen</label>
                <span>{last}</span></div>
        </div>""".format(
            stype=_h(group.stype),
            ttype=_h(group.ttype),
            tclass=_h(group.tclass),
            perms=_h(" ".join(group.perms)),
            comms=_h(", ".join(sorted(group.comms)[:5]) or "-"),
            paths=_h(", ".join(sorted(group.paths)[:3]) or "-"),
            dests=_h(", ".join(sorted(group.dests)[:5]) or "-"),
            first=_h(group.first_ts),
            last=_h(group.last_ts),
        )

        corr_html = ""
        if corrs:
            parts = ['<div class="section-title">Proposed Corrections</div>']
            for c in corrs:
                expl_html = (
                    '<div class="corr-expl">{0}</div>'.format(_h(c.explanation))
                    if c.explanation else ""
                )
                parts.append("""<div class="correction">
    <div class="corr-header">
        <span class="cat-badge cat-{cat}">{CAT}</span>
        <span class="risk-{risk}">risk: {risk}</span>
        <span class="corr-desc">{desc}</span>
    </div>
    <div class="cmd-block">
        <span class="cmd-text">{cmd}</span>
        <button class="copy-btn" onclick="copyCmd('{b64}', this)">copy</button>
    </div>
    {expl}
</div>""".format(
                    cat=c.category,
                    CAT=_h(c.category.upper()),
                    risk=_h(c.risk),
                    desc=_h(c.description),
                    cmd=_h(c.command),
                    b64=_b64(c.command),
                    expl=expl_html,
                ))
            corr_html = "\n".join(parts)

        raw_html = ""
        if group.raw_entries:
            raw_lines = "\n".join(_h(r) for r in group.raw_entries[:10])
            raw_html = (
                '<div class="section-title">Raw Entries</div>'
                '<button class="raw-toggle">show raw entries</button>'
                '<pre class="raw-block">{0}</pre>'.format(raw_lines)
            )

        cards.append("""<div class="group-card">
    <div class="group-header">
        <div class="group-title">{stype} &#8594; {ttype} &nbsp;({tclass})</div>
        <div class="group-meta">
            <span class="badge cnt">{count} hits</span>
            {pbadge}
            <span class="chevron">&#9658;</span>
        </div>
    </div>
    <div class="group-body">
        {info}
        {corrs}
        {raw}
    </div>
</div>""".format(
            stype=_h(group.stype),
            ttype=_h(group.ttype),
            tclass=_h(group.tclass),
            count=group.count,
            pbadge=perm_badge,
            info=info_grid,
            corrs=corr_html,
            raw=raw_html,
        ))

    html = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SELinux AVC Report - {host}</title>
<style>{css}</style>
</head>
<body>
<header>
    <h1>&#128274; SELinux AVC Audit Report</h1>
    <div class="meta">{host} &bull; {date} &bull; {tool} v{ver}</div>
</header>
<div class="searchbar">
    <span class="search-label">Filter:</span>
    <input id="searchInput" type="text"
        placeholder="domain, type, path, class, permission..." />
</div>
<div class="statsrow">
    <div class="stat-card"><div class="val">{total}</div>
        <div class="lbl">Total Denials</div></div>
    <div class="stat-card"><div class="val">{ngroups}</div>
        <div class="lbl">Unique Groups</div></div>
    <div class="stat-card"><div class="val">{ndomains}</div>
        <div class="lbl">Source Domains</div></div>
    <div class="stat-card"><div class="val">{logname}</div>
        <div class="lbl">Log Source</div></div>
</div>
<main>
{cards}
<div id="noResults" class="no-results" style="display:none">
    No groups match the current filter.
</div>
</main>
<footer>
    Generated by <strong>{tool}</strong> v{ver} &mdash;
    Author: {author} &mdash;
    <a href="{repo}">{repo}</a>
</footer>
<script>{js}</script>
</body>
</html>""".format(
        host=_h(hostname),
        date=_h(now),
        tool=TOOL_NAME,
        ver=VERSION,
        total=total,
        ngroups=len(groups),
        ndomains=domains,
        logname=_h(Path(log_path).name),
        cards="\n".join(cards),
        css=_HTML_CSS,
        js=_HTML_JS,
        author=_h(AUTHOR),
        repo=_h(REPO_URL),
    )

    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write(html)

    print("{g}HTML report written: {path}{r}".format(
        g=C_GREEN, path=output_path, r=C_RESET))


def _get_hostname():
    """Return system hostname or 'unknown' on failure."""
    try:
        return os.uname().nodename
    except Exception:
        return "unknown"


# =============================================================================
# SECTION: JSON Exporter (sys-inspector integration hook)
# =============================================================================

def export_json(groups, corrections_map, output_path):
    """
    NAME        : export_json
    DESCRIPTION : Export the full analysis as a structured JSON file.
                  Serves as the integration hook for sys-inspector.
                  The schema is versioned for forward compatibility.
    PARAMETER   : groups          (list of AVCGroup)
                  corrections_map (dict: group_key -> list of Correction)
                  output_path     (str)
    """
    data = {
        "schema_version": "1.0",
        "tool":           TOOL_NAME,
        "tool_version":   VERSION,
        "generated_at":   datetime.datetime.now().isoformat(),
        "hostname":       _get_hostname(),
        "groups": []
    }

    for group in groups:
        corrs = corrections_map.get(group.key, [])
        data["groups"].append({
            "stype":       group.stype,
            "ttype":       group.ttype,
            "tclass":      group.tclass,
            "perms":       group.perms,
            "count":       group.count,
            "comms":       sorted(group.comms),
            "paths":       sorted(group.paths),
            "dests":       sorted(group.dests),
            "permissive":  group.permissive,
            "first_ts":    group.first_ts,
            "last_ts":     group.last_ts,
            "corrections": [
                {
                    "category":      c.category,
                    "command":       c.command,
                    "description":   c.description,
                    "risk":          c.risk,
                    "requires_root": c.requires_root,
                    "explanation":   c.explanation,
                }
                for c in corrs
            ]
        })

    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)

    print("{g}JSON export written: {path}{r}".format(
        g=C_GREEN, path=output_path, r=C_RESET))


# =============================================================================
# SECTION: Interactive Applicator
# =============================================================================

def _run_with_sudo(command, dry_run=False):
    """
    NAME        : _run_with_sudo
    DESCRIPTION : Execute a shell command via explicit sudo after user
                  confirmation. Never auto-elevates silently.
                  sudo logs the action in the system audit trail (pam_unix).
    PARAMETER   : command (str)  - shell command string to execute
                  dry_run (bool) - if True, print but do not execute
    RETURNS     : bool - True on success or dry_run, False otherwise
    """
    print()
    print("{b}Command to execute as root:{r}".format(b=C_BOLD, r=C_RESET))
    print("  {y}$ sudo sh -c '{cmd}'{r}".format(y=C_YELLOW, cmd=command, r=C_RESET))
    print()

    if dry_run:
        print("{d}[DRY RUN] Command printed but not executed.{r}".format(
            d=C_DIM, r=C_RESET))
        return True

    try:
        answer = input(
            "{b}Confirm execution? (yes / no): {r}".format(b=C_BOLD, r=C_RESET)
        ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\nAborted.")
        return False

    if answer not in ("yes", "y"):
        print("{d}Skipped.{r}".format(d=C_DIM, r=C_RESET))
        return False

    try:
        result = subprocess.run(["sudo", "sh", "-c", command], check=False)
        if result.returncode == 0:
            print("{g}Success.{r}".format(g=C_GREEN, r=C_RESET))
            return True
        print("{re}Command exited with code {code}.{r}".format(
            re=C_RED, code=result.returncode, r=C_RESET))
        return False
    except FileNotFoundError:
        print("{re}sudo not found. Run this tool as root or install sudo.{r}".format(
            re=C_RED, r=C_RESET))
        return False
    except KeyboardInterrupt:
        print("\nAborted.")
        return False


def interactive_mode(groups, corrections_map, dry_run=False):
    """
    NAME        : interactive_mode
    DESCRIPTION : Present a numbered master list of all proposed corrections,
                  let the user select which to apply (numbers, ranges, 'all'),
                  and execute each via explicit sudo confirmation.
    PARAMETER   : groups          (list of AVCGroup)
                  corrections_map (dict: group_key -> list of Correction)
                  dry_run         (bool)
    """
    print()
    print("{b}{c}  INTERACTIVE MODE{r}".format(b=C_BOLD, c=C_CYAN, r=C_RESET))
    print("{b}{sep}{r}".format(b=C_BOLD, sep=SEP72, r=C_RESET))
    print("{d}All corrections require explicit sudo confirmation.{r}".format(
        d=C_DIM, r=C_RESET))
    print("{d}Each sudo call is recorded in the system audit log.{r}".format(
        d=C_DIM, r=C_RESET))
    print("{d}Analysis (read-only) was performed without privilege elevation.{r}".format(
        d=C_DIM, r=C_RESET))
    print()

    # Build a flat indexed list
    flat = []
    for group in groups:
        for c in corrections_map.get(group.key, []):
            flat.append((group, c))

    if not flat:
        print("No corrections available.")
        return

    for idx, (group, corr) in enumerate(flat, start=1):
        print("{b}{idx:3d}{r}. [{cc}{cat}{r}] [{rc}{risk}{r}]".format(
            b=C_BOLD, idx=idx, r=C_RESET,
            cc=_cat_color(corr.category), cat=corr.category.upper(),
            rc=_risk_color(corr.risk),    risk=corr.risk,
        ))
        print("     Domain  : {0} -> {1} ({2})".format(
            group.stype, group.ttype, group.tclass))
        print("     Action  : {0}".format(corr.description))
        print("     Command : {d}{cmd}{r}".format(
            d=C_DIM, cmd=corr.command, r=C_RESET))
        print()

    print("{b}{sep}{r}".format(b=C_BOLD, sep=SEP72, r=C_RESET))
    print("Enter numbers to apply (comma-separated, ranges with -, or 'all')")
    print("Examples: 1,3,5   or   1-4   or   all   or   q to quit")
    print()

    try:
        selection = input("{b}> {r}".format(b=C_BOLD, r=C_RESET)).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\nAborted.")
        return

    if selection in ("q", "quit", "exit", ""):
        print("Exiting interactive mode.")
        return

    chosen = []
    if selection == "all":
        chosen = list(range(len(flat)))
    else:
        for part in selection.split(","):
            part = part.strip()
            if "-" in part and not part.startswith("-"):
                try:
                    lo, hi = part.split("-", 1)
                    for n in range(int(lo) - 1, int(hi)):
                        if 0 <= n < len(flat):
                            chosen.append(n)
                except ValueError:
                    print("{y}Invalid range: {p}. Skipping.{r}".format(
                        y=C_YELLOW, p=part, r=C_RESET))
            elif part.isdigit():
                n = int(part) - 1
                if 0 <= n < len(flat):
                    chosen.append(n)
                else:
                    print("{y}Index {p} out of range. Skipping.{r}".format(
                        y=C_YELLOW, p=part, r=C_RESET))
            elif part:
                print("{y}Invalid input: {p}. Skipping.{r}".format(
                    y=C_YELLOW, p=part, r=C_RESET))

    # Deduplicate while preserving order
    seen_n  = set()
    chosen  = [n for n in chosen if not (n in seen_n or seen_n.add(n))]

    if not chosen:
        print("No valid corrections selected.")
        return

    print()
    print("{b}Applying {n} correction(s)...{r}".format(
        b=C_BOLD, n=len(chosen), r=C_RESET))

    applied = 0
    for n in chosen:
        group, corr = flat[n]
        print()
        print("{b}--- Correction {idx} ---{r}".format(
            b=C_BOLD, idx=n + 1, r=C_RESET))
        print("Domain   : {0} -> {1} ({2})".format(
            group.stype, group.ttype, group.tclass))
        print("Category : {0}".format(corr.category))
        print("Risk     : {0}".format(corr.risk))
        if corr.explanation:
            print("Note     : {0}".format(corr.explanation))
        if _run_with_sudo(corr.command, dry_run=dry_run):
            applied += 1

    print()
    print("{b}--- GRAND FINALE ---{r}".format(b=C_BOLD, r=C_RESET))
    print("Interactive mode complete.")
    print("Applied: {g}{n}{r} / {total}".format(
        g=C_GREEN, n=applied, r=C_RESET, total=len(chosen)))
    if applied > 0:
        print("{y}Restart affected services if needed.{r}".format(
            y=C_YELLOW, r=C_RESET))
    print()


# =============================================================================
# SECTION: Argument Parser
# =============================================================================

def build_arg_parser():
    """
    NAME        : build_arg_parser
    DESCRIPTION : Build and return the argparse.ArgumentParser for the tool.
    RETURNS     : argparse.ArgumentParser
    """
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=(
            "Parse SELinux AVC denials from audit.log, group by domain, "
            "generate a self-contained HTML report + terminal output, "
            "propose categorized corrections (setsebool, semanage port, "
            "semanage fcontext, chcon, audit2allow), and optionally apply "
            "them interactively with explicit sudo elevation."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  %(prog)s\n"
            "  %(prog)s --html\n"
            "  %(prog)s --html /tmp/report.html\n"
            "  %(prog)s --interactive\n"
            "  %(prog)s --interactive --dry-run\n"
            "  %(prog)s --log /path/to/audit.log --json\n"
            "  %(prog)s --top 10 --verbose\n"
            "  %(prog)s --filter-domain httpd_t\n"
            "  %(prog)s --min-count 5 --include-permissive\n"
            "\nRepository: {0}".format(REPO_URL)
        )
    )

    parser.add_argument(
        "--log",
        default=DEFAULT_AUDIT_LOG,
        metavar="PATH",
        help="Path to audit.log (default: {0})".format(DEFAULT_AUDIT_LOG)
    )
    parser.add_argument(
        "--html",
        nargs="?",
        const=DEFAULT_HTML_OUT,
        metavar="OUTPUT",
        help="Generate self-contained HTML report. "
             "Optional output path (default: {0})".format(DEFAULT_HTML_OUT)
    )
    parser.add_argument(
        "--json",
        nargs="?",
        const=DEFAULT_JSON_OUT,
        metavar="OUTPUT",
        help="Export analysis as JSON (sys-inspector integration hook). "
             "Optional output path (default: {0})".format(DEFAULT_JSON_OUT)
    )
    parser.add_argument(
        "--interactive", "-i",
        action="store_true",
        help="Interactive mode: select corrections and apply them via sudo"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="In interactive mode, print commands without executing them"
    )
    parser.add_argument(
        "--include-permissive",
        action="store_true",
        help="Include permissive=1 AVC entries (excluded by default)"
    )
    parser.add_argument(
        "--include-granted",
        action="store_true",
        help="Include 'granted' AVC entries (excluded by default)"
    )
    parser.add_argument(
        "--filter-domain",
        metavar="PATTERN",
        help="Filter groups by source domain (regex, e.g. httpd_t)"
    )
    parser.add_argument(
        "--filter-ttype",
        metavar="PATTERN",
        help="Filter groups by target type (regex)"
    )
    parser.add_argument(
        "--min-count",
        type=int,
        default=1,
        metavar="N",
        help="Only show groups with at least N occurrences (default: 1)"
    )
    parser.add_argument(
        "--top", "-n",
        type=int,
        default=0,
        metavar="N",
        help="Show only the top N groups by count (default: all)"
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Include raw AVC sample lines in terminal output"
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal output"
    )
    parser.add_argument(
        "--version", "-V",
        action="version",
        version="{0} v{1}".format(TOOL_NAME, VERSION)
    )

    return parser


def _disable_colors():
    """Replace all ANSI color globals with empty strings."""
    global C_RESET, C_BOLD, C_DIM, C_RED, C_GREEN, C_YELLOW, C_CYAN, C_WHITE
    C_RESET = C_BOLD = C_DIM = C_RED = C_GREEN = C_YELLOW = C_CYAN = C_WHITE = ""


# =============================================================================
# SECTION: Main Entry Point
# =============================================================================

def main():
    """
    NAME        : main
    DESCRIPTION : Entry point. Parses arguments, orchestrates parsing,
                  grouping, filtering, reporting, and interactive application.
    """
    parser = build_arg_parser()
    args   = parser.parse_args()

    # Disable colors if requested or if output is not a terminal
    if args.no_color or not sys.stdout.isatty():
        _disable_colors()

    # --- Parse audit log ---
    print("{d}Parsing: {path}{r}".format(d=C_DIM, path=args.log, r=C_RESET))

    entries = parse_audit_log(
        log_path=args.log,
        only_denied=not args.include_granted,
        include_permissive=args.include_permissive,
    )

    if not entries:
        print("{y}No AVC entries found in: {path}{r}".format(
            y=C_YELLOW, path=args.log, r=C_RESET))
        print("{y}Verify SELinux is enforcing and the log path is correct.{r}".format(
            y=C_YELLOW, r=C_RESET))
        sys.exit(0)

    # --- Group ---
    groups = group_entries(entries)

    # --- Filter ---
    if args.filter_domain:
        groups = [g for g in groups
                  if re.search(args.filter_domain, g.stype)]
    if args.filter_ttype:
        groups = [g for g in groups
                  if re.search(args.filter_ttype, g.ttype)]
    if args.min_count > 1:
        groups = [g for g in groups if g.count >= args.min_count]
    if args.top and args.top > 0:
        groups = groups[:args.top]

    if not groups:
        print("{y}No groups match the applied filters.{r}".format(
            y=C_YELLOW, r=C_RESET))
        sys.exit(0)

    # --- Propose corrections ---
    corrections_map = {g.key: propose_corrections(g) for g in groups}

    # --- Terminal output ---
    print_summary(groups, args.log)
    print_groups(groups, corrections_map, verbose=args.verbose)

    # --- HTML report ---
    if args.html is not None:
        generate_html_report(
            groups, corrections_map, args.log,
            args.html if args.html else DEFAULT_HTML_OUT
        )

    # --- JSON export ---
    if args.json is not None:
        export_json(
            groups, corrections_map,
            args.json if args.json else DEFAULT_JSON_OUT
        )

    # --- Interactive mode ---
    if args.interactive:
        interactive_mode(groups, corrections_map, dry_run=args.dry_run)
    else:
        # GRAND FINALE
        print()
        print("{b}{c}--- GRAND FINALE ---{r}".format(
            b=C_BOLD, c=C_CYAN, r=C_RESET))
        print("Analysis complete. {n} group(s) identified.".format(
            n=len(groups)))
        if args.html is None:
            print("Tip: run with --html to generate a navigable report.")
        if not args.interactive:
            print("Tip: run with --interactive to apply corrections.")
        print()


if __name__ == "__main__":
    main()
