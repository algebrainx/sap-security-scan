#!/usr/bin/env python3
"""sapscan - a zero-dependency static security and clean-code scanner for SAP repositories.

Scans ABAP code in abapGit layout (*.abap, DDIC CDS source *.asddls) and SAP BTP / CAP
projects (CDS models, package.json, xs-security.json, xs-app.json, mta.yaml, manifest.yml,
Dockerfiles, srv handlers). Needs only Python 3.8+.

    python sapscan.py                 scan the current directory
    python sapscan.py path/to/repo    scan another repository
    python sapscan.py rules           list all rules
    python sapscan.py --help          everything else

Unofficial community tool, not affiliated with or endorsed by SAP SE. The findings are
hints from static heuristics, not proof: verify them in the code. This tool does not
replace ABAP Test Cockpit (ATC), the Code Vulnerability Analyzer or a real SAST product.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Tuple

__version__ = "0.1.0"
REPO_URL = "https://github.com/algebrainx/sap-security-scan"
GUIDES = ("Guides: Clean ABAP https://github.com/SAP/styleguides/blob/main/clean-abap/CleanABAP.md | "
          "CAP security https://cap.cloud.sap/docs/guides/security/")

SEVERITIES = ["critical", "high", "medium", "low", "info"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache",
    "dist", "build", "target", "coverage", ".idea", ".vscode", "gen", "mta_archives", ".cds-services",
}
SKIP_FILES = ("*.lock", "package-lock.json", "pnpm-lock.yaml", "*.min.js", "*.map", "*.svg", "*.snap")
DOC_GLOBS = ("*.md", "*.rst", "*.txt", "*.adoc")
TEST_PARTS = {"test", "tests", "__tests__", "spec", "fixtures", "fixture", "examples", "example",
              "samples", "sample", "docs", "doc", "mocks", "testdata"}
EXAMPLE_HINT = re.compile(r"\.(?:example|sample|template|dist|defaults?)(?:\.|$)", re.I)
MAX_BYTES = 1_500_000
IGNORE_FILE = ".sapscanignore"
SUPPRESS = re.compile(r"sapscan:ignore(?:[ \t]+((?:[A-Z]{3}-\d{3}[ \t,]*)+))?")


# ============================================================================ model
@dataclass
class Rule:
    id: str
    sev: str
    title: str
    fix: str
    ref: str
    kind: str = "abap"            # abap | cap | secret | container
    secret: bool = False          # snippets of this rule are masked
    generic: bool = False         # dropped in example/sample files
    weak: bool = False            # loses against a specific rule on the same line


@dataclass
class Finding:
    rule: Rule
    file: str
    line: int
    snippet: str
    sev: str
    note: str = ""
    end: int = 0


RULES: List[Rule] = []
RULE_BY_ID: Dict[str, Rule] = {}


def defrule(id, sev, title, fix, ref, kind="abap", secret=False, generic=False, weak=False):
    r = Rule(id, sev, title, fix, ref, kind, secret, generic, weak)
    RULES.append(r)
    RULE_BY_ID[id] = r


@dataclass
class LineRule:
    rid: str
    sev: str
    pattern: "re.Pattern"
    note: str
    globs: Tuple[str, ...] = ()
    neg: Optional["re.Pattern"] = None
    neg_on: str = "line"
    group: int = 0
    needs: Optional["re.Pattern"] = None      # file must also match this
    cap_js: bool = False                      # only JS/TS that looks like CAP code
    docs: bool = False


LINE_RULES: List[LineRule] = []


def lrule(rid, sev, pat, note="", globs=(), neg=None, neg_on="line", group=0, needs=None, cap_js=False,
          docs=False, flags=0):
    LINE_RULES.append(LineRule(rid, sev, re.compile(pat, flags), note, tuple(g.lower() for g in globs),
                               re.compile(neg, re.I) if neg else None, neg_on, group,
                               re.compile(needs, re.I | re.M) if needs else None, cap_js, docs))


PLACEHOLDER = (r"(?:^|[^a-z])(?:your|dein|example|sample|placeholder|xxx+|dummy|redacted|insert|replace|fake|changeme)|"
               r"^\*+$|^<|^\$|^\{|^%|^#|^~\{|^\(\(|^\d+$")
JS = ("*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.cjs")
CFG_FILES = ("mta.yaml", "mta.yml", "mtad.yaml", "*.mtaext", "manifest*.yml", "manifest*.yaml", "default-env.json",
             ".env", ".env.*", "*.env", ".cdsrc-private.json", "*service-key*.json", "*servicekey*.json")

# ============================================================================ rule catalogue
SECRET_FIX = ("Revoke/rotate the credential now, remove it from the code and from git history "
              "(git filter-repo / BFG), load it from a secret store (BTP Credential Store, destination, "
              "service binding, STRUST/SSF) and add secret scanning to CI.")

defrule("SEC-001", "critical", "AWS access key", SECRET_FIX, "Secret scanning", "secret", True)
defrule("SEC-002", "critical", "GitHub token", SECRET_FIX, "Secret scanning", "secret", True)
defrule("SEC-003", "critical", "Private key in repository", SECRET_FIX, "Secret scanning", "secret", True)
defrule("SEC-004", "critical", "Slack token", SECRET_FIX, "Secret scanning", "secret", True)
defrule("SEC-005", "critical", "Stripe live key", SECRET_FIX, "Secret scanning", "secret", True)
defrule("SEC-006", "high", "Google API key", SECRET_FIX, "Secret scanning", "secret", True)
defrule("SEC-010", "medium", "JSON Web Token in source",
        "Check whether the token is still valid; remove it and revoke the session or key that issued it.",
        "Secret scanning", "secret", True)
defrule("SEC-011", "high", "Database/broker URL with embedded password", SECRET_FIX, "Secret scanning", "secret", True)
defrule("SEC-012", "high", "Credentials in URL (basic auth)", SECRET_FIX, "Secret scanning", "secret", True)
defrule("SEC-013", "high", "Hard-coded credential assignment", SECRET_FIX, "Secret scanning", "secret", True,
        generic=True, weak=True)

ABAP_REF = "Clean ABAP / ABAP Programming Guidelines (security); also covered in spirit by ATC (Code Vulnerability Analyzer)"
defrule("ABP-001", "high", "Dynamic SQL built from variables (SQL injection)",
        "Pass values as host variables (@lv_x). If a dynamic clause is unavoidable, escape every value with "
        "cl_abap_dyn_prg=>quote( ) / escape_quotes( ) and check names with check_table_name_str( ), "
        "check_column_name( ) or check_whitelist_str( ).",
        ABAP_REF + ": dynamic Open SQL, ADBC and Native SQL")
defrule("ABP-002", "medium", "State-changing statements without any AUTHORITY-CHECK in the file",
        "Check the caller's rights with AUTHORITY-CHECK OBJECT ... (and evaluate sy-subrc) before changing database "
        "tables, calling transactions, reports or remote systems. File-level heuristic: verify centrally enforced checks.",
        ABAP_REF + ": missing authority checks")
defrule("ABP-003", "high", "Dangerous or dynamic ABAP statements (code generation, kernel calls, file access)",
        "Avoid dynamic code generation and kernel calls. Use fixed transaction/report names or a whitelist "
        "(cl_abap_dyn_prg=>check_whitelist_str), validate file names with FILE_VALIDATE_NAME / cl_fs_path and "
        "check S_DATASET.",
        ABAP_REF + ": directory traversal, command and code injection")
defrule("ABP-004", "high", "Hard-coded credentials, default users or user-name bypass",
        "Keep secrets out of the code: use RFC/HTTP destinations (SM59), the secure store (SSF/STRUST), "
        "BTP Credential Store or the communication arrangement. Do not branch on literal user names or "
        "default clients; use authorization objects.",
        ABAP_REF + ": hard-coded credentials", secret=True)
defrule("ABP-005", "medium", "Authority-check result ignored, bypass or debug leftovers",
        "Always evaluate sy-subrc after AUTHORITY-CHECK and stop processing on failure. Remove BREAK-POINT / "
        "BREAK <user> before transport; review RFC destinations 'NONE'/trusted.",
        ABAP_REF + ": authority check handling")
defrule("ABP-006", "medium", "Performance and robustness classics (SELECT in loop, swallowed exceptions, ...)",
        "Read data once before the loop (FOR ALL ENTRIES / JOIN), select only needed columns, handle exceptions "
        "instead of swallowing them, avoid COMMIT WORK in loops.",
        "Clean ABAP: error handling, performance; ABAP Programming Guidelines")
defrule("ABP-007", "medium", "Personal or secret data written to messages, logs or output",
        "Do not log or print passwords, tokens, IBANs, salaries or tax IDs. Mask the value or log a reference "
        "(ID) instead.",
        ABAP_REF + ": data exposure; GDPR data minimisation")
defrule("ABP-008", "low", "Obsolete or unsafe statements (GUI_DOWNLOAD, FORM, TABLES, HEADER LINE)",
        "Use class-based, GUI-independent APIs (cl_abap_file / application server files, methods instead of FORM, "
        "explicit work areas instead of TABLES / HEADER LINE).",
        "Clean ABAP: modern language elements; ABAP obsolete statements")
defrule("ABP-009", "medium", "DDIC CDS view without effective access control",
        "Set @AccessControl.authorizationCheck: #CHECK (or #MANDATORY) and provide a DCL role "
        "(.dcls.asdcls) for the view.",
        "ABAP CDS access control (DCL)")

defrule("BTP-001", "high", "CAP service or entity open to everyone",
        "Protect the service with @requires: '<role>' or @restrict: [{ grant: '...', to: '<role>' }] on the "
        "service or on every exposed entity/action; never use to: 'any' for non-public data.",
        "CAP security guide: authorization", "cap")
defrule("BTP-002", "high", "xs-security.json weakness (scopes, redirect URIs, token validity)",
        "Define role templates for every scope, restrict redirect URIs to your own HTTPS hosts, use short token "
        "lifetimes and no wildcard grants.",
        "SAP BTP: Application Security Descriptor (xs-security.json)", "cap")
defrule("BTP-003", "high", "CAP auth/db configuration unsuitable for production",
        "Use cds.requires.auth.kind = xsuaa or ias in the [production] profile; keep mocked/dummy auth and sqlite "
        "to the development profile only.",
        "CAP security guide: authentication", "cap")
defrule("BTP-004", "high", "Secrets or unsafe settings in mta.yaml, manifest.yml, default-env.json, .env",
        "Never commit default-env.json / .cdsrc-private.json / .env with credentials. Use service bindings and "
        "~{...}/${...} placeholders, no-route for DB deployers, and leave TLS verification enabled.",
        "SAP BTP: deployment descriptors", "cap", secret=True, generic=True)
defrule("BTP-005", "high", "Approuter (xs-app.json) route without authentication or scope",
        "Use authenticationType xsuaa/ias for every route except clearly static resources, set csrfProtection "
        "for state-changing routes and require a scope on API routes.",
        "SAP Application Router: xs-app.json routes", "cap")
defrule("BTP-006", "high", "Insecure CAP handler code (CQN injection, privilege escalation, TLS off, ...)",
        "Use CQN objects and parameters (.where({ ID: id })), never concatenate user input into queries, "
        "keep TLS verification on, do not use privileged users in public handlers and never log tokens.",
        "CAP security guide: CQN injection, privileged users", "cap", secret=True)
defrule("BTP-007", "medium", "Dockerfile / Kyma / Kubernetes manifest weakness",
        "Run as a non-root user, pin image tags or digests, keep secrets out of ENV/ARG, and do not expose "
        "APIRules with allow/noop handlers for non-public services.",
        "CIS Docker Benchmark; Kyma APIRule documentation", "container", secret=True)

# ---------------------------------------------------------------- generic secret patterns (regex rules)
_SEC = {
    "SEC-001": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "SEC-002": r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b",
    "SEC-003": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----",
    "SEC-004": r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
    "SEC-005": r"\b[sr]k_live_[A-Za-z0-9]{16,}\b",
    "SEC-006": r"\bAIza[0-9A-Za-z_\-]{35}\b",
    "SEC-010": r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
}
for _rid, _pat in _SEC.items():
    lrule(_rid, RULE_BY_ID[_rid].sev, _pat, docs=True)
_PH_VALUE = (r"^(?:password|pass|pwd|secret|changeme|example|x+|\*+|<[^>]*>|\$\{?[^}]*\}?|\{[^}]*\}|%s|%\([^)]*\)s)$")
lrule("SEC-011", "high",
      r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|hdb|sap)://[^\s:/@'\"`]+:([^\s@'\"`]{3,})@",
      group=1, neg=_PH_VALUE, neg_on="value", docs=True)
lrule("SEC-012", "high", r"\bhttps?://[^\s:/@'\"`]+:([^\s@'\"`/]{3,})@[\w.-]+", group=1, neg=_PH_VALUE,
      neg_on="value", docs=True)
lrule("SEC-013", "high",
      r"""(?i)\b[\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret)[\w.-]*["']?\s*[:=]\s*["']([^"'\s$<>{}()\[\]]{8,})["']""",
      group=1, neg=PLACEHOLDER, neg_on="value", docs=True)

# ---------------------------------------------------------------- BTP-004 (deployment descriptors)
lrule("BTP-004", "high",
      r"""(?i)\b[\w.-]*(?:client[_-]?secret|secret|passw(?:or)?d|pwd|token|api[_-]?key|private[_-]?key|credentials?)["']?\s*[:=]\s*["']?([^\s"',#]{8,})""",
      "hard-coded secret in deployment/config file", globs=CFG_FILES, group=1,
      neg=PLACEHOLDER + r"|^[{\[]", neg_on="value")
lrule("BTP-004", "high", r"NODE_TLS_REJECT_UNAUTHORIZED\W{0,6}[=:]?\W{0,6}0\b", "TLS certificate verification disabled",
      globs=JS + ("*.yaml", "*.yml", "*.json", ".env", ".env.*", "*.env", "dockerfile*", "*.dockerfile", "*.mtaext"))
lrule("BTP-004", "low", r"""NODE_ENV["']?\s*[:=]\s*["']?(?:development|dev|test|local)\b""",
      "NODE_ENV is not production", globs=("mta.yaml", "mta.yml", "mtad.yaml", "*.mtaext", "manifest*.yml", "manifest*.yaml"))
lrule("BTP-004", "low", r"^\s*health-check-type\s*:\s*none\b", "health-check-type none",
      globs=("mta.yaml", "mta.yml", "mtad.yaml", "*.mtaext", "manifest*.yml", "manifest*.yaml"))
lrule("BTP-004", "low", r"^\s*random-route\s*:\s*true\b", "random-route exposes a public route",
      globs=("mta.yaml", "mta.yml", "mtad.yaml", "*.mtaext", "manifest*.yml", "manifest*.yaml"))

# ---------------------------------------------------------------- BTP-006 (handlers)
_Q = r"""(?:`[^`]*\$\{|["'][^"']*["']\s*\+|[A-Za-z_][\w.]*\s*\+\s*["'])"""
lrule("BTP-006", "high", r"\.(?:where|having|orderBy|and|or)\(\s*" + _Q, "string-built CQN predicate (CQN injection)", JS, cap_js=True)
lrule("BTP-006", "high", r"\b(?:cds(?:\.db)?|db|tx|srv|this)\.run\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)",
      "string-built query passed to run() (injection)", JS, cap_js=True)
lrule("BTP-006", "high", r"\bSELECT\.(?:one\.)?from\(\s*`[^`]*\$\{", "dynamic entity name in SELECT.from", JS, cap_js=True)
lrule("BTP-006", "high", r"\bcds\.parse\.(?:expr|cql|xpr|ref)\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|req\.)",
      "user input parsed as CQN expression", JS, cap_js=True)
lrule("BTP-006", "high", r"\.where\(\s*req\.(?:query|params)\.\w+\s*\)", "raw request value used as where expression", JS, cap_js=True)
lrule("BTP-006", "high", r"(?<![\w.])eval\s*\(|new\s+Function\s*\(", "eval / new Function", JS, cap_js=True)
lrule("BTP-006", "high", r"\bchild_process\b[^\n;]*\.exec(?:Sync)?\s*\(|(?<![\w.])exec(?:Sync)?\s*\(",
      "child_process.exec (command injection)", JS, needs=r"child_process", cap_js=True)
lrule("BTP-006", "high", r"rejectUnauthorized\s*:\s*false|strictSSL\s*:\s*false", "TLS verification disabled", JS, cap_js=True)
lrule("BTP-006", "high",
      r"""(?i)["']?Authorization["']?\s*:\s*["'`](?:Basic|Bearer)\s+([A-Za-z0-9+/=._-]{8,})|\bauth\s*:\s*\{[^}\n]*\bpassword\s*:\s*["']([^"'\s]{3,})["']""",
      "hard-coded destination credentials", JS, group=1, neg=PLACEHOLDER, neg_on="value", cap_js=True)
lrule("BTP-006", "medium", r"\.user\.is\(\s*(?:['\"`]{2}|['\"]any['\"])\s*\)", "role check that is always true", JS, cap_js=True)
lrule("BTP-006", "medium", r"cds\.context\.user\s*=(?!=)|cds\.User\.[Pp]rivileged", "privileged user / user override (privilege escalation)", JS, cap_js=True)
lrule("BTP-006", "medium", r"\bcds\.env\.requires(?:\.auth(?:\.\w+)?)?\s*=(?!=)|\bcds\.requires\.auth\s*=(?!=)",
      "authentication configuration changed at runtime", JS, cap_js=True)
lrule("BTP-006", "medium",
      r"""\b(?:console|LOG|logger|log)\.\w+\([^)]*?(?:\breq\.headers\b|\.authorization\b|\[['"]authorization['"]\]|\bauthHeader\b|\bgetToken\s*\(|\breq\.user\.token)""",
      "token / authorization header written to the log", JS, cap_js=True, flags=re.I)
lrule("BTP-006", "medium", r"""Access-Control-Allow-Origin['"]\s*,\s*['"]\*['"]|\borigin\s*:\s*['"]\*['"]|(?<![\w.])cors\(\s*\)""",
      "CORS allows any origin", JS, cap_js=True)
lrule("BTP-006", "medium",
      r"""executeHttpRequest\s*\([^;]*\breq\.(?:data|query|params|headers)\b|\burl\s*:\s*(?:req\.(?:data|query|params)\b|`[^`]*\$\{[^}]*\breq\.)|\b(?:fetch|axios(?:\.(?:get|post|put|delete|request))?|got)\(\s*(?:req\.(?:data|query|params)\b|`[^`]*\$\{[^}]*\breq\.)""",
      "user-controlled URL (SSRF)", JS, cap_js=True)

# ---------------------------------------------------------------- BTP-007 (container, simple line rules)
lrule("BTP-007", "medium", r"\bcurl\b[^\n]*\s(?:-k|--insecure)\b|--no-check-certificate|strict-ssl\s+false",
      "TLS verification disabled in build step", ("dockerfile*", "*.dockerfile"))
lrule("BTP-007", "medium", r"^\s*image\s*:\s*[\"']?[\w./-]+:latest\b", "image tag :latest", ("*.yaml", "*.yml"), needs=r"^apiVersion\s*:")
lrule("BTP-007", "medium", r"\brunAsUser\s*:\s*0\b|\brunAsNonRoot\s*:\s*false\b", "container runs as root", ("*.yaml", "*.yml"), needs=r"^apiVersion\s*:")
lrule("BTP-007", "high", r"\bprivileged\s*:\s*true\b|\ballowPrivilegeEscalation\s*:\s*true\b|\bhostNetwork\s*:\s*true\b|\bhostPID\s*:\s*true\b",
      "privileged container / host namespace", ("*.yaml", "*.yml"), needs=r"^apiVersion\s*:")
lrule("BTP-007", "high", r"\bhandler\s*:\s*(?:allow|noop)\b|\bnoAuth\s*:\s*true\b", "Kyma APIRule exposes the service without authentication",
      ("*.yaml", "*.yml"), needs=r"kind\s*:\s*APIRule")


# ============================================================================ helpers
def mask(value: str) -> str:
    return value[:4] + "…" + value[-2:] if len(value) >= 10 else value[:2] + "…"


MASKERS: List[Tuple["re.Pattern", int]] = [(lr.pattern, lr.group) for lr in LINE_RULES
                                           if lr.rid.startswith("SEC-") or lr.rid == "BTP-004" and lr.group]
MASKERS += [
    (re.compile(r"""(?i)(?:passw(?:or)?d|pwd|secret|token|api_?key|credential)[\w\->~]*["']?\s*[:=]\s*["'`]([^"'`\s]{4,})["'`]"""), 1),
    (re.compile(r"""(?i)\b(?:Basic|Bearer)\s+([A-Za-z0-9+/=._-]{8,})"""), 1),
    (re.compile(r"""(?i)\b(?:ENV|ARG)\s+\w*(?:PASSWORD|SECRET|TOKEN|KEY)\w*[= ]\s*["']?([^\s"']{4,})"""), 1),
    (re.compile(r"""(?i)VALUE\s+['`]([^'`]{4,})['`]"""), 1),
    (re.compile(r"""(?i)encode_base64\(\s*['`]([^'`]+)['`]"""), 1),
]


def mask_line(line: str, secret: bool) -> str:
    out = line
    if secret:
        for pat, grp in MASKERS:
            for m in pat.finditer(line):
                try:
                    val = m.group(grp)
                except IndexError:
                    val = m.group(0)
                if val and len(val) >= 4 and not val.startswith("-----BEGIN"):
                    out = out.replace(val, mask(val))
    out = out.strip()
    return out if len(out) <= 170 else out[:167] + "..."


def run(cmd: List[str]) -> Tuple[int, bytes]:
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        return p.returncode, p.stdout
    except (OSError, subprocess.SubprocessError):
        return 127, b""


def is_git(root: Path) -> bool:
    if not shutil.which("git"):
        return False
    code, out = run(["git", "-C", str(root), "rev-parse", "--show-toplevel"])
    if code != 0:
        return False
    try:  # only trust git when root is inside a repo that is not a parent unrelated folder
        return Path(out.decode("utf-8", "replace").strip()).resolve() == root.resolve()
    except OSError:
        return False


def git_files(root: Path) -> List[str]:
    _, out = run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"])
    return sorted({f for f in out.decode("utf-8", "replace").split("\0") if f})


def walk_files(root: Path) -> List[str]:
    out = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            out.append(os.path.relpath(os.path.join(dp, fn), root).replace(os.sep, "/"))
    return sorted(out)


def load_ignore(root: Path, extra: Iterable[str]) -> List[str]:
    pats = list(extra)
    f = root / IGNORE_FILE
    if f.is_file():
        for ln in f.read_text("utf-8", "replace").splitlines():
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                pats.append(ln)
    return pats


def ignored(rel: str, pats: List[str]) -> bool:
    for p in pats:
        p = p.replace("\\", "/")
        if p.endswith("/"):
            if rel.startswith(p) or f"/{p}" in f"/{rel}":
                return True
        elif fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel.rsplit("/", 1)[-1], p) or rel.startswith(p.rstrip("/") + "/"):
            return True
    return False


def matches(globs: Tuple[str, ...], rel: str) -> bool:
    if not globs:
        return True
    low, base = rel.lower(), rel.lower().rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(low, g) or fnmatch.fnmatch(base, g) for g in globs)


def context(rel: str) -> str:
    parts = set(rel.lower().split("/")[:-1])
    if EXAMPLE_HINT.search(rel.rsplit("/", 1)[-1]):
        return "example"
    return "test" if parts & TEST_PARTS else ""


def downgrade(sev: str) -> str:
    return SEVERITIES[min(RANK[sev] + 1, RANK["low"])] if RANK[sev] < RANK["low"] else sev


def read_text(root: Path, rel: str) -> Optional[str]:
    try:
        p = root / rel
        if p.is_symlink() or not p.is_file() or p.stat().st_size > MAX_BYTES:
            return None
        data = p.read_bytes()
        if b"\0" in data[:4096]:
            return None
        return data.decode("utf-8", "replace")
    except OSError:
        return None


def gitignored_names(root: Path) -> List[str]:
    f = root / ".gitignore"
    if not f.is_file():
        return []
    return [ln.strip().strip("/") for ln in f.read_text("utf-8", "replace").splitlines()
            if ln.strip() and not ln.startswith(("#", "!"))]


# ============================================================================ ABAP parsing
class Stmt:
    __slots__ = ("line", "end", "text", "up", "sk", "ft")

    def __init__(self, line: int, end: int, text: str):
        self.line, self.end, self.text = line, end, text
        self.up = text.upper()
        self.sk = skeleton(text)
        m = re.match(r"[A-Za-z_/<>0-9-]+", text)
        self.ft = m.group(0).upper() if m else ""


_LIT = re.compile(r"'(?:[^']|'')*'|`(?:[^`]|``)*`|\|(?:\\.|[^|\\])*\|")


def skeleton(t: str) -> str:
    """Literals reduced to empty literals; templates keep only their {expressions}."""
    def r(m):
        s = m.group(0)
        if s[0] == "|":
            return "|" + "".join("{" + e + "}" for e in re.findall(r"\{([^{}]*)\}", s)) + "|"
        return s[0] + s[0]
    return _LIT.sub(r, t)


def abap_statements(text: str) -> List[Stmt]:
    """Split ABAP source into statements. Drops comment lines (* in column 1) and trailing
    comments ("), keeps literals, expands chained statements (DATA: a, b.)."""
    out: List[Stmt] = []
    cur: List[str] = []
    start: Optional[int] = None
    chain: Optional[str] = None
    depth = 0

    def flush(end: int):
        nonlocal cur, start
        body = re.sub(r"\s+", " ", "".join(cur)).strip()
        if body:
            out.append(Stmt(start or end, end, (chain + " " + body) if chain else body))
        cur, start = [], None

    for ln, line in enumerate(text.split("\n"), 1):
        line = line.rstrip("\r")
        if line.startswith("*"):
            continue
        j, n = 0, len(line)
        while j < n:
            c = line[j]
            if c == '"':
                break
            if c in "'`":
                k = j + 1
                while k < n:
                    if line[k] == c:
                        if k + 1 < n and line[k + 1] == c:
                            k += 2
                            continue
                        break
                    k += 1
                if start is None:
                    start = ln
                cur.append(line[j:k + 1])
                j = k + 1
                continue
            if c == "|":
                k, brace = j + 1, 0
                while k < n:
                    ch = line[k]
                    if ch == "\\":
                        k += 2
                        continue
                    if ch == "{":
                        brace += 1
                    elif ch == "}":
                        brace = max(0, brace - 1)
                    elif ch == "|" and brace == 0:
                        break
                    k += 1
                if start is None:
                    start = ln
                cur.append(line[j:k + 1])
                j = k + 1
                continue
            if c == ":" and chain is None and depth == 0:
                head = re.sub(r"\s+", " ", "".join(cur)).strip()
                if head and re.fullmatch(r"[A-Za-z][\w-]*(?: [A-Za-z][\w-]*)?", head):
                    chain, cur, start = head, [], None
                    j += 1
                    continue
            if c == "," and chain is not None and depth == 0:
                flush(ln)
                j += 1
                continue
            if c in "([":
                depth += 1
            elif c in ")]":
                depth = max(0, depth - 1)
            if c == "." and (j + 1 >= n or line[j + 1] in " \t\""):
                flush(ln)
                chain, depth = None, 0
                j += 1
                continue
            if not c.isspace() and start is None:
                start = ln
            cur.append(c)
            j += 1
        cur.append(" ")
    flush(len(text.split("\n")))
    return out


_IDENT = r"[A-Za-z_][\w\->~]*"
_SAFE_CONST = {"SPACE", "ABAP_TRUE", "ABAP_FALSE", "ABAP_UNDEFINED"}
_SYS_OK = re.compile(r"^(?:SY|SYST)-|^CL_ABAP_CHAR_UTILITIES", re.I)


class AbapCtx:
    """Light data-flow helper: where does a variable used in a dynamic clause come from?"""

    def __init__(self, stmts: List[Stmt]):
        self.stmts = stmts
        self._cache: Dict[str, str] = {}

    def operands(self, sk: str) -> List[str]:
        ops: List[str] = []
        for m in re.finditer(r"\|([^|]*)\|", sk):
            ops += [e.strip() for e in re.findall(r"\{([^{}]*)\}", m.group(1))]
        s2 = re.sub(r"\|[^|]*\|", "''", sk)
        for m in re.finditer(r"&&=?", s2):
            left = re.search(r"([^\s&=(]+)\s*$", s2[:m.start()])
            right = re.match(r"\s*([^\s&]+)", s2[m.end():])
            for t in (left, right):
                if t:
                    ops.append(t.group(1))
        return ops

    def operand_ok(self, op: str, seen: tuple) -> bool:
        o = op.strip().rstrip(".")
        if not o or re.fullmatch(r"[\W\d]+", o) or o[0] in "'`|":
            return True
        if "CL_ABAP_DYN_PRG" in o.upper():
            return True
        m = re.match(rf"({_IDENT})(?:\s+\w+\s*=\s*\S+)*$", o)
        if not m:
            return False
        name = m.group(1)
        if name.upper() in _SAFE_CONST or _SYS_OK.match(name):
            return True
        return self.origin(name, seen) == "safe"

    def constructed(self, sk: str, selfvar: str = "", seen: tuple = ()) -> bool:
        s = sk
        if selfvar:
            s = re.sub(rf"(?<![\w>-]){re.escape(selfvar)}(?![\w])", "''", s, flags=re.I)
        return any(not self.operand_ok(o, seen) for o in self.operands(s))

    @staticmethod
    def literal_only(sk: str) -> bool:
        rest = re.sub(r"''|``|\|\||&&|\bVALUE\b|\bSPACE\b|\bABAP_(?:TRUE|FALSE)\b|\b\d+\b|[#()\s.,]", "", sk, flags=re.I)
        return rest == ""

    def origin(self, var: str, seen: tuple = ()) -> str:
        """'safe' | 'tainted' | 'unknown'"""
        key = var.lower()
        if key in self._cache:
            return self._cache[key]
        if key in seen:
            return "safe"
        seen = seen + (key,)
        short = re.escape(var.split("->")[-1])
        v = rf"(?:ME->)?{short}"
        assign = [
            re.compile(rf"^(?:DATA|FINAL)\(\s*{short}\s*\)\s*=\s*(.*)$", re.I),
            re.compile(rf"^{v}\s*(?:&&)?=\s*(.*)$", re.I),
            re.compile(rf"^(?:DATA|CONSTANTS|STATICS|CLASS-DATA)\s+{v}\b.*?\bVALUE\s+(.*)$", re.I),
            re.compile(rf"^(?:APPEND|INSERT)\s+(.*?)\s+(?:TO|INTO\s+TABLE)\s+{v}\b", re.I),
        ]
        concat = re.compile(rf"^CONCATENATE\s+(.*?)\s+INTO\s+{v}\b", re.I)
        word = re.compile(rf"(?<![\w>-]){short}(?![\w])", re.I)
        sanitized = tainted = unknown = False
        n_assign = 0
        for s in self.stmts:
            if not word.search(s.text):
                continue
            if "CL_ABAP_DYN_PRG" in s.up:
                sanitized = True
            body = None
            ops = None
            for p in assign:
                m = p.match(s.text)
                if m:
                    body = m.group(1)
                    break
            m = concat.match(s.text)
            if m:
                toks = re.sub(r"\bLINES OF\b", "", skeleton(m.group(1)), flags=re.I).split()
                skip = {"SEPARATED", "BY", "RESPECTING", "BLANKS", "IN", "CHARACTER", "BYTE", "MODE", "INTO"}
                ops = [t for t in toks if t.upper() not in skip]
            if body is None and ops is None:
                continue
            n_assign += 1
            if "CL_ABAP_DYN_PRG" in s.up:
                continue
            if ops is None:
                sk = skeleton(body)
                ops = self.operands(sk)
                if not ops and not self.literal_only(sk):
                    m1 = re.fullmatch(rf"\s*({_IDENT})\s*", sk)
                    ops = [m1.group(1)] if m1 else None
                    if ops is None:
                        unknown = True
                        continue
            bad = [o for o in ops if o.strip().lower() != var.lower() and not self.operand_ok(o, seen)]
            if bad:
                # a plain identifier with unknown origin is "unknown", construction from several parts is "tainted"
                if len(ops) == 1 and re.fullmatch(_IDENT, ops[0].strip()) and "&&" not in s.sk and "|" not in s.sk:
                    unknown = True
                else:
                    tainted = True
        res = "tainted" if tainted else "safe" if sanitized else "unknown" if (unknown or n_assign == 0) else "safe"
        if not seen[:-1]:
            self._cache[key] = res
        return res


_DEAD = ("MESSAGE", "WRITE")
_SENS = re.compile(r"(?i)[\w\->~]*(?:passw(?:or)?d|pwd|secret|token|iban|ssn|steuer|gehalt|salary)[\w\->~]*")
_CRED_NAME = (r"[\w\->~]*?(?:passw(?:or)?d|pwd|secret|token|api_?key|credential|client_?secret|private_?key|kennwort)"
              r"[\w\->~]*")
_CRED_DENY = re.compile(r"(?:^|_)(?:type|name|field|url|uri|endpoint|length|len|validity|expiry|ttl|header|class|kind|path|"
                        r"scope|label|text|title|msg|message|param|parameter|prefix|format|policy|id)$", re.I)
_CRED_ASSIGN = re.compile(rf"(?<![\w>~-])({_CRED_NAME})\s*=\s*(['`])((?:(?!\2).){{4,}})\2", re.I)
_CRED_VALUE = re.compile(rf"\b(?:DATA|CONSTANTS|STATICS|CLASS-DATA)\s+({_CRED_NAME})\b.*?\bVALUE\s+(['`])((?:(?!\2).){{4,}})\2", re.I)
_DB_MOD = [
    re.compile(r"^INSERT\s+INTO\s+(?!TABLE\b)\S+", re.I),
    re.compile(r"^INSERT\s+(?:@?\w+|\(\S+\))\s+FROM\s+", re.I),
    re.compile(r"^UPDATE\s+\S+\s+(?:SET|FROM)\b", re.I),
    re.compile(r"^DELETE\s+FROM\s+(?!TABLE\b)\S+", re.I),
    re.compile(r"^DELETE\s+(?:[ZY]\w*|/\w+/\w+|\(\S+\))\s+(?:FROM|WHERE)\b", re.I),
    re.compile(r"^MODIFY\s+(?!SCREEN\b|LINE\b|TABLE\b|CURRENT\b)(?:[ZY]\w*|/\w+/\w+|\(\S+\))\s+FROM\b", re.I),
]


def scan_abap(rel: str, text: str, F: Callable) -> None:
    stmts = abap_statements(text)
    if not stmts:
        return
    ctx = AbapCtx(stmts)
    is_test = rel.lower().endswith(".testclasses.abap")
    loops: List[Tuple[str, Stmt]] = []
    has_auth = any(s.ft == "AUTHORITY-CHECK" or "AUTHORITY_CHECK" in s.up for s in stmts)
    file_safe = any("FILE_VALIDATE_NAME" in s.up or "CL_FS_PATH" in s.up or "FILE_GET_NAME" in s.up
                    or ("AUTHORITY-CHECK" in s.up and "S_DATASET" in s.up) for s in stmts)
    triggers: List[Tuple[Stmt, str]] = []
    opened = {s.text.split()[2].lower() for s in stmts if re.match(r"OPEN DATASET \S", s.up)}

    for i, s in enumerate(stmts):
        t, up, sk, ft = s.text, s.up, s.sk, s.ft
        nxt = stmts[i + 1:i + 4]

        # ------------------------------------------------ block tracking
        if ft in ("METHOD", "FORM", "FUNCTION", "ENDMETHOD", "ENDFORM", "ENDFUNCTION", "ENDCLASS",
                  "START-OF-SELECTION", "END-OF-SELECTION", "INITIALIZATION"):
            loops = []
        elif ft in ("LOOP", "DO", "WHILE"):
            loops.append((ft, s))
        elif ft in ("ENDLOOP", "ENDDO", "ENDWHILE"):
            for k in range(len(loops) - 1, -1, -1):
                if loops[k][0] != "SELECT":
                    del loops[k]
                    break
        elif ft == "ENDSELECT":
            for k in range(len(loops) - 1, -1, -1):
                if loops[k][0] == "SELECT":
                    F("ABP-006", loops[k][1].line, "low", "SELECT ... ENDSELECT loop (row-by-row processing)", loops[k][1].end)
                    del loops[k]
                    break

        # ------------------------------------------------ ABP-001 dynamic SQL
        if ft in ("SELECT", "INSERT", "UPDATE", "MODIFY", "DELETE", "OPEN"):
            for kind, pat, unknown_sev in (
                ("WHERE clause", rf"\b(?:WHERE|AND|OR|HAVING|ON)\s*\(\s*({_IDENT})\s*\)", "medium"),
                ("ORDER BY / GROUP BY clause", rf"\b(?:ORDER|GROUP)\s+BY\s*\(\s*({_IDENT})\s*\)", "medium"),
                ("table name", rf"\b(?:FROM|JOIN)\s*\(\s*({_IDENT})\s*\)|^(?:INSERT|MODIFY|UPDATE)\s+(?:INTO\s+)?\(\s*({_IDENT})\s*\)", "high"),
                ("column list", rf"^SELECT\s+(?:SINGLE\s+|DISTINCT\s+)*\(\s*({_IDENT})\s*\)|\bSET\s*\(\s*({_IDENT})\s*\)", "high"),
            ):
                for m in re.finditer(pat, sk, re.I):
                    var = next(g for g in m.groups() if g)
                    o = ctx.origin(var)
                    if o == "tainted":
                        F("ABP-001", s.line, "high", f"dynamic {kind} ({var}) is built from variables without cl_abap_dyn_prg", s.end)
                    elif o == "unknown":
                        F("ABP-001", s.line, unknown_sev, f"dynamic {kind} ({var}) comes from an unchecked source "
                          "(no cl_abap_dyn_prg escape/whitelist in this file)", s.end)
        if ft == "EXEC" and up.startswith("EXEC SQL"):
            F("ABP-001", s.line, "medium", "Native SQL (EXEC SQL): bypasses Open SQL checks, review host variables", s.end)
        m = re.search(r"EXECUTE_(?:QUERY|UPDATE|DDL)\s*\(", up)
        if m:
            k, depth, arg_start = m.end(), 1, m.end()
            while k < len(t) and depth:
                depth += (t[k] == "(") - (t[k] == ")")
                k += 1
            arg = t[arg_start:k - 1]
            ask = skeleton(arg)
            if "CL_ABAP_DYN_PRG" not in arg.upper():
                m1 = re.fullmatch(rf"\s*(?:STATEMENT\s*=\s*)?({_IDENT})\s*", ask, re.I)
                if m1:
                    o = ctx.origin(m1.group(1))
                    if o == "tainted":
                        F("ABP-001", s.line, "high", f"ADBC statement string ({m1.group(1)}) is concatenated from variables", s.end)
                    elif o == "unknown":
                        F("ABP-001", s.line, "medium", f"ADBC statement string ({m1.group(1)}) comes from an unchecked source", s.end)
                elif ctx.constructed(ask):
                    F("ABP-001", s.line, "high", "ADBC statement is built with && or a string template containing variables", s.end)

        # ------------------------------------------------ ABP-002 triggers
        if not is_test:
            if any(p.match(t) for p in _DB_MOD):
                triggers.append((s, "database change"))
            elif up.startswith("CALL TRANSACTION"):
                triggers.append((s, "CALL TRANSACTION"))
            elif ft == "SUBMIT":
                triggers.append((s, "SUBMIT"))
            elif up.startswith("CALL FUNCTION") and re.search(r"\bDESTINATION\b", up):
                triggers.append((s, "remote call"))

        # ------------------------------------------------ ABP-003
        m = re.match(r"CALL TRANSACTION\s+(\S+)", t, re.I)
        if m and m.group(1)[0] not in "'`" and ctx.origin(m.group(1)) != "safe":
            F("ABP-003", s.line, "high", f"CALL TRANSACTION with dynamic name ({m.group(1)})", s.end)
        m = re.match(r"SUBMIT\s*\(\s*(\S+?)\s*\)", t, re.I)
        if m and ctx.origin(m.group(1)) != "safe":
            F("ABP-003", s.line, "high", f"SUBMIT with dynamic report name ({m.group(1)})", s.end)
        m = re.match(r"CALL FUNCTION\s+(?![`'])(\S+)", t, re.I)
        if m and ctx.origin(m.group(1)) != "safe":
            F("ABP-003", s.line, "medium", f"CALL FUNCTION with dynamic function module name ({m.group(1)})", s.end)
        if re.match(r"CALL\s+'", t, re.I):
            F("ABP-003", s.line, "high", "kernel call CALL '...' (system call / unsupported C interface)", s.end)
        if re.match(r"(?:GENERATE\s+(?:SUBROUTINE\s+POOL|REPORT)|INSERT\s+REPORT|READ\s+REPORT|EDITOR-CALL\s+FOR\s+REPORT)\b", t, re.I):
            F("ABP-003", s.line, "critical", "dynamic code generation / program source access", s.end)
        fm = re.match(r"(?:OPEN|DELETE)\s+DATASET\s+(\S+)", t, re.I)
        fm2 = re.match(r"READ\s+DATASET\s+(\S+)|TRANSFER\s+.*?\sTO\s+(\S+)", t, re.I)
        fvar = None
        if fm:
            fvar = fm.group(1)
        elif fm2:
            cand = fm2.group(1) or fm2.group(2)
            if cand.lower() not in opened:
                fvar = cand
        if fvar and fvar[0] not in "'`" and not file_safe and ctx.origin(fvar) != "safe":
            F("ABP-003", s.line, "high", f"file access with variable file name ({fvar}) and no FILE_VALIDATE_NAME / "
              "cl_fs_path / S_DATASET check (path traversal)", s.end)

        # ------------------------------------------------ ABP-004
        for pat in (_CRED_ASSIGN, _CRED_VALUE):
            for m in pat.finditer(t):
                name, val = m.group(1), m.group(3)
                if _CRED_DENY.search(name) or re.fullmatch(r"[A-Z_]+", val) or re.search(PLACEHOLDER, val, re.I) \
                        or re.fullmatch(r"[*x#]+", val, re.I):
                    continue
                F("ABP-004", s.line, "high", f"literal assigned to credential-like name '{name}'", s.end)
        if re.search(r"(?i)\bSY(?:ST)?-UNAME\s*(?:=|EQ|<>|NE)\s*'[^']+'", t):
            F("ABP-004", s.line, "high", "logic bound to a literal user name (bypass / default user)", s.end)
        if re.search(r"(?i)\bSY(?:ST)?-MANDT\s*(?:=|EQ|<>|NE)\s*'(?:000|001|066)'", t):
            F("ABP-004", s.line, "high", "logic bound to a default client (000/001/066)", s.end)
        if re.search(r"(?i)'(?:Basic|Bearer)\s+[A-Za-z0-9+/=._-]{8,}'|ENCODE_BASE64\(\s*['`][^'`]*:[^'`]+['`]", t):
            F("ABP-004", s.line, "high", "hard-coded Authorization header / basic-auth string", s.end)

        # ------------------------------------------------ ABP-005
        if ft == "AUTHORITY-CHECK" and not any(re.search(r"SY(?:ST)?-SUBRC", n.up) for n in nxt):
            F("ABP-005", s.line, "medium", "sy-subrc of AUTHORITY-CHECK is not evaluated", s.end)
        if re.match(r"CALL FUNCTION\s+'AUTHORITY_CHECK_TCODE'", t, re.I) and re.search(r"\bEXCEPTIONS\b", up) \
                and not any(re.search(r"SY(?:ST)?-SUBRC", n.up) for n in nxt):
            F("ABP-005", s.line, "medium", "result of AUTHORITY_CHECK_TCODE is not evaluated", s.end)
        if re.search(r"\bCALL TRANSACTION\b.*\bWITHOUT AUTHORITY-CHECK\b", up):
            F("ABP-005", s.line, "medium", "CALL TRANSACTION ... WITHOUT AUTHORITY-CHECK", s.end)
        if ft == "BREAK-POINT" or (ft == "BREAK" and len(t.split()) == 2):
            F("ABP-005", s.line, "low", "debug leftover (BREAK-POINT / BREAK <user>)", s.end)
        if re.match(r"SET\s+PARAMETER\s+ID\b", t, re.I):
            F("ABP-005", s.line, "low", "SET PARAMETER ID: verify no sensitive value is stored in SPA/GPA memory", s.end)
        if up.startswith("CALL FUNCTION") and re.search(r"\bDESTINATION\s+'(?:NONE|[^']*TRUST[^']*)'", up):
            F("ABP-005", s.line, "info", "RFC to destination NONE / trusted destination: verify authorizations of the called module", s.end)

        # ------------------------------------------------ ABP-006
        if ft == "SELECT":
            if re.match(r"SELECT\s+(?:SINGLE\s+)?(?:FOR UPDATE\s+)?(?:DISTINCT\s+)?\*(?:\s|,)", t, re.I) or re.search(r"\bFIELDS\s+\*", up):
                F("ABP-006", s.line, "low", "SELECT * reads all columns", s.end)
            if loops:
                F("ABP-006", s.line, "medium", "SELECT inside a loop (database access per iteration)", s.end)
            row_loop = not re.search(r"\bSINGLE\b|\bTABLE\b|\b(?:COUNT|SUM|MAX|MIN|AVG)\s*\(", up)
            if row_loop:
                loops.append(("SELECT", s))
            m = re.search(rf"FOR ALL ENTRIES IN\s+@?({_IDENT})", up, re.I)
            if m:
                name = m.group(1)
                back = stmts[max(0, i - 15):i]
                guarded = any(re.search(rf"(?<![\w-]){re.escape(name)}(?![\w])", b.up) and
                              re.search(r"IS\s+(?:NOT\s+)?INITIAL|LINES\s*\(|\bCHECK\b|\bASSERT\b|\bRETURN\b", b.up) for b in back)
                if not guarded:
                    F("ABP-006", s.line, "low", f"FOR ALL ENTRIES IN {name.lower()} without an emptiness check "
                      "(an empty table selects ALL rows)", s.end)
        if ft == "COMMIT" and "WORK" in up and loops:
            F("ABP-006", s.line, "medium", "COMMIT WORK inside a loop", s.end)
        if ft == "WAIT" and "UP TO" in up:
            F("ABP-006", s.line, "low", "WAIT UP TO blocks the work process", s.end)
        if ft == "CATCH" and re.search(r"\bCX_ROOT\b|\bCX_SY_NO_HANDLER\b", up) and nxt and nxt[0].ft in ("ENDTRY", "CATCH", "CLEANUP"):
            F("ABP-006", s.line, "medium", "catch of cx_root / cx_sy_no_handler with empty body (swallowed exception)", s.end)

        # ------------------------------------------------ ABP-007
        if (ft in ("MESSAGE", "WRITE") or re.search(r"CL_DEMO_OUTPUT|CL_BALI_|BAL_LOG_MSG_ADD", up)) and _SENS.search(sk):
            F("ABP-007", s.line, "medium", f"sensitive-looking value '{_SENS.search(sk).group(0)}' written to message/log/output", s.end)

        # ------------------------------------------------ ABP-008
        m = re.match(r"CALL FUNCTION\s+'(GUI_DOWNLOAD|GUI_UPLOAD|WS_\w+|DOWNLOAD|UPLOAD)'", t, re.I)
        if m:
            F("ABP-008", s.line, "low", f"{m.group(1).upper()} needs a SAP GUI and fails in background / cloud context", s.end)
        if ft == "FORM":
            F("ABP-008", s.line, "info", "FORM routine (obsolete in new code, use methods)", s.end)
        if ft == "TABLES":
            F("ABP-008", s.line, "low", "TABLES statement (obsolete implicit work area)", s.end)
        if re.search(r"\bWITH HEADER LINE\b|\bOCCURS\s+\d", up):
            F("ABP-008", s.line, "low", "HEADER LINE / OCCURS (obsolete table with implicit work area)", s.end)

    if triggers and not has_auth:
        s0, what = triggers[0]
        kinds = sorted({w for _, w in triggers})
        F("ABP-002", s0.line, "medium", f"{len(triggers)} state-changing statement(s) ({', '.join(kinds)}) and no "
          "AUTHORITY-CHECK in this file", s0.end)


def scan_ddls(rel: str, text: str, F: Callable) -> None:
    clean = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
    clean = re.sub(r"//[^\n]*", "", clean)
    for m in re.finditer(r"(?i)\bdefine\s+(?:root\s+)?view(?:\s+entity)?\s+([\w./]+)", clean):
        before = clean[:m.start()]
        line = clean.count("\n", 0, m.start()) + 1
        anns = before[before.rfind(";") + 1:] if ";" in before else before
        a = re.search(r"(?i)@AccessControl\.authorizationCheck\s*:\s*#(\w+)", anns)
        if not a:
            F("ABP-009", line, "medium", f"view {m.group(1)} has no @AccessControl.authorizationCheck annotation")
        elif a.group(1).upper() == "NOT_REQUIRED":
            F("ABP-009", line, "medium", f"view {m.group(1)} sets authorizationCheck #NOT_REQUIRED (no DCL enforced)")


# ============================================================================ CAP: CDS
def _blank_strings(s: str) -> str:
    return re.sub(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"|`[^`]*`",
                  lambda m: m.group(0)[0] + "_" * (len(m.group(0)) - 2) + m.group(0)[-1], s)


def cds_clean(text: str) -> str:
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c in "'\"`":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


_AUTH_ANN = [re.compile(r"@\s*(?:requires|restrict)\b"), re.compile(r"@\s*\([^@]*?\b(?:requires|restrict)\s*:", re.S)]


def has_auth(ann: str) -> bool:
    return any(p.search(ann) for p in _AUTH_ANN)


def _scan_to_header_end(ns: str, pos: int) -> int:
    depth = 0
    for k in range(pos, len(ns)):
        c = ns[k]
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif depth <= 0 and c in ";{":
            return k
    return len(ns)


def _preamble_start(ns: str, pos: int) -> int:
    """Start of the annotation block in front of a definition (walks backwards)."""
    depth = 0
    k = pos - 1
    while k >= 0:
        c = ns[k]
        if depth == 0:
            if c in ";{}([":
                return k + 1
            if c in ")]":
                depth = 1
        elif c in ")]}":
            depth += 1
        elif c in "([{":
            depth -= 1
        k -= 1
    return 0


def _block_end(ns: str, open_pos: int) -> int:
    depth = 0
    for k in range(open_pos, len(ns)):
        if ns[k] == "{":
            depth += 1
        elif ns[k] == "}":
            depth -= 1
            if depth == 0:
                return k
    return len(ns)


def cds_annotate_targets(texts: Iterable[str]) -> set:
    targets = set()
    for text in texts:
        clean = cds_clean(text)
        ns = _blank_strings(clean)
        for m in re.finditer(r"(?<![\w.@])annotate\s+([\w.]+)", ns):
            end = _scan_to_header_end(ns, m.end())
            if has_auth(clean[m.end():end]):
                targets.add(m.group(1).lower())
    return targets


def _target_hit(targets: set, name: str, svc: str = "") -> bool:
    last = name.lower().split(".")[-1]
    for t in targets:
        parts = t.split(".")
        if parts[-1] != last:
            continue
        if not svc:
            return True
        if len(parts) == 1 or svc.lower().split(".")[-1] in parts:
            return True
    return False


def scan_cds(rel: str, text: str, F: Callable, targets: set) -> None:
    clean = cds_clean(text)
    ns = _blank_strings(clean)
    nl = lambda pos: clean.count("\n", 0, pos) + 1
    for m in re.finditer(r"""(?:\bto\s*:\s*\[?\s*|@\s*\(?\s*requires\s*:\s*\[?\s*)(['"])any\1""", clean):
        F("BTP-001", nl(m.start()), "high", "role 'any' grants access to everyone (including unauthenticated users)")
    for m in re.finditer(r"""@\s*\(?\s*requires\s*:\s*(['"])authenticated-user\1""", clean):
        F("BTP-001", nl(m.start()), "info", "only 'authenticated-user' required: any logged-in user may call this; add role-based @restrict")
    for m in re.finditer(r"(?<![\w.@])service\s+([A-Za-z_][\w.]*)", ns):
        if re.search(r"\bextend\s+$", ns[max(0, m.start() - 12):m.start()]):
            continue
        hdr_end = _scan_to_header_end(ns, m.end())
        if hdr_end >= len(ns) or ns[hdr_end] != "{":
            continue
        pre = _preamble_start(ns, m.start())
        svc_ann = clean[pre:m.start()] + clean[m.end():hdr_end]
        name = m.group(1)
        if re.search(r"""@\s*\(?\s*(?:protocol\s*:\s*\[?\s*['"]none['"]|cds\.external)""", svc_ann) or "@cds.external" in svc_ann:
            continue
        if has_auth(svc_ann) or _target_hit(targets, name):
            continue
        body_end = _block_end(ns, hdr_end)
        body = ns[hdr_end + 1:body_end]
        base = hdr_end + 1
        # members at body depth 0
        depth, members = 0, []
        for mm in re.finditer(r"[{}]|(?<![\w.@])(entity|action|function|view)\s+([A-Za-z_]\w*)", body):
            tok = mm.group(0)
            if tok == "{":
                depth += 1
            elif tok == "}":
                depth -= 1
            elif depth == 0:
                kw_pos = base + mm.start()
                h_end = _scan_to_header_end(ns, base + mm.end())
                ann = clean[_preamble_start(ns, kw_pos):kw_pos] + clean[base + mm.end():h_end]
                members.append((mm.group(2), ann))
        if not members:
            continue
        open_m = [n for n, a in members if not has_auth(a) and not _target_hit(targets, n, name)]
        if open_m:
            shown = ", ".join(open_m[:5]) + (" ..." if len(open_m) > 5 else "")
            F("BTP-001", nl(m.start()), "high", f"service {name} has no @requires/@restrict and {len(open_m)} unprotected "
              f"member(s): {shown}")


# ============================================================================ CAP: JSON/YAML config
def _jline(text: str, needle: str, start: int = 0) -> int:
    pos = text.find(needle, start)
    return text.count("\n", 0, pos) + 1 if pos >= 0 else 1


def scan_xssec(rel: str, text: str, F: Callable) -> None:
    try:
        cfg = json.loads(text)
    except ValueError:
        return
    if not isinstance(cfg, dict):
        return
    if not cfg.get("xsappname"):
        F("BTP-002", 1, "medium", "xsappname is missing")
    refs = set()
    for rt in cfg.get("role-templates") or []:
        refs.update(rt.get("scope-references") or [])
    for sc in cfg.get("scopes") or []:
        nm = sc.get("name") if isinstance(sc, dict) else None
        if nm and nm not in refs:
            F("BTP-002", _jline(text, json.dumps(nm)), "low", f"scope {nm} is not referenced by any role template")

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k in ("scope-references", "role-template-references", "granted-apps", "grant-as-authority-to-apps",
                         "authorities", "granted-scopes"):
                    for item in v if isinstance(v, list) else [v]:
                        if isinstance(item, str) and (item.strip() == "*" or item.endswith(".*")):
                            F("BTP-002", _jline(text, json.dumps(item)), "high", f"wildcard grant '{item}' in {k}")
                if k == "grant-as-authority-to-apps":
                    F("BTP-002", _jline(text, '"grant-as-authority-to-apps"'), "info",
                      "grant-as-authority-to-apps hands scopes to other apps: verify the trust relationship")
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(cfg)
    if cfg.get("tenant-mode") == "shared":
        F("BTP-002", _jline(text, '"tenant-mode"'), "info", "tenant-mode shared (multitenant): verify tenant isolation in code and tests")
    oc = cfg.get("oauth2-configuration") or {}
    for uri in oc.get("redirect-uris") or []:
        if not isinstance(uri, str):
            continue
        ln = _jline(text, json.dumps(uri))
        host = re.sub(r"^[a-z]+://", "", uri, flags=re.I).split("/")[0]
        if "*" in host:
            labels = host.split(".")
            sev = "high" if len([x for x in labels if x != "*"]) < 2 else "medium"
            F("BTP-002", ln, sev, f"wildcard in redirect URI host ({uri})")
        elif uri == "*" or uri.endswith("*") and "/" not in uri.replace("://", ""):
            F("BTP-002", ln, "high", f"wildcard redirect URI ({uri})")
        if uri.lower().startswith("http://") and not re.match(r"http://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/|$)", uri, re.I):
            F("BTP-002", ln, "high", f"redirect URI over plain http ({uri})")
    for key, limit in (("token-validity", 43200), ("refresh-token-validity", 604800)):
        v = oc.get(key)
        if isinstance(v, (int, float)) and v > limit:
            F("BTP-002", _jline(text, f'"{key}"'), "low", f"{key} {int(v)}s is longer than {limit // 3600}h")


_BAD_AUTH = {"mocked", "dummy"}
_GOOD_AUTH = {"xsuaa", "ias", "jwt"}


def _kind(x) -> Optional[str]:
    if isinstance(x, str):
        return x
    if isinstance(x, dict):
        k = x.get("kind")
        return k if isinstance(k, str) else None
    return None


def check_cds_config(text: str, cfg: dict, F: Callable) -> None:
    req = cfg.get("requires") if isinstance(cfg.get("requires"), dict) else {}
    auth = req.get("auth")
    top_auth = _kind(auth)
    prod: List[str] = []
    if isinstance(auth, dict) and _kind(auth.get("[production]")):
        prod.append(_kind(auth["[production]"]))
    pr = req.get("[production]")
    if isinstance(pr, dict) and _kind(pr.get("auth")):
        prod.append(_kind(pr["auth"]))
    pc = cfg.get("[production]")
    if isinstance(pc, dict) and isinstance(pc.get("requires"), dict) and _kind(pc["requires"].get("auth")):
        prod.append(_kind(pc["requires"]["auth"]))
    ln = _jline(text, '"auth"')
    if any(k in _BAD_AUTH for k in prod):
        F("BTP-003", ln, "high", "mocked/dummy authentication configured for the [production] profile")
    elif top_auth in _BAD_AUTH and not prod:
        F("BTP-003", ln, "high", f"cds.requires.auth.kind '{top_auth}' without a [production] override (production would run without real authentication)")
    elif "basic" in prod or (top_auth == "basic" and not prod):
        F("BTP-003", ln, "medium", "basic auth with configured users is not suitable for production")
    elif any(k in _GOOD_AUTH for k in prod):
        F("BTP-003", ln, "info", "positive: [production] profile uses real authentication (" + ", ".join(prod) + ")")
    db = req.get("db")
    dbk = _kind(db)
    prod_db = _kind(pr.get("db")) if isinstance(pr, dict) else None
    if isinstance(db, dict) and _kind(db.get("[production]")):
        prod_db = _kind(db["[production]"])
    if prod_db == "sqlite":
        F("BTP-003", _jline(text, '"db"'), "low", "sqlite configured for the [production] profile")
    elif dbk == "sqlite" and not prod_db:
        F("BTP-003", _jline(text, '"db"'), "low", "sqlite at top level without a [production] db override")


def scan_pkg(rel: str, text: str, F: Callable) -> None:
    try:
        cfg = json.loads(text)
    except ValueError:
        return
    if isinstance(cfg, dict) and isinstance(cfg.get("cds"), dict):
        check_cds_config(text, cfg["cds"], F)


def scan_cdsrc(rel: str, text: str, F: Callable) -> None:
    try:
        cfg = json.loads(text)
    except ValueError:
        return
    if isinstance(cfg, dict):
        check_cds_config(text, cfg, F)


def _yaml_blocks(text: str, key: str) -> List[Tuple[int, str]]:
    lines = text.split("\n")
    out: List[Tuple[int, str]] = []
    in_key, indent, cur_start, cur = False, None, 0, []
    for i, line in enumerate(lines):
        if re.match(rf"^{key}\s*:", line):
            in_key = True
            continue
        if in_key and line and not line[0].isspace() and not line.startswith("-"):
            in_key = False
        if not in_key:
            continue
        m = re.match(r"^(\s*)- ", line)
        if m and (indent is None or len(m.group(1)) <= indent):
            indent = len(m.group(1)) if indent is None else indent
            if len(m.group(1)) == indent:
                if cur:
                    out.append((cur_start, "\n".join(cur)))
                cur_start, cur = i + 1, [line]
                continue
        if cur:
            cur.append(line)
    if cur:
        out.append((cur_start, "\n".join(cur)))
    return out


def scan_deploy(rel: str, text: str, F: Callable, gitignored: List[str]) -> None:
    base = rel.rsplit("/", 1)[-1].lower()
    if base == "default-env.json" and not any(fnmatch.fnmatch(base, g) for g in gitignored):
        F("BTP-004", 1, "high", "default-env.json (local service credentials) is part of the repository")
    if base == ".cdsrc-private.json" and not any(fnmatch.fnmatch(base, g) for g in gitignored):
        F("BTP-004", 1, "medium", ".cdsrc-private.json (hybrid-testing credentials) is part of the repository")
    for key in ("modules", "applications"):
        for start, block in _yaml_blocks(text, key):
            name = (re.search(r"- name\s*:\s*(\S+)", block) or [None, ""])[1]
            deployer = re.search(r"\btype\s*:\s*(?:hdb|com\.sap\.xs\.hdi)\b|\bpath\s*:\s*(?:\./)?(?:gen/)?db/?\s*$|db-deployer", block + "\n" + name, re.M)
            if deployer and re.search(r"\bno-route\s*:\s*false\b|^\s*routes\s*:|^\s*host\s*:|random-route\s*:\s*true", block, re.M):
                F("BTP-004", start, "medium", f"database deployer module '{name}' gets a public route (use no-route: true)")


def scan_xsapp(rel: str, text: str, F: Callable) -> None:
    try:
        cfg = json.loads(text)
    except ValueError:
        return
    if not isinstance(cfg, dict):
        return
    static = re.compile(r"^\^?/?\(?(?:css|images?|img|resources|fonts|assets|static|public|favicon|i18n)\b", re.I)
    if str(cfg.get("authenticationMethod", "")).lower() == "none":
        F("BTP-005", _jline(text, '"authenticationMethod"'), "high", "authenticationMethod none disables authentication for all routes")
    pos = 0
    for r in cfg.get("routes") or []:
        if not isinstance(r, dict):
            continue
        src = str(r.get("source", ""))
        ln = _jline(text, json.dumps(src), pos)
        pos = max(0, text.find(json.dumps(src), pos))
        a = str(r.get("authenticationType", "")).lower()
        if a == "none" and not static.match(src):
            F("BTP-005", ln, "high", f"route {src} has authenticationType none and is not clearly static")
        if r.get("csrfProtection") is False:
            methods = [str(m).upper() for m in r.get("httpMethods") or []]
            if not methods or any(m not in ("GET", "HEAD", "OPTIONS") for m in methods):
                F("BTP-005", ln, "medium", f"route {src} disables csrfProtection but accepts state-changing methods")
        if r.get("destination") and a != "none" and "scope" not in r and not r.get("localDir"):
            F("BTP-005", ln, "medium", f"API route {src} to destination '{r['destination']}' has no scope")
        if r.get("forwardAuthToken") is True:
            F("BTP-005", ln, "info", f"route {src} forwards the user token to destination '{r.get('destination', '?')}': verify the target is trusted")

    def walk(o, under=False):
        if isinstance(o, dict):
            for k, v in o.items():
                u = under or k.lower() in ("cors", "websockets", "allowedorigin", "allowedorigins")
                walk(v, u)
        elif isinstance(o, list):
            for v in o:
                walk(v, under)
        elif under and isinstance(o, str) and o.strip() == "*":
            F("BTP-005", _jline(text, '"*"'), "medium", "CORS / websocket origin '*' allows any website")
    walk(cfg)
    missing = [k for k in ("login", "logout") if k not in cfg]
    if missing:
        F("BTP-005", 1, "low", "missing " + "/".join(missing) + " configuration in xs-app.json")


# ============================================================================ containers
def scan_dockerfile(rel: str, text: str, F: Callable) -> None:
    logical: List[Tuple[int, str]] = []
    buf, bstart = "", 0
    for i, line in enumerate(text.split("\n"), 1):
        s = line.rstrip("\r")
        if not buf:
            if not s.strip() or s.lstrip().startswith("#"):
                continue
            bstart = i
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        logical.append((bstart, (buf + s).strip()))
        buf = ""
    aliases, user, last_from = set(), None, 0
    for ln, ins in logical:
        m = re.match(r"(?i)FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", ins)
        if m:
            img = m.group(1)
            last_from, user = ln, None
            if img.lower() not in aliases and img.lower() != "scratch" and "$" not in img and "@sha256:" not in img:
                tag = img.rsplit("/", 1)[-1].partition(":")[2]
                if not tag or tag == "latest":
                    F("BTP-007", ln, "medium", f"base image {img} is untagged or :latest (not reproducible)")
            if m.group(2):
                aliases.add(m.group(2).lower())
            continue
        m = re.match(r"(?i)USER\s+(\S+)", ins)
        if m:
            user = m.group(1).split(":")[0]
        m = re.match(r"""(?i)(?:ENV|ARG)\s+(\w*(?:PASSWORD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY)\w*)\s*[= ]\s*["']?([^\s"'$]{4,})""", ins)
        if m and not re.search(PLACEHOLDER, m.group(2), re.I) and not m.group(2).startswith("/"):
            F("BTP-007", ln, "high", f"secret {m.group(1)} set in ENV/ARG (stored in the image history)")
    if last_from and (user is None or user.lower() in ("root", "0")):
        F("BTP-007", last_from, "medium", "container runs as root (no non-root USER in the final stage)")


def scan_k8s_env(rel: str, text: str, F: Callable) -> None:
    lines = text.split("\n")
    for i, line in enumerate(lines):
        m = re.search(r"name\s*:\s*[\"']?(\w*(?:PASSWORD|SECRET|TOKEN|API_?KEY)\w*)[\"']?\s*$", line, re.I)
        if m:
            for nx in lines[i + 1:i + 3]:
                v = re.match(r"\s*value\s*:\s*[\"']?([^\s\"'$]{4,})", nx)
                if v and not re.search(PLACEHOLDER, v.group(1), re.I):
                    F("BTP-007", i + 2, "high", f"secret {m.group(1)} given as plain value (use valueFrom: secretKeyRef)")


# ============================================================================ scanning
def is_cap_js(rel: str, text: str) -> bool:
    return bool(re.search(r"(?:^|/)srv/", rel) or re.search(r"@sap/cds|\bcds\.", text))


def scan_file(rel: str, text: str, ctx: dict) -> List[Finding]:
    found: List[Finding] = []
    lines = text.split("\n")
    low = rel.lower()
    base = low.rsplit("/", 1)[-1]

    def F(rid: str, line: int, sev: Optional[str] = None, note: str = "", end: Optional[int] = None):
        r = RULE_BY_ID[rid]
        sev = sev or r.sev
        snip = lines[line - 1] if 0 < line <= len(lines) else ""
        found.append(Finding(r, rel, line, mask_line(snip, r.secret), sev, note, end or line))

    if base.endswith(".abap"):
        scan_abap(rel, text, F)
    elif base.endswith(".asddls"):
        scan_ddls(rel, text, F)
    elif base.endswith(".cds"):
        scan_cds(rel, text, F, ctx["targets"])
    if fnmatch.fnmatch(base, "xs-security*.json"):
        scan_xssec(rel, text, F)
    elif base == "xs-app.json":
        scan_xsapp(rel, text, F)
    elif base == "package.json":
        scan_pkg(rel, text, F)
    elif base == ".cdsrc.json":
        scan_cdsrc(rel, text, F)
    if matches(CFG_FILES, rel):
        scan_deploy(rel, text, F, ctx["gitignored"])
    if base.startswith("dockerfile") or base.endswith(".dockerfile") or base == "containerfile":
        scan_dockerfile(rel, text, F)
    if base.endswith((".yaml", ".yml")) and re.search(r"^apiVersion\s*:", text, re.M):
        scan_k8s_env(rel, text, F)

    is_doc = matches(DOC_GLOBS, rel)
    cap_js = None
    for lr in LINE_RULES:
        if not matches(lr.globs, rel) or (is_doc and not lr.docs):
            continue
        if lr.cap_js:
            if cap_js is None:
                cap_js = is_cap_js(rel, text)
            if not cap_js:
                continue
        if lr.needs and not lr.needs.search(text):
            continue
        r = RULE_BY_ID[lr.rid]
        if low.endswith(".abap") and lr.rid.startswith("BTP"):
            continue
        for i, line in enumerate(lines, 1):
            if len(line) > 2000 and not r.secret:
                continue
            if lr.cap_js and re.match(r"\s*(?://|\*|/\*)", line):
                continue
            m = lr.pattern.search(line)
            if not m:
                continue
            if lr.neg:
                if lr.neg_on == "line" and lr.neg.search(line):
                    continue
                if lr.neg_on == "value":
                    try:
                        v = m.group(lr.group)
                    except IndexError:
                        v = m.group(0)
                    if v is None:
                        v = next((g for g in m.groups() if g), m.group(0))
                    if v and lr.neg.search(v):
                        continue
            sev = lr.sev
            found.append(Finding(r, rel, i, mask_line(line, r.secret), sev, lr.note, i))
    # inline suppression
    out = []
    for f in found:
        sup = False
        for ln in range(max(1, f.line - 1), min(len(lines), f.end) + 1):
            text_l = lines[ln - 1]
            m = SUPPRESS.search(text_l)
            if not m:
                continue
            if ln == f.line - 1 and not re.match(r"\s*(?:\*|\"|//|#|/\*)", text_l):
                continue
            ids = re.findall(r"[A-Z]{3}-\d{3}", m.group(1) or "")
            if not ids or f.rule.id in ids:
                sup = True
                break
        if not sup:
            out.append(f)
    return out


def scan(root: Path, args) -> Tuple[List[Finding], dict]:
    git = is_git(root)
    files = git_files(root) if git else walk_files(root)
    ign = load_ignore(root, args.exclude or [])
    files = [f for f in files if not ignored(f, ign) and not (set(f.split("/")[:-1]) & SKIP_DIRS)
             and not matches((IGNORE_FILE,), f)]
    texts: Dict[str, str] = {}
    for rel in files:
        if matches(SKIP_FILES, rel):
            continue
        t = read_text(root, rel)
        if t is not None:
            texts[rel] = t
    cds_texts = [t for r, t in texts.items() if r.lower().endswith(".cds")]
    ctx = {"targets": cds_annotate_targets(cds_texts), "gitignored": gitignored_names(root)}
    findings: List[Finding] = []
    for rel, t in texts.items():
        c = context(rel)
        for f in scan_file(rel, t, ctx):
            if c and f.rule.generic and c == "example":
                continue
            if c and f.sev not in ("low", "info"):
                f.sev = downgrade(f.sev)
                f.note = (f.note + "; " if f.note else "") + f"{c} file"
            elif c and f.sev == "low":
                f.note = (f.note + "; " if f.note else "") + f"{c} file"
            findings.append(f)
    # drop weak generic findings when a specific rule already hit the same line
    specific = {(f.file, f.line) for f in findings if not f.rule.weak}
    findings = [f for f in findings if not (f.rule.weak and (f.file, f.line) in specific)]
    seen, uniq = set(), []
    for f in findings:
        k = (f.rule.id, f.file, f.line, f.note)
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    meta = {"root": str(root), "git": git, "files_total": len(files), "files_scanned": len(texts)}
    return uniq, meta


# ============================================================================ output
COLORS = {"critical": "1;91", "high": "91", "medium": "93", "low": "96", "info": "90"}


def paint(s: str, code: str, on: bool) -> str:
    return f"\033[{code}m{s}\033[0m" if on else s


def group(findings: List[Finding]) -> List[Tuple[Rule, str, List[Finding]]]:
    g: Dict[str, List[Finding]] = {}
    for f in findings:
        g.setdefault(f.rule.id, []).append(f)
    out = []
    for fs in g.values():
        sev = min((f.sev for f in fs), key=lambda s: RANK[s])
        out.append((fs[0].rule, sev, sorted(fs, key=lambda f: (RANK[f.sev], f.file, f.line))))
    out.sort(key=lambda t: (RANK[t[1]], t[0].id))
    return out


def counts(findings: List[Finding]) -> Dict[str, int]:
    c = {s: 0 for s in SEVERITIES}
    for f in findings:
        c[f.sev] += 1
    return c


def loc(f: Finding) -> str:
    return f.file + (f":{f.line}" if f.line else "")


def render_text(findings, meta, color, limit=4) -> str:
    out = [f"sapscan {__version__} - {meta['files_scanned']} files scanned in {meta['root']}"
           + ("" if meta["git"] else "  [not a git repo: .gitignore not applied]"), ""]
    grouped = group(findings)
    if not grouped:
        out.append(paint("No findings. That is not proof of security - run ATC / Code Vulnerability Analyzer as well.", "92", color))
    for rule_, sev, fs in grouped:
        out.append(f"{paint(sev.upper().ljust(8), COLORS[sev], color)} {rule_.id}  {rule_.title}  ({len(fs)})")
        for f in fs[:limit]:
            out.append(f"    {loc(f)}   [{f.sev}] {f.note}" if f.note else f"    {loc(f)}")
            if f.snippet:
                out.append(f"        {f.snippet}")
        if len(fs) > limit:
            out.append(f"    ... {len(fs) - limit} more (use -o report.md for the full list)")
        out.append(f"    fix: {rule_.fix}")
        out.append("")
    c = counts(findings)
    out.append("Summary: " + " | ".join(paint(f"{s} {c[s]}", COLORS[s], color) for s in SEVERITIES))
    out.append(GUIDES)
    return "\n".join(out)


def render_md(findings, meta) -> str:
    c = counts(findings)
    now = _dt.date.today().isoformat()
    L = [f"# SAP security scan - {Path(meta['root']).name} - {now}", "",
         f"Scanner: [sapscan]({REPO_URL}) {__version__} · files scanned: {meta['files_scanned']}", "",
         "> Static heuristics. Every item is a **hint to verify in the code**, not proof. Absence of findings does "
         "not mean the system is secure; this scan does not replace ATC, the Code Vulnerability Analyzer or a SAST product.", "",
         "## Summary", "", "| Critical | High | Medium | Low | Info |", "|---|---|---|---|---|",
         f"| {c['critical']} | {c['high']} | {c['medium']} | {c['low']} | {c['info']} |", ""]
    grouped = group(findings)
    if grouped:
        L += ["| Rule | Severity | Findings | Title |", "|---|---|---|---|"]
        for rule_, sev, fs in grouped:
            L.append(f"| {rule_.id} | {sev} | {len(fs)} | {rule_.title} |")
        L.append("")
    L += ["## Findings", ""]
    if not grouped:
        L += ["No findings.", ""]
    for rule_, sev, fs in grouped:
        L += [f"### [{sev.upper()}] {rule_.id} - {rule_.title} ({len(fs)})", "",
              f"- Reference: {rule_.ref}", f"- Fix: {rule_.fix}", "- Locations:"]
        for f in fs[:40]:
            L.append(f"  - `{loc(f)}` [{f.sev}]" + (f" {f.note}" if f.note else "") + (f" - `{f.snippet}`" if f.snippet else ""))
        if len(fs) > 40:
            L.append(f"  - ... and {len(fs) - 40} more")
        L.append("")
    L += ["## Guides", "", GUIDES.replace("Guides: ", "").replace(" | ", "  \n"), ""]
    return "\n".join(L)


def render_json(findings, meta) -> str:
    return json.dumps({
        "tool": "sapscan", "version": __version__, "meta": meta, "counts": counts(findings),
        "findings": [{"id": f.rule.id, "severity": f.sev, "title": f.rule.title, "file": f.file, "line": f.line,
                      "snippet": f.snippet, "note": f.note, "reference": f.rule.ref, "fix": f.rule.fix}
                     for f in sorted(findings, key=lambda f: (RANK[f.sev], f.rule.id, f.file, f.line))],
    }, indent=2, ensure_ascii=False)


def render_sarif(findings, meta) -> str:
    used = {f.rule.id: f.rule for f in findings}
    return json.dumps({
        "version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "sapscan", "version": __version__, "informationUri": REPO_URL,
                                "rules": [{"id": r.id, "name": r.id.replace("-", ""), "shortDescription": {"text": r.title},
                                           "help": {"text": r.fix + " Reference: " + r.ref},
                                           "defaultConfiguration": {"level": SARIF_LEVEL[r.sev]},
                                           "properties": {"tags": ["security", r.kind],
                                                          "security-severity": SARIF_SCORE[r.sev]}}
                                          for r in sorted(used.values(), key=lambda r: r.id)]}},
            "results": [{"ruleId": f.rule.id, "level": SARIF_LEVEL[f.sev],
                         "message": {"text": f.rule.title + (f": {f.note}" if f.note else "")},
                         "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                             "region": {"startLine": max(f.line, 1),
                                                                        "endLine": max(f.end, f.line, 1)}}}]}
                        for f in findings],
        }],
    }, indent=2)


# ============================================================================ commands
def cmd_scan(a) -> int:
    root = Path(a.path).resolve()
    if not root.is_dir():
        print(f"sapscan: not a directory: {root}", file=sys.stderr)
        return 2
    findings, meta = scan(root, a)
    floor = RANK[a.min_severity]
    findings = [f for f in findings if RANK[f.sev] <= floor]
    fmt = a.format
    color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    if a.output:
        ext = Path(a.output).suffix.lower()
        fmt = {".md": "md", ".json": "json", ".sarif": "sarif"}.get(ext, fmt if fmt != "text" else "md")
        body = {"md": render_md, "json": render_json, "sarif": render_sarif}.get(fmt, render_md)(findings, meta)
        Path(a.output).write_text(body, "utf-8")
        if not a.quiet:
            print(render_text(findings, meta, color))
        print(f"\nReport written: {a.output}")
    else:
        if fmt == "json":
            print(render_json(findings, meta))
        elif fmt == "sarif":
            print(render_sarif(findings, meta))
        elif fmt == "md":
            print(render_md(findings, meta))
        elif not a.quiet:
            print(render_text(findings, meta, color))
    if a.fail_on == "none":
        return 0
    return 1 if any(RANK[f.sev] <= RANK[a.fail_on] for f in findings) else 0


def cmd_rules(_a) -> int:
    for r in sorted(RULES, key=lambda r: (r.id[:3] != "ABP", r.id[:3] != "BTP", r.id)):
        print(f"{r.id}  {r.sev:<8} {r.title}")
    print(f"\n{len(RULES)} rules (severity shown is the default; individual findings may be raised or lowered)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sapscan", description="Zero-dependency static security scanner for ABAP (abapGit) and SAP BTP / CAP projects.",
                                epilog=f"Unofficial community tool, not affiliated with SAP SE. {REPO_URL}")
    p.add_argument("--version", action="version", version=f"sapscan {__version__}")
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("scan", help="scan a repository (default command)")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("-o", "--output", help="write report; format by extension (.md .json .sarif)")
    s.add_argument("-f", "--format", choices=["text", "md", "json", "sarif"], default="text")
    s.add_argument("--fail-on", choices=SEVERITIES[:4] + ["none"], default="high", help="exit 1 at or above this severity (default: high)")
    s.add_argument("--min-severity", choices=SEVERITIES, default="low", help="hide findings below this severity (default: low)")
    s.add_argument("--exclude", action="append", help=f"glob to skip (repeatable); also see {IGNORE_FILE}")
    s.add_argument("-q", "--quiet", action="store_true", help="print nothing unless a report file is written")
    s.set_defaults(func=cmd_scan)
    r = sub.add_parser("rules", help="list all built-in rules")
    r.set_defaults(func=cmd_rules)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:
            pass
    if os.name == "nt":
        os.system("")
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in {"scan", "rules", "-h", "--help", "--version"}:
        argv.insert(0, "scan")
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
