#!/usr/bin/env python3
"""Local-only scanner for EXTERNAL-INTERNET requests in installed skills.

Intranet traffic is allowed: loopback, private IPs, internal hostnames, internal
MCP/REST servers, and configured private registries. Only public-internet
targets are actionable. This script is read-only and makes NO network calls.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

SKILL_DIR = Path(__file__).resolve().parent.parent
DEFAULT_POLICY = SKILL_DIR / "config" / "policy.json"
AUDITOR_ID = "external-internet-skill-audit"
BACKUP_MARKER = ".pre-offline-backup"
SKIP_DIR_NAMES = {".git", "node_modules", "__pycache__", ".venv", "venv"}
# Keep report rows readable while preserving enough text to identify the line.
MAX_REPORT_TEXT = 300
MAX_FILE_BYTES = 2_000_000
MAX_JOIN = 6  # physical lines folded into one logical statement

TEXT_SUFFIXES = {
    ".md", ".markdown", ".mdx", ".rst", ".txt", ".csv", ".tsv", ".example",
    ".html", ".htm", ".xhtml", ".svg", ".xml", ".css", ".scss", ".less",
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue",
    ".py", ".ipynb", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
    ".rb", ".go", ".rs", ".java", ".kt", ".php", ".pl", ".lua",
    ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".conf", ".properties",
    ".dig", ".sql", ".j2", ".tmpl", ".gradle", ".mod", ".sum", ".lock",
}
TEXT_NAMES = {
    "Dockerfile", "Containerfile", "Makefile", "Procfile", "Justfile",
    "Gemfile", "Rakefile", "Jenkinsfile", "Vagrantfile", "Pipfile",
    ".npmrc", ".yarnrc", ".pypirc", ".gitmodules", ".env.example", "pip.conf",
}
BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".psd", ".tif",
    ".tiff", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".pdf", ".zip", ".gz",
    ".tgz", ".tar", ".bz2", ".xz", ".7z", ".pyc", ".pyo", ".so", ".dll",
    ".exe", ".bin", ".wasm", ".mp3", ".mp4", ".mov", ".webm", ".wav",
    ".sqlite", ".db", ".pickle", ".pkl", ".npy", ".parquet",
}

SCHEMES = r"(?:https?|wss?|ftps?|sftp|ssh|git|rsync)"
URL_RE = re.compile(  # bracketed IPv6 hosts ([::1]) must not be cut at "]"
    SCHEMES + r"://(?:\[[0-9a-f:.%]+\][^\s\"'<>)\]}]*|[^\s\"'<>)\]}]+)", re.I)
# Protocol-relative URLs (//host/path) count only inside a loading context.
PROTO_REL_RE = re.compile(
    r"(?:\b(?:src|href|action|poster|data-src|srcset)\s*=\s*|url\(\s*|"
    r"@import\s+(?:url\(\s*)?)[\"']?(//[a-z0-9.-]+\.[a-z]{2,}[^\s\"'<>)]*)", re.I)
SCP_GIT_RE = re.compile(r"\b[\w.-]+@([a-z0-9.-]+\.[a-z]{2,}):[\w./~-]", re.I)
DOCKER_PULL_RE = re.compile(
    r"\b(?:docker|podman|nerdctl)\s+pull\s+(?:-{1,2}\S+\s+)*([^\s\"']+)", re.I)

_LINK_SKIP_REL = r"(?:canonical|alternate|author|license|help|next|prev|me)"
_PROTO = r"[\"']?(?:https?:)?//"

# (category, signal, regex). Categories describe the *kind* of request;
# the verdict (external / intranet / review / doc) is decided separately.
PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    # --- fonts -----------------------------------------------------------
    ("external-font", "Google Fonts stylesheet link", re.compile(
        r"<link\b[^>]*href=[\"'][^\"']*fonts\.googleapis\.com", re.I)),
    ("external-font", "Google Fonts CSS @import", re.compile(
        r"@import\b[^;]*fonts\.(?:googleapis|gstatic)\.com", re.I)),
    ("external-font", "remote font host", re.compile(
        r"fonts\.(?:googleapis|gstatic)\.com", re.I)),
    # --- resource loading (HTML / CSS / SVG / JS) ---------------------------
    ("resource-load", "HTML resource load", re.compile(
        r"<(?:script|img|iframe|frame|embed|source|track|video|audio|object|input)\b"
        r"[^>]*\b(?:src|data|poster|srcset)\s*=\s*" + _PROTO, re.I)),
    ("resource-load", "HTML link resource", re.compile(
        r"<link\b(?![^>]*\brel=[\"']" + _LINK_SKIP_REL + r"\b)[^>]*\bhref\s*=\s*" + _PROTO, re.I)),
    ("resource-load", "HTML form action", re.compile(
        r"<form\b[^>]*\baction\s*=\s*" + _PROTO, re.I)),
    ("resource-load", "CSS url()", re.compile(r"\burl\(\s*" + _PROTO, re.I)),
    ("resource-load", "CSS @import", re.compile(
        r"@import\b\s*(?:url\(\s*)?" + _PROTO, re.I)),
    ("resource-load", "SVG resource load", re.compile(
        r"<(?:image|use|feImage|script)\b[^>]*(?:xlink:)?href\s*=\s*" + _PROTO, re.I)),
    ("resource-load", "JS remote import", re.compile(
        r"\bimport\b[^\n]*[\"']" + SCHEMES + r"://|\bimportScripts\s*\(", re.I)),
    # --- downloads / package managers ---------------------------------------
    ("download-cli", "npx invocation", re.compile(r"\bnpx\b", re.I)),
    ("download-cli", "npm install/add", re.compile(
        r"\bnpm\s+(?:install|i|add|ci)\b", re.I)),
    ("download-cli", "pnpm/yarn/bun install", re.compile(
        r"\b(?:pnpm|yarn|bun)\s+(?:add|install|i|dlx|x|global\s+add)\b|\b(?:bunx|uvx)\b", re.I)),
    ("download-cli", "pip install", re.compile(
        r"\bpip(?:3)?\s+install\b|\bpipx\s+(?:install|run)\b|\buv\s+(?:pip\s+install|add|tool\s+install)\b", re.I)),
    ("download-cli", "language package install", re.compile(
        r"\b(?:cargo|gem|conda|mamba|composer)\s+(?:install|add|update)\b|\bgo\s+(?:get|install|mod\s+download)\b", re.I)),
    ("download-cli", "OS package install", re.compile(
        r"\b(?:apt-get|apt|brew|yum|dnf|apk|zypper)\s+install\b", re.I)),
    ("download-cli", "git remote fetch", re.compile(
        r"\bgit\s+(?:clone|fetch|pull|ls-remote|submodule\s+(?:add|update))\b|\bgh\s+(?:repo\s+clone|release\s+download)\b", re.I)),
    ("download-cli", "container image pull", re.compile(
        r"\b(?:docker|podman|nerdctl)\s+(?:pull|run|build)\b", re.I)),
    ("download-cli", "package registry config", re.compile(
        r"^\s*(?:@[\w.-]+:)?registry\s*=|^\s*(?:extra-)?index-url\s*=", re.I)),
    ("download-cli", "lockfile resolved URL", re.compile(
        r"[\"']?resolved[\"']?\s*[:=]?\s*[\"']?" + SCHEMES + r"://", re.I)),
    ("download-cli", "aqua/downloadable tool pin", re.compile(
        r"tools:\s*\[[^\]]*@[^\]]*\]|\b[a-z0-9_.-]+/[a-z0-9_.-]+@[a-z0-9_.-]+|#[Ss][Hh][Aa]256:", re.I)),
    # --- HTTP clients ---------------------------------------------------------
    ("http-client", "curl", re.compile(r"(?<![\w-])curl\s", re.I)),
    ("http-client", "wget", re.compile(r"(?<![\w-])wget\s", re.I)),
    ("http-client", "PowerShell web cmdlet", re.compile(
        r"\b(?:Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer)\b|(?<![\w-])(?:iwr|irm)\s", re.I)),
    ("http-client", "fetch()", re.compile(r"\bfetch\s*\(", re.I)),
    ("http-client", "JS HTTP/network API", re.compile(
        r"\baxios\b|\bXMLHttpRequest\b|\bnode-fetch\b|\bnavigator\.sendBeacon\b|"
        r"\bnew\s+(?:WebSocket|EventSource)\s*\(|\bhttps?\.(?:get|request)\s*\(", re.I)),
    ("http-client", "Python HTTP client", re.compile(
        r"\b(?:requests\.(?:get|post|put|patch|delete|head|request|Session)|urllib\.request|"
        r"urlopen|urlretrieve|http\.client|aiohttp|"
        r"httpx\.(?:get|post|put|patch|delete|AsyncClient|Client))\b", re.I)),
    ("http-client", "browser navigation", re.compile(r"page\.goto\s*\(", re.I)),
    ("http-client", "agent web tool", re.compile(
        r"\b(?:web_?fetch|web_?search)\b", re.I)),
    ("http-client", "Dagu http> step", re.compile(r"http>\s*\{|^\s*http>", re.I)),
    # --- remote APIs ----------------------------------------------------------
    ("remote-api", "MCP call/tool", re.compile(
        r"\bMCP\b|mcp__|mcp\.call|\bcreate_workflow\b|\bregister_workflow\b|"
        r"dagu_(?:read|change|execute)|\bworkflow_(?:list|get)\b", re.I)),
    ("remote-api", "REST endpoint", re.compile(
        r"\bREST\b|GET\s+/api/|/api/v1|\bOpenAPI\b", re.I)),
    ("remote-api", "remote CLI context / sync", re.compile(
        r"tdx\s+wf\s+(?:push|pull)|dagu\s+--context|dagu context\s+(?:list|add)|"
        r"sync\s+(?:pull|publish|discard|delete|mv)", re.I)),
    ("remote-api", "webhook target", re.compile(
        r"hooks\.slack\.com|webhook\.site", re.I)),
    ("remote-api", "remote action / A2A agent", re.compile(
        r"\bremote action\b|a2a\.(?:send|get_task)|agent_url|Streamable HTTP", re.I)),
    ("external-url", "URL in text", URL_RE),
]

REDACTIONS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(://)[^/@\s\"']+@"), r"\1***@"),
    (re.compile(r"(hooks\.slack\.com/services/)[\w/-]+", re.I), r"\1***"),
    (re.compile(r"(?i)(authorization:\s*(?:bearer|basic)\s+)\S+"), r"\1***"),
    (re.compile(r"(?i)\b(token|api[_-]?key|secret|password|passwd)(=|:\s*)[^&\s\"',]+"), r"\1\2***"),
]


def redact(text: str) -> str:
    """Mask credentials so audit output never leaks tokens into the context."""
    for regex, repl in REDACTIONS:
        text = regex.sub(repl, text)
    return text


# --------------------------------------------------------------------------
# policy / host classification
# --------------------------------------------------------------------------
def _dot(suffix: str) -> str:
    suffix = suffix.strip().lower()
    return suffix if suffix.startswith(".") else "." + suffix


def load_policy(path: Path, extra_hosts: list[str],
                extra_domains: list[str] | None = None) -> dict:
    policy: dict = {}
    if path.is_file():
        try:
            policy = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"warning: cannot read policy {path}: {exc}", file=sys.stderr)
    policy.setdefault("allowed_hosts", [])
    policy.setdefault("allowed_domains", [])
    hosts, domains = [], list(policy["allowed_domains"]) + list(extra_domains or [])
    for entry in list(policy["allowed_hosts"]) + list(extra_hosts):
        if str(entry).startswith("*."):  # "*.corp.example" == domain + subdomains
            domains.append(str(entry)[2:])
        else:
            hosts.append(entry)
    policy["allowed_hosts"], policy["allowed_domains"] = hosts, domains
    policy.setdefault("allowed_cidrs", [])
    policy.setdefault("allowed_suffixes", [])
    policy.setdefault("allowed_single_label", True)
    policy.setdefault("doc_only_hosts", [])
    policy.setdefault("always_external_hosts", [])
    policy.setdefault("always_external_signals", [])
    networks = []
    for cidr in policy["allowed_cidrs"]:
        try:
            networks.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError as exc:
            print(f"warning: bad allowed CIDR {cidr}: {exc}", file=sys.stderr)
    policy["_networks"] = networks
    return policy


def normalize_host(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    if host.startswith("[") and "]" in host:
        host = host[1:host.index("]")]
    return host


def host_of(url: str) -> str:
    if url.startswith("//"):
        url = "https:" + url
    try:
        return normalize_host(urlparse(url).hostname or "")
    except ValueError:
        return ""


def _legacy_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse inet_aton-style IPv4 (decimal/hex/octal, 1-4 parts) without sockets.

    Catches http://2130706433/, http://0x7f.1/, http://0177.0.0.1/ which a plain
    DNS-name check would mistake for an intranet single-label host.
    """
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(parts):
        return None
    values = []
    for part in parts:
        try:
            if part.startswith(("0x", "0X")):
                values.append(int(part, 16))
            elif len(part) > 1 and part.startswith("0"):
                values.append(int(part, 8))
            elif part.isdigit():
                values.append(int(part, 10))
            else:
                return None
        except ValueError:
            return None
    *head, last = values
    if any(v > 255 for v in head) or last >= 256 ** (4 - len(head)):
        return None
    number = last
    for index, value in enumerate(head):
        number += value << (8 * (3 - index))
    return ipaddress.IPv4Address(number)


def _in_networks(address, policy: dict) -> bool:
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    return any(address in net for net in policy["_networks"])


def _domain_match(host: str, domains: Iterable[str]) -> bool:
    for domain in domains:
        domain = normalize_host(domain)
        if domain and (host == domain or host.endswith("." + domain)):
            return True
    return False


def is_public_host(host: str, policy: dict) -> bool:
    """True when the host is a public-internet target (remediation candidate)."""
    host = normalize_host(host)
    if not host:
        return False
    # IP literals first: IPv6 has no dots and must not look like a single label.
    address = None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = _legacy_ipv4(host)
    if address is not None:
        explicit = {normalize_host(h) for h in policy["allowed_hosts"]}
        return str(address) not in explicit and host not in explicit \
            and not _in_networks(address, policy)
    if host in {normalize_host(h) for h in policy["allowed_hosts"]}:
        return False
    if _domain_match(host, policy["allowed_domains"]):
        return False
    if _domain_match(host, policy["always_external_hosts"]):
        return True
    if _domain_match(host, policy["doc_only_hosts"]):
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return False
    for suffix in policy["allowed_suffixes"]:
        suffix = _dot(suffix)
        if host == suffix[1:] or host.endswith(suffix):
            return False
    if "." not in host and policy["allowed_single_label"]:
        return False
    return True  # ordinary multi-label DNS name -> public unless allowed


def is_doc_host(host: str, policy: dict) -> bool:
    """Placeholder/namespace hosts (example.com, xmlns URIs): never a request target."""
    host = normalize_host(host)
    if not host or host in {normalize_host(h) for h in policy["allowed_hosts"]}:
        return False
    if _domain_match(host, policy["allowed_domains"]) or _domain_match(host, policy["always_external_hosts"]):
        return False
    return _domain_match(host, policy["doc_only_hosts"])


def extract_hosts(line: str) -> list[str]:
    hosts = [host_of(u) for u in URL_RE.findall(line)]
    hosts += [host_of(u) for u in PROTO_REL_RE.findall(line)]
    hosts += [normalize_host(h) for h in SCP_GIT_RE.findall(line)]
    for image in DOCKER_PULL_RE.findall(line):
        first = image.split("/")[0]
        # Registry host if it looks like one; otherwise Docker Hub (public).
        hosts.append(normalize_host(first.split(":")[0]) if "/" in image and
                     ("." in first or ":" in first or first == "localhost") else "docker.io")
    return [h for h in hosts if h]


def classify(line: str, policy: dict) -> tuple[str, str, list[str], bool] | None:
    """Return (category, verdict, signals, actionable) or None."""
    matches = [(cat, sig) for cat, sig, regex in PATTERNS if regex.search(line)]
    # A bare URL in prose is not a request. Only a real request signal makes a
    # public host actionable.
    request_matches = [(c, s) for c, s in matches if c != "external-url"]
    hosts = extract_hosts(line)
    doc_hosts = {h for h in hosts if is_doc_host(h, policy)}
    public_hosts = sorted({h for h in hosts if h not in doc_hosts and is_public_host(h, policy)})
    internal_hosts = sorted({h for h in hosts if h not in doc_hosts and not is_public_host(h, policy)})
    public_signals = sorted({
        sig for cat, sig in matches if sig in policy["always_external_signals"]
    } or {sig for cat, sig in matches if cat == "external-font"})

    signals = [sig for _cat, sig in matches if sig != "URL in text"]
    signals += [f"public-host:{h}" for h in public_hosts]
    signals += [f"intranet-host:{h}" for h in internal_hosts]
    signals = list(dict.fromkeys(signals))

    if (public_hosts or public_signals) and request_matches:
        return request_matches[0][0], "external-internet", signals, True
    if not matches and not hosts:
        return None
    if public_hosts and not request_matches:
        return "external-url", "doc-url", signals, False
    if internal_hosts and not request_matches:
        return "external-url", "intranet-web", signals, False
    if request_matches and internal_hosts:
        return request_matches[0][0], "intranet-web", signals, False
    if request_matches:
        return request_matches[0][0], "review", signals, False
    return "external-url", "doc-url", signals, False


# --------------------------------------------------------------------------
# logical lines: fold shell/Python/HTML continuations so a request and its
# URL on the next line are judged together. Reported line = first line.
# --------------------------------------------------------------------------
_UNCLOSED_TAG = re.compile(r"<[A-Za-z][^<>]*$")


def _continues(text: str) -> bool:
    stripped = text.rstrip()
    if stripped.endswith("\\"):
        return True
    if stripped.endswith(("(", ",")) and stripped.count("(") > stripped.count(")"):
        return True
    return bool(_UNCLOSED_TAG.search(stripped))


def logical_lines(lines: list[str]) -> Iterable[tuple[int, str]]:
    index, total = 0, len(lines)
    while index < total:
        start, text, joined = index, lines[index], 1
        while joined < MAX_JOIN and index + 1 < total and _continues(text):
            index += 1
            joined += 1
            text = text.rstrip().rstrip("\\").rstrip() + " " + lines[index].strip()
        yield start + 1, text
        index += 1


# --------------------------------------------------------------------------
# filesystem walk
# --------------------------------------------------------------------------
def skill_roots() -> list[tuple[str, Path]]:
    home = Path.home()
    cwd = Path.cwd()
    candidates = [
        ("project", cwd / ".opencode" / "skills"),
        ("global", home / ".config" / "opencode" / "skills"),
        ("project-compat", cwd / ".claude" / "skills"),
        ("project-compat", cwd / ".agents" / "skills"),
        ("global-compat", home / ".claude" / "skills"),
        ("global-compat", home / ".agents" / "skills"),
    ]
    seen: set[Path] = set()
    roots: list[tuple[str, Path]] = []
    for source, path in candidates:
        resolved = path.resolve()
        if resolved in seen or not path.is_dir():
            continue
        seen.add(resolved)
        roots.append((source, path))
    return roots


def tree_digest(path: Path) -> str:
    digest = hashlib.sha256()
    for item in sorted(path.rglob("*")):
        if item.is_file() and "__pycache__" not in item.parts:
            digest.update(str(item.relative_to(path)).encode() + b"\0")
            digest.update(item.read_bytes() + b"\0")
    return digest.hexdigest()


_OWN_DIGEST: list[str] = []


def _own_digest() -> str:
    if not _OWN_DIGEST:
        _OWN_DIGEST.append(tree_digest(SKILL_DIR))
    return _OWN_DIGEST[0]


def iter_skill_dirs(root: Path, include_auditor: bool = False) -> Iterable[Path]:
    for candidate in sorted(root.iterdir()):
        if not candidate.is_dir() or BACKUP_MARKER in candidate.name:
            continue
        if not (candidate / "SKILL.md").is_file():
            continue
        if candidate.name == AUDITOR_ID and not include_auditor:
            # Skip only a byte-identical copy of the running auditor. A copy
            # that differs (edited, tampered, outdated) is scanned and flagged.
            if candidate.resolve() == SKILL_DIR or tree_digest(candidate) == _own_digest():
                continue
            print(f"warning: auditor copy at {candidate} differs from the running "
                  f"auditor; scanning it", file=sys.stderr)
        yield candidate


def file_kind(path: Path) -> str:
    name, suffix = path.name, path.suffix.lower()
    if name.startswith(("LICENSE", "COPYING")):
        return "license"
    if suffix in TEXT_SUFFIXES or name in TEXT_NAMES:
        return "text"
    if suffix in BINARY_SUFFIXES:
        return "binary"
    if suffix == "":
        try:
            with path.open("rb") as handle:
                return "text" if handle.read(2) == b"#!" else "unknown"
        except OSError:
            return "unknown"
    return "unknown"


def iter_text_files(skill_dir: Path, stats: dict) -> Iterable[Path]:
    base = skill_dir.resolve()
    for path in sorted(skill_dir.rglob("*")):
        if any(part in SKIP_DIR_NAMES or BACKUP_MARKER in part for part in path.parts):
            continue
        if path.is_dir():
            continue
        if path.is_symlink():
            try:
                inside = path.resolve().is_relative_to(base)
            except OSError:
                inside = False
            if not inside:
                stats["symlink_outside"].append(str(path))
                continue
        if not path.is_file():
            continue
        kind = file_kind(path)
        if kind == "license":
            continue
        if kind == "binary":
            stats["binary"] += 1
            continue
        if kind == "unknown":
            stats["unknown"].setdefault(path.suffix.lower() or "(none)", []).append(str(path))
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                stats["too_large"].append(str(path))
                continue
        except OSError:
            continue
        yield path


def new_stats() -> dict:
    return {"skills": 0, "files": 0, "binary": 0, "unknown": {},
            "too_large": [], "symlink_outside": []}


def scan(policy: dict, include_auditor: bool = False,
         roots: list[tuple[str, Path]] | None = None) -> tuple[list[dict], dict]:
    findings: list[dict] = []
    stats = new_stats()
    for source, root in (roots if roots is not None else skill_roots()):
        for skill_dir in iter_skill_dirs(root, include_auditor):
            stats["skills"] += 1
            for path in iter_text_files(skill_dir, stats):
                try:
                    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError as exc:
                    print(f"warning: cannot read {path}: {exc}", file=sys.stderr)
                    continue
                stats["files"] += 1
                for number, text in logical_lines(lines):
                    result = classify(text, policy)
                    if result is None:
                        continue
                    category, verdict, signals, actionable = result
                    findings.append({
                        "skill": skill_dir.name,
                        "source": source,
                        "file": str(path.relative_to(skill_dir)),
                        "line": number,
                        "category": category,
                        "verdict": verdict,
                        "actionable": actionable,
                        "signals": signals,
                        "text": redact(text.strip())[:MAX_REPORT_TEXT],
                    })
    return findings, stats


def print_coverage(stats: dict) -> None:
    """Blind-spot report on stderr so stdout (table/JSON) stays machine-clean."""
    parts = [f"scanned {stats['files']} file(s) in {stats['skills']} skill(s)"]
    if stats["binary"]:
        parts.append(f"{stats['binary']} binary file(s) not inspected")
    print("coverage: " + "; ".join(parts), file=sys.stderr)
    if stats["unknown"]:
        summary = ", ".join(f"{suffix}x{len(paths)}" for suffix, paths in sorted(stats["unknown"].items()))
        print(f"coverage: NOT scanned (unknown type): {summary}. "
              f"Inspect manually or extend TEXT_SUFFIXES.", file=sys.stderr)
    for label, key in (("larger than 2 MB", "too_large"), ("symlink pointing outside the skill", "symlink_outside")):
        if stats[key]:
            print(f"coverage: NOT scanned ({label}): " + ", ".join(stats[key][:5]) +
                  (" ..." if len(stats[key]) > 5 else ""), file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit JSON array")
    parser.add_argument("--group", action="store_true",
                        help="summarize counts by skill / verdict instead of listing lines")
    parser.add_argument("--by-file", action="store_true",
                        help="with --group, break counts down by file as well")
    parser.add_argument("--all-sources", action="store_true",
                        help="show both project and global copies instead of deduplicating them")
    parser.add_argument("--skill", action="append", default=[],
                        help="limit results to this skill id (repeatable)")
    parser.add_argument("--only-actionable", action="store_true",
                        help="show only external-internet findings")
    parser.add_argument("--root", action="append", type=Path, default=[],
                        help="scan this skills directory instead of the default locations (repeatable)")
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY,
                        help="policy JSON (default: bundled config/policy.json)")
    parser.add_argument("--allow-host", action="append", default=[],
                        help="extra intranet host to allow, exact match (repeatable)")
    parser.add_argument("--allow-domain", action="append", default=[],
                        help="extra intranet domain; matches the domain and all subdomains (repeatable)")
    parser.add_argument("--include-auditor", action="store_true",
                        help="also scan the auditor skill itself (noisy: it contains examples)")
    parser.add_argument("--fail-on-actionable", action="store_true",
                        help="exit 2 when any external-internet candidate remains")
    args = parser.parse_args(argv)

    policy = load_policy(args.policy, args.allow_host, args.allow_domain)
    roots = [("custom", r) for r in args.root if r.is_dir()] if args.root else None
    if args.root and not roots:
        print("error: none of the --root paths is a directory", file=sys.stderr)
        return 1
    findings, stats = scan(policy, include_auditor=args.include_auditor, roots=roots)
    print_coverage(stats)
    if args.skill:
        wanted = set(args.skill)
        findings = [f for f in findings if f["skill"] in wanted]
    if not args.all_sources:
        seen: set[tuple[str, str, int, str]] = set()
        unique = []
        for f in findings:
            key = (f["skill"], f["file"], f["line"], f["text"])
            if key not in seen:
                seen.add(key)
                unique.append(f)
        findings = unique
    shown = [f for f in findings if f["actionable"]] if args.only_actionable else findings

    if args.group and not args.json:
        grouped: dict[tuple[str, ...], int] = {}
        for f in shown:
            key = (f["skill"], f["file"], f["verdict"]) if args.by_file else (f["skill"], f["verdict"])
            grouped[key] = grouped.get(key, 0) + 1
        if not grouped:
            print("No findings.")
        for key, count in sorted(grouped.items()):
            if args.by_file:
                print(f"{key[0]:28} {key[1][:52]:52} {key[2]:18} {count:4}")
            else:
                print(f"{key[0]:28} {key[1]:18} {count:4}")
        actionable_count = sum(1 for f in shown if f["actionable"])
        print(f"\n{actionable_count} external-internet candidate(s) in {len(grouped)} group(s) "
              f"(deduplicated across sources).")
        print("Use --group --by-file, then --json --skill <id> for exact file:line detail.")
        return 2 if args.fail_on_actionable and actionable_count else 0

    if args.json:
        print(json.dumps(shown, ensure_ascii=False, indent=2))
    else:
        if not shown:
            print("No findings.")
        else:
            print(f"{'SKILL':28} {'SOURCE':14} {'FILE:LINE':48} {'VERDICT':18} SIGNALS")
            for f in shown:
                location = f"{f['file']}:{f['line']}"
                print(f"{f['skill'][:28]:28} {f['source'][:14]:14} {location[:48]:48} "
                      f"{f['verdict']:18} {', '.join(f['signals'])}")
        counts: dict[str, int] = {}
        for f in shown:
            counts[f["verdict"]] = counts.get(f["verdict"], 0) + 1
        summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "none"
        print(f"\nVerdicts: {summary}")
        print("Only 'external-internet' is actionable. See references/remediation.md.")

    if args.fail_on_actionable and any(f["actionable"] for f in findings):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
