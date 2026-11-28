#!/usr/bin/env python3
"""Local-only scanner for EXTERNAL-INTERNET requests in installed skills.

Intranet traffic is allowed: loopback, private IPs, internal hostnames, internal
MCP/REST servers, and configured private registries. Only public-internet
targets are actionable. This script makes NO network calls.
"""
from __future__ import annotations

import argparse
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
TEXT_SUFFIXES = {
    ".md", ".markdown", ".html", ".htm", ".css", ".py", ".js", ".mjs",
    ".cjs", ".ts", ".tsx", ".sh", ".bash", ".yaml", ".yml", ".json",
    ".toml", ".txt", ".csv", ".example",
}
SKIP_DIR_NAMES = {".git", "node_modules", "__pycache__", ".venv", "venv"}
BACKUP_MARKER = ".pre-offline-backup"
# Keep report rows readable while preserving enough text to identify the line.
MAX_REPORT_TEXT = 300

URL_RE = re.compile(r"(?:https?|wss?)://[^\s\"'<>)\]}]+", re.I)
HOST_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)

# (category, signal, regex). Categories describe the *kind* of request;
# the verdict (external / intranet / review / doc) is decided separately.
PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("external-font", "Google Fonts stylesheet link", re.compile(
        r"<link\b[^>]*href=[\"'][^\"']*fonts\.googleapis\.com", re.I)),
    ("external-font", "Google Fonts CSS @import", re.compile(
        r"@import\b[^;]*fonts\.(?:googleapis|gstatic)\.com", re.I)),
    ("external-font", "remote font host", re.compile(
        r"fonts\.(?:googleapis|gstatic)\.com", re.I)),
    ("download-cli", "npx invocation", re.compile(r"\bnpx\b", re.I)),
    ("download-cli", "npm install/add", re.compile(
        r"\bnpm\s+(?:install|i|add)\b", re.I)),
    ("download-cli", "pip install", re.compile(
        r"\bpip(?:3)?\s+install\b", re.I)),
    ("download-cli", "OS package install", re.compile(
        r"\b(?:apt-get|apt|brew|yum|dnf|apk)\s+install\b", re.I)),
    ("download-cli", "aqua/downloadable tool pin", re.compile(
        r"tools:\s*\[[^\]]*@[^\]]*\]|\b[a-z0-9_.-]+/[a-z0-9_.-]+@[a-z0-9_.-]+|#[Ss][Hh][Aa]256:", re.I)),
    ("http-client", "curl", re.compile(r"(?<![\w-])curl\s", re.I)),
    ("http-client", "wget", re.compile(r"(?<![\w-])wget\s", re.I)),
    ("http-client", "fetch()", re.compile(r"\bfetch\s*\(", re.I)),
    ("http-client", "Python HTTP client", re.compile(
        r"\b(?:requests\.(?:get|post|put)|urllib\.request|httpx\.(?:get|post))\b", re.I)),
    ("http-client", "browser navigation", re.compile(r"page\.goto\s*\(", re.I)),
    ("http-client", "Dagu http> step", re.compile(r"http>\s*\{|^\s*http>", re.I)),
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


def load_policy(path: Path, extra_hosts: list[str]) -> dict:
    policy: dict = {}
    if path.is_file():
        try:
            policy = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"warning: cannot read policy {path}: {exc}", file=sys.stderr)
    policy.setdefault("allowed_hosts", [])
    policy["allowed_hosts"] = list(policy["allowed_hosts"]) + list(extra_hosts)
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
    try:
        return normalize_host(urlparse(url).hostname or "")
    except ValueError:
        return ""


def is_public_host(host: str, policy: dict) -> bool:
    """True when the host is a public-internet target (remediation candidate)."""
    host = normalize_host(host)
    if not host:
        return False
    allowed = {normalize_host(h) for h in policy["allowed_hosts"]}
    if host in allowed:
        return False
    public_hosts = {normalize_host(h) for h in policy["always_external_hosts"]}
    for public in public_hosts:
        if host == public or host.endswith("." + public):
            return True
    doc_hosts = {normalize_host(h) for h in policy["doc_only_hosts"]}
    if host in doc_hosts or any(host.endswith("." + d) for d in doc_hosts):
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return False
    if any(host.endswith(s.lower()) for s in policy["allowed_suffixes"]):
        return False
    if "." not in host and policy["allowed_single_label"]:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        # ordinary multi-label DNS name -> public unless explicitly allowed
        return True
    return not any(address in net for net in policy["_networks"])


def classify(line: str, policy: dict) -> tuple[str, str, list[str], bool] | None:
    """Return (category, verdict, signals, actionable) or None."""
    matches = [(cat, sig) for cat, sig, regex in PATTERNS if regex.search(line)]
    # A bare URL in prose is not a request. Only a real request signal makes a
    # public host actionable.
    request_matches = [(c, s) for c, s in matches if c != "external-url"]
    urls = URL_RE.findall(line)
    hosts = [h for h in (host_of(u) for u in urls) if h]
    public_hosts = sorted({h for h in hosts if is_public_host(h, policy)})
    internal_hosts = sorted({h for h in hosts if not is_public_host(h, policy)})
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


def iter_skill_dirs(root: Path) -> Iterable[Path]:
    for candidate in sorted(root.iterdir()):
        if not candidate.is_dir():
            continue
        if candidate.name == AUDITOR_ID or BACKUP_MARKER in candidate.name:
            continue
        if (candidate / "SKILL.md").is_file():
            yield candidate


def iter_text_files(skill_dir: Path) -> Iterable[Path]:
    for path in sorted(skill_dir.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIR_NAMES or BACKUP_MARKER in part for part in path.parts):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES or path.name.startswith("LICENSE"):
            continue
        yield path


def scan(policy: dict, include_auditor: bool = False) -> list[dict]:
    global AUDITOR_ID
    if include_auditor:
        AUDITOR_ID = "__never_excluded__"
    findings: list[dict] = []
    for source, root in skill_roots():
        for skill_dir in iter_skill_dirs(root):
            for path in iter_text_files(skill_dir):
                try:
                    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError as exc:
                    print(f"warning: cannot read {path}: {exc}", file=sys.stderr)
                    continue
                for number, text in enumerate(lines, 1):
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
                        "text": text.strip()[:MAX_REPORT_TEXT],
                    })
    return findings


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
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY,
                        help="policy JSON (default: bundled config/policy.json)")
    parser.add_argument("--allow-host", action="append", default=[],
                        help="extra intranet host to allow (repeatable)")
    parser.add_argument("--include-auditor", action="store_true",
                        help="also scan the auditor skill itself (noisy: it contains examples)")
    parser.add_argument("--fail-on-actionable", action="store_true",
                        help="exit 2 when any external-internet candidate remains")
    args = parser.parse_args(argv)

    policy = load_policy(args.policy, args.allow_host)
    findings = scan(policy, include_auditor=args.include_auditor)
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
