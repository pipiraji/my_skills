---
name: external-internet-skill-audit
description: 'Audits installed OpenCode skills for external-internet requests and removes only those calls. Intranet requests are left intact: loopback, private IPs, internal hostnames, internal MCP/REST servers, and private registries such as Verdaccio. Use when an internal network is available but public internet is not, or when reviewing skills for public-internet dependencies (public CDNs, fonts, webhooks, git/package/container downloads).'
license: MIT
metadata:
  version: "1.3"
---

# External-Internet Skill Audit and Remediation

Review the **currently installed skills** for behavior that would reach the
**public internet**. Intranet traffic is fine — you run servers and connect to
them — so it must be preserved. Public-internet requests are removed or
neutralized.

## Hard rules

1. **Only external internet is forbidden.** Loopback, private IP ranges,
   internal hostnames, user-named servers/contexts, and configured private
   registries (for example Verdaccio) are allowed. Do not strip MCP/REST/server
   instructions merely because they use HTTP. Configured intranet/private
   package registries and artifact repositories are allowed for any package
   manager or ecosystem, including npm, Python, Cargo, Maven, NuGet, RubyGems,
   Go, and container registries. Use the relevant local configuration or
   allowlist to identify the internal destination; remove only public-source
   downloads.
2. **This skill is separate.** Do not paste a policy section into every skill.
   Edit a target only when this audit finds a real public-internet request.
3. **The audit itself makes no network calls.** Use local files, local scripts,
   and local validators only. No `curl`, `wget`, `fetch`, MCP calls, REST calls,
   or web fetches during the audit. The scanner is read-only; the only script
   that writes is `backup_skill.py`, and it only copies local files.
4. **A URL in prose is not a request.** A documentation link, example payload,
   namespace URI (`xmlns="http://www.w3.org/..."`), or reference URL is not
   actionable by itself. Flag only when instructions or code would actually
   send a request to a public host.
5. **Back up before editing.** Run `scripts/backup_skill.py --skill <id>`
   before any change. It makes a verified copy outside the skills directory,
   never overwrites an earlier backup (the first one is the pristine original),
   and prints the backup path. Record the exact `file:line` of each finding and
   its verdict.
6. **Minimal edits.** Remove or rewrite only the public-internet part. Preserve
   intranet server operations, local file edits, and local validation.
7. **Act on invocation, within limits.** This skill is pre-authorized: whenever
   invoked, run scan → classify → back up → minimal edit → verify end to end
   without asking again, and report what changed. It is **not** pre-authorized
   to: delete files or whole skills; edit `review`, `doc-url`, or `intranet-web`
   findings; touch anything outside the target skill directories; or make
   network calls. **Pause and ask** when an edit would remove legitimate
   intranet or local behavior, when a finding cannot be fixed by a line-level
   edit, or when the user asked for "plan only" / "audit only" / a dry run — in that
   case stop after the report table and do not edit anything.
8. **Use the allowlist.** Hosts and CDNs are classified by
   [`config/policy.json`](config/policy.json). Add intranet hosts there (or via
   `--allow-host`) and whole internal domains via `allowed_domains` (or
   `--allow-domain`) rather than weakening the scanner.
9. **Never copy secrets into the report.** The scanner masks URL credentials,
   Slack webhook paths, bearer tokens, and `token=`/`password=` values. If you
   quote a line yourself, mask them the same way.

## What counts as external internet

| Target | Verdict |
|---|---|
| `localhost`, `127.0.0.0/8`, `::1` | Intranet — allowed |
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, link-local, IPv6 ULA | Intranet — allowed |
| Single-label hosts (`dagu`, `verdaccio`, `mcp`) and `.local` / `.internal` / `.intranet` / `.lan` / `.corp` / `.home.arpa` | Intranet — allowed |
| Any host in `allowed_hosts`, any domain in `allowed_domains` (and its subdomains), any CIDR in `allowed_cidrs`, or a user-named server/context | Intranet — allowed |
| Any intranet/private package registry or artifact repository explicitly configured for a package manager or ecosystem | Intranet — allowed |
| `fonts.googleapis.com`, `fonts.gstatic.com`, public registries, public CDNs, Slack/webhook services, public APIs, public IPs (including integer/hex forms such as `http://134744072/` and public IPv6), other public DNS names | **External internet — remove** |
| Request context that loads a public resource: `<script src>`, `<img src>`, `<link href>`, CSS `url()` / `@import`, SVG `href`, protocol-relative `//cdn...`, `git clone`, `docker pull`, `pip/npm/cargo install` from a public registry | **External internet — remove** |
| MCP / REST / `curl` / package install with no resolvable host | `review` — inspect context, do not auto-remove |
| `example.com`, reserved test TLDs, XML/SVG namespace URIs | Not a request — keep |

When a line has both an intranet host and a public host, treat it as external.

## Workflow

### Step 1 — Scan

```sh
python3 scripts/scan_skills.py --group          # overview: skill / verdict counts
python3 scripts/scan_skills.py --group --by-file --skill <id>
python3 scripts/scan_skills.py --json --skill <id> > /tmp/audit.json   # exact lines
python3 scripts/scan_skills.py --root <dir>     # audit another skills directory
```

Start with `--group` so a large install does not flood the context. Project and
global copies are deduplicated by default (`--all-sources` shows both). Use
`--only-actionable` to hide everything except external-internet findings. The
scanner checks project `.opencode/skills`, `~/.config/opencode/skills`, and
`.claude/skills` / `.agents/skills`. It never opens a connection.

**Read the `coverage:` lines on stderr.** They list what was *not* inspected
(unknown file types, files over 2 MB, symlinks pointing outside the skill,
binary files). Anything listed there is a blind spot: open it manually or extend
`TEXT_SUFFIXES`. A multi-line command (backslash continuation, an unclosed
`(`, or an HTML tag split across lines) is judged as one statement and reported
at its first line.

The auditor skill itself is excluded only while the installed copy is
byte-identical to the running one. A modified copy is scanned and a warning is
printed.

If an intranet host is being misclassified, add it to
`config/policy.json` → `allowed_hosts` / `allowed_domains` or pass
`--allow-host <host>` / `--allow-domain <domain>`, then re-scan. Do not edit the
target skill to work around a classifier mistake.

### Step 2 — Classify each finding

| Verdict | Actionable? | Meaning |
|---|---|---|
| `external-internet` | **Yes** | Public host/CDN/webhook/registry is actually requested |
| `review` | No | HTTP/MCP/REST/package-install instruction with no resolvable host |
| `intranet-web` | No | Internal URL or internal server call — keep it |
| `doc-url` | No | URL in prose/example/namespace only — keep it |

Read the surrounding text before editing. A `review` finding becomes
`external-internet` only if you can identify a public target. A prose line that
*forbids* a public host (for example "do not use fonts.googleapis.com") can still
be flagged because font hosts are always treated as external — keep it.

### Step 3 — Remediate

Follow [`references/remediation.md`](references/remediation.md). In short:

- Remove public font links / `@import`; switch font source to `system`.
- Remove public CDN script/style/image loads; keep only assets already present
  in the skill. Never download a replacement.
- Remove public webhooks, public API calls, public Git/package/container downloads.
- Keep intranet MCP/REST/server operations, internal registry installs, local
  CLI checks, local templates, and local files.
- Never delete a whole skill because of one public URL.

Create the backup first (`python3 scripts/backup_skill.py --skill <id>`), then
make the smallest possible change. Apply the same edit to the global and project
copies (they are normally identical).

### Step 4 — Verify and report

Run the self-test first, then the scanner:

```sh
python3 scripts/selftest.py
python3 scripts/scan_skills.py --group
python3 scripts/scan_skills.py --json --only-actionable
python3 scripts/scan_skills.py --only-actionable --fail-on-actionable   # exit 2 if any remain
diff -qr <backup-dir> <skill-dir> || true
```

Copy this checklist and check it off as you work:

```
Audit Progress:
- [ ] Step 1: Scan, group findings, read the coverage lines
- [ ] Step 2: Read context and assign verdicts
- [ ] Step 3: Back up, then remove only external-internet calls
- [ ] Step 4: Re-run selftest and scanner; no actionable findings remain
- [ ] Step 5: Diff against backup and report preserved intranet behavior
```

Report a table with columns: `skill`, `source`, `file:line`, `verdict`, `action`.
Use `no action (intranet allowed)` and `no action (documentation only)` for
inspected non-findings. If any `external-internet` finding remains, or the
coverage lines list unscanned files, say so explicitly.

## Scope and known limits

- Scanned: text files by extension (Markdown, HTML, SVG, XML, CSS, JS/TS,
  Python, shell, PowerShell, YAML/JSON/TOML/INI, notebooks, Dockerfile, `.npmrc`,
  lockfiles, and similar), well-known extensionless names, and extensionless
  files that start with a `#!` shebang.
- Not inspected: binary files (images, fonts, archives), files over 2 MB,
  symlinks pointing outside the skill, and unknown file types — all reported on
  stderr.
- The scanner is line-based. It cannot resolve URLs that are built at run time
  (string concatenation, `$API_URL`, base64) — those surface as `review` at best.
- Configuration outside skill directories is out of scope: `opencode.json` MCP
  server entries, `~/.npmrc`, environment variables, and shell profiles. Check
  them by hand when the goal is a fully offline setup.

## Maintaining this skill

`scripts/selftest.py` covers the classifier, multi-line parsing, redaction,
file coverage, auditor-copy handling, and backups. When you add a pattern, host,
or allowlist rule, add a matching case there first.

## Do not

- Do not block a server just because it speaks HTTP/MCP.
- Do not assume every `https://` occurrence is a request — read the line.
- Do not add network calls to the auditor to verify a finding.
- Do not paste tokens, webhook URLs, or credentials into the report.
- Do not bundle or transfer skills until the user asks for it.
