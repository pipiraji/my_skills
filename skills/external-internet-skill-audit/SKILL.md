---
name: external-internet-skill-audit
description: '익스터널 인터넷을 사용하는 스킬 조사 및 조치. Audits installed OpenCode skills for external-internet requests and removes only those calls. Intranet requests are left intact: loopback, private IPs, internal hostnames, internal MCP/REST servers, and private registries such as Verdaccio. Use when an internal network is available but public internet is not, or when reviewing skills for public-internet dependencies.'
license: MIT
metadata:
  version: "1.2"
---

# 익스터널 인터넷 사용 스킬 조사 및 조치 (External-Internet Skill Audit)

Review the **currently installed skills** for behavior that would reach the
**public internet**. Intranet traffic is fine — you run servers and connect to
them — so it must be preserved. Public-internet requests are removed or
neutralized.

## Hard rules

1. **Only external internet is forbidden.** Loopback, private IP ranges,
   internal hostnames, user-named servers/contexts, and configured private
   registries (for example Verdaccio) are allowed. Do not strip MCP/REST/server
   instructions merely because they use HTTP.
2. **This skill is separate.** Do not paste a policy section into every skill.
   Edit a target only when this audit finds a real public-internet request.
3. **The audit itself makes no network calls.** Use local files, local scripts,
   and local validators only. No `curl`, `wget`, `fetch`, MCP calls, REST calls,
   or web fetches during the audit.
4. **A URL in prose is not a request.** A documentation link, example payload,
   or reference URL is not actionable by itself. Flag only when instructions or
   code would actually send a request to a public host.
5. **Back up before editing.** Copy the target skill directory to
   `<skill-id>.pre-offline-backup` before any change. Record the exact
   `file:line` of each finding and its verdict.
6. **Minimal edits.** Remove or rewrite only the public-internet part. Preserve
   intranet server operations, local file edits, and local validation.
7. **Act on invocation.** This skill is pre-authorized: whenever invoked, run
   the full workflow end to end — scan, classify, remediate real findings,
   verify — without asking again. Report what changed. Pause only if an edit
   would remove legitimate intranet or local behavior.
8. **Use the allowlist.** Hosts and CDNs are classified by
   [`config/policy.json`](config/policy.json). Add intranet hosts there (or via
   `--allow-host`) rather than weakening the scanner.

## What counts as external internet

| Target | Verdict |
|---|---|
| `localhost`, `127.0.0.0/8`, `::1` | Intranet — allowed |
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, link-local, IPv6 ULA | Intranet — allowed |
| Single-label hosts (`dagu`, `verdaccio`, `mcp`) and `.local` / `.internal` / `.intranet` / `.lan` / `.corp` / `.home.arpa` | Intranet — allowed |
| Any host in `allowed_hosts` / `allowed_cidrs`, or a user-named server/context | Intranet — allowed |
| `fonts.googleapis.com`, `fonts.gstatic.com`, public registries, public CDNs, Slack/webhook services, public APIs, public IPs, other public DNS names | **External internet — remove** |
| MCP / REST / `curl` / package install with no resolvable host | `review` — inspect context, do not auto-remove |

When a line has both an intranet host and a public host, treat it as external.

## Workflow

### Step 1 — Scan

```sh
python3 scripts/scan_skills.py --group          # overview: skill / verdict counts
python3 scripts/scan_skills.py --group --by-file --skill <id>
python3 scripts/scan_skills.py --json --skill <id> > /tmp/audit.json   # exact lines
```

Start with `--group` so a large install does not flood the context. Project and
global copies are deduplicated by default (`--all-sources` shows both). Use
`--only-actionable` to hide everything except external-internet findings. The
scanner checks project `.opencode/skills`, `~/.config/opencode/skills`, and
`.claude/skills` / `.agents/skills`. It never opens a connection. The auditor
skill itself is excluded so its own examples do not produce false positives.

If an intranet host is being misclassified, add it to
`config/policy.json` → `allowed_hosts` or pass `--allow-host <host>`, then
re-scan. Do not edit the target skill to work around a classifier mistake.

### Step 2 — Classify each finding

| Verdict | Actionable? | Meaning |
|---|---|---|
| `external-internet` | **Yes** | Public host/CDN/webhook/registry is actually requested |
| `review` | No | HTTP/MCP/REST/package-install instruction with no resolvable host |
| `intranet-web` | No | Internal URL or internal server call — keep it |
| `doc-url` | No | URL in prose/example only — keep it |

Read the surrounding text before editing. A `review` finding becomes
`external-internet` only if you can identify a public target.

### Step 3 — Remediate

Follow [`references/remediation.md`](references/remediation.md). In short:

- Remove public font links / `@import`; switch font source to `system`.
- Remove public webhooks, public API calls, public Git/package downloads.
- Keep intranet MCP/REST/server operations, internal registry installs, local
  CLI checks, local templates, and local files.
- Never delete a whole skill because of one public URL.

Create the backup first, then make the smallest possible change. Apply the same
edit to the global and project copies (they are normally identical).

### Step 4 — Verify and report

Run the classifier evaluations first, then the scanner:

```sh
python3 scripts/selftest.py
python3 scripts/scan_skills.py --group
python3 scripts/scan_skills.py --json --only-actionable
diff -qr <backup-dir> <skill-dir> || true
```

Copy this checklist and check it off as you work:

```
Audit Progress:
- [ ] Step 1: Scan and group findings
- [ ] Step 2: Read context and assign verdicts
- [ ] Step 3: Back up, then remove only external-internet calls
- [ ] Step 4: Re-run selftest and scanner; no actionable findings remain
- [ ] Step 5: Diff against backup and report preserved intranet behavior
```

Report a table with columns: `skill`, `source`, `file:line`, `verdict`, `action`.
Use `no action (intranet allowed)` and `no action (documentation only)` for
inspected non-findings. If any `external-internet` finding remains, say so
explicitly.

## Do not

- Do not block a server just because it speaks HTTP/MCP.
- Do not assume every `https://` occurrence is a request — read the line.
- Do not add network calls to the auditor to verify a finding.
- Do not bundle or transfer skills until the user asks for it.
