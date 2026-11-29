# Remediation recipes (external-internet skill audit)

## Contents

- Before any edit (backup) and restore
- 1. Public font CDNs (`diagram-design`)
- 2. Public platform/SaaS calls (`digdag`)
- 3. Public endpoints in `dagu`
- 4. Generic public HTTP clients in any skill
- 5. Public CDN / asset loads (HTML, CSS, SVG, JS)
- 6. Public git / container / package downloads
- 7. Mixed lines and multi-line statements
- 8. Non-actionable verdicts — no change
- Verification checklist

Apply **only** to findings whose verdict is `external-internet` and that you
confirmed by reading the surrounding text. `intranet-web`, `review`, and
`doc-url` findings are **not** remediation targets.

Intranet HTTP/MCP/REST is legitimate here: loopback, private IPs, internal
hostnames, named server contexts, and private registries such as Verdaccio stay
untouched. If an internal host is misclassified, add it to
`config/policy.json` → `allowed_hosts` / `allowed_domains` (or pass
`--allow-host` / `--allow-domain`) and re-scan — do **not** edit the target
skill.

## Before any edit (backup) and restore

```sh
SKILL_ID=<target-id>
python3 scripts/backup_skill.py --skill "$SKILL_ID" --dry-run   # preview paths
python3 scripts/backup_skill.py --skill "$SKILL_ID"             # copies every installed copy
```

The script copies each installed copy (project and global) to
`<skills-root>/../skill-audit-backups/<id>.pre-offline-backup`, verifies the copy
by content hash, and never overwrites: a second run creates
`<id>.pre-offline-backup.2`, and so on. The first backup is the pristine
original. Backups live outside the skills directory so the agent runtime cannot
load them as duplicate skills.

Record `skill`, `source`, `file:line`, and verdict for every change. After edits:

```sh
python3 scripts/scan_skills.py --group
diff -qr <backup-dir> <skill-dir> || true
```

Apply the same edit to the project and global copies, then re-run the scanner.

**Restore** (only if an edit removed legitimate behavior):

```sh
diff -qr <backup-dir> <skill-dir>     # review what changed
cp -a <backup-dir>/. <skill-dir>/     # put back the original files
# files you added after the backup remain; delete them by hand if unwanted
```

## 1. Public font CDNs (`diagram-design`)

Actionable signals: `fonts.googleapis.com`, `fonts.gstatic.com`,
`<link ... rel="stylesheet">` to a font host, `@import url(...)` to a CDN
(including inside `.svg` files).

1. `references/style-guide.md`: change `Font source: \`web\`` to
   `Font source: \`system\``. Note that the web onboarding flow is disabled.
2. `assets/template*.html`, `*.svg`, and generated HTML: delete only the
   `<link href="https://fonts.googleapis.com/...">` line or the font
   `@import`. Use the system font stack; do not substitute a downloaded font
   file.
3. `scripts/export_svg.py`: make `--system-fonts` behavior unconditional (omit
   the Google Fonts `@import` in exported SVG), or always pass the flag.
4. `references/onboarding.md`: mark the "website URL" flow as unavailable;
   keep installed-skill, local-folder, and paste-tokens flows.
5. Regenerate previously produced diagrams so their HTML/SVG has no font link,
   then re-run `scripts/self_check.py` and `scripts/verify_geometry.py`.

Keep the local templates, style guide, and type references intact.

## 2. Public platform/SaaS calls (`digdag`)

Actionable signals: public TD/Slack URLs, public webhooks, `tdx wf push/pull`
against a public endpoint, public Git repositories.

1. Add a short gating paragraph near the top of `SKILL.md`: public-internet
   calls are forbidden; internal workflow servers, local `.dig`/SQL files, and
   local syntax checks are allowed.
2. Remove only instructions/examples that target public hosts. Keep MCP workflow
   tools, `tdx` commands, and `td>` operators when they point at an internal
   platform or a user-named context.
3. Remove public notification steps (`http>` to Slack, public webhook URLs).
   Keep intranet notification endpoints.
4. Convert public documentation links to plain text if you want to retain them.

## 3. Public endpoints in `dagu`

Actionable signals: public API URLs, public `curl`/`mcp.call`/`a2a.send` targets,
aqua tool pins that download from public GitHub releases.

1. **Keep** `references/server-operations.md` and its MCP → REST → CLI remote
   context routing when the target is internal. Only remove branches that would
   reach a public host.
2. **Keep** intranet `dagu --context`, REST `/api/v1`, and local MCP server
   operations. Remove public webhook/API examples and public `curl` targets.
3. In `references/steptypes.md`, remove only public `mcp.call`, `a2a.send`,
   `a2a.get_task`, `http>`, and `curl` examples. Keep local step types.
4. `tools:` shorthand that fetches from a public registry must be replaced with
   `tools.registry.type: local` and a pre-provisioned file. Verdaccio or another
   internal registry is allowed — keep those installs.
5. Remote action packages from public Git repositories are external; local
   directory action packages are fine.

## 4. Generic public HTTP clients in any skill

- Remove `curl`, `wget`, `fetch(...)`, `axios`, `requests.get`, `urllib.request`,
  `httpx.get`, `Invoke-WebRequest`, `page.goto("http...")` only when the target
  is public.
- Loopback (`127.0.0.1`, `localhost`) and private/intranet hosts are allowed.
- Package installs are allowed against a configured private registry or
  artifact repository, regardless of package manager or ecosystem (for example
  npm, Python, Cargo, Maven, NuGet, RubyGems, Go, and container registries).
  Remove only those that would fetch from a public source.
- Lockfiles with `resolved` URLs on a public registry (`registry.npmjs.org`,
  `registry.yarnpkg.com`, `files.pythonhosted.org`) are external: regenerate
  them against the internal registry, or remove the lockfile if the skill does
  not need pinned installs.

## 5. Public CDN / asset loads (HTML, CSS, SVG, JS)

Actionable signals: `<script src>`, `<img src>`, `<iframe src>`, `<link
rel="stylesheet" href>`, CSS `url(...)` / `@import`, SVG `href`, JS
`import ... from "https://..."`, protocol-relative `//cdn.example/...`.

1. Delete only the tag or declaration that loads the public resource.
2. If the same asset already exists inside the skill (for example
   `assets/vendor/chart.min.js`), point the tag at that local path. **Do not
   download** a replacement during the audit.
3. If the page cannot work without the resource, say so in the report and
   leave the decision to the user.
4. Plain links (`<a href>`, `rel="canonical"`) are not loads — keep them.

## 6. Public git / container / package downloads

Actionable signals: `git clone`/`fetch` of a public repository (including
`git@github.com:...`), `docker pull ghcr.io/...`, `docker pull ubuntu` (implicit
Docker Hub), `pip install git+https://github.com/...`, `go get`, `cargo
install`, `gh release download`.

1. Remove the step, or replace the source only when the user named an internal
   mirror (do not invent mirror hostnames).
2. Keep installs that explicitly use an internal registry (`--registry
   http://verdaccio:4873`, `--index-url http://nexus.corp/simple`).
3. A bare `npm install x` with no registry is `review`, not actionable: check
   the machine's registry config (`.npmrc`, `pip.conf`) before deciding.

## 7. Mixed lines and multi-line statements

- A line with both an intranet host and a public host is external: remove only
  the public part (for example the `--extra-index-url https://pypi.org/simple`
  argument) and keep the intranet part.
- A statement split with `\`, an open `(`, or an unclosed HTML tag is reported at
  its **first** line. Edit all physical lines that belong to the statement.

## 8. Non-actionable verdicts — no change

- `intranet-web`: internal URL or internal server call — keep it.
- `review`: HTTP/MCP/REST/package-install with no resolvable host — inspect the
  surrounding text; promote to actionable only if a public target is identified.
- `doc-url`: a URL in prose, an example payload, a namespace URI, or a reference
  link that no instruction fetches — keep it.

## Verification checklist

- [ ] Backup exists for every edited skill (`backup_skill.py` output saved).
- [ ] `scan_skills.py --only-actionable --fail-on-actionable` exits 0 for the
      edited skills.
- [ ] The `coverage:` lines were read; unscanned files were inspected by hand.
- [ ] Remaining `review` / `doc-url` items were read and judged correctly.
- [ ] Intranet server operations, MCP/REST routing, and private registry usage
      are still present and functional.
- [ ] Diff against backup contains only the intended public-internet removals.
- [ ] Misclassified internal hosts were added to `config/policy.json`, not to
      the target skill.
- [ ] No tokens, webhook URLs, or credentials were pasted into the report.
- [ ] Nothing was bundled/transferred unless explicitly requested.
