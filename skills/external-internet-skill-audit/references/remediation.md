# Remediation recipes (external-internet skill audit)

Apply **only** to findings whose verdict is `external-internet` and that you
confirmed by reading the surrounding text. `intranet-web`, `review`, and
`doc-url` findings are **not** remediation targets.

Intranet HTTP/MCP/REST is legitimate here: loopback, private IPs, internal
hostnames, named server contexts, and private registries such as Verdaccio stay
untouched. If an internal host is misclassified, add it to
`config/policy.json` → `allowed_hosts` (or pass `--allow-host`) and re-scan —
do **not** edit the target skill.

## Before any edit

```sh
SKILL_ID=<target-id>
cp -R "$HOME/.config/opencode/skills/$SKILL_ID" \
      "$HOME/.config/opencode/skills/$SKILL_ID.pre-offline-backup"
# repeat for the project copy if it exists:
cp -R .opencode/skills/$SKILL_ID .opencode/skills/$SKILL_ID.pre-offline-backup
```

Record `skill`, `source`, `file:line`, and verdict for every change. After edits:

```sh
python3 .opencode/skills/external-internet-skill-audit/scripts/scan_skills.py --group
diff -qr <backup-dir> <skill-dir> || true
```

Apply the same edit to the project and global copies, then re-run the scanner.

## 1. Public font CDNs (`diagram-design`)

Actionable signals: `fonts.googleapis.com`, `fonts.gstatic.com`,
`<link ... rel="stylesheet">` to a font host, `@import url(...)` to a CDN.

1. `references/style-guide.md`: change `Font source: \`web\`` to
   `Font source: \`system\``. Note that the web onboarding flow is disabled.
2. `assets/template*.html` and generated HTML: delete only the
   `<link href="https://fonts.googleapis.com/...">` line. Use the system font
   stack; do not substitute a downloaded font file.
3. `scripts/export_svg.py`: make `--system-fonts` behavior unconditional (omit
   the Google Fonts `@import` in exported SVG), or always pass the flag.
4. `references/onboarding.md`: mark the "website URL" flow as unavailable;
   keep installed-skill, local-folder, and paste-tokens flows.
5. Regenerate previously produced diagrams so their HTML has no font link, then
   re-run `scripts/self_check.py` and `scripts/verify_geometry.py`.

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

- Remove `curl`, `wget`, `fetch(...)`, `requests.get`, `urllib.request`,
  `httpx.get`, `page.goto("http...")` only when the target is public.
- Loopback (`127.0.0.1`, `localhost`) and private/intranet hosts are allowed.
- Package installs (`npx`, `npm install`, `pip install`, `apt-get install`,
  `brew install`) are allowed against a configured private registry. Remove
  only those that would fetch from a public registry.

## 5. Non-actionable verdicts — no change

- `intranet-web`: internal URL or internal server call — keep it.
- `review`: HTTP/MCP/REST/package-install with no resolvable host — inspect the
  surrounding text; promote to actionable only if a public target is identified.
- `doc-url`: a URL in prose, an example payload, or a reference link that no
  instruction fetches — keep it.

## Verification checklist

- [ ] Backup exists for every edited skill.
- [ ] `scan_skills.py --only-actionable` shows no external-internet candidates
      in the edited skills.
- [ ] Remaining `review` / `doc-url` items were read and judged correctly.
- [ ] Intranet server operations, MCP/REST routing, and private registry usage
      are still present and functional.
- [ ] Diff against backup contains only the intended public-internet removals.
- [ ] Misclassified internal hosts were added to `config/policy.json`, not to
      the target skill.
- [ ] Nothing was bundled/transferred unless explicitly requested.
