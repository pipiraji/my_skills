---
name: skill-best-practices
description: Creates, edits, and reviews OpenCode skills using Claude's agent-skills authoring best practices. Use when asked to create a skill, write or update SKILL.md, choose a skill's structure or description, check a skill against the checklist, or improve skill triggering.
---

# Skill Best Practices

Authoring rules for OpenCode skills, distilled from Anthropic's *Skill authoring best practices*. The complete source — every example, the full checklist, and the runtime notes — is in [reference/best-practices.md](reference/best-practices.md). Read it when a rule below needs its rationale or example.

## Workflow

1. **Capture intent.** Extract the workflow from the current conversation first: tools used, step order, corrections, input/output shapes. Ask only about real gaps, then confirm before drafting.
2. **Draft minimally.** Write only context the model lacks. Challenge each paragraph: does the model already know this? Does it justify its tokens?
3. **Write evals before documentation.** For non-trivial skills, define three representative tasks with expected behavior and measure the no-skill baseline. Keep the eval file with the skill.
4. **Iterate from observation.** Run the skill on real tasks, note where it misses or over-reads, and revise. Prefer general fixes over fitting one example.
5. **Check before sharing.** Run the short checklist below; consult the full checklist in the reference file for anything ambiguous.

## Core rules

### Conciseness

- Metadata (`name` + `description`) is always loaded; `SKILL.md` loads on trigger; bundled files load on demand.
- Keep `SKILL.md` under 500 lines. Once loaded, every token competes with conversation history.
- Assume the model is already capable. Add only what it cannot infer.

### Degrees of freedom

Match specificity to fragility:

| Freedom | Use when | Form |
| --- | --- | --- |
| High | several valid paths, context-dependent | prose heuristics |
| Medium | preferred pattern, some variation | pseudocode with parameters |
| Low | fragile sequence, consistency critical | exact commands, no extra flags |

### Name and description

- `name`: 64 characters max, lowercase letters/digits/hyphens, no XML tags, no `anthropic`/`claude`. Prefer gerund form (`processing-pdfs`); avoid vague names like `helper` or `data`.
- `description`: third person, non-empty, 1,024 characters max, no XML tags. State **what** the skill does **and when** to use it, with concrete trigger terms. It is the only discovery mechanism — be slightly pushy about contexts where the skill should win.
- One description field only. Put all "when to use" information there, not in the body.

### Structure and progressive disclosure

- `SKILL.md` is a table of contents, not a dump. Link directly to bundled files from it.
- Keep references **one level deep** from `SKILL.md`; nested references get previewed with `head` and read incompletely.
- Add a contents list to any reference file over 100 lines.
- Organize multi-domain skills by domain (`reference/finance.md`, `reference/sales.md`) so only the relevant file is read.
- Use forward slashes in every path.
- Use fully qualified MCP names (`ServerName:tool_name`).

### Workflows and feedback loops

- For multi-step work, put a copyable checklist in the response and check items off.
- For quality-critical work, use validate → fix → repeat. Prefer a deterministic script over asking the model to re-derive the check, and give errors specific, actionable messages.
- Use plan → validate → execute for batch, destructive, or high-stakes operations; keep an intermediate plan file that can be corrected without touching originals.

### Content and code

- Avoid time-sensitive instructions; move legacy behavior into an "Old patterns" section.
- Use one term per concept throughout the skill.
- Provide concrete input/output examples when style or format matters; choose strict templates only when the format is strict.
- Give one recommended default with an escape hatch instead of a list of alternatives.
- Scripts must handle their own errors, document non-obvious constants, and state whether the model should **run** a script or **read** it.
- List required packages; do not assume installation.

## Short checklist

- [ ] Description names the skill's job and its trigger contexts, in third person
- [ ] `SKILL.md` body under 500 lines; details linked, not inlined
- [ ] References linked directly from `SKILL.md`; long files have a contents list
- [ ] Consistent terminology, concrete examples, no time-sensitive claims
- [ ] Validation/verification step for anything quality-critical
- [ ] Tested on at least three realistic tasks; at least one fresh instance used it

Full checklist, all examples, and platform notes: [reference/best-practices.md](reference/best-practices.md).
