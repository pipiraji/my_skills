---
name: skill-best-practices
description: Guides authoring, reviewing, and improving Agent Skills (SKILL.md) according to Anthropic's official best practices. Use when creating a new skill, revising or refactoring an existing one, writing a skill description, deciding how to split content into reference files, or checking a skill before sharing. Triggers include "write a skill", "review a skill", "improve a skill", "SKILL.md", "skill description", and "progressive disclosure".
---

# Skill Authoring Best Practices

Apply the principles and checklist below when creating or revising a skill.
The full original text is in [reference/best-practices.md](reference/best-practices.md). Read only the relevant section when you need detailed examples or code.

## Core principles

1. **Be concise.** Claude is already smart. Add only information Claude doesn't already have. For every paragraph, ask: "Does this justify its token cost?"
2. **Match degrees of freedom to task fragility.**
   - High (text instructions): multiple valid approaches; decisions depend on context
   - Medium (templates or pseudocode with parameters): a preferred pattern exists, some variation is acceptable
   - Low (exact scripts, fixed flags): fragile operations, or a specific sequence must be followed
3. **Test with every model you plan to use.** Haiku: is there enough guidance? Sonnet: is it clear and efficient? Opus: does it avoid over-explaining?

## Frontmatter rules

| Field | Rules |
|-------|-------|
| `name` | Max 64 characters; lowercase letters, numbers, and hyphens only; no XML tags; no reserved words (`anthropic`, `claude`) |
| `description` | Non-empty; max 1,024 characters; no XML tags |

- Prefer gerund names (`processing-pdfs`). Noun phrases (`pdf-processing`) and action names (`process-pdfs`) are acceptable. Avoid vague names such as `helper`, `utils`, or `documents`.
- Keep naming patterns consistent across a skill collection.

## Writing the description

- **Always write in third person** (it is injected into the system prompt). Good: "Processes Excel files and generates reports." Avoid: "I can help you process Excel files."
- Include **both what the skill does and when to use it**, with specific key terms and triggers.
- Skill selection is based on the description alone (Claude picks from potentially 100+ skills). The body is only read after the skill is chosen.
- Avoid vague descriptions such as `Helps with documents` or `Processes data`.

## Structure and progressive disclosure

- Keep the SKILL.md body **under 500 lines**. Split into separate files as you approach the limit.
- SKILL.md acts as a table of contents: core content plus links to detailed files.
- Patterns: (1) high-level guide with references, (2) domain-specific organization (`reference/finance.md`, etc.), (3) conditional links for advanced features only.
- **Keep references one level deep from SKILL.md.** Files referenced from other referenced files may be only partially read.
- Add a table of contents at the top of any reference file longer than 100 lines.
- Name files descriptively (`form_validation_rules.md`, not `doc2.md`). Always use forward slashes in paths.
- State clearly whether Claude should **run** a script or **read** it as reference.

## Workflows and feedback loops

- Break complex tasks into sequential steps. Provide a copyable checklist when helpful.
- For quality-critical work, add a **validate → fix → repeat** loop.
- For batch or destructive operations, use plan → validate → execute → verify with an intermediate artifact (e.g. `changes.json`). Make validation errors specific (include the list of valid values).
- Make decision points explicit: "Creating new content? → Creation workflow. Editing existing content? → Editing workflow."

## Content guidelines

- Avoid time-sensitive information ("before August 2025, use..."). Put legacy details in a collapsed "Old patterns" section.
- **Use consistent terminology** (e.g. always "field", always "extract").
- Provide templates for output formats: "ALWAYS use this exact template" when strict; "sensible default, use your judgment" when flexible.
- When output quality depends on style, include concrete **input/output example pairs**.
- Don't offer too many options. Give one default plus one escape hatch for the exceptional case.

## Skills with executable code

- Handle errors inside the script instead of deferring to Claude.
- Document the reasoning behind configuration values (no "voodoo constants").
- Pre-made utility scripts are more reliable, save tokens, and keep results consistent.
- List required packages in SKILL.md. claude.ai can install from npm and PyPI; the API has no network access or runtime installation.
- Reference MCP tools by fully qualified name: `ServerName:tool_name`.
- Don't assume tools are installed.

## Evaluation and iteration

1. Run Claude on representative tasks **without** the skill and record the failures.
2. Build at least **three** evaluation scenarios that target those gaps.
3. Measure the baseline without the skill.
4. Write the **minimum instructions** needed to close the gaps.
5. Run evaluations, compare against the baseline, and iterate.

Use the Claude A (helps author the skill) / Claude B (tests the skill on real tasks) pattern and feed observed behavior back into revisions. Things to watch: unexpected exploration paths, links Claude doesn't follow, files read repeatedly (consider moving into the body), and files never read (unnecessary or poorly signaled).

## Final checklist

**Core quality**
- [ ] Description is specific, includes key terms, and covers both what and when (third person)
- [ ] SKILL.md body is under 500 lines; details live in separate files
- [ ] No time-sensitive information; terminology is consistent
- [ ] Examples are concrete; references are one level deep
- [ ] Workflows have clear steps

**Code and scripts**
- [ ] Explicit error handling; configuration values justified
- [ ] Required packages listed and verified as available
- [ ] Forward-slash paths only; validation steps and feedback loops for critical operations

**Testing**
- [ ] At least three evaluations; tested with Haiku, Sonnet, and Opus; validated on real usage scenarios

## How to apply this skill

- **Creating a new skill:** Propose the evaluation-first, minimal-instructions process. Start by getting the frontmatter rules and the third-person description right.
- **Reviewing an existing skill:** Go through the final checklist item by item, mark each pass or fail, and give a concrete fix for every failure.
- When detailed examples or code patterns are needed, read only the relevant section of [reference/best-practices.md](reference/best-practices.md).
