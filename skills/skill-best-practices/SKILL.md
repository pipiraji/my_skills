---
name: skill-best-practices
description: Guides authoring, reviewing, and improving Agent Skills (SKILL.md) according to Anthropic's official best practices. Use when creating a new skill, revising or refactoring an existing one, writing a skill description, deciding how to split content into reference files, adding scripts or workflows to a skill, or checking a skill before sharing. Triggers include "write a skill", "review a skill", "improve a skill", "SKILL.md", "skill description", and "progressive disclosure".
---

# Skill Authoring Best Practices

Apply the principles and checklist below when creating or revising a skill.
The full original text is in [reference/best-practices.md](reference/best-practices.md). Use the topic map at the end of this file to read only the section you need.

## Core principles

1. **Be concise.** Assume the model is already very smart. Add only context it doesn't already have. For each paragraph ask: "Does it really need this?", "Can I assume it knows this?", "Does this justify its token cost?" Once SKILL.md is loaded, every token competes with conversation history and other context.
2. **Match degrees of freedom to task fragility.**
   - High (text instructions): multiple valid approaches; decisions depend on context
   - Medium (pseudocode or scripts with parameters): a preferred pattern exists, some variation is acceptable
   - Low (exact script, few or no parameters): fragile or error-prone operations; consistency is critical; a specific sequence is required
   - Analogy: a narrow bridge with cliffs needs exact guardrails; an open field needs only general direction.
3. **Test with every model you plan to use.** A skill adds to a model, so its effectiveness depends on the underlying model. Check that a smaller, faster model gets enough guidance and that a more capable model isn't burdened with over-explanation. Aim for instructions that work well across all of them.

## Frontmatter rules

| Field | Rules |
|-------|-------|
| `name` | Max 64 characters; lowercase letters, numbers, and hyphens only; no XML tags; no reserved words (`anthropic`, `claude`) |
| `description` | Non-empty; max 1,024 characters; no XML tags; say what the skill does and when to use it |

**Naming**
- Prefer gerund form (`processing-pdfs`, `analyzing-spreadsheets`). Noun phrases (`pdf-processing`) and action names (`process-pdfs`) are acceptable.
- Avoid vague names (`helper`, `utils`, `tools`), overly generic names (`documents`, `data`, `files`), reserved words, and inconsistent patterns within a skill collection.

**Description**
- **Always write in third person** (it is injected into the system prompt; inconsistent point of view hurts discovery). Good: "Processes Excel files and generates reports." Avoid: "I can help you..." and "You can use this to...".
- Include both what the skill does and specific triggers or contexts for when to use it, with key terms.
- Selection is based on the description alone (a model may choose among 100+ skills); the body only supplies implementation details after selection.
- Avoid vague descriptions such as `Helps with documents`, `Processes data`, `Does stuff with files`.

## Structure and progressive disclosure

- Keep the SKILL.md body **under 500 lines**. Split into separate files as you approach the limit.
- SKILL.md is an overview that points to details, like a table of contents. At startup only name and description are loaded; other files are read on demand and cost nothing until read.
- Patterns: (1) high-level guide with links to references, (2) domain-specific organization (`reference/finance.md`, `reference/sales.md`) so unrelated context isn't loaded, (3) conditional links for advanced features only.
- **Keep references one level deep from SKILL.md.** Nested references may be only partially read (e.g. a `head -100` preview).
- Add a table of contents at the top of any reference file longer than 100 lines.
- Name files descriptively (`form_validation_rules.md`, not `doc2.md`) and organize by domain or feature. Always use forward slashes in paths.
- Bundle comprehensive resources (full API docs, examples, datasets) when useful; they cost no context until accessed.
- Test that the model can navigate your directory structure with real requests.

## Workflows and feedback loops

- Break complex tasks into clear, sequential steps. For longer workflows, provide a checklist the model can copy into its response and tick off. This also works for skills without code.
- Implement feedback loops for quality-critical work: **run validator → fix errors → repeat**. The "validator" can be a script or a reference document (e.g. a style guide checklist).
- For batch or destructive operations, use **plan → validate → execute → verify** with an intermediate artifact (e.g. `changes.json`). Benefits: errors caught early, machine-verifiable, reversible planning, clear debugging.
- Make validation errors specific, e.g. "Field 'signature_date' not found. Available fields: customer_name, order_total, signature_date_signed".
- Make decision points explicit: "Creating new content? → Creation workflow. Editing existing content? → Editing workflow."
- If a workflow grows large, move it into a separate file and tell the model which file to read for which task.

## Content guidelines

- Avoid time-sensitive information ("before August 2025, use..."). Keep legacy details in a collapsed "Old patterns" section.
- **Use consistent terminology.** Pick one term (e.g. always "field", always "extract") and use it throughout.
- **Template pattern:** provide output templates. Strict ("ALWAYS use this exact template") for API responses and data formats; flexible ("sensible default, use your best judgment") when adaptation helps.
- **Examples pattern:** when output quality depends on style, provide concrete input/output example pairs.
- Don't offer too many options. Give one default plus one escape hatch (e.g. "Use pdfplumber; for scanned PDFs needing OCR, use pdf2image with pytesseract instead").

## Skills with executable code

- **Solve, don't defer:** handle errors inside the script (create defaults, provide alternatives) instead of failing and leaving it to the model.
- **No voodoo constants:** document why each configuration value is what it is (timeouts, retries, thresholds).
- **Provide utility scripts.** They are more reliable than generated code, save tokens and time, and keep results consistent. Prefer scripts for deterministic operations.
- **Make execution intent clear:** "Run `analyze_form.py` to extract fields" (execute) vs. "See `analyze_form.py` for the extraction algorithm" (read as reference). Execution is usually preferred; only the output consumes tokens.
- **Use visual analysis** when inputs can be rendered as images (e.g. convert PDF pages to images, then inspect layout).
- **Package dependencies:** list required packages in SKILL.md and verify availability. Some environments can install from npm/PyPI and pull from GitHub; others have no network access and no runtime installation.
- **MCP tools:** use fully qualified names, `ServerName:tool_name` (e.g. `BigQuery:bigquery_schema`), to avoid "tool not found" errors.
- **Don't assume tools are installed.** State the install command and show usage.

## Evaluation and iteration

**Build evaluations BEFORE writing extensive documentation.**

1. **Identify gaps:** run the model on representative tasks without the skill; document failures and missing context.
2. **Create evaluations:** build three scenarios that test those gaps.
3. **Establish a baseline** without the skill.
4. **Write minimal instructions** that address the gaps and pass the evaluations.
5. **Iterate:** run evaluations, compare against the baseline, refine.

Evaluation structure (there is no built-in runner; build your own):

```json
{
  "skills": ["pdf-processing"],
  "query": "Extract all text from this PDF file and save it to output.txt",
  "files": ["test-files/document.pdf"],
  "expected_behavior": [
    "Reads the PDF using an appropriate library or tool",
    "Extracts text from all pages without missing any",
    "Saves the text to output.txt in a readable format"
  ]
}
```

**Develop iteratively with two model instances.** Instance A helps design and refine the skill; instance B uses the skill on real tasks. Complete a task with A first, notice the context you keep supplying, ask A to capture it as a skill, then review for conciseness and information architecture. Test with B, observe, and bring specifics back to A. Repeat. Gather feedback from teammates too: does the skill activate when expected, are the instructions clear, what's missing?

**Observe how the model navigates the skill:**
- Unexpected exploration paths → structure may not be intuitive
- Missed references to important files → links need to be more explicit or prominent
- Repeated reads of the same file → consider moving that content into SKILL.md
- Files never accessed → unnecessary or poorly signaled

## Final checklist

**Core quality**
- [ ] Description is specific, includes key terms, and covers both what the skill does and when to use it
- [ ] SKILL.md body is under 500 lines
- [ ] Additional details are in separate files (if needed)
- [ ] No time-sensitive information (or it's in an "Old patterns" section)
- [ ] Terminology is consistent throughout
- [ ] Examples are concrete, not abstract
- [ ] File references are one level deep
- [ ] Progressive disclosure is used appropriately
- [ ] Workflows have clear steps

**Code and scripts**
- [ ] Scripts solve problems rather than defer to the model
- [ ] Error handling is explicit and helpful
- [ ] No voodoo constants (all values justified)
- [ ] Required packages are listed in instructions and verified as available
- [ ] Scripts have clear documentation
- [ ] No Windows-style paths (all forward slashes)
- [ ] Validation/verification steps for critical operations
- [ ] Feedback loops for quality-critical tasks

**Testing**
- [ ] At least three evaluations created
- [ ] Tested with every model you plan to use
- [ ] Tested with real usage scenarios
- [ ] Team feedback incorporated (if applicable)

## How to apply this skill

- **Creating a new skill:** Follow the evaluation-first, minimal-instructions process. Get the frontmatter rules and the third-person description right first.
- **Reviewing an existing skill:** Go through the final checklist item by item, mark each pass or fail, and give a concrete fix for every failure.
- For detailed examples or code, read only the relevant section of [reference/best-practices.md](reference/best-practices.md) using the topic map below.

## Topic map for reference/best-practices.md

Headings in the original file, by topic:

- Conciseness, degrees of freedom, multi-model testing → "Core principles"
- Frontmatter, naming, descriptions → "Skill structure" (Naming conventions, Writing effective descriptions)
- Splitting content, nested references, reference-file TOCs → "Progressive disclosure patterns", "Avoid deeply nested references", "Structure longer reference files with a table of contents"
- Checklists, validation loops → "Workflows and feedback loops"
- Time-sensitivity, terminology, templates, examples, branching → "Content guidelines", "Common patterns"
- Evals, iterative development, observation → "Evaluation and iteration"
- Paths, too many options → "Anti-patterns to avoid"
- Scripts, packages, runtime, MCP tools → "Advanced: Skills with executable code"
- Pre-share verification → "Checklist for effective Skills"
