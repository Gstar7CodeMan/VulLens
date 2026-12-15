# Project Engineering & Security Skills

This directory contains **61 modular engineering and security skills** structured in the flat `<skill-name>/SKILL.md` layout for workspace-level reuse across code reviews, architecture checks, and security audits.

## Structure

Each skill lives in its own top-level folder under `.agent/skills/`:

```text
.agent/skills/
├── architecture-patterns/SKILL.md
├── microservices-patterns/SKILL.md
├── typescript-coding-standards/SKILL.md
├── input-validation/SKILL.md
├── security-practices/SKILL.md
└── ... (61 total skills)
```

> Duplicate `patterns` names from the original nested library were disambiguated into `architecture-patterns` and `microservices-patterns`, and parent skills (`coding-standards`, `testing`) were separated cleanly from their sub-skills so skill loaders do not conflict.

## Reusing Across Projects

- **This repository (Workspace scope):** Keep skills in `.agent/skills/` so contributors and local tooling share the same engineering and security standards whenever this repository is open.
- **Other repositories:** Copy the skill folders (excluding this `README.md`) into your preferred shared engineering templates or global agent skills directory.
