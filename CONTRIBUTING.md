<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Contributing to Léthé

Thanks for your interest. Léthé is a security tool for **authorized** penetration testing only;
contributions must keep that framing (see the authorized-use notice in the README).

## Development setup

```bash
pip install -e ".[dev]"      # runtime + ruff, pyright, pytest
docker build -t lethe-toolbox:dev toolbox/   # only needed for tests marked `docker`
```

## Before you open a pull request

Run the same checks CI runs:

```bash
ruff check .
pyright
pytest -q -m "not docker and not pg and not e2e"
```

- **Tests are required.** Every change ships with tests (this project is written test-first). The
  full suite must stay green.
- **No real data in code, logs, tests, or fixtures** — only placeholders (`URL_001`,
  `HOST_INTERNAL_001`, `CRED_001`…). The privacy invariant is the point of the project.
- **License header.** Every source file starts with `# SPDX-License-Identifier: AGPL-3.0-or-later`
  (or the comment form for the file type). New files match the header of their directory's siblings.
- **Commits** are conventional-ish (`feat(...)`, `fix(...)`, `test(...)`, `chore(...)`) with a short
  rationale in the body. Branch off `main`; never commit secrets.

## Design-first for non-trivial work

Larger features start from a short design doc in [`docs/design/`](docs/design/) and, where relevant,
a plan in [`docs/plans/`](docs/plans/). Open an issue to discuss direction before a big change.

## License of contributions

By contributing, you agree your contribution is licensed under the project's **GNU
AGPL-3.0-or-later**. The author retains copyright; the official repository and project direction
remain under the maintainer's control.
