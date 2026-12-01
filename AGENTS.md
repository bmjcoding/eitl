# Working on EITL

This repository contains the Expert-in-the-Loop (EITL) reference implementation. See the
[domain terms](CONTEXT.md) and [architecture](docs/architecture.md).

## Repository map

| Path | Responsibility |
|---|---|
| `src/eitl/register.py`, `src/eitl/lifecycle.yaml` | SQLite register, approvals, and lifecycle transitions |
| `src/eitl/evidence.py`, `src/eitl/evaluation.py`, `src/eitl/ledger.py` | Evidence gates, evaluations, and effect receipts |
| `src/eitl/web/`, `src/eitl/durable/`, `src/eitl/operator/` | Web service, Temporal workflows, and operator resource |
| `examples/refunds/` | Synthetic target, plugin, and conformance fixtures |
| `tests/`, `examples/refunds/tests/` | Platform and target tests. See the [requirement matrix](docs/spec.md#requirements-and-tests). |
| `docs/`, `deploy/` | Architecture contracts and deployment files |

## Checks

Run the CI checks from the repository root.

```sh
uv sync --frozen
uv run ruff check .
uv run pytest
uv run python examples/refunds/scripts/conformance.py
```

## Test tiers

- The default tier covers the platform and synthetic target with the `dev` and `web` dependency
  groups. Pytest excludes tests marked `temporal` or `deep`.
- For the Temporal tier, run `uv sync --frozen --all-groups` and
  `uv run python -I scripts/temporal_servers.py` to fetch the pinned servers. Then run
  `uv run --group temporal pytest -m temporal` for workflow tests.
- Run `uv run --group temporal pytest -m deep` for end-to-end tests such as sandboxed attempts,
  Git ref moves, and worker kills. Tests that require an external Blacksand sandbox or a native
  Kubernetes deployment skip unless configured. See [deployment](docs/deployment.md#native-deployment-test).
