# Working on Visync

`visync/main.py` owns the Typer commands; `visync/finder.py` resolves the catalog and finds drives; `visync/pm.py` manages installed state and sync. Downloads and verification live in `visync/download.py`, `visync/net.py` and `visync/verify.py`. The [safety notes](README.md#safety) explain that old ISOs are retained by default. With `--clean`, removal still requires a verified replacement and a successful whole sync. Test with a temporary drive root, not a real stick. Keep `--dry-run` non-mutating.

## Verify

Start with `uv sync --locked --python 3.12 --extra dev`. For a small change, run Ruff on the edited files and the related test file. For example, run `_TYPER_FORCE_DISABLE_TERMINAL=1 uv run pytest -p ci_no_ventoy_drive -o addopts='' test/test_safety_fixes.py::TestRollbackRetention` for rollback logic; clearing the coverage options is for this focused run only.

For behavior changes, run the [CI checks](.github/workflows/ci.yml): Ruff lint and format, Pyright, and `_TYPER_FORCE_DISABLE_TERMINAL=1 uv run pytest -p ci_no_ventoy_drive` with coverage left on. For packaging or catalog lookup, `uv build` and run the installed wheel's `visync search` from outside the checkout. `--help` doesn't prove the packaged catalog loads.

Be professionally curious: understand why the code is this way before changing it.
