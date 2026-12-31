set shell := ["bash", "-euo", "pipefail", "-c"]

python := env("PYTHON", "python3")

# List the recipes
default:
    @just --list

# Point git at the hooks in .githooks
install-git-hooks:
    git config core.hooksPath .githooks

# Stop git using the hooks in .githooks
uninstall-git-hooks:
    git config --unset core.hooksPath 2>/dev/null || true

# Recompile both lockfiles from the .in files beside them, hashes included.
# `--universal` resolves for every platform at once, so one lock serves CI and
# a checkout on any machine. The version has to be the one the workflows set.
lock:
    uv pip compile tools/requirements.in --universal --generate-hashes \
      --python-version 3.12 --output-file tools/requirements.txt
    uv pip compile tools/requirements-dev.in --universal --generate-hashes \
      --python-version 3.12 --output-file tools/requirements-dev.txt

# Check the types, the lints and the formatting of the Python
check-python:
    {{ python }} -m mypy
    {{ python }} -m ruff check
    {{ python }} -m ruff format --check

# Apply what ruff can fix, then reformat
fix-python:
    {{ python }} -m ruff check --fix
    {{ python }} -m ruff format

# Check the git hooks, which are the only shell this repository holds
check-shell:
    shellcheck -x .githooks/*

# Run the unit tests, or only those whose name holds the pattern
test pattern="":
    {{ python }} tools/run_tests.py {{ pattern }}

# Every check
check: check-python check-shell test

# Generate a key pair on a machine that has no `cryptography`, installing nothing:
# the virtual environment is built, used, and removed even where a step fails. The
# lock is installed by hash, so a rotation pulls the same bytes a capability runs.
keygen-venv out="~/.config/remote-control-pnpm/control-key":
    where="$(mktemp -d)" && trap 'rm -rf "$where"' EXIT && \
      {{ python }} -m venv "$where/venv" && \
      "$where/venv/bin/pip" install --quiet --disable-pip-version-check --require-hashes -r tools/requirements.txt && \
      "$where/venv/bin/python" tools/keygen.py --out {{ out }}

# Generate the key pair that reads an embargoed result. The public key is printed.
keygen out="~/.config/remote-control-pnpm/advisory-key":
    {{ python }} tools/keygen.py --out {{ out }}

# Takes the script's own flags, because `draft-create` seals without an advisory
# and the others seal with one.
# Seal a dispatch input to the control's public key, which `control-key` prints.
seal *arguments:
    {{ python }} tools/seal.py {{ arguments }}

# Open a result's sealed fields with the private key.
decrypt result key="~/.config/remote-control-pnpm/advisory-key":
    {{ python }} tools/decrypt.py {{ result }} --key {{ key }}
