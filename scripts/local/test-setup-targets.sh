#!/bin/bash
# Tests for `make install-deps`, `make install-git-hooks` and
# `make install-python-deps`: each case copies the Makefile into a fresh git
# repository, runs the target with stand-ins for brew, rustup, cargo,
# pre-commit and python3 on a PATH that holds nothing else of note, and checks
# the exit status, what it printed and what the stand-ins were asked to do.
set -euo pipefail

unset CDPATH
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MAKEFILE="${HERE}/../../Makefile"
TEMP_DIR="$(cd "$(mktemp -d)" && pwd -P)"
trap 'rm -rf "${TEMP_DIR}"' EXIT
ENV_BIN="$(command -v env)"

failures=0

fail() {
    echo "❌ $1" >&2
    failures=$((failures + 1))
}

TOOLS="${TEMP_DIR}/tools"
STUBS="${TEMP_DIR}/stubs"
mkdir -p "${TOOLS}" "${STUBS}"
for tool in make git tr cut sed cat mkdir cp chmod; do
    ln -s "$(command -v "${tool}")" "${TOOLS}/${tool}"
done

cat >"${STUBS}/brew" <<'EOF'
#!/bin/sh
echo "brew $*" >>"${STUB_LOG}"
case "$1" in
    install) exit "${STUB_BREW_EXIT:-0}" ;;
    ls) exit "${STUB_BREW_LS_EXIT:-0}" ;;
esac
EOF
cat >"${STUBS}/rustup" <<'EOF'
#!/bin/sh
echo "rustup $*" >>"${STUB_LOG}"
exit "${STUB_RUSTUP_EXIT:-0}"
EOF
cat >"${STUBS}/cargo" <<'EOF'
#!/bin/sh
echo "cargo $*" >>"${STUB_LOG}"
EOF
cat >"${STUBS}/pre-commit" <<'EOF'
#!/bin/sh
echo "pre-commit $*" >>"${STUB_LOG}"
exit "${STUB_PRECOMMIT_EXIT:-0}"
EOF
cat >"${STUBS}/python3" <<'EOF'
#!/bin/sh
echo "python3 $*" >>"${STUB_LOG}"
case "$*" in
    "-c import ensurepip") [ "${STUB_NO_VENV:-0}" = 0 ]; exit ;;
    "-c import yaml") [ "${STUB_SYS_YAML:-0}" = 1 ]; exit ;;
    "-m venv "*) mkdir -p "$3/bin" && cp "${STUB_VENV_PYTHON}" "$3/bin/python3" && chmod +x "$3/bin/python3" ;;
    *) exit 2 ;;
esac
EOF
cat >"${TEMP_DIR}/venv-python3" <<'EOF'
#!/bin/sh
echo "venv-python3 $*" >>"${STUB_LOG}"
venv="${0%/bin/*}"
case "$*" in
    "-c import sys") ;;
    "-c import yaml") [ -e "${venv}/yaml" ]; exit ;;
    "-m pip install"*)
        if [ "${STUB_PIP_EXIT:-0}" != 0 ]; then
            echo "pip stand-in failed" >&2
            exit "${STUB_PIP_EXIT}"
        fi
        : >"${venv}/yaml" ;;
    *) exit 2 ;;
esac
EOF
chmod +x "${STUBS}"/* "${TEMP_DIR}/venv-python3"

case_env() { # case: sets ENVS, the environment every command of the case runs in
    ENVS=("HOME=${TEMP_DIR}/$1/home" "PATH=${TEMP_DIR}/$1/bin:${TOOLS}" GIT_CONFIG_NOSYSTEM=1
        "STUB_LOG=${TEMP_DIR}/$1.calls" "STUB_VENV_PYTHON=${TEMP_DIR}/venv-python3")
}

setup() { # case, stand-ins to leave out...
    local name=$1 dir="${TEMP_DIR}/$1"
    shift
    mkdir -p "${dir}/repo" "${dir}/home"
    cp -R "${STUBS}" "${dir}/bin"
    for stub in "$@"; do rm "${dir}/bin/${stub}"; done
    cp "${MAKEFILE}" "${dir}/repo/Makefile"
    : >"${TEMP_DIR}/${name}.calls"
    case_git "${name}" init -q
}

case_git() { # case, git arguments...
    local name=$1
    shift
    case_env "${name}"
    "${ENV_BIN}" -i "${ENVS[@]}" git -C "${TEMP_DIR}/${name}/repo" "$@"
}

run_case() { # name, expected exit status, target, STUB_*=value or make arguments...
    local name=$1 want=$2 target=$3 rc=0 args=()
    shift 3
    case_env "${name}"
    for arg in "$@"; do
        case "${arg}" in
            STUB_*) ENVS+=("${arg}") ;;
            *) args+=("${arg}") ;;
        esac
    done
    echo "▶ ${name}"
    (cd "${TEMP_DIR}/${name}/repo" && exec "${ENV_BIN}" -i "${ENVS[@]}" make --no-print-directory "${target}" ${args[@]+"${args[@]}"}) \
        >"${TEMP_DIR}/${name}.out" 2>&1 </dev/null || rc=$?
    [ "${rc}" = "${want}" ] || fail "${name}: exit status ${rc}, expected ${want}"
}

said() { # case, text its output must contain
    grep -qF -- "$2" "${TEMP_DIR}/$1.out" || fail "$1: '$2' not in its output"
}

not_said() { # case, text its output must not contain
    if grep -qF -- "$2" "${TEMP_DIR}/$1.out"; then fail "$1: '$2' in its output"; fi
}

called() { # case, stand-in call that must have been made
    grep -qxF -- "$2" "${TEMP_DIR}/$1.calls" || fail "$1: '$2' was not called"
}

not_called() { # case, start of a stand-in call that must not have been made
    local line
    while IFS= read -r line; do
        case "${line}" in "$2"*) fail "$1: '$2' was called"; return ;; esac
    done <"${TEMP_DIR}/$1.calls"
}

hooks_installed() { # case
    called "$1" "pre-commit install"
    said "$1" "✅ Git hooks installed!"
}

setup hooks
run_case hooks 0 install-git-hooks
hooks_installed hooks

setup no-pre-commit pre-commit
run_case no-pre-commit 2 install-git-hooks
said no-pre-commit "pre-commit not found. Install it: brew install pre-commit"

setup hooks-path-local
case_git hooks-path-local config core.hooksPath /elsewhere
run_case hooks-path-local 2 install-git-hooks
said hooks-path-local "core.hooksPath is set to '/elsewhere'."
said hooks-path-local "It is set in your local config."
said hooks-path-local "git config --local --unset-all core.hooksPath"
not_called hooks-path-local "pre-commit"
not_said hooks-path-local "✅ Git hooks installed!"

setup hooks-path-global
case_git hooks-path-global config --global core.hooksPath /global-hooks
run_case hooks-path-global 2 install-git-hooks
said hooks-path-global "core.hooksPath is set to '/global-hooks'."
said hooks-path-global "It is set in your global config."
said hooks-path-global "git config --global --unset-all core.hooksPath"
not_called hooks-path-global "pre-commit"

setup hooks-path-empty
case_git hooks-path-empty config core.hooksPath ''
run_case hooks-path-empty 2 install-git-hooks
said hooks-path-empty "core.hooksPath is set to ''."
not_called hooks-path-empty "pre-commit"

for value in 1 yes YES true; do
    setup "skip-${value}"
    run_case "skip-${value}" 0 install-git-hooks "SKIP_GIT_HOOKS=${value}"
    said "skip-${value}" "SKIP_GIT_HOOKS set: hooks were NOT installed."
    not_called "skip-${value}" "pre-commit"
done

for value in 0 no; do
    setup "skip-${value}"
    run_case "skip-${value}" 0 install-git-hooks "SKIP_GIT_HOOKS=${value}"
    hooks_installed "skip-${value}"
    not_said "skip-${value}" "SKIP_GIT_HOOKS set"
done

setup skip-quoted
run_case skip-quoted 0 install-git-hooks "SKIP_GIT_HOOKS=it's \"1\" \`x\` \$HOME"
hooks_installed skip-quoted
not_said skip-quoted "SKIP_GIT_HOOKS set"
not_said skip-quoted "syntax error"

setup deps
run_case deps 0 install-deps
said deps "✅ Dependencies installed!"
said deps "✅ Python dependencies installed!"
hooks_installed deps
called deps "brew install jq mdbook plantuml pre-commit gitleaks shellcheck"
called deps "python3 -m venv .venv"
not_said deps "⚠️"

setup deps-skip-hooks
run_case deps-skip-hooks 0 install-deps SKIP_GIT_HOOKS=1
said deps-skip-hooks "Dependency install finished, see the warnings below."
said deps-skip-hooks "SKIP_GIT_HOOKS set: hooks were NOT installed."
not_called deps-skip-hooks "pre-commit"

setup deps-brew
run_case deps-brew 0 install-deps STUB_BREW_EXIT=1
said deps-brew "brew could not install one or more of: jq mdbook plantuml pre-commit gitleaks shellcheck; see the error above."
hooks_installed deps-brew
not_said deps-brew "✅ Dependencies installed!"

setup deps-rust
run_case deps-rust 0 install-deps STUB_RUSTUP_EXIT=1
said deps-rust "Rust build dependencies were NOT fully installed"
hooks_installed deps-rust
not_said deps-rust "✅ Dependencies installed!"

setup deps-rust-formulae
run_case deps-rust-formulae 0 install-deps STUB_BREW_LS_EXIT=1
said deps-rust-formulae "Rust build dependencies were NOT fully installed"

setup deps-hooks
run_case deps-hooks 2 install-deps STUB_PRECOMMIT_EXIT=1
said deps-hooks "Git hooks were NOT installed; see the error above."
said deps-hooks "Python dependencies installed!"
not_said deps-hooks "✅ Git hooks installed!"

setup deps-hooks-path
case_git deps-hooks-path config core.hooksPath /elsewhere
run_case deps-hooks-path 2 install-deps
said deps-hooks-path "core.hooksPath is set to '/elsewhere'."
said deps-hooks-path "Git hooks were NOT installed; see the error above."

setup deps-no-python python3
run_case deps-no-python 0 install-deps
said deps-no-python "python3 not found, skipping."
said deps-no-python "Python dependencies were NOT installed; see the warning above."
hooks_installed deps-no-python

setup deps-no-venv
run_case deps-no-venv 0 install-deps STUB_NO_VENV=1
said deps-no-venv "python3 cannot create virtual environments, skipping."
said deps-no-venv "Python dependencies were NOT installed; see the warning above."
not_called deps-no-venv "python3 -m venv"

setup deps-pip
run_case deps-pip 0 install-deps STUB_PIP_EXIT=1
said deps-pip "pip stand-in failed"
said deps-pip "Python dependencies were NOT installed; see the error above."
said deps-pip "'make lint-changelog' will not work until 'make install-python-deps' succeeds."

setup deps-pip-fallback
run_case deps-pip-fallback 0 install-deps STUB_PIP_EXIT=1 STUB_SYS_YAML=1
said deps-pip-fallback "falls back to the python3 on PATH, which has PyYAML, so it still works."
said deps-pip-fallback "Re-run 'make install-python-deps' to repair .venv."
not_said deps-pip-fallback "Python dependencies were NOT installed"

setup venv-kept
mkdir -p "${TEMP_DIR}/venv-kept/repo/.venv/bin"
printf '#!/bin/sh\nexit 1\n' >"${TEMP_DIR}/venv-kept/repo/.venv/bin/python3"
chmod +x "${TEMP_DIR}/venv-kept/repo/.venv/bin/python3"
: >"${TEMP_DIR}/venv-kept/repo/.venv/mine"
run_case venv-kept 0 install-python-deps
said venv-kept ".venv has no working python3, so it was left as it is."
said venv-kept "Remove it with 'rm -rf .venv', then re-run 'make install-python-deps'."
said venv-kept "Python dependencies were NOT installed"
not_called venv-kept "python3 -m venv"
[ -e "${TEMP_DIR}/venv-kept/repo/.venv/mine" ] || fail "venv-kept: .venv was cleared"

setup venv-reused
run_case venv-reused 0 install-python-deps
: >"${TEMP_DIR}/venv-reused.calls"
rm "${TEMP_DIR}/venv-reused/repo/.venv/yaml"
run_case venv-reused 0 install-python-deps
said venv-reused "✅ Python dependencies installed!"
not_called venv-reused "python3 -m venv"
called venv-reused "venv-python3 -m pip install --quiet PyYAML==6.0.2"

if [ "${failures}" -ne 0 ]; then
    echo "❌ setup targets: ${failures} check(s) failed" >&2
    exit 1
fi
echo "✅ setup targets: every case passed"
