#!/bin/bash
# Tests for `make install-deps`, `make install-git-hooks`,
# `make install-python-deps`, `make python-deps-lock`, `make lint-changelog` and
# `make ci-changelog`: each case copies the
# Makefile into a fresh git repository, runs the target with stand-ins for brew,
# rustup, cargo, pre-commit and python3 on a PATH that holds nothing else of
# note, and checks the exit status, what it printed and what the stand-ins were
# asked to do.
set -euo pipefail

unset CDPATH
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MAKEFILE="${HERE}/../../Makefile"
TEMP_DIR="$(mktemp -d)"
TEMP_DIR="$(cd "${TEMP_DIR}" && pwd -P)"
if [ ! -d "${TEMP_DIR}" ] || [ "${TEMP_DIR}" = "$(pwd -P)" ]; then
    echo "❌ could not create a temporary directory" >&2
    exit 1
fi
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
for tool in make git tr cut sed cat mkdir cp chmod rm; do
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
    ".github/scripts/changelog.py check") exit "${STUB_CHANGELOG_EXIT:-0}" ;;
    ".github/scripts/changelog.py check --require "*) ;;
    "-m unittest "*) ;;
    *) exit 2 ;;
esac
EOF
cat >"${TEMP_DIR}/venv-python3" <<'EOF'
#!/bin/sh
echo "venv-python3 $*" >>"${STUB_LOG}"
venv="${0%/bin/*}"
case "$*" in
    "-c import sys") ;;
    "-c import sys; sys.exit(sys.prefix == sys.base_prefix)") [ ! -e "${venv}/notvenv" ]; exit ;;
    "-c import yaml") [ -e "${venv}/yaml" ]; exit ;;
    "-m pip --version") [ ! -e "${venv}/nopip" ]; exit ;;
    "-m ensurepip")
        if [ "${STUB_ENSUREPIP_EXIT:-0}" != 0 ]; then
            echo "ensurepip stand-in failed" >&2
            exit "${STUB_ENSUREPIP_EXIT}"
        fi
        rm -f "${venv}/nopip" ;;
    "-m pip install"*)
        if [ -e "${venv}/nopip" ]; then
            echo "No module named pip" >&2
            exit 1
        fi
        if [ "${STUB_PIP_EXIT:-0}" != 0 ]; then
            echo "pip stand-in failed" >&2
            exit "${STUB_PIP_EXIT}"
        fi
        : >"${venv}/yaml" ;;
    "-m piptools compile "*) ;;
    ".github/scripts/changelog.py check"*) ;;
    "-m unittest "*) ;;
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

run_case() { # name, expected exit status, target, STUB_*=value, PATH=value or make arguments...
    local name=$1 want=$2 target=$3 rc=0 args=()
    shift 3
    case_env "${name}"
    for arg in "$@"; do
        case "${arg}" in
            STUB_* | PATH=*) ENVS+=("${arg}") ;;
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

said_times() { # case, number of lines, text that many lines of its output must contain
    local count
    count="$(grep -cF -- "$3" "${TEMP_DIR}/$1.out")" || true
    [ "${count}" = "$2" ] || fail "$1: '$3' on ${count} line(s) of its output, expected $2"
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

called_in_order() { # case, stand-in call, stand-in call that must come after it
    local line seen=0
    while IFS= read -r line; do
        if [ "${line}" = "$2" ]; then seen=1; fi
        if [ "${line}" = "$3" ]; then
            if [ "${seen}" = 0 ]; then fail "$1: '$3' was called before '$2'"; fi
            return
        fi
    done <"${TEMP_DIR}/$1.calls"
    fail "$1: '$3' was not called"
}

committed() { # case, git checkout arguments that put HEAD where the case needs it
    local name=$1
    shift
    case_git "${name}" -c user.name=test -c user.email=test@example.invalid commit -q --allow-empty -m init
    case_git "${name}" checkout -q "$@"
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
called venv-reused "venv-python3 -m pip install --quiet --require-hashes -r .github/scripts/requirements.txt"
not_called venv-reused "venv-python3 -m ensurepip"

setup venv-no-pip
run_case venv-no-pip 0 install-python-deps
rm "${TEMP_DIR}/venv-no-pip/repo/.venv/yaml"
: >"${TEMP_DIR}/venv-no-pip/repo/.venv/nopip"
: >"${TEMP_DIR}/venv-no-pip.calls"
run_case venv-no-pip 0 install-python-deps
said venv-no-pip "✅ Python dependencies installed!"
not_called venv-no-pip "python3 -m venv"
called_in_order venv-no-pip "venv-python3 -m ensurepip" "venv-python3 -m pip install --quiet --require-hashes -r .github/scripts/requirements.txt"

setup venv-no-pip-unrepairable
run_case venv-no-pip-unrepairable 0 install-python-deps
rm "${TEMP_DIR}/venv-no-pip-unrepairable/repo/.venv/yaml"
: >"${TEMP_DIR}/venv-no-pip-unrepairable/repo/.venv/nopip"
run_case venv-no-pip-unrepairable 0 install-python-deps STUB_ENSUREPIP_EXIT=1
said venv-no-pip-unrepairable "ensurepip stand-in failed"
said venv-no-pip-unrepairable ".venv has no pip and ensurepip could not add one, so it was left as it is."
said venv-no-pip-unrepairable "Remove it with 'rm -rf .venv', then re-run 'make install-python-deps'."
said venv-no-pip-unrepairable "remove .venv and re-run 'make install-python-deps', or install PyYAML for the python3 on PATH."
[ -e "${TEMP_DIR}/venv-no-pip-unrepairable/repo/.venv/nopip" ] || fail "venv-no-pip-unrepairable: .venv was changed"

setup venv-not-isolated
run_case venv-not-isolated 0 install-python-deps
rm "${TEMP_DIR}/venv-not-isolated/repo/.venv/yaml"
: >"${TEMP_DIR}/venv-not-isolated/repo/.venv/notvenv"
: >"${TEMP_DIR}/venv-not-isolated/repo/.venv/nopip"
: >"${TEMP_DIR}/venv-not-isolated.calls"
run_case venv-not-isolated 0 install-python-deps
said venv-not-isolated ".venv/bin/python3 does not run in a virtual environment, so .venv was left as it is."
said venv-not-isolated "Remove it with 'rm -rf .venv', then re-run 'make install-python-deps'."
not_said venv-not-isolated "✅ Python dependencies installed!"
not_called venv-not-isolated "venv-python3 -m ensurepip"
not_called venv-not-isolated "venv-python3 -m pip install"
[ -e "${TEMP_DIR}/venv-not-isolated/repo/.venv/nopip" ] || fail "venv-not-isolated: .venv was changed"

setup venv-dangling
ln -s "${TEMP_DIR}/venv-dangling/nowhere" "${TEMP_DIR}/venv-dangling/repo/.venv"
run_case venv-dangling 0 install-python-deps
said venv-dangling ".venv has no working python3, so it was left as it is."
said venv-dangling "Remove it with 'rm -rf .venv', then re-run 'make install-python-deps'."
not_called venv-dangling "python3 -m venv"
[ -L "${TEMP_DIR}/venv-dangling/repo/.venv" ] || fail "venv-dangling: .venv symlink was removed"

setup deps-venv-kept
mkdir -p "${TEMP_DIR}/deps-venv-kept/repo/.venv/bin"
printf '#!/bin/sh\nexit 1\n' >"${TEMP_DIR}/deps-venv-kept/repo/.venv/bin/python3"
chmod +x "${TEMP_DIR}/deps-venv-kept/repo/.venv/bin/python3"
run_case deps-venv-kept 0 install-deps STUB_SYS_YAML=1
said deps-venv-kept ".venv has no working python3, so it was left as it is."
said deps-venv-kept ".venv was left as it is; see the warning above."
said_times deps-venv-kept 2 "Remove it with 'rm -rf .venv', then re-run 'make install-python-deps'."
said_times deps-venv-kept 2 "falls back to the python3 on PATH, which has PyYAML, so it still works."
not_said deps-venv-kept "to repair"
not_said deps-venv-kept "install did not complete"
not_said deps-venv-kept "Python dependencies were NOT installed"

setup deps-venv-kept-no-yaml
ln -s "${TEMP_DIR}/deps-venv-kept-no-yaml/nowhere" "${TEMP_DIR}/deps-venv-kept-no-yaml/repo/.venv"
run_case deps-venv-kept-no-yaml 0 install-deps
said deps-venv-kept-no-yaml ".venv has no working python3, so it was left as it is."
said deps-venv-kept-no-yaml "Python dependencies were NOT installed: .venv was left as it is; see the warning above."
said_times deps-venv-kept-no-yaml 2 "Remove it with 'rm -rf .venv', then re-run 'make install-python-deps'."
said deps-venv-kept-no-yaml "'make lint-changelog' needs PyYAML: remove .venv and re-run 'make install-python-deps', or install PyYAML for the python3 on PATH."
not_said deps-venv-kept-no-yaml "will not work until 'make install-python-deps' succeeds."
not_called deps-venv-kept-no-yaml "python3 -m venv"

setup deps-no-python-venv-dangling python3
ln -s "${TEMP_DIR}/deps-no-python-venv-dangling/nowhere" "${TEMP_DIR}/deps-no-python-venv-dangling/repo/.venv"
run_case deps-no-python-venv-dangling 0 install-deps
said deps-no-python-venv-dangling "python3 not found, skipping."
said deps-no-python-venv-dangling "Python dependencies were NOT installed; see the warning above."
said_times deps-no-python-venv-dangling 0 "Remove it with 'rm -rf .venv'"
not_said deps-no-python-venv-dangling "has no working python3"

setup deps-no-venv-dangling
ln -s "${TEMP_DIR}/deps-no-venv-dangling/nowhere" "${TEMP_DIR}/deps-no-venv-dangling/repo/.venv"
run_case deps-no-venv-dangling 0 install-deps STUB_NO_VENV=1
said deps-no-venv-dangling "python3 cannot create virtual environments, skipping."
said deps-no-venv-dangling "Python dependencies were NOT installed; see the warning above."
said_times deps-no-venv-dangling 0 "Remove it with 'rm -rf .venv'"
not_said deps-no-venv-dangling "has no working python3"

deps_venv_kept() { # case, marker the .venv gets after a first install, STUB_*=value...
    local name=$1 marker=$2
    shift 2
    setup "${name}"
    run_case "${name}" 0 install-python-deps
    rm "${TEMP_DIR}/${name}/repo/.venv/yaml"
    : >"${TEMP_DIR}/${name}/repo/.venv/${marker}"
    run_case "${name}" 0 install-deps ${@+"$@"}
    said "${name}" "Python dependencies were NOT installed: .venv was left as it is; see the warning above."
    said_times "${name}" 2 "Remove it with 'rm -rf .venv', then re-run 'make install-python-deps'."
    not_said "${name}" "will not work until"
    run_case "${name}" 0 install-deps STUB_SYS_YAML=1 ${@+"$@"}
    said "${name}" ".venv was left as it is; see the warning above."
    said_times "${name}" 2 "Remove it with 'rm -rf .venv', then re-run 'make install-python-deps'."
    said "${name}" "falls back to the python3 on PATH, which has PyYAML, so it still works."
    not_said "${name}" "to repair"
    not_said "${name}" "Python dependencies were NOT installed"
    [ -e "${TEMP_DIR}/${name}/repo/.venv/${marker}" ] || fail "${name}: .venv was changed"
}

deps_venv_kept deps-venv-not-isolated notvenv
said deps-venv-not-isolated ".venv/bin/python3 does not run in a virtual environment, so .venv was left as it is."
deps_venv_kept deps-venv-no-pip-unrepairable nopip STUB_ENSUREPIP_EXIT=1
said deps-venv-no-pip-unrepairable ".venv has no pip and ensurepip could not add one, so it was left as it is."

setup venv-not-isolated-yaml
committed venv-not-isolated-yaml -B main
run_case venv-not-isolated-yaml 0 install-python-deps
: >"${TEMP_DIR}/venv-not-isolated-yaml/repo/.venv/notvenv"
run_case venv-not-isolated-yaml 0 install-python-deps STUB_SYS_YAML=1
said venv-not-isolated-yaml ".venv/bin/python3 does not run in a virtual environment, so .venv was left as it is."
said venv-not-isolated-yaml "falls back to the python3 on PATH, which has PyYAML, so it still works."
not_said venv-not-isolated-yaml "✅ Python dependencies installed!"
: >"${TEMP_DIR}/venv-not-isolated-yaml.calls"
run_case venv-not-isolated-yaml 0 lint-changelog STUB_SYS_YAML=1
called venv-not-isolated-yaml "python3 .github/scripts/changelog.py check"
not_called venv-not-isolated-yaml "venv-python3 .github/scripts/changelog.py"
not_called venv-not-isolated-yaml "venv-python3 -c import yaml"
: >"${TEMP_DIR}/venv-not-isolated-yaml.calls"
run_case venv-not-isolated-yaml 0 ci-changelog STUB_SYS_YAML=1
called venv-not-isolated-yaml "python3 -m unittest discover -s .github/scripts -p test_*.py"
not_called venv-not-isolated-yaml "venv-python3 -m unittest"

setup lock
run_case lock 0 install-python-deps
: >"${TEMP_DIR}/lock.calls"
run_case lock 0 python-deps-lock
called_in_order lock "venv-python3 -m pip install --quiet --require-hashes -r .github/scripts/requirements-lock.txt" \
    "venv-python3 -m piptools compile --quiet --generate-hashes --strip-extras --output-file .github/scripts/requirements.txt .github/scripts/requirements.in"
called_in_order lock "venv-python3 -m piptools compile --quiet --generate-hashes --strip-extras --output-file .github/scripts/requirements.txt .github/scripts/requirements.in" \
    "venv-python3 -m piptools compile --quiet --generate-hashes --strip-extras --allow-unsafe --output-file .github/scripts/requirements-lock.txt .github/scripts/requirements-lock.in"
not_called lock "venv-python3 -m pip install --quiet pip-tools"
said lock "regenerated; review their hashes and commit them."

setup lock-pip-refused
run_case lock-pip-refused 0 install-python-deps
: >"${TEMP_DIR}/lock-pip-refused.calls"
run_case lock-pip-refused 2 python-deps-lock STUB_PIP_EXIT=1
called lock-pip-refused "venv-python3 -m pip install --quiet --require-hashes -r .github/scripts/requirements-lock.txt"
not_called lock-pip-refused "venv-python3 -m piptools"
not_said lock-pip-refused "regenerated"

setup lock-no-venv
run_case lock-no-venv 2 python-deps-lock
said lock-no-venv ".venv not found. Run 'make install-python-deps' first."
not_called lock-no-venv "venv-python3"

setup lock-not-isolated
run_case lock-not-isolated 0 install-python-deps
: >"${TEMP_DIR}/lock-not-isolated/repo/.venv/notvenv"
: >"${TEMP_DIR}/lock-not-isolated.calls"
run_case lock-not-isolated 2 python-deps-lock
said lock-not-isolated ".venv/bin/python3 does not run in a virtual environment, so nothing was installed."
not_called lock-not-isolated "venv-python3 -m pip"
not_called lock-not-isolated "venv-python3 -m piptools"

setup changelog-venv
committed changelog-venv -B main
run_case changelog-venv 0 install-python-deps
: >"${TEMP_DIR}/changelog-venv.calls"
run_case changelog-venv 0 lint-changelog
called changelog-venv "venv-python3 .github/scripts/changelog.py check"
not_called changelog-venv "python3 .github/scripts/changelog.py"
: >"${TEMP_DIR}/changelog-venv.calls"
run_case changelog-venv 0 lint-changelog "PATH=${TEMP_DIR}/changelog-venv/repo/.venv/bin:${TEMP_DIR}/changelog-venv/bin:${TOOLS}"
called changelog-venv "venv-python3 .github/scripts/changelog.py check"
said changelog-venv "✅ Changelog fragments are valid!"
: >"${TEMP_DIR}/changelog-venv.calls"
run_case changelog-venv 0 ci-changelog
called changelog-venv "venv-python3 -m unittest discover -s .github/scripts -p test_*.py"
not_called changelog-venv "python3 -m unittest"

setup changelog-branch
committed changelog-branch -b feat/thing
run_case changelog-branch 0 lint-changelog STUB_SYS_YAML=1
called_in_order changelog-branch "python3 .github/scripts/changelog.py check" \
    "python3 .github/scripts/changelog.py check --require feat/thing"
said changelog-branch "✅ Changelog fragments are valid!"

setup changelog-main
committed changelog-main -B main
run_case changelog-main 0 lint-changelog STUB_SYS_YAML=1
called changelog-main "python3 .github/scripts/changelog.py check"
not_called changelog-main "python3 .github/scripts/changelog.py check --require"

setup changelog-detached
committed changelog-detached --detach
run_case changelog-detached 0 lint-changelog STUB_SYS_YAML=1
called changelog-detached "python3 .github/scripts/changelog.py check"
not_called changelog-detached "python3 .github/scripts/changelog.py check --require"

setup changelog-invalid
committed changelog-invalid -b feat/thing
run_case changelog-invalid 2 lint-changelog STUB_SYS_YAML=1 STUB_CHANGELOG_EXIT=1
called changelog-invalid "python3 .github/scripts/changelog.py check"
not_called changelog-invalid "python3 .github/scripts/changelog.py check --require"
not_said changelog-invalid "✅ Changelog fragments are valid!"

setup changelog-invalid-no-errexit
committed changelog-invalid-no-errexit -b feat/thing
run_case changelog-invalid-no-errexit 2 lint-changelog .SHELLFLAGS=-c STUB_SYS_YAML=1 STUB_CHANGELOG_EXIT=1
called changelog-invalid-no-errexit "python3 .github/scripts/changelog.py check"
not_called changelog-invalid-no-errexit "python3 .github/scripts/changelog.py check --require"
not_said changelog-invalid-no-errexit "✅ Changelog fragments are valid!"

foreign_venv() { # case: points .venv at /usr, which root owns and whose bin/ may hold a python3
    setup "$1"
    ln -s /usr "${TEMP_DIR}/$1/repo/.venv"
}

if [ "$(id -u)" = 0 ]; then
    echo "⏭ venv-foreign: skipped as root, which owns /usr"
else
    foreign_venv venv-foreign
    run_case venv-foreign 0 install-python-deps STUB_SYS_YAML=1
    said venv-foreign ".venv is not owned by you or is tracked by git, so nothing in it was run and it was left as it is."
    said venv-foreign "Remove it with 'rm -rf .venv', then re-run 'make install-python-deps'."
    said venv-foreign "falls back to the python3 on PATH, which has PyYAML, so it still works."
    not_said venv-foreign "has no working python3"
    not_said venv-foreign "does not run in a virtual environment"
    not_called venv-foreign "python3 -m venv"
    [ -L "${TEMP_DIR}/venv-foreign/repo/.venv" ] || fail "venv-foreign: .venv symlink was removed"

    foreign_venv deps-venv-foreign
    run_case deps-venv-foreign 0 install-deps
    said deps-venv-foreign "Python dependencies were NOT installed: .venv is not owned by you or is tracked by git, so nothing in it was run."
    said_times deps-venv-foreign 2 "Remove it with 'rm -rf .venv', then re-run 'make install-python-deps'."
    not_said deps-venv-foreign "has no working python3"

    foreign_venv deps-venv-foreign-fallback
    run_case deps-venv-foreign-fallback 0 install-deps STUB_SYS_YAML=1
    said deps-venv-foreign-fallback ".venv is not owned by you or is tracked by git, so nothing in it was run; see the warning above."
    said_times deps-venv-foreign-fallback 2 "falls back to the python3 on PATH, which has PyYAML, so it still works."
    not_said deps-venv-foreign-fallback "to repair"
    not_said deps-venv-foreign-fallback "Python dependencies were NOT installed"

    foreign_venv lock-venv-foreign
    run_case lock-venv-foreign 2 python-deps-lock
    said lock-venv-foreign ".venv is not owned by you or is tracked by git, so nothing in it was run."
    not_said lock-venv-foreign ".venv not found."

    foreign_venv changelog-venv-foreign
    committed changelog-venv-foreign -B main
    run_case changelog-venv-foreign 0 lint-changelog STUB_SYS_YAML=1
    called changelog-venv-foreign "python3 .github/scripts/changelog.py check"
    said changelog-venv-foreign "✅ Changelog fragments are valid!"
fi

setup venv-tracked
run_case venv-tracked 0 install-python-deps
case_git venv-tracked add .venv
committed venv-tracked -B main
: >"${TEMP_DIR}/venv-tracked.calls"
run_case venv-tracked 0 lint-changelog STUB_SYS_YAML=1
called venv-tracked "python3 .github/scripts/changelog.py check"
not_called venv-tracked "venv-python3"
: >"${TEMP_DIR}/venv-tracked.calls"
run_case venv-tracked 0 ci-changelog STUB_SYS_YAML=1
called venv-tracked "python3 -m unittest discover -s .github/scripts -p test_*.py"
called venv-tracked "python3 .github/scripts/changelog.py check"
not_called venv-tracked "venv-python3"
: >"${TEMP_DIR}/venv-tracked.calls"
run_case venv-tracked 0 install-python-deps STUB_SYS_YAML=1
said venv-tracked ".venv is not owned by you or is tracked by git, so nothing in it was run and it was left as it is."
said venv-tracked "falls back to the python3 on PATH, which has PyYAML, so it still works."
not_called venv-tracked "venv-python3"
: >"${TEMP_DIR}/venv-tracked.calls"
run_case venv-tracked 2 python-deps-lock
said venv-tracked ".venv is not owned by you or is tracked by git, so nothing in it was run."
not_called venv-tracked "venv-python3"

setup venv-activated
run_case venv-activated 0 install-python-deps
case_git venv-activated add .venv
committed venv-activated -B main
activated="PATH=${TEMP_DIR}/venv-activated/repo/.venv/bin:${TEMP_DIR}/venv-activated/bin:${TOOLS}"
refused="The python3 on PATH is in .venv, which is not owned by you or is tracked by git, so nothing was run."
for target in lint-changelog ci-changelog; do
    : >"${TEMP_DIR}/venv-activated.calls"
    run_case venv-activated 2 "${target}" "${activated}" STUB_SYS_YAML=1
    said venv-activated "${refused} Remove it with 'rm -rf .venv' and take it off PATH, then run 'make install-python-deps'."
    not_said venv-activated "✅ Changelog fragments are valid!"
    not_called venv-activated "venv-python3"
done
: >"${TEMP_DIR}/venv-activated.calls"
run_case venv-activated 0 install-python-deps "${activated}"
said venv-activated "${refused}"
said venv-activated "Remove it with 'rm -rf .venv' and take it off PATH, then re-run 'make install-python-deps'."
not_called venv-activated "venv-python3"
: >"${TEMP_DIR}/venv-activated.calls"
run_case venv-activated 0 install-deps "${activated}"
said venv-activated "${refused}"
said venv-activated "Python dependencies were NOT installed: .venv is not owned by you or is tracked by git, so nothing in it was run."
not_said venv-activated "falls back to the python3 on PATH"
not_called venv-activated "venv-python3"

if [ "${failures}" -ne 0 ]; then
    echo "❌ setup targets: ${failures} check(s) failed" >&2
    exit 1
fi
echo "✅ setup targets: every case passed"
