"""Tests for release_plan.sh, the decisions of the release workflow.

Each test runs the script against a scratch git origin and a stand-in `gh` that answers from JSON
files and logs every call, so the GitHub responses and the calls the script makes can be checked.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import changelog
import yaml

SCRIPTS = Path(__file__).resolve().parent
REPO = "affinidi-ai/agent-gateway"
BOT = "affinidi-semantic-release[bot]"

# Answers from files in $GH_STUB_DIR, applies --jq the way gh does, logs each call to calls.log
# and fails any call that contains $GH_FAIL_ON.
GH_STUB = r"""#!/usr/bin/env bash
set -euo pipefail
d="${GH_STUB_DIR}"
printf '%s\n' "$*" >> "${d}/calls.log"
if [[ -n "${GH_FAIL_ON:-}" && "$*" == *"${GH_FAIL_ON}"* ]]; then
  echo "gh: stubbed failure" >&2
  exit 1
fi
args=("$@")
jq_expr=""
for ((i = 0; i < ${#args[@]}; i++)); do
  if [[ "${args[i]}" == "--jq" ]]; then jq_expr="${args[i + 1]}"; fi
done
answer() {
  if [[ -n "${jq_expr}" ]]; then jq -r "${jq_expr}" "$1"; else cat "$1"; fi
}
case "${1:-} ${2:-}" in
  "pr checks")
    if [[ ! -f "${d}/checks.json" ]]; then
      echo "no required checks reported on the 'release' branch" >&2
      exit 1
    fi
    answer "${d}/checks.json" ;;
  "pr view") answer "${d}/pr_view.json" ;;
  "pr close") ;;
  *)
    case "$*" in
      "api repos/"*"/commits/"*"/pulls") cat "${d}/commit_pulls.json" ;;
      *"/pulls?"*)
        if [[ "$*" == *--paginate* ]]; then cat "${d}/pulls.json"; else head -n 1 "${d}/pulls.json"; fi ;;
      "api --method DELETE "*) ;;
      "api repos/"*"/git/ref/"*)
        if [[ ! -f "${d}/branch_exists" ]]; then
          echo "gh: Not Found (HTTP 404)" >&2
          exit 1
        fi ;;
      *)
        echo "stub gh: unexpected call: $*" >&2
        exit 2 ;;
    esac ;;
esac
"""


def cargo_toml(version: str = "1.0.11", local: str = "0.1.0", workspace: str = "0.1.0") -> str:
    return (
        f'[package]\nname = "agent-gateway"\nversion = "{version}"\n\n'
        f'[workspace.package]\nversion = "{workspace}"\n\n'
        f'[dependencies]\nserde = "1"\n\n[dependencies.local-crate]\npath = "local"\nversion = "{local}"\n'
    )


def cargo_lock(version: str = "1.0.11", checksum: str = "aaaa", local: str = "0.1.0") -> str:
    return (
        f'version = 4\n\n[[package]]\nname = "agent-gateway"\nversion = "{version}"\n'
        'dependencies = [\n "local-crate",\n "serde",\n]\n\n'
        f'[[package]]\nname = "local-crate"\nversion = "{local}"\n\n'
        '[[package]]\nname = "serde"\nversion = "1.0.0"\n'
        f'source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "{checksum}"\n'
    )


MERGE_SHA = "a" * 40


def merged_release_pr(**fields: object) -> dict:
    """A commits/{sha}/pulls entry for a release PR merged as MERGE_SHA; fields override it."""
    pull = {
        "number": 12,
        "merged_at": "2026-12-18T09:00:00Z",
        "merge_commit_sha": MERGE_SHA,
        "base": {"ref": "main"},
        "head": {"ref": "release/v1.0.12", "repo": {"full_name": REPO}},
        "user": {"login": BOT},
    }
    return {**pull, **fields}


def fragment(branch: str, section: str | None = "fixed") -> dict:
    changes = {name: [] for name in changelog.BUCKETS}
    if section:
        changes[section] = [
            {
                "timestamp": "2026-10-05T00:00:00.000Z",
                "title": "Fix release behavior",
                "description": "Explain the reviewed release change.",
            }
        ]
    return {"branch": branch, "changes": changes}


def pull(number: int, ref: str, user: str = BOT, repo: str = REPO) -> dict:
    return {"number": number, "head": {"ref": ref, "repo": {"full_name": repo}}, "user": {"login": user}}


@unittest.skipUnless(
    all(shutil.which(tool) for tool in ("bash", "git", "jq")) or os.environ.get("CI"),
    "needs bash, git and jq",
)
class ReleasePlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.reset()

    def reset(self) -> None:
        """Start from an empty scratch directory; subtests call it to get a fresh one."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.stub = self.root / "gh-stub"
        self.stub.mkdir()
        (self.stub / "calls.log").touch()
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        (bin_dir / "gh").write_text(GH_STUB)
        (bin_dir / "gh").chmod(0o755)
        # A wrapper, not a symlink: a virtualenv's python only finds its packages when run by its own path.
        (bin_dir / "python3").write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        (bin_dir / "python3").chmod(0o755)
        self.output = self.root / "github-output"
        self.output.touch()
        self.work = self.root / "work"
        self.env = {
            "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(self.root),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GH_STUB_DIR": str(self.stub),
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_OUTPUT": str(self.output),
            "RELEASE_BOT_LOGIN": BOT,
            "EVENT": "schedule",
            "RELEASE_TYPE": "",
        }

    # Scratch repository: main holds the scripts and the given fragments, pushed to a bare origin.

    def git(self, *args: str) -> str:
        result = subprocess.run(
            ["git", "-c", "user.name=test", "-c", "user.email=test@example.com",
             "-c", "commit.gpgsign=false", *args],
            cwd=self.work, env=self.env, capture_output=True, text=True, check=True,
        )
        return result.stdout.strip()

    def make_repo(self, *fragments: dict) -> None:
        origin = self.root / "origin.git"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)],
                       env=self.env, check=True)
        subprocess.run(["git", "clone", "-q", str(origin), str(self.work)],
                       env=self.env, check=True, capture_output=True)
        scripts = self.work / ".github" / "scripts"
        scripts.mkdir(parents=True)
        for name in ("release_plan.sh", "release_manifest.py", "changelog.py",
                     "check_changelog_fragments.py"):
            shutil.copy(SCRIPTS / name, scripts / name)
        wip = self.work / ".changelog" / "wip"
        wip.mkdir(parents=True)
        for data in fragments:
            (wip / changelog.fragment_name(data["branch"])).write_text(yaml.safe_dump(data))
        self.git("add", ".")
        self.git("commit", "-q", "-m", "chore: base")
        self.git("push", "-q", "origin", "HEAD:main")

    def push_release_branch(self, version: str = "1.0.12") -> None:
        self.git("switch", "-q", "-c", f"release/v{version}")
        self.git("commit", "-q", "--allow-empty", "-m", f"chore(release): prepare v{version}")
        self.git("push", "-q", "origin", f"release/v{version}")
        self.git("switch", "-q", "main")

    def move_main(self) -> None:
        self.git("commit", "-q", "--allow-empty", "-m", "fix: a later change")
        self.git("push", "-q", "origin", "HEAD:main")

    # GitHub responses.

    def github(self, pages: list[list[dict]] | None = None, checks: list[str] | None = None,
               state: str | None = None, branch_exists: bool = False) -> None:
        pages = pages if pages is not None else [[]]
        (self.stub / "pulls.json").write_text("\n".join(json.dumps(page) for page in pages))
        if checks is not None:
            (self.stub / "checks.json").write_text(json.dumps([{"bucket": b} for b in checks]))
        if state is not None:
            (self.stub / "pr_view.json").write_text(json.dumps({"state": state}))
        if branch_exists:
            (self.stub / "branch_exists").touch()

    def run_script(self, command: str, **env: str) -> subprocess.CompletedProcess[str]:
        cwd = self.work if self.work.exists() else self.root
        script = self.work / ".github" / "scripts" / "release_plan.sh"
        if not script.exists():
            script = SCRIPTS / "release_plan.sh"
        return subprocess.run(["bash", str(script), command], cwd=cwd, env={**self.env, **env},
                              capture_output=True, text=True)

    def outputs(self) -> dict[str, str]:
        lines = self.output.read_text().splitlines()
        return dict(line.split("=", 1) for line in lines)

    def calls(self) -> list[str]:
        return (self.stub / "calls.log").read_text().splitlines()

    def assert_fails(self, result: subprocess.CompletedProcess[str], message: str) -> None:
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(message, result.stdout + result.stderr)

    # plan

    def test_manual_run_uses_the_chosen_increment(self) -> None:
        self.make_repo(fragment("fix/one"))
        self.github()
        result = self.run_script("plan", EVENT="workflow_dispatch", RELEASE_TYPE="minor")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.outputs(), {"go": "true", "release_type": "minor"})

    def test_manual_run_refuses_an_unknown_release_type(self) -> None:
        self.make_repo(fragment("fix/one"))
        self.github()
        result = self.run_script("plan", EVENT="workflow_dispatch", RELEASE_TYPE="minor\ngo=true")
        self.assert_fails(result, "Unknown release type")
        self.assertEqual(self.outputs(), {})

    def test_manual_run_refuses_while_a_release_pr_is_open(self) -> None:
        self.make_repo(fragment("fix/one"))
        self.github([[pull(7, "release/v1.0.12")]])
        result = self.run_script("plan", EVENT="workflow_dispatch", RELEASE_TYPE="patch")
        self.assert_fails(result, "Release PR #7 is already open")
        self.assertEqual(self.outputs(), {})

    def test_scheduled_run_prepares_a_patch_release_whatever_the_entries(self) -> None:
        self.make_repo(fragment("fix/one"), fragment("feat/two", "added"), fragment("feat/three", "breaking"))
        self.github()
        for release_type in ("", "major"):
            with self.subTest(release_type=release_type):
                self.output.write_text("")
                result = self.run_script("plan", RELEASE_TYPE=release_type)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.outputs(), {"go": "true", "release_type": "patch"})

    def test_scheduled_run_skips_a_day_without_entries(self) -> None:
        self.make_repo(fragment("chore/tidy", None))
        self.github()
        result = self.run_script("plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.outputs(), {"go": "false"})
        self.assertIn("nothing to release", result.stdout)

    def test_scheduled_run_skips_a_day_without_fragments(self) -> None:
        self.make_repo()
        self.github()
        result = self.run_script("plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.outputs(), {"go": "false"})

    def test_leaves_an_up_to_date_release_pr_whose_checks_pass_or_are_pending(self) -> None:
        self.make_repo(fragment("fix/one"))
        self.push_release_branch()
        self.github([[pull(7, "release/v1.0.12")]], checks=["pass", "pending", "skipping"])
        result = self.run_script("plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.outputs(), {"go": "false"})
        self.assertIn("leaving it", result.stdout)
        checks = [call for call in self.calls() if call.startswith("pr checks 7 ")]
        self.assertEqual(len(checks), 1, self.calls())
        self.assertIn("--required", checks[0].split())

    def test_replaces_a_release_pr_when_main_moved_on(self) -> None:
        self.make_repo(fragment("fix/one"))
        self.push_release_branch()
        self.move_main()
        self.github([[pull(7, "release/v1.0.12")]], checks=["pass"])
        result = self.run_script("plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.outputs(), {
            "rebuild_pr": "7", "rebuild_version": "1.0.12",
            "go": "true", "release_type": "patch",
        })

    def test_replaces_a_release_pr_with_a_failed_or_cancelled_required_check(self) -> None:
        for bucket in ("fail", "cancel"):
            with self.subTest(bucket=bucket):
                self.reset()
                self.make_repo(fragment("fix/one"))
                self.push_release_branch()
                self.github([[pull(7, "release/v1.0.12")]], checks=["pass", bucket])
                result = self.run_script("plan")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.outputs()["rebuild_pr"], "7")

    def test_finds_the_release_pr_on_a_later_page(self) -> None:
        self.make_repo(fragment("fix/one"))
        self.push_release_branch()
        self.move_main()
        first_page = [pull(n, f"feat/change-{n}", "someone") for n in range(100, 200)]
        self.github([first_page, [pull(7, "release/v1.0.12")]], checks=["pass"])
        result = self.run_script("plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.outputs()["rebuild_pr"], "7")

    def test_ignores_release_branches_from_forks(self) -> None:
        self.make_repo(fragment("fix/one"))
        self.github([[pull(9, "release/v9.9.9", "someone", "someone/agent-gateway")]])
        result = self.run_script("plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.outputs(), {"go": "true", "release_type": "patch"})

    def test_refuses_a_release_pr_not_opened_by_the_release_app(self) -> None:
        for pr in (pull(7, "release/v1.0.12", "someone"), pull(7, "release/next")):
            with self.subTest(pr=pr):
                self.reset()
                self.make_repo(fragment("fix/one"))
                self.github([[pr]])
                result = self.run_script("plan")
                self.assert_fails(result, "was not opened by the release app")
                self.assertEqual(self.outputs(), {})

    def test_refuses_more_than_one_release_pr(self) -> None:
        self.make_repo(fragment("fix/one"))
        self.github([[pull(7, "release/v1.0.12"), pull(8, "release/v1.0.13")]])
        result = self.run_script("plan")
        self.assert_fails(result, "2 release PRs are open")
        self.assertEqual(self.outputs(), {})

    def test_stops_when_an_out_of_date_release_pr_meets_no_entries(self) -> None:
        self.make_repo(fragment("chore/tidy", None))
        self.push_release_branch()
        self.move_main()
        self.github([[pull(7, "release/v1.0.12")]], checks=["pass"])
        result = self.run_script("plan")
        self.assert_fails(result, "close it by hand")
        self.assertEqual(self.outputs(), {})

    def test_fails_when_github_cannot_list_pull_requests(self) -> None:
        self.make_repo(fragment("fix/one"))
        self.github()
        result = self.run_script("plan", GH_FAIL_ON="/pulls?")
        self.assert_fails(result, "stubbed failure")
        self.assertEqual(self.outputs(), {})

    def test_fails_when_the_release_pr_reports_no_required_checks(self) -> None:
        self.make_repo(fragment("fix/one"))
        self.push_release_branch()
        self.github([[pull(7, "release/v1.0.12")]])
        result = self.run_script("plan")
        self.assert_fails(result, "no required checks reported")
        self.assertEqual(self.outputs(), {})

    def test_fails_on_an_invalid_fragment(self) -> None:
        self.make_repo({"branch": "fix/bad", "changes": {"unknown": []}})
        self.github()
        result = self.run_script("plan")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.outputs(), {})

    # check-open

    def test_check_open_passes_with_no_release_pr(self) -> None:
        self.github()
        self.assertEqual(self.run_script("check-open").returncode, 0)

    def test_check_open_refuses_a_release_pr_opened_meanwhile(self) -> None:
        self.github([[pull(8, "release/v1.0.13")]])
        self.assert_fails(self.run_script("check-open"), "Release PR #8 is already open")

    def test_check_open_passes_when_only_the_pr_being_replaced_is_open(self) -> None:
        self.github([[pull(7, "release/v1.0.12")]])
        self.assertEqual(self.run_script("check-open", REBUILD_PR="7", REBUILD_VERSION="1.0.12").returncode, 0)

    def test_check_open_refuses_when_another_release_pr_is_open(self) -> None:
        for pages in ([[pull(8, "release/v1.0.13")]], [[pull(7, "release/v1.0.12"), pull(8, "release/v1.0.13")]]):
            with self.subTest(pages=pages):
                self.github(pages)
                self.assert_fails(self.run_script("check-open", REBUILD_PR="7", REBUILD_VERSION="1.0.12"),
                                  "is no longer the only open release PR")

    def test_check_open_passes_on_a_rerun_once_the_pr_being_replaced_is_closed(self) -> None:
        self.github(state="CLOSED")
        result = self.run_script("check-open", REBUILD_PR="7", REBUILD_VERSION="1.0.12", GITHUB_RUN_ATTEMPT="2")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("this re-run replaces it", result.stdout)

    def test_check_open_refuses_a_closed_pr_on_the_first_attempt(self) -> None:
        self.github(state="CLOSED")
        self.assert_fails(self.run_script("check-open", REBUILD_PR="7", REBUILD_VERSION="1.0.12", GITHUB_RUN_ATTEMPT="1"),
                          "open: none")
        self.assertFalse([call for call in self.calls() if call.startswith("pr view")])

    def test_check_open_refuses_on_a_rerun_when_the_pr_was_merged(self) -> None:
        self.github(state="MERGED")
        self.assert_fails(self.run_script("check-open", REBUILD_PR="7", REBUILD_VERSION="1.0.12", GITHUB_RUN_ATTEMPT="2"),
                          "open: none")

    def test_check_open_fails_on_a_rerun_when_github_cannot_read_the_pr(self) -> None:
        self.github(state="CLOSED")
        result = self.run_script("check-open", REBUILD_PR="7", REBUILD_VERSION="1.0.12", GITHUB_RUN_ATTEMPT="2", GH_FAIL_ON="pr view")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("replaces it", result.stdout)

    # retire

    def test_retire_closes_the_pr_and_deletes_its_branch(self) -> None:
        self.github(state="OPEN", branch_exists=True)
        result = self.run_script("retire", REBUILD_PR="7", REBUILD_VERSION="1.0.12")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        self.assertTrue(any(call.startswith(f"pr close 7 --repo {REPO}") for call in calls), calls)
        self.assertIn(f"api --method DELETE repos/{REPO}/git/refs/heads/release/v1.0.12", calls)

    def test_retire_skips_what_an_earlier_attempt_already_did(self) -> None:
        self.github(state="CLOSED")
        result = self.run_script("retire", REBUILD_PR="7", REBUILD_VERSION="1.0.12")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse([call for call in self.calls() if call.startswith(("pr close", "api --method"))])

    def test_retire_deletes_the_branch_left_by_an_earlier_attempt(self) -> None:
        self.github(state="CLOSED", branch_exists=True)
        result = self.run_script("retire", REBUILD_PR="7", REBUILD_VERSION="1.0.12")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        self.assertIn(f"api --method DELETE repos/{REPO}/git/refs/heads/release/v1.0.12", calls)
        self.assertFalse([call for call in calls if call.startswith("pr close")])

    def test_retire_refuses_a_pr_merged_since_the_plan(self) -> None:
        self.github(state="MERGED", branch_exists=True)
        result = self.run_script("retire", REBUILD_PR="7", REBUILD_VERSION="1.0.12")
        self.assert_fails(result, "was merged after this run planned to replace it")
        self.assertFalse([call for call in self.calls() if call.startswith(("pr close", "api --method"))])

    def test_retire_fails_when_closing_or_deleting_fails(self) -> None:
        for failing in ("pr close", "--method DELETE"):
            with self.subTest(failing=failing):
                self.reset()
                self.github(state="OPEN", branch_exists=True)
                result = self.run_script("retire", REBUILD_PR="7", REBUILD_VERSION="1.0.12",
                                         GH_FAIL_ON=failing)
                self.assert_fails(result, "stubbed failure")

    def test_rejects_an_invalid_pr_to_replace(self) -> None:
        cases = ({"REBUILD_PR": "7 8"}, {"REBUILD_PR": "7", "REBUILD_VERSION": "1.0"},
                 {"REBUILD_PR": "7", "REBUILD_VERSION": "../../tags/v1"}, {"REBUILD_VERSION": "1.0.12"},
                 {"REBUILD_PR": "7"})
        for command in ("check-open", "retire", "version"):
            for env in cases:
                with self.subTest(command=command, env=env):
                    self.reset()
                    self.github([[pull(7, "release/v1.0.12")]], state="OPEN", branch_exists=True)
                    result = self.run_script(command, RELEASE_TYPE="patch", **env)
                    self.assert_fails(result, "invalid release PR to replace")
                    self.assertEqual(self.calls(), [])

    def test_retire_does_nothing_without_a_pr_to_replace(self) -> None:
        self.assertEqual(self.run_script("retire").returncode, 0)
        self.assertEqual(self.calls(), [])

    def test_retire_fails_without_closing_when_github_cannot_read_the_pr(self) -> None:
        self.github(state="OPEN", branch_exists=True)
        result = self.run_script("retire", REBUILD_PR="7", REBUILD_VERSION="1.0.12", GH_FAIL_ON="pr view")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse([call for call in self.calls() if call.startswith(("pr close", "api --method"))])

    # version

    def versioned_repo(self, fragments: list[dict], current: str = "1.0.11",
                       tags: tuple[str, ...] = ("1.0.11",), history: tuple[str, ...] = ()) -> None:
        self.make_repo(*fragments)
        self.env["RELEASE_TYPE"] = "patch"
        (self.work / "Cargo.toml").write_text(
            f'[package]\nname = "agent-gateway"\nversion = "{current}"\n\n[dependencies]\n'
        )
        for version in history:
            (self.work / ".changelog" / "history" / version).mkdir(parents=True)
        for tag in tags:
            self.git("tag", f"v{tag}")

    def test_version_of_a_patch_release_ignores_breaking_and_added_entries(self) -> None:
        self.versioned_repo([fragment("feat/two", "added"), fragment("feat/break", "breaking")])
        result = self.run_script("version")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.outputs(), {"version": "1.0.12", "tag": "v1.0.12"})

    def test_version_uses_the_chosen_increment_on_a_manual_run(self) -> None:
        for release_type, expected in (("minor", "1.1.0"), ("major", "2.0.0")):
            with self.subTest(release_type=release_type):
                self.reset()
                self.versioned_repo([fragment("fix/one")])
                result = self.run_script("version", RELEASE_TYPE=release_type)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.outputs(), {"version": expected, "tag": f"v{expected}"})

    def test_version_refuses_an_unknown_release_type(self) -> None:
        for release_type in ("", "changelog", "replacement"):
            with self.subTest(release_type=release_type):
                self.reset()
                self.versioned_repo([fragment("fix/one")])
                self.assert_fails(self.run_script("version", RELEASE_TYPE=release_type),
                                  "Unknown release type")
                self.assertEqual(self.outputs(), {})

    def test_version_releases_an_untagged_first_version_as_is(self) -> None:
        self.versioned_repo([fragment("feat/two", "added")], tags=())
        result = self.run_script("version")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.outputs(), {"version": "1.0.11", "tag": "v1.0.11"})
        self.assertIn("not yet tagged", result.stdout)

    def test_version_stops_while_a_merged_release_is_unpublished(self) -> None:
        self.versioned_repo([fragment("fix/one")], current="1.0.12", history=("1.0.12",))
        self.assert_fails(self.run_script("version"), "v1.0.12 was merged but has no tag")
        self.assertEqual(self.outputs(), {})

    def test_version_never_goes_below_the_release_pr_it_replaces(self) -> None:
        # The replaced PR may come from a manual minor run, be the patch this run would make, or be
        # older; versions compare as numbers (1.0.10 is above 1.0.9).
        for current, replaced, expected in (("1.0.11", "1.1.0", "1.1.0"), ("1.0.11", "1.0.12", "1.0.12"),
                                            ("1.0.11", "1.0.5", "1.0.12"), ("1.0.8", "1.0.10", "1.0.10")):
            with self.subTest(current=current, replaced=replaced):
                self.reset()
                self.versioned_repo([fragment("fix/one")], current=current, tags=(current,))
                result = self.run_script("version", REBUILD_PR="7", REBUILD_VERSION=replaced)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.outputs()["version"], expected)
                self.assertIn("replacing release PR #7", result.stdout)

    def test_version_refuses_a_tag_that_already_exists(self) -> None:
        self.versioned_repo([fragment("fix/one")], tags=("1.0.11", "1.0.12"))
        self.assert_fails(self.run_script("version"), "Tag v1.0.12 already exists")
        self.assertEqual(self.outputs(), {})

    def test_version_refuses_a_cargo_version_it_cannot_read(self) -> None:
        self.versioned_repo([fragment("fix/one")], current="1.0", tags=())
        self.assert_fails(self.run_script("version"), "Could not work out the next version")
        self.assertEqual(self.outputs(), {})

    # check-release-diff

    def release_branch(self, changes: dict[str, str | None]) -> None:
        """main holds a package and its changelog; release/v1.0.12 then writes `changes` (None deletes)."""
        self.make_repo(fragment("fix/one"))
        files = {
            "Cargo.toml": cargo_toml(),
            "Cargo.lock": cargo_lock(),
            "CHANGELOG.md": "# Changelog\n",
            "src/lib.rs": "",
        }
        for name, text in files.items():
            (self.work / name).parent.mkdir(parents=True, exist_ok=True)
            (self.work / name).write_text(text)
        self.git("add", ".")
        self.git("commit", "-q", "-m", "chore: package")
        self.git("push", "-q", "origin", "HEAD:main")
        self.git("switch", "-q", "-c", "release/v1.0.12")
        for name, text in changes.items():
            path = self.work / name
            if text is None:
                path.unlink()
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "chore(release): prepare v1.0.12")

    def prepared_release(self) -> dict[str, str | None]:
        wip = ".changelog/wip/" + changelog.fragment_name("fix/one")
        return {
            "Cargo.toml": cargo_toml(version="1.0.12"),
            "Cargo.lock": cargo_lock(version="1.0.12"),
            "CHANGELOG.md": "# Changelog\n\n## [1.0.12] - 2026-12-21\n",
            wip: None,
            wip.replace("/wip/", "/history/1.0.12/"): (self.work / wip).read_text(),
        }

    def test_check_release_diff_passes_a_release_prepared_by_the_workflow(self) -> None:
        self.make_repo(fragment("fix/one"))
        changes = self.prepared_release()
        self.reset()
        self.release_branch(changes)
        result = self.run_script("check-release-diff", BASE_REF="main")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_check_release_diff_refuses_other_files(self) -> None:
        self.release_branch({"src/lib.rs": "fn main() {}\n", "CHANGELOG.md": "# Changelog\n\nreworded\n"})
        result = self.run_script("check-release-diff", BASE_REF="main")
        self.assert_fails(result, "may change only the package version")
        self.assertIn("  src/lib.rs", result.stdout)
        self.assertNotIn("CHANGELOG.md\n", result.stdout)

    def test_check_release_diff_refuses_other_manifest_changes(self) -> None:
        # Each also bumps the package version, as a release does; only the other change is refused.
        cases = {
            "new dependency": ("Cargo.toml", cargo_toml(version="1.0.12").replace(
                'serde = "1"', 'serde = "1"\ntokio = "1"'), "Cargo.toml: more than the package version changed, in dependencies"),
            "dependency table version": ("Cargo.toml", cargo_toml(version="1.0.12", local="0.2.0"),
                                         "in dependencies"),
            "workspace version": ("Cargo.toml", cargo_toml(version="1.0.12", workspace="0.2.0"),
                                  "in workspace"),
            "registry checksum": ("Cargo.lock", cargo_lock(version="1.0.12", checksum="bbbb"),
                                  "Cargo.lock: more than the agent-gateway version changed, in serde 1.0.0"),
            "path crate version": ("Cargo.lock", cargo_lock(version="1.0.12", local="0.2.0"),
                                   "in local-crate 0.1.0, local-crate 0.2.0"),
        }
        for case, (name, text, message) in cases.items():
            with self.subTest(case=case):
                self.reset()
                self.release_branch({name: text})
                result = self.run_script("check-release-diff", BASE_REF="main")
                self.assert_fails(result, "may change only the package version")
                self.assertIn(message, result.stdout)

    def test_check_release_diff_fails_when_it_cannot_read_a_manifest(self) -> None:
        self.release_branch({"Cargo.toml": "[package\n"})
        result = self.run_script("check-release-diff", BASE_REF="main")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("TOMLDecodeError", result.stderr)

    def test_check_release_diff_fails_without_the_base_branch(self) -> None:
        self.release_branch({})
        self.assertNotEqual(self.run_script("check-release-diff", BASE_REF="missing").returncode, 0)

    # publish-gate

    def publish_gate(self, *pulls: dict, sha: str = MERGE_SHA, **env: str) -> subprocess.CompletedProcess[str]:
        (self.stub / "commit_pulls.json").write_text(json.dumps(list(pulls)))
        return self.run_script("publish-gate", GITHUB_SHA=sha, **env)

    def test_publish_gate_publishes_a_release_prs_merge_commit(self) -> None:
        result = self.publish_gate(merged_release_pr())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.outputs(), {"release": "true"})
        self.assertEqual(self.calls(), [f"api repos/{REPO}/commits/{MERGE_SHA}/pulls"])

    def test_publish_gate_finds_the_release_pr_among_others(self) -> None:
        other = merged_release_pr(number=7, merge_commit_sha="b" * 40, head={"ref": "feat/x", "repo": {"full_name": REPO}})
        result = self.publish_gate(other, merged_release_pr())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.outputs(), {"release": "true"})

    def test_publish_gate_skips_anything_else(self) -> None:
        cases = {
            "no pull request": None,
            "commit the PR only shares": merged_release_pr(merge_commit_sha="b" * 40),
            "not merged": merged_release_pr(merged_at=None),
            "other base branch": merged_release_pr(base={"ref": "develop"}),
            "not a release branch": merged_release_pr(head={"ref": "feat/v1", "repo": {"full_name": REPO}}),
            "from a fork": merged_release_pr(head={"ref": "release/v1.0.12", "repo": {"full_name": "someone/fork"}}),
            "opened by someone else": merged_release_pr(user={"login": "someone"}),
        }
        for case, pull in cases.items():
            with self.subTest(case=case):
                self.output.write_text("")
                result = self.publish_gate(*([pull] if pull else []))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.outputs(), {"release": "false"})
                self.assertIn("nothing to publish", result.stdout)

    def test_publish_gate_fails_when_github_cannot_be_asked(self) -> None:
        result = self.publish_gate(merged_release_pr(), GH_FAIL_ON="/commits/")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.output.read_text(), "")

    def test_publish_gate_requires_a_full_commit_and_the_bot_login(self) -> None:
        for env in ({"sha": "abc123"}, {"sha": MERGE_SHA, "RELEASE_BOT_LOGIN": ""}):
            with self.subTest(env=env):
                self.assert_fails(self.publish_gate(merged_release_pr(), **env), "publish-gate needs")
                self.assertEqual(self.output.read_text(), "")

    def test_rejects_an_unknown_command(self) -> None:
        self.assertEqual(self.run_script("publish").returncode, 2)


if __name__ == "__main__":
    unittest.main()
