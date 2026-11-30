"""Increment-detection tests for the per-package commitizen configuration.

Each test builds a throwaway git repository whose ``pyproject.toml`` carries a
package's real ``[tool.commitizen]`` block (copied out of the checkout so the
assertions track the shipped config) and runs ``cz bump --dry-run`` against a
synthetic history. Run with:

    just test-release-tooling
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import tomllib

REPO_ROOT = Path(__file__).resolve().parent.parent

PACKAGES = {
    "keycardai-mcp": "packages/mcp",
    "keycardai-oauth": "packages/oauth",
    "keycardai-starlette": "packages/starlette",
    "keycardai-a2a": "packages/a2a",
    "keycardai-langchain": "packages/langchain",
    "keycardai-fastmcp": "packages/fastmcp",
    "keycardai-temporal": "packages/temporal",
    "keycardai": ".",
}

CZ_BLOCK = re.compile(
    r"^\[tool\.commitizen\].*?(?=^\[(?!tool\.commitizen)|\Z)",
    re.M | re.S,
)


def commitizen_config(package_dir: str) -> str:
    """Return the ``[tool.commitizen]`` section text of a package."""
    text = (REPO_ROOT / package_dir / "pyproject.toml").read_text()
    match = CZ_BLOCK.search(text)
    if match is None:
        raise AssertionError(f"no [tool.commitizen] block in {package_dir}")
    return match.group(0)


def git(*args: str, cwd: Path) -> None:
    # Signing is off: the synthetic history is throwaway and the ambient git
    # config may require a key the test runner does not hold.
    subprocess.run(
        ["git", "-c", "commit.gpgSign=false", "-c", "tag.gpgSign=false", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
    )


def commit(message: str, *, cwd: Path) -> None:
    (cwd / "src.txt").write_text(message)
    git("add", "src.txt", cwd=cwd)
    git("commit", "-m", message, cwd=cwd)


class SyntheticRepo:
    """A git repo holding one package's commitizen config at ``version``."""

    def __init__(self, package_name: str, version: str) -> None:
        self.package_name = package_name
        self.version = version
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name)

    def __enter__(self) -> SyntheticRepo:
        config = commitizen_config(PACKAGES[self.package_name])
        config = re.sub(
            r'^version = ".*"$', f'version = "{self.version}"', config, count=1, flags=re.M
        )
        (self.path / "pyproject.toml").write_text(config)
        template = Path(tomllib.loads(config)["tool"]["commitizen"]["template"])
        (self.path / template).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(
            REPO_ROOT / PACKAGES[self.package_name] / template,
            self.path / template,
        )
        git("init", "--initial-branch=main", cwd=self.path)
        git("config", "user.email", "test@example.com", cwd=self.path)
        git("config", "user.name", "Test", cwd=self.path)
        git("add", "pyproject.toml", cwd=self.path)
        git("commit", "-m", "chore: init", cwd=self.path)
        git("tag", f"{self.version}-{self.package_name}", cwd=self.path)
        return self

    def __exit__(self, *exc: object) -> None:
        self._tmp.cleanup()

    def commit(self, message: str) -> None:
        commit(message, cwd=self.path)

    def dry_run_version(self) -> str | None:
        """Return the version cz would bump to, or ``None`` when it finds none."""
        result = subprocess.run(
            [sys.executable, "-m", "commitizen", "bump", "--dry-run", "--yes"],
            cwd=self.path,
            capture_output=True,
            text=True,
            check=False,
        )
        output = f"{result.stdout}\n{result.stderr}"
        if result.returncode != 0:
            if "NO_COMMITS_FOUND" in output or "NO_COMMITS_TO_BUMP" in output:
                return None
            raise AssertionError(f"cz bump --dry-run failed: {output}")
        match = re.search(r"(\d+\.\d+\.\d+)\s*(?:→|->)\s*(\d+\.\d+\.\d+)", output)
        if match is None:
            raise AssertionError(f"could not parse cz output: {output}")
        return match.group(2)


class SiblingScopeIsolationTests(unittest.TestCase):
    """A sibling package's breaking change must not move this package."""

    def test_sibling_breaking_change_does_not_major_keycardai_mcp(self) -> None:
        # Reproduces the 3.0.0 misfire: keycardai-mcp sat at 2.1.0 with only a
        # fix of its own, while keycardai-oauth's `feat!` commit shared the
        # window. Commitizen's default classifier read that as MAJOR.
        with SyntheticRepo("keycardai-mcp", "2.1.0") as repo:
            repo.commit("feat(keycardai-oauth)!: multi-resource web-app flow")
            repo.commit("fix(keycardai-mcp): restore MCP 2.x HTTP connections")
            self.assertEqual(repo.dry_run_version(), "2.1.1")

    def test_sibling_breaking_change_alone_bumps_nothing(self) -> None:
        with SyntheticRepo("keycardai-mcp", "2.1.0") as repo:
            repo.commit("feat(keycardai-oauth)!: multi-resource web-app flow")
            repo.commit("BREAKING CHANGE(keycardai-oauth): resource_url is gone")
            self.assertIsNone(repo.dry_run_version())

    def test_every_package_ignores_a_sibling_breaking_change(self) -> None:
        for package_name in PACKAGES:
            with self.subTest(package=package_name), SyntheticRepo(
                package_name, "1.2.0"
            ) as repo:
                repo.commit("feat(keycardai-somethingelse)!: unrelated rewrite")
                repo.commit(f"feat({package_name}): a feature of its own")
                self.assertEqual(repo.dry_run_version(), "1.3.0")


class ScopedIncrementTests(unittest.TestCase):
    def test_own_breaking_change_majors(self) -> None:
        with SyntheticRepo("keycardai-mcp", "2.1.0") as repo:
            repo.commit("feat(keycardai-mcp)!: drop the sync client")
            self.assertEqual(repo.dry_run_version(), "3.0.0")

    def test_own_breaking_change_footer_majors(self) -> None:
        with SyntheticRepo("keycardai-mcp", "2.1.0") as repo:
            repo.commit(
                "feat(keycardai-mcp): rework the client\n\n"
                "BREAKING CHANGE(keycardai-mcp): the sync client is gone"
            )
            self.assertEqual(repo.dry_run_version(), "3.0.0")

    def test_own_feature_minors(self) -> None:
        with SyntheticRepo("keycardai-mcp", "2.1.0") as repo:
            repo.commit("feat(keycardai-mcp): interrupt-compatible auth mode")
            self.assertEqual(repo.dry_run_version(), "2.2.0")

    def test_own_fix_refactor_and_perf_patch(self) -> None:
        for commit_type in ("fix", "refactor", "perf"):
            with self.subTest(type=commit_type), SyntheticRepo(
                "keycardai-mcp", "2.1.0"
            ) as repo:
                repo.commit(f"{commit_type}(keycardai-mcp): a small change")
                self.assertEqual(repo.dry_run_version(), "2.1.1")

    def test_breaking_change_stays_minor_below_1_0(self) -> None:
        with SyntheticRepo("keycardai-oauth", "0.25.0") as repo:
            repo.commit("feat(keycardai-oauth)!: multi-resource web-app flow")
            self.assertEqual(repo.dry_run_version(), "0.26.0")

    def test_temporal_bumps_only_on_its_own_scope(self) -> None:
        with SyntheticRepo("keycardai-temporal", "0.1.0") as repo:
            repo.commit("feat(keycardai-oauth)!: multi-resource web-app flow")
            repo.commit("fix(keycardai-mcp): restore MCP 2.x HTTP connections")
            repo.commit("chore: add the keycardai-temporal package")
            self.assertIsNone(repo.dry_run_version())
            repo.commit("fix(keycardai-temporal): reset the context on failure")
            self.assertEqual(repo.dry_run_version(), "0.1.1")
            repo.commit("feat(keycardai-temporal)!: rename the grant decorator")
            self.assertEqual(repo.dry_run_version(), "0.2.0")


class NonReleasableCommitTests(unittest.TestCase):
    """ci/build/test/chore/docs commits must not produce a release."""

    def test_ci_and_build_commits_bump_nothing(self) -> None:
        for commit_type in ("ci", "build", "test", "chore", "docs"):
            with self.subTest(type=commit_type), SyntheticRepo(
                "keycardai-mcp", "2.1.0"
            ) as repo:
                repo.commit(f"{commit_type}(keycardai-mcp): release plumbing")
                self.assertIsNone(repo.dry_run_version())

    def test_ci_commits_are_absent_from_the_changelog(self) -> None:
        # detect-changes derives the release matrix from `cz changelog
        # --dry-run`, so a ci/build commit must leave it empty as well.
        with SyntheticRepo("keycardai-mcp", "2.1.0") as repo:
            repo.commit("ci(keycardai-mcp): never tag before the bump PR merges")
            result = subprocess.run(
                [sys.executable, "-m", "commitizen", "changelog", "--dry-run"],
                cwd=repo.path,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotIn("never tag before", result.stdout)


class ChangelogTests(unittest.TestCase):
    def test_unscoped_footer_stays_with_regular_oauth_fix(self) -> None:
        subject = "fix(keycardai-oauth): restore compatibility (#45)"
        with SyntheticRepo("keycardai-oauth", "1.2.0") as repo:
            repo.commit(
                f"{subject}\n\nBREAKING CHANGE: switch to the new client.\n"
                "Update the application configuration.\n"
                "* fix: suppress the squash bullet"
            )
            output = subprocess.run(
                [sys.executable, "-m", "commitizen", "changelog", "--dry-run"],
                cwd=repo.path,
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertEqual(
                output.split("\n## ", 1)[0].rstrip().splitlines(),
                [
                    "## Unreleased",
                    f"- {subject}",
                    "",
                    "  switch to the new client.",
                    "  Update the application configuration.",
                ],
            )
            self.assertEqual(repo.dry_run_version(), "1.2.1")

    def test_squash_body_keeps_only_subjects_and_breaking_footers(self) -> None:
        fix = "fix(keycardai-mcp): change the default (#43)"
        breaking = "feat(keycardai-mcp)!: remove the old client (#44)"
        regular = "fix(keycardai-mcp): restore compatibility (#45)"
        body_breaking = "fix(keycardai-mcp): retire the legacy adapter (#46)"
        with SyntheticRepo("keycardai-mcp", "2.1.0") as repo:
            repo.commit(
                f"{fix}\n\n"
                "fix(keycardai-mcp): squash body paragraph\n\n"
                "Refs #43\n"
                "BREAKING CHANGE(keycardai-mcp):   use the new default.\n"
                "* fix: squash body bullet\n"
                "---------\n"
                "https://example.com/migrate\n"
                "port: 8080\n\n"
                "This continuation must not render.\n"
                "BREAKING-CHANGE(keycardai-mcp): regenerate fixtures.\n"
                "BREAKING CHANGE(other): migrate the shared integration.\n\n"
                "Co-authored-by: Test <test@example.com>"
            )
            repo.commit(
                f"{breaking}\n\nBREAKING CHANGE: migrate the old client.\n"
                "BREAKING CHANGE(keycardai-oauth): Client and AsyncClient reject credential=\n"
                "together with auth=, and a configured credential now authenticates client\n"
                "credentials, code exchange, refresh and impersonation.\n\n"
                "Do not include text outside a footer paragraph.\n"
                "BREAKING CHANGE: update the adapter.\n"
                "-----\n"
                "Do not include text after the separator.\n"
                "BREAKING CHANGE: update the authorization flow.\n"
                "Co-authored-by: Test <test@example.com>\n"
                "Do not include text after the co-author.\n"
                "BREAKING CHANGE: update the callback.\n"
                "Signed-off-by: Test <test@example.com>\n"
                "Do not include text after the sign-off.\n"
                "BREAKING CHANGE: update the token endpoint.\n"
                "Refs: #12\n"
                "Do not include text after the colon reference.\n"
                "BREAKING CHANGE: update the grant.\n"
                "Refs #13\n"
                "Do not include text after the plain reference.\n"
                "BREAKING CHANGE: update the config.\n"
                "Content-Type: application/json\n"
                "Reviewed-by:no separating space\n"
                "Review--Group-by: not a trailer\n"
                "Closes #14 remains part of the note."
            )
            repo.commit(f"{regular}\n\nBREAKING CHANGE: ignore unscoped footer.")
            repo.commit(f"{body_breaking}\n\nfix(keycardai-mcp)!: only a body marker")
            command = [sys.executable, "-m", "commitizen", "changelog", "--dry-run"]
            preview = subprocess.run(
                command,
                cwd=repo.path,
                capture_output=True,
                text=True,
                check=True,
            )
            result = subprocess.run(
                [*command, "--unreleased-version", "3.0.0-keycardai-mcp"],
                cwd=repo.path,
                capture_output=True,
                text=True,
                check=True,
            )
            for output, heading in (
                (preview.stdout, "**BREAKING CHANGE**"),
                (result.stdout, "### BREAKING CHANGE"),
            ):
                first_release = output.split("\n## ", 1)[0].rstrip()
                self.assertEqual(
                    first_release.splitlines()[1:],
                    [
                        f"- {regular}",
                        "",
                        "  ignore unscoped footer.",
                        "",
                        heading,
                        "",
                        f"- {body_breaking}",
                        f"- {breaking}",
                        "",
                        "  migrate the old client.",
                        "",
                        "  Client and AsyncClient reject credential=",
                        "  together with auth=, and a configured credential now authenticates client",
                        "  credentials, code exchange, refresh and impersonation.",
                        "",
                        "  update the adapter.",
                        "",
                        "  update the authorization flow.",
                        "",
                        "  update the callback.",
                        "",
                        "  update the token endpoint.",
                        "",
                        "  update the grant.",
                        "",
                        "  update the config.",
                        "  Content-Type: application/json",
                        "  Reviewed-by:no separating space",
                        "  Review--Group-by: not a trailer",
                        "  Closes #14 remains part of the note.",
                        f"- {fix}",
                        "",
                        "  use the new default.",
                        "",
                        "  regenerate fixtures.",
                        "",
                        "  migrate the shared integration.",
                    ],
                )


if __name__ == "__main__":
    unittest.main()
