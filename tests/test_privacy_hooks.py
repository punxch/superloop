"""Integration tests use a disposable working copy and local bare remote."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


HOOKS = Path(__file__).resolve().parents[1] / ".githooks"
PRIVATE = "sample+private" + "@" + "mail.example.org"
NOREPLY = "123+sample@users.noreply.github.com"
HOME_PATH = "/" + "Users" + "/sample/work"


class PrivacyHooks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.file = self.root / "sample file"
        self.git("init", "-q", "-b", "main")
        self.git("init", "-q", "--bare", "remote.git")
        self.git("remote", "add", "origin", str(self.root / "remote.git"))
        self.git("config", "user.name", "Sample")
        self.git("config", "user.email", NOREPLY)
        shutil.copytree(HOOKS, self.root / ".githooks")
        self.git("config", "core.hooksPath", ".githooks")

    def git(self, *args, blocked=False, **overrides):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", **overrides)
        result = subprocess.run(["git", *args], cwd=self.root, env=env, timeout=15,
                                capture_output=True, text=True)
        if blocked:
            self.assertNotEqual(result.returncode, 0, args)
            self.assertIn("隐私检查未通过", result.stderr)
            self.assertNotIn(PRIVATE, result.stderr)
            self.assertNotIn(HOME_PATH, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def stage(self, text):
        self.file.write_text(text)
        self.git("add", "--", self.file.name)

    def test_only_staged_version_matters(self):
        self.stage(HOME_PATH)
        self.file.write_text("clean")
        self.git("commit", "-m", "first", blocked=True)
        self.stage("clean")
        self.file.write_text(PRIVATE)
        self.git("commit", "-m", "first")
        self.assertEqual(self.git("show", "HEAD:" + self.file.name), "clean")

    def test_paths_and_addresses(self):
        for text in (PRIVATE, "/" + "Volumes" + "/External/notes", "/" + "home" + "/sample",
                     "file://" + HOME_PATH, "/System" + "/Volumes" + "/Data" + HOME_PATH,
                     HOME_PATH.replace("/", "%2F"), HOME_PATH.replace("/", "\\/"),
                     "C:" + HOME_PATH.replace("/", "\\"), "a\x00" + PRIVATE):
            with self.subTest(text=text):
                self.stage(text)
                self.git("commit", "-m", "check", blocked=True)

    def test_web_routes_and_relative_paths_are_not_home_directories(self):
        self.stage("https://api.github.com/users/sample assets/home/index.html ./users/test")
        self.git("commit", "-m", "relative paths")

    def test_private_filename(self):
        self.file = self.root / PRIVATE
        self.stage("clean")
        self.git("commit", "-m", "filename", blocked=True)

    def test_author_committer_and_message(self):
        self.stage("clean")
        self.git("commit", "--author=Other <other@example.org>", "-m", "test", blocked=True)
        self.git("commit", "-m", "test", GIT_COMMITTER_EMAIL="other@example.org", blocked=True)
        self.git("commit", "-m", "Co-authored-by: Sample <" + PRIVATE + ">", blocked=True)
        self.git("commit", "-m", "fix " + HOME_PATH, blocked=True)

    def test_push_blocks_intermediate_commit_even_after_cleanup(self):
        self.stage(PRIVATE)
        self.git("commit", "--no-verify", "-m", "leak")
        self.stage("clean")
        self.git("commit", "-m", "fix")
        self.git("push", "origin", "main", blocked=True)
        self.assertEqual(self.git("ls-remote", "origin"), "")

    def test_push_checks_metadata_when_commit_hooks_were_skipped(self):
        self.stage("clean")
        self.git("commit", "--no-verify", "-m", "test", GIT_AUTHOR_EMAIL="other@example.org")
        self.git("push", "origin", "main", blocked=True)

    def test_clean_push_tag_and_deletion(self):
        self.stage("python@3.14 three@0.128.0 trial@localhost demo@example.com " + NOREPLY)
        self.git("commit", "-m", "clean")
        self.git("tag", "-a", "safe", "-m", "first")
        self.git("push", "--atomic", "origin", "main", "safe")
        self.git("tag", "-a", "bad", "-m", "test", GIT_COMMITTER_EMAIL="other@example.org")
        self.git("push", "origin", "bad", blocked=True)
        self.git("tag", "-a", "notes", "-m", PRIVATE)
        self.git("push", "origin", "notes", blocked=True)
        self.git("push", "origin", "--delete", "safe")
        self.assertIn("refs/heads/main", self.git("ls-remote", "origin"))


if __name__ == "__main__":
    unittest.main()
