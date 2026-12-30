from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "extensions/pilot"))
import scope_actor as scope


class Scope(unittest.TestCase):
    def test_scoped_configuration_preserves_read_only_profile_and_separates_homes(self):
        with TemporaryDirectory() as folder:
            repo = Path(folder) / "repo"
            repo.mkdir()
            instructions = []
            for name in ("first", "second"):
                home = Path(folder) / name
                home.mkdir()
                env = scope.configure(home, repo)
                config = Path(env["CODEX_HOME"]) / "config.toml"
                current = tomllib.loads(config.read_text())
                self.assertEqual(current.pop("features"), dict(
                    apps=False, plugins=False, model_catalog_in_context=False))
                path = Path(current.pop("model_instructions_file"))
                self.assertEqual(path.parent, home)
                self.assertEqual(path.read_text(), scope.INSTRUCTIONS)
                instructions.append(path)
                original_home = Path(folder) / (name + "-original")
                original_home.mkdir()
                original = scope.original(original_home, repo)
                expected = Path(original["CODEX_HOME"]) / "config.toml"
                self.assertEqual(current, tomllib.loads(expected.read_text()))
            self.assertFalse(instructions[0].samefile(instructions[1]))

    def test_other_roles_and_caller_overrides_are_rejected(self):
        for args in (["author"], ["probe"], ["review"], ["scope", "--config", "override"]):
            result = subprocess.run([sys.executable, "-IBS", scope.__file__, "unused", *args],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stderr.strip(), "scope only")
