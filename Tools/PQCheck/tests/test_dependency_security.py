"""Regression tests: dependency scanning must not follow symlinks out of the repo."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import dependency as dep  # noqa: E402


class SymlinkTraversalTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        base = os.path.realpath(self._tmp.name)
        self.repo = os.path.join(base, "repo")
        self.outside = os.path.join(base, "outside")
        os.makedirs(self.repo)
        os.makedirs(self.outside)

    def tearDown(self):
        self._tmp.cleanup()

    def _write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def _link(self, target, link):
        os.makedirs(os.path.dirname(link), exist_ok=True)
        os.symlink(target, link)

    def test_requirements_symlink_outside_rejected(self):
        secret = os.path.join(self.outside, "secret.txt")
        self._write(secret, "leaked-package==1.0\n")
        self._link(secret, os.path.join(self.repo, "requirements.txt"))
        self.assertEqual(dep.detect_pip_dependencies(self.repo), [])

    def test_rejection_is_logged(self):
        secret = os.path.join(self.outside, "secret.txt")
        self._write(secret, "leaked-package==1.0\n")
        self._link(secret, os.path.join(self.repo, "requirements.txt"))
        with self.assertLogs(dep.logger, level="WARNING") as cm:
            dep.detect_pip_dependencies(self.repo)
        self.assertIn("Rejected path outside repository", cm.output[0])

    def test_requirements_directory_symlink_outside_rejected(self):
        self._write(os.path.join(self.outside, "a.txt"), "leaked-package==1.0\n")
        self._link(self.outside, os.path.join(self.repo, "requirements"))
        self.assertEqual(dep.detect_pip_dependencies(self.repo), [])

    def test_manifest_symlinks_outside_rejected(self):
        files = {
            "package.json": '{"dependencies": {"leak": "1"}}',
            "go.mod": "require leak.example/x v1.0.0\n",
            "Gemfile": "gem 'leak'\n",
            "pom.xml": "<dependency><groupId>g</groupId><artifactId>leak</artifactId></dependency>",
        }
        for name, text in files.items():
            self._write(os.path.join(self.outside, name), text)
            self._link(os.path.join(self.outside, name), os.path.join(self.repo, name))
        self.assertEqual(dep.detect_npm_dependencies(self.repo), [])
        self.assertEqual(dep.detect_go_dependencies(self.repo), [])
        self.assertEqual(dep.detect_ruby_dependencies(self.repo), [])
        self.assertEqual(dep.detect_maven_dependencies(self.repo), [])

    def test_workflows_symlink_outside_rejected(self):
        self._write(os.path.join(self.outside, "ci.yml"), "uses: evil/action@v1\n")
        self._link(os.path.join(self.outside, "ci.yml"),
                   os.path.join(self.repo, ".github", "workflows", "ci.yml"))
        self.assertEqual(dep.detect_github_actions(self.repo), [])

    def test_workflows_directory_symlink_outside_rejected(self):
        self._write(os.path.join(self.outside, "ci.yml"), "uses: evil/action@v1\n")
        self._link(self.outside, os.path.join(self.repo, ".github", "workflows"))
        self.assertEqual(dep.detect_github_actions(self.repo), [])

    def test_legitimate_files_still_scanned(self):
        self._write(os.path.join(self.repo, "requirements.txt"), "flask==3.0\n")
        self._write(os.path.join(self.repo, "package.json"), '{"dependencies": {"left-pad": "1"}}')
        self._write(os.path.join(self.repo, ".github", "workflows", "ci.yml"),
                    "uses: actions/checkout@v4\n")
        # In-repo symlinks are legitimate
        self._write(os.path.join(self.repo, "real", "go.mod"), "require (\n\tfoo.example/x v1.2.3\n)\n")
        self._link(os.path.join(self.repo, "real", "go.mod"), os.path.join(self.repo, "go.mod"))

        self.assertEqual([d["name"] for d in dep.detect_pip_dependencies(self.repo)], ["flask"])
        self.assertEqual([d["name"] for d in dep.detect_npm_dependencies(self.repo)], ["left-pad"])
        self.assertEqual([d["name"] for d in dep.detect_github_actions(self.repo)], ["actions/checkout"])
        self.assertEqual([d["name"] for d in dep.detect_go_dependencies(self.repo)], ["foo.example/x"])


if __name__ == "__main__":
    unittest.main()
