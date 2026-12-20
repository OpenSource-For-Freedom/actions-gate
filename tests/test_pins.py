"""Every action in the templates and workflows is pinned to a full commit SHA
with a version comment, and the same action uses the same SHA everywhere.

Dependabot only updates .github/workflows. If it bumps an action there,
this test fails until the templates match.
"""

import glob
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
FILES = sorted(
    glob.glob(os.path.join(ROOT, "templates", "*.yml"))
    + glob.glob(os.path.join(ROOT, ".github", "workflows", "*.yml"))
)
USES = re.compile(r"^\s*-?\s*uses:\s*(\S+)(.*)$")
PINNED = re.compile(r"^([\w.-]+/[\w./-]+)@([0-9a-f]{40})$")
COMMENT = re.compile(r"^\s*#\s*v\d+(\.\d+)*\s*$")


class PinTest(unittest.TestCase):
    def test_all_actions_pinned_and_consistent(self):
        seen = {}
        problems = []
        for path in FILES:
            name = os.path.relpath(path, ROOT)
            with open(path, encoding="utf-8") as f:
                for lineno, line in enumerate(f, 1):
                    m = USES.match(line)
                    if not m:
                        continue
                    ref, rest = m.groups()
                    pin = PINNED.match(ref)
                    if not pin:
                        problems.append(f"{name}:{lineno} not pinned to a full SHA: {ref}")
                        continue
                    if not COMMENT.match(rest):
                        problems.append(f"{name}:{lineno} missing '# vX.Y.Z' comment")
                    action, sha = pin.groups()
                    first = seen.setdefault(action, (sha, f"{name}:{lineno}"))
                    if first[0] != sha:
                        problems.append(
                            f"{name}:{lineno} {action} pinned to {sha}, "
                            f"but {first[1]} uses {first[0]}"
                        )
        self.assertTrue(FILES)
        self.assertEqual(problems, [], "\n" + "\n".join(problems))


if __name__ == "__main__":
    unittest.main()
