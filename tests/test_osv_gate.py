"""Offline tests for osv-gate. A local fake OSV server stands in for the API.

Run: python3 -m unittest discover -s tests -v
"""

import importlib.util
import io
import json
import os
import shutil
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
SCRIPT = os.path.join(HERE, "..", ".github", "scripts", "osv-gate.py")

# What the fake OSV knows about.
KNOWN = {
    ("npm", "npm-ot-test", "2.0.0"): ["MAL-2025-6643"],
    ("PyPI", "malicious-pip-package-for-demo", "1.0.4"): ["MAL-2025-41700"],
    ("PyPI", "requests", "2.32.3"): ["GHSA-9hjg-9r4m-mvj7"],
    ("Go", "golang.org/x/text", "0.3.0"): ["GO-2020-0015"],
}


class FakeOSV(BaseHTTPRequestHandler):
    mode = "ok"
    seen = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if FakeOSV.mode == "down":
            self.send_response(503)
            self.end_headers()
            return
        if self.path == "/v1/querybatch":
            results = []
            for q in body["queries"]:
                key = (q["package"]["ecosystem"], q["package"]["name"], q["version"])
                FakeOSV.seen.append(key)
                if FakeOSV.mode == "paged" and key[1] == "left-pad":
                    results.append({"vulns": [{"id": "GHSA-aaaa"}], "next_page_token": "p2"})
                    continue
                ids = KNOWN.get(key, [])
                results.append({"vulns": [{"id": i} for i in ids]} if ids else {})
            if FakeOSV.mode == "short":
                results = results[:-1]
            self.reply({"results": results})
        elif self.path == "/v1/query":
            if body.get("page_token") == "p2":
                self.reply({"vulns": [{"id": "MAL-2099-1"}]})
            else:
                self.reply({"vulns": [{"id": "GHSA-aaaa"}], "next_page_token": "p2"})

    def reply(self, obj):
        data = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class GateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), FakeOSV)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        os.environ["OSV_API_URL"] = f"http://127.0.0.1:{cls.server.server_port}"
        spec = importlib.util.spec_from_file_location("osv_gate", SCRIPT)
        cls.gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.gate)
        cls.gate.RETRIES = 1

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        FakeOSV.mode = "ok"
        FakeOSV.seen = []
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def place(self, fixture, real_name):
        """Copy a fixture to a temp dir under its real lockfile name."""
        dest = os.path.join(self.tmp, real_name)
        shutil.copy(os.path.join(FIX, fixture), dest)
        return dest

    def run_gate(self, *paths):
        out = io.StringIO()
        with redirect_stdout(out):
            code = self.gate.main(list(paths))
        return code, out.getvalue()

    # --- pass ---

    def test_clean_npm_passes(self):
        code, out = self.run_gate(self.place("clean/npm.lock.json", "package-lock.json"))
        self.assertEqual(code, 0, out)
        self.assertIn("No known malicious packages", out)

    def test_clean_pypi_passes_with_advisory_note(self):
        code, out = self.run_gate(self.place("clean/pypi.txt", "requirements.txt"))
        self.assertEqual(code, 0, out)
        self.assertIn("GHSA-9hjg-9r4m-mvj7", out)
        self.assertIn(("PyPI", "idna", "3.10"), FakeOSV.seen)

    def test_go_strips_v_and_skips_go_mod_lines(self):
        code, out = self.run_gate(self.place("clean/go.sum.txt", "go.sum"))
        self.assertEqual(code, 0, out)
        self.assertEqual(FakeOSV.seen, [("Go", "golang.org/x/text", "0.3.0")])
        self.assertIn("GO-2020-0015", out)

    # --- block ---

    def test_malicious_npm_blocks(self):
        code, out = self.run_gate(self.place("malicious/npm.lock.json", "package-lock.json"))
        self.assertEqual(code, 1, out)
        self.assertIn("npm-ot-test@2.0.0", out)
        self.assertIn("MAL-2025-6643", out)

    def test_malicious_pypi_blocks(self):
        code, out = self.run_gate(self.place("malicious/pypi.txt", "requirements.txt"))
        self.assertEqual(code, 1, out)
        self.assertIn("MAL-2025-41700", out)

    def test_one_bad_file_of_many_blocks(self):
        a = self.place("clean/npm.lock.json", "package-lock.json")
        os.mkdir(os.path.join(self.tmp, "py"))
        b = os.path.join(self.tmp, "py", "requirements.txt")
        shutil.copy(os.path.join(FIX, "malicious/pypi.txt"), b)
        code, out = self.run_gate(a, b)
        self.assertEqual(code, 1, out)

    def test_malware_on_later_page_blocks(self):
        FakeOSV.mode = "paged"
        code, out = self.run_gate(self.place("clean/npm.lock.json", "package-lock.json"))
        self.assertEqual(code, 1, out)
        self.assertIn("MAL-2099-1", out)

    # --- fail closed ---

    def test_unpinned_requirement_fails_closed(self):
        code, out = self.run_gate(self.place("bad/pypi.txt", "requirements.txt"))
        self.assertEqual(code, 2, out)
        self.assertIn("requests>=2.0", out)

    def test_old_npm_lockfile_fails_closed(self):
        code, out = self.run_gate(self.place("bad/npm.lock.json", "package-lock.json"))
        self.assertEqual(code, 2, out)

    def test_missing_file_fails_closed(self):
        code, _ = self.run_gate(os.path.join(self.tmp, "package-lock.json"))
        self.assertEqual(code, 2)

    def test_unknown_file_fails_closed(self):
        code, _ = self.run_gate(self.place("clean/npm.lock.json", "yarn.lock"))
        self.assertEqual(code, 2)

    def test_osv_down_fails_closed(self):
        FakeOSV.mode = "down"
        code, out = self.run_gate(self.place("clean/npm.lock.json", "package-lock.json"))
        self.assertEqual(code, 2, out)

    def test_short_response_fails_closed(self):
        FakeOSV.mode = "short"
        code, out = self.run_gate(self.place("malicious/npm.lock.json", "package-lock.json"))
        self.assertEqual(code, 2, out)

    def test_no_args_fails(self):
        code, _ = self.run_gate()
        self.assertEqual(code, 2)

    # --- parsing details ---

    def test_npm_alias_uses_real_name(self):
        path = os.path.join(self.tmp, "package-lock.json")
        with open(path, "w") as f:
            json.dump({"lockfileVersion": 3, "packages": {
                "": {"name": "x"},
                "node_modules/innocent": {"name": "npm-ot-test", "version": "2.0.0"},
                "node_modules/a/node_modules/left-pad": {"version": "1.3.0"},
                "packages/ws": {"link": True},
            }}, f)
        code, out = self.run_gate(path)
        self.assertEqual(code, 1, out)
        self.assertIn(("npm", "left-pad", "1.3.0"), FakeOSV.seen)
        self.assertEqual(len(FakeOSV.seen), 2)

    def test_pypi_names_are_normalized(self):
        path = os.path.join(self.tmp, "requirements.txt")
        with open(path, "w") as f:
            f.write("Malicious_Pip.Package-for-demo[extra]==1.0.4 ; python_version > '3'\n")
        code, out = self.run_gate(path)
        self.assertEqual(code, 1, out)

    def test_names_cannot_inject_workflow_commands(self):
        self.assertNotIn("::", self.gate.safe("a::set-env name=x::y\nz"))
        self.assertNotIn("\n", self.gate.safe("a\nb"))


if __name__ == "__main__":
    unittest.main()
