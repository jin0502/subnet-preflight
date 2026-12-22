import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
import subnet_preflight as sp  # noqa: E402

FIX = os.path.join(ROOT, "fixtures")
VIOLATIONS = {
    "sp001-untyped-synapse": "SP001",
    "sp002-missing-hooks": "SP002",
    "sp003-unbounded-reward": "SP003",
    "sp004-unnormalized-weights": "SP004",
    "sp005-dendrite-no-timeout": "SP005",
    "sp006-hardcoded-key-material": "SP006",
}


def run_cli(*args):
    return subprocess.run(
        [sys.executable, os.path.join(ROOT, "subnet_preflight.py"), *args],
        capture_output=True, text=True, cwd=ROOT)


class SubnetPreflightTests(unittest.TestCase):
    def test_clean_fixture_passes_exit0(self):
        r = run_cli("fixtures/clean")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        report = json.loads(r.stdout)
        self.assertEqual(report["verdict"], "pass")
        self.assertEqual(report["findings"], [])

    def test_each_seeded_violation_yields_its_code(self):
        for name, code in VIOLATIONS.items():
            with self.subTest(fixture=name):
                r = run_cli(os.path.join("fixtures/violations", name))
                self.assertEqual(r.returncode, 1, r.stdout)
                report = json.loads(r.stdout)
                self.assertEqual(report["verdict"], "fail")
                self.assertEqual(report["summary"]["codes"], [code])

    def test_report_deterministic_identical_bytes(self):
        a = run_cli("fixtures/violations/sp003-unbounded-reward")
        b = run_cli("fixtures/violations/sp003-unbounded-reward")
        self.assertEqual(a.stdout, b.stdout)

    def test_report_hash_binding(self):
        report = sp.build_report([os.path.join(FIX, "clean")])
        claimed = report.pop("report_hash")
        import hashlib
        canonical = json.dumps(report, sort_keys=True,
                               separators=(",", ":")).encode()
        self.assertEqual(hashlib.sha256(canonical).hexdigest(), claimed)
        self.assertEqual(len(report["files"][0]["sha256"]), 64)

    def test_text_format(self):
        r = run_cli("--format", "text", "fixtures/clean")
        self.assertEqual(r.returncode, 0)
        self.assertIn("pass", r.stdout)
        self.assertIn("report_hash", r.stdout)

    def test_missing_path_exit2(self):
        r = run_cli("fixtures/does-not-exist")
        self.assertEqual(r.returncode, 2)

    def test_syntax_error_exit2(self):
        bad = os.path.join(ROOT, "tests", "_bad_syntax.py")
        with open(bad, "w") as fh:
            fh.write("def broken(:\n")
        try:
            r = run_cli("tests/_bad_syntax.py")
            self.assertEqual(r.returncode, 2)
            self.assertEqual(json.loads(r.stdout)["verdict"], "error")
        finally:
            os.unlink(bad)

    def test_action_wrapper_runs_same_cli(self):
        with open(os.path.join(ROOT, "action.yml")) as fh:
            action = fh.read()
        self.assertIn("subnet_preflight.py", action)
        self.assertIn("using: composite", action)

    def test_rule_pack_has_six_codes(self):
        self.assertEqual(sorted(sp.RULES),
                         ["SP001", "SP002", "SP003",
                          "SP004", "SP005", "SP006"])


if __name__ == "__main__":
    unittest.main()


HOOKS = (
    "def blacklist_task(s):\n    return True\n"
    "def priority_task(s):\n    return 0\n"
)
LONG = "0123456789abcdef0123456789abcdef0123"


def codes(source):
    return [f["code"] for f in sp.check_source(HOOKS + source)]


class Fix1EmptyAndUnreadableTests(unittest.TestCase):
    """empty_directory_vacuous_pass + non_utf8_input_traceback_exit1."""

    def run_dir(self, files):
        import tempfile
        tmp = tempfile.mkdtemp()
        for name, data in files.items():
            path = os.path.join(tmp, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            mode = "wb" if isinstance(data, bytes) else "w"
            with open(path, mode) as fh:
                fh.write(data)
        return run_cli(tmp)

    def test_empty_directory_exit2_no_python_files(self):
        r = self.run_dir({})
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        report = json.loads(r.stdout)
        self.assertEqual(report["verdict"], "error")
        self.assertEqual(report["errors"][0]["error"], "no_python_files")
        self.assertNotIn("Traceback", r.stderr)

    def test_non_python_only_directory_exit2(self):
        r = self.run_dir({"README.md": "hi\n", "data.txt": "x\n"})
        self.assertEqual(r.returncode, 2)
        self.assertEqual(json.loads(r.stdout)["errors"][0]["error"],
                         "no_python_files")

    def test_missing_path_coded_not_found(self):
        r = run_cli("fixtures/does-not-exist")
        self.assertEqual(r.returncode, 2)
        report = json.loads(r.stdout)
        self.assertEqual(report["errors"][0]["error"], "not_found")
        self.assertIn("report_hash", report)

    def test_non_utf8_binary_py_exit2_coded_no_traceback(self):
        r = self.run_dir({"bad.py": b"\xff\xfe\x00\x01binary\x80\x81"})
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        report = json.loads(r.stdout)
        self.assertEqual(report["verdict"], "error")
        self.assertEqual(report["errors"][0]["error"], "non_utf8_input")
        self.assertEqual(report["findings"], [])
        self.assertNotIn("Traceback", r.stderr)

    def test_null_byte_py_exit2_syntax_error(self):
        r = self.run_dir({"bad.py": b"x = 1\x00\n"})
        self.assertEqual(r.returncode, 2)
        self.assertEqual(json.loads(r.stdout)["errors"][0]["error"],
                         "syntax_error")
        self.assertNotIn("Traceback", r.stderr)

    def test_syntax_error_coded(self):
        r = self.run_dir({"bad.py": "def broken(:\n"})
        self.assertEqual(r.returncode, 2)
        self.assertEqual(json.loads(r.stdout)["errors"][0]["error"],
                         "syntax_error")

    def test_unreadable_file_exit2_coded(self):
        import tempfile
        from unittest import mock
        tmp = tempfile.mkdtemp()
        target = os.path.join(tmp, "locked.py")
        with open(target, "w") as fh:
            fh.write(HOOKS)
        real_read = sp.Path.read_bytes

        def denied(self):
            if str(self) == target:
                raise PermissionError("denied")
            return real_read(self)

        with mock.patch.object(sp.Path, "read_bytes", denied):
            report = sp.build_report([target])
        self.assertEqual(report["verdict"], "error")
        self.assertEqual(report["errors"][0]["error"], "unreadable_file")


class Fix1KeywordBypassTests(unittest.TestCase):
    """sp003_sp004_keyword_in_string_bypass."""

    def test_sp003_keywords_in_string_comment_docstring_still_flag(self):
        for body in (
            'def reward(r):\n    note = "clamp min( max("\n'
            "    return r * 10\n",
            "def reward(r):\n    # clamp min( max(\n    return r * 10\n",
            'def reward(r):\n    """clamp min max bounds"""\n'
            "    return r * 10\n",
            "def reward(r):\n    unused = max(0.0, min(1.0, r))\n"
            "    return r * 10\n",
        ):
            with self.subTest(body=body):
                self.assertIn("SP003", codes(body))

    def test_sp003_genuine_ast_bounds_pass(self):
        for body in (
            "def reward(r):\n    return max(0.0, min(1.0, r))\n",
            "def reward(r):\n    return clamp(r, 0.0, 1.0)\n",
            "def score(r):\n    return np.clip(r, 0.0, 1.0)\n",
            "def reward(r):\n    bounded = max(0.0, min(1.0, r))\n"
            "    return bounded\n",
            "def reward(r):\n    if r < 0.0:\n        return 0.0\n"
            "    if r > 1.0:\n        return 1.0\n    return r\n",
            "def reward(r):\n"
            "    return 0.0 if r < 0.0 else 1.0 if r > 1.0 else r\n",
            "def reward(r):\n    return r if 0.0 <= r <= 1.0 else 0.0\n",
        ):
            with self.subTest(body=body):
                self.assertNotIn("SP003", codes(body))

    def test_sp004_keywords_in_string_comment_docstring_still_flag(self):
        for body in (
            'def publish(st, w):\n    note = "normalize sum(w) / total"\n'
            "    st.set_weights(weights=w)\n",
            "def publish(st, w):\n    # normalize: sum / divide\n"
            "    st.set_weights(weights=w)\n",
            'def publish(st, w):\n    """normalized via sum division"""\n'
            "    st.set_weights(weights=w)\n",
            "def publish(st, w):\n    total = sum(w)\n"
            "    normed = [x / total for x in w]\n"
            "    st.set_weights(weights=w)\n",
        ):
            with self.subTest(body=body):
                self.assertIn("SP004", codes(body))

    def test_sp004_genuine_ast_normalization_passes(self):
        for body in (
            "def publish(st, w):\n    total = sum(w)\n"
            "    normed = [x / total for x in w]\n"
            "    st.set_weights(weights=normed)\n",
            "def publish(st, w):\n"
            "    st.set_weights(weights=normalize(w))\n",
            "def publish(st, w):\n"
            "    st.set_weights(weights=[x / sum(w) for x in w])\n",
            "def publish(st, w):\n    normed = w / w.sum()\n"
            "    st.set_weights(weights=normed)\n",
            "def publish(st, w):\n"
            "    st.set_weights(weights=softmax(w))\n",
            "def publish(st, w):\n    w /= sum(w)\n"
            "    st.set_weights(weights=w)\n",
        ):
            with self.subTest(body=body):
                self.assertNotIn("SP004", codes(body))


class Fix1TimeoutTests(unittest.TestCase):
    """sp005_timeout_none_or_zero_accepted."""

    def call(self, timeout_src, prefix=""):
        return codes(prefix + "async def query(dendrite, axons):\n"
                     f"    return await dendrite.forward(axons=axons{timeout_src})\n")

    def test_sp005_invalid_timeouts_flag(self):
        for src in ("", ", timeout=None", ", timeout=0", ", timeout=0.0",
                    ", timeout=-1", ", timeout=True", ", timeout=False",
                    ', timeout="12"', ", timeout=float('inf')",
                    ", timeout=float('nan')", ", timeout=UNRESOLVED_NAME"):
            with self.subTest(src=src):
                self.assertIn("SP005", self.call(src))

    def test_sp005_positive_timeouts_pass(self):
        for src, prefix in (
            (", timeout=12", ""), (", timeout=0.5", ""),
            (", timeout=TIMEOUT", "TIMEOUT = 12\n"),
            (", timeout=TIMEOUT", "TIMEOUT: float = 2.5\n"),
            (", timeout=5 * 2", ""), (", timeout=TIMEOUT / 2",
                                      "TIMEOUT = 12\n"),
        ):
            with self.subTest(src=src, prefix=prefix):
                self.assertNotIn("SP005", self.call(src, prefix))

    def test_sp005_self_timeout_constant_passes(self):
        body = ("class Q:\n    def __init__(self):\n"
                "        self.timeout = 9\n"
                "    async def query(self, dendrite, axons):\n"
                "        return await dendrite.forward("
                "axons=axons, timeout=self.timeout)\n")
        self.assertNotIn("SP005", codes(body))


class Fix1KeyMaterialTests(unittest.TestCase):
    """sp006_annotated_or_concat_assignment_bypass."""

    def test_sp006_assignment_shapes_flag(self):
        for body in (
            f'HOTKEY_SEED: str = "{LONG}"\n',
            f'HOTKEY_SEED = "{LONG[:18]}" + "{LONG[18:]}"\n',
            'PART_A = "' + LONG[:18] + '"\nPART_B = "' + LONG[18:] + '"\nHOTKEY_SEED = f"{PART_A}{PART_B}"\n',
            f'HOTKEY_SEED = ("{LONG}",)\n',
            f'HOTKEY_SEEDS = ["{LONG}"]\n',
            f'CONFIG = {{"hotkey_seed": "{LONG}"}}\n',
            f'HOTKEY_SEED, other = "{LONG}", 1\n',
            f'class C:\n    hotkey_seed = "{LONG}"\n',
            f'class C:\n    hotkey_seed: str = "{LONG}"\n',
            f'def setup(self):\n    self.mnemonic = "{LONG}"\n',
            f'wallet = load(hotkey_seed="{LONG}")\n',
            f'def setup(hotkey_seed="{LONG}"):\n    pass\n',
            f'HOTKEY_SEED = "{LONG[:10]}"\nHOTKEY_SEED += "{LONG[10:]}"\n',
            f'API_KEY = "{LONG}"\n',
        ):
            with self.subTest(body=body):
                self.assertIn("SP006", codes(body))

    def test_sp006_placeholder_and_env_lookups_unflagged(self):
        for body in (
            'HOTKEY_SEED = "FAKE-PLACEHOLDER-VALUE-000000000000"\n',
            'HOTKEY_SEED = "your-hotkey-seed-goes-here-00000000"\n',
            'HOTKEY_SEED = "example-value-not-a-real-key-000000"\n',
            "import os\nHOTKEY_SEED = os.environ['HOTKEY_SEED']\n",
            "import os\nHOTKEY_SEED = os.getenv('HOTKEY_SEED')\n",
            "import os\nHOTKEY_SEED = 'prefix-' + os.getenv('S', '')\n",
            'HOTKEY_SEED = "short"\n',
        ):
            with self.subTest(body=body):
                self.assertNotIn("SP006", codes(body))
