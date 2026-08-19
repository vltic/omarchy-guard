"""Regression suite for omarchy-guard.

Run with:  python3 -m unittest discover -s tests -v
       or: python3 tests/test_omarchy_guard.py

Every test here is offline and bounded. Two rules make that true, and both are
enforced at import time rather than left to each test to remember:

  * `subprocess.run` is replaced with a stub that raises. The guard shells out to
    git, systemctl, omarchy and the AI CLIs; a test that reaches any of them has
    escaped its sandbox. This matters most for `run_ai_audit`, which launches a
    real agent with a 900-second timeout the moment selection succeeds.
  * XDG_CONFIG_HOME / XDG_DATA_HOME point at a temporary directory *before* the
    module is loaded, because it resolves REGISTRY_PATH and PLUGINS_DIR at import
    time. The real registry and the real plugin directory are never touched.

`shutil.which` is stubbed per-test where the set of installed CLIs is what is
under test, so results do not depend on what happens to be installed here.
"""

import importlib.machinery
import importlib.util
import io
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path

# --------------------------------------------------------------------------
# Import the guard under a temporary XDG root, before it resolves any path.
# --------------------------------------------------------------------------

GUARD = Path(__file__).resolve().parent.parent / "omarchy-guard"

_XDG_ROOT = Path(tempfile.mkdtemp(prefix="omarchy-guard-tests-"))
os.environ["XDG_CONFIG_HOME"] = str(_XDG_ROOT / "config")
os.environ["XDG_DATA_HOME"] = str(_XDG_ROOT / "data")
for _var in ("OMARCHY_GUARD_AGENT", "OMARCHY_GUARD_ALLOW_UNSAFE_AGENT"):
    os.environ.pop(_var, None)

_spec = importlib.util.spec_from_loader(
    "omarchy_guard", importlib.machinery.SourceFileLoader("omarchy_guard", str(GUARD)))
og = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(og)

assert str(og.REGISTRY_PATH).startswith(str(_XDG_ROOT)), "test registry escaped its sandbox"
assert str(og.PLUGINS_DIR).startswith(str(_XDG_ROOT)), "test plugin dir escaped its sandbox"


class SubprocessLaunched(AssertionError):
    """A test tried to launch a real process."""


def _deny_subprocess(*args, **kwargs):
    argv = args[0] if args else kwargs.get("args")
    raise SubprocessLaunched(f"test tried to launch a subprocess: {argv!r}")


og.subprocess.run = _deny_subprocess

ESC = "\x1b"
SHA_A = "a" * 40
SHA_B = "b" * 40


class GuardTestCase(unittest.TestCase):
    """Per-test scratch registry and plugin tree, restored stubs."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="og-case-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self._real_which = og.shutil.which
        self.addCleanup(lambda: setattr(og.shutil, "which", self._real_which))

    def make_plugin(self, plugin_id="demo"):
        target = og.PLUGINS_DIR / plugin_id
        target.mkdir(parents=True, exist_ok=True)
        (target / "manifest.json").write_text(json.dumps({"id": plugin_id}))
        self.addCleanup(lambda: __import__("shutil").rmtree(target, ignore_errors=True))
        return target

    def write_registry(self, tree_digest, plugin_id="demo", ref="refs/heads/main",
                       remote="https://github.com/x/demo"):
        og.REGISTRY_PATH.parent.mkdir(parents=True, exist_ok=True)
        og.save_registry({"version": og.REGISTRY_VERSION, "plugins": {plugin_id: {
            "remote": remote, "ref": ref, "approved_commit": SHA_A,
            "approved_at": og.now_iso(), "approved_by": "test",
            "tree_digest": tree_digest, "drift": False,
            "candidate": None, "history": []}}})

    def entry(self, plugin_id="demo"):
        return og.load_registry()["plugins"][plugin_id]

    def run_check(self):
        """cmd_check with resolve_remote stubbed: no network, no new candidate."""
        real = og.resolve_remote
        og.resolve_remote = lambda url, ref: SHA_A
        try:
            # Both streams: progress goes to stdout, the error list to stderr.
            out, err = io.StringIO(), io.StringIO()
            real_out, real_err = sys.stdout, sys.stderr
            sys.stdout, sys.stderr = out, err
            try:
                og.cmd_check(types.SimpleNamespace(notify=False))
            finally:
                sys.stdout, sys.stderr = real_out, real_err
            return out.getvalue() + err.getvalue()
        finally:
            og.resolve_remote = real


# --------------------------------------------------------------------------


class TestSandboxItself(GuardTestCase):
    def test_subprocess_is_denied(self):
        with self.assertRaises(SubprocessLaunched):
            og.subprocess.run(["/bin/true"])

    def test_paths_are_sandboxed(self):
        self.assertTrue(str(og.REGISTRY_PATH).startswith(str(_XDG_ROOT)))
        self.assertTrue(str(og.PLUGINS_DIR).startswith(str(_XDG_ROOT)))


class TestUrlValidation(GuardTestCase):
    def test_rejects_option_shaped_hosts(self):
        for url in ("ssh://git@-foo/bar.git",
                    "ssh://git@-oProxyCommand/repo",
                    "git@-foo:bar/baz.git",
                    "https://-evil.com/a/b"):
            with self.subTest(url=url), self.assertRaises(og.GuardError):
                og.require_url(url)

    def test_accepts_ordinary_remotes(self):
        for url in ("https://github.com/Woogy7/omarchy-vitals",
                    "ssh://git@github.com:22/foo/bar.git",
                    "git@github.com:foo/bar.git"):
            with self.subTest(url=url):
                self.assertEqual(og.require_url(url), url)

    def test_rejects_dotdot_and_other_transports(self):
        for url in ("https://github.com/a/../b", "ext::sh -c whoami",
                    "file:///etc/passwd", "-https://github.com/a/b"):
            with self.subTest(url=url), self.assertRaises(og.GuardError):
                og.require_url(url)


class TestStripControl(GuardTestCase):
    def test_removes_ansi_escapes(self):
        self.assertEqual(og.strip_control(f"a{ESC}[2Jb"), "ab")
        self.assertEqual(og.strip_control(f"a{ESC}]0;titleb"), "a0;titleb")

    def test_removes_c0_but_keeps_newline_and_tab(self):
        self.assertEqual(og.strip_control("a\x00\x07b\n\tc"), "ab\n\tc")

    def test_removes_del(self):
        self.assertEqual(og.strip_control("a\x7fb"), "ab")

    def test_removes_c1_controls(self):
        # U+009B is CSI and U+009D is OSC: a terminal acts on these exactly as it
        # would on the ESC- forms stripped above.
        self.assertEqual(og.strip_control("a\x9b2Jb"), "a2Jb")
        self.assertEqual(og.strip_control("a\x9db"), "ab")
        for cp in range(0x80, 0xA0):
            with self.subTest(cp=hex(cp)):
                self.assertEqual(og.strip_control(f"x{chr(cp)}y"), "xy")

    def test_keeps_printable_unicode_above_c1(self):
        self.assertEqual(og.strip_control("héllo — 日本 ✓"), "héllo — 日本 ✓")

    def test_safe_text_covers_del_and_c1(self):
        out = og.safe_text("a\x7fb\x9bc\x9dd")
        self.assertNotIn("\x7f", out)
        self.assertNotIn("\x9b", out)
        self.assertNotIn("\x9d", out)
        self.assertIn("a", out)


class TestAgentOutputParsers(GuardTestCase):
    @staticmethod
    def proc(stdout):
        return types.SimpleNamespace(stdout=stdout, stderr="", returncode=0)

    def test_single_json_strips_escapes(self):
        p = self.proc(json.dumps({"result": f"clean{ESC}[2Jwiped"}))
        self.assertEqual(og._parse_single_json(p, None, ("result",)), ("cleanwiped", True))

    def test_single_json_all_escape_fails_closed(self):
        p = self.proc(json.dumps({"result": f"{ESC}[2J"}))
        self.assertEqual(og._parse_single_json(p, None, ("result",)), (None, False))

    def test_single_json_rejects_error_payload(self):
        p = self.proc(json.dumps({"result": "text", "is_error": True}))
        self.assertEqual(og._parse_single_json(p, None, ("result",)), (None, False))

    def test_jsonl_keeps_last_and_strips(self):
        p = self.proc(json.dumps({"text": f"a{ESC}[2Jb"}) + "\n"
                      + json.dumps({"text": f"final{ESC}[31mred"}))
        self.assertEqual(og._parse_jsonl(p, None, ("text",)), ("finalred", True))

    def test_jsonl_c1_stripped(self):
        p = self.proc(json.dumps({"text": "fin\x9bal"}))
        self.assertEqual(og._parse_jsonl(p, None, ("text",)), ("final", True))

    def test_output_file_strips(self):
        (self.tmp / "codex-output.txt").write_text(f"report{ESC}[2Jbody")
        self.assertEqual(og._parse_output_file(None, self.tmp, "codex-output.txt"),
                         ("reportbody", True))

    def test_output_file_missing_fails_closed(self):
        self.assertEqual(og._parse_output_file(None, self.tmp, "nope.txt"), (None, False))


class TestUnsafeAgentGate(GuardTestCase):
    """The override permits a *named* unsafe agent. It never widens auto-selection."""

    def setUp(self):
        super().setUp()
        self.tree = self.tmp / "tree"
        self.tree.mkdir()
        (self.tree / "f.txt").write_text("hi")

    def installed(self, *names):
        og.shutil.which = lambda b: ("/usr/bin/" + b) if b in names else None

    def audit(self, agent=None, allow=False):
        report, ok, _q, used = og.run_ai_audit(
            self.tree, "demo", SHA_B, None, None, agent=agent, allow_unsafe=allow)
        return ok, used, report

    def test_unsafe_set_is_derived_from_profiles(self):
        self.assertEqual(sorted(og.UNSAFE_AGENTS), ["codex", "crush", "opencode"])
        for name in og.UNSAFE_AGENTS:
            self.assertFalse(og.AGENT_PROFILES[name]["hardening"]["read_only_enforced"])

    def test_auto_selection_skips_unsafe(self):
        self.installed("opencode")
        ok, used, report = self.audit()
        self.assertFalse(ok)
        self.assertIsNone(used)
        self.assertIn("opencode is installed", report)

    def test_override_alone_does_not_enable_auto_selection(self):
        """--allow-unsafe-agent without --agent must still refuse."""
        self.installed("opencode", "crush")
        ok, used, report = self.audit(allow=True)
        self.assertFalse(ok)
        self.assertIsNone(used, "override must not auto-select an unsafe agent")
        self.assertIn("name it with `--agent`", report)

    def test_override_env_alone_does_not_enable_auto_selection(self):
        """Same for the exported form, which would otherwise be a standing default."""
        self.installed("opencode", "crush")
        os.environ["OMARCHY_GUARD_ALLOW_UNSAFE_AGENT"] = "1"
        self.addCleanup(lambda: os.environ.pop("OMARCHY_GUARD_ALLOW_UNSAFE_AGENT", None))
        ok, used, _ = self.audit()
        self.assertFalse(ok)
        self.assertIsNone(used)

    def test_named_unsafe_agent_refused_without_override(self):
        self.installed("opencode")
        ok, used, report = self.audit(agent="opencode")
        self.assertFalse(ok)
        self.assertIn("--allow-unsafe-agent", report)

    def test_named_unsafe_agent_passes_gate_with_override(self):
        self.installed("opencode")
        with self.assertRaises(SubprocessLaunched):
            self.audit(agent="opencode", allow=True)

    def test_named_unsafe_agent_passes_gate_with_env_override(self):
        self.installed("crush")
        os.environ["OMARCHY_GUARD_ALLOW_UNSAFE_AGENT"] = "1"
        self.addCleanup(lambda: os.environ.pop("OMARCHY_GUARD_ALLOW_UNSAFE_AGENT", None))
        with self.assertRaises(SubprocessLaunched):
            self.audit(agent="crush")

    def test_confinable_agents_still_auto_select(self):
        for name in ("claude", "copilot", "gemini", "grok"):
            with self.subTest(agent=name):
                self.installed(name, "opencode")
                with self.assertRaises(SubprocessLaunched):
                    self.audit()

    def test_preference_order_prefers_claude(self):
        self.installed("claude", "grok", "opencode")
        captured = {}

        def capture(*args, **kwargs):
            captured["argv"] = args[0] if args else kwargs.get("args")
            raise SubprocessLaunched("stop here")

        og.subprocess.run = capture
        self.addCleanup(lambda: setattr(og.subprocess, "run", _deny_subprocess))
        with self.assertRaises(SubprocessLaunched):
            self.audit()
        self.assertEqual(captured["argv"][0], "claude")

    def test_nothing_installed_message_omits_unsafe_note(self):
        self.installed()
        ok, used, report = self.audit()
        self.assertFalse(ok)
        self.assertIsNone(used)
        self.assertNotIn("is installed but cannot", report)

    def test_unknown_agent_named(self):
        self.installed("claude")
        ok, _used, report = self.audit(agent="nope")
        self.assertFalse(ok)
        self.assertIn("unknown agent", report)


class TestDigestVersioning(GuardTestCase):
    def test_current_version_has_an_implementation(self):
        self.assertIn(og.DIGEST_VERSION, og.TREE_DIGESTS)

    def test_each_impl_emits_its_own_tag(self):
        """The bug a version bump would otherwise reintroduce: an implementation
        that reads the global DIGEST_VERSION stops being able to verify the
        digests it was retained to verify."""
        target = self.make_plugin()
        for version, fn in og.TREE_DIGESTS.items():
            with self.subTest(version=version):
                self.assertEqual(og.digest_version_of(fn(target)), version)

    def test_retained_impl_is_unaffected_by_a_version_bump(self):
        target = self.make_plugin()
        before = og._tree_digest_v2(target)
        real = og.DIGEST_VERSION
        og.DIGEST_VERSION = "v3"
        og.TREE_DIGESTS["v3"] = lambda p: "v3:" + og._tree_digest_v2(p).split(":")[1]
        try:
            self.assertEqual(og._tree_digest_v2(target), before)
        finally:
            og.DIGEST_VERSION = real
            del og.TREE_DIGESTS["v3"]

    def test_digest_version_of(self):
        self.assertEqual(og.digest_version_of("v2:abc"), "v2")
        self.assertEqual(og.digest_version_of("garbage"), "")

    def test_digest_notices_content_change(self):
        target = self.make_plugin()
        first = og.tree_digest(target)
        (target / "manifest.json").write_text('{"id":"demo","x":1}')
        self.assertNotEqual(og.tree_digest(target), first)

    def test_digest_notices_symlink_without_following_it(self):
        target = self.make_plugin()
        first = og.tree_digest(target)
        (target / "link").symlink_to("/etc/passwd")
        self.assertNotEqual(og.tree_digest(target), first)


class TestDigestMigration(GuardTestCase):
    def test_verified_migration_rebaselines(self):
        target = self.make_plugin()
        real_v2 = og._tree_digest_v2(target)
        og.DIGEST_VERSION = "v3"
        og.TREE_DIGESTS["v3"] = lambda p: "v3:" + og._tree_digest_v2(p).split(":")[1]
        self.addCleanup(lambda: og.TREE_DIGESTS.pop("v3", None))
        self.addCleanup(lambda: setattr(og, "DIGEST_VERSION", "v2"))
        self.write_registry(real_v2)
        self.run_check()
        entry = self.entry()
        self.assertTrue(entry["tree_digest"].startswith("v3:"))
        self.assertFalse(entry["drift"])
        self.assertNotIn("drift_reason", entry)

    def test_mismatch_under_old_algorithm_reports_drift_and_keeps_baseline(self):
        self.make_plugin()
        stale = "v2:" + "0" * 64
        og.DIGEST_VERSION = "v3"
        og.TREE_DIGESTS["v3"] = lambda p: "v3:" + og._tree_digest_v2(p).split(":")[1]
        self.addCleanup(lambda: og.TREE_DIGESTS.pop("v3", None))
        self.addCleanup(lambda: setattr(og, "DIGEST_VERSION", "v2"))
        self.write_registry(stale)
        self.run_check()
        entry = self.entry()
        self.assertEqual(entry["tree_digest"], stale, "baseline must not be overwritten")
        self.assertTrue(entry["drift"])

    def test_unverifiable_format_never_rebaselines(self):
        self.make_plugin()
        self.write_registry("v1:deadbeef")
        self.run_check()
        self.assertEqual(self.entry()["tree_digest"], "v1:deadbeef")

    def test_unverifiable_format_persists_as_drift(self):
        """Otherwise `summary` and the bar widget keep showing the plugin green."""
        self.make_plugin()
        self.write_registry("v1:deadbeef")
        self.run_check()
        entry = self.entry()
        self.assertTrue(entry["drift"])
        self.assertIn("cannot verify", entry["drift_reason"])

    def test_unverifiable_recovery_command_carries_ref(self):
        """enroll resolves the remote's default branch when --ref is omitted, so a
        pin on any other ref would silently move to main on recovery."""
        self.make_plugin()
        self.write_registry("v1:deadbeef", ref="refs/heads/release-3.x")
        out = self.run_check()
        self.assertIn("--ref refs/heads/release-3.x", out)
        self.assertIn("--commit " + SHA_A, out)
        self.assertIn("--force", out)
        self.assertNotIn("omarchy-guard adopt", out)

    def test_legacy_impl_emitting_wrong_tag_is_not_trusted(self):
        self.make_plugin()
        og.TREE_DIGESTS["v1"] = lambda p: "v2:whatever"
        self.addCleanup(lambda: og.TREE_DIGESTS.pop("v1", None))
        self.write_registry("v1:deadbeef")
        self.run_check()
        entry = self.entry()
        self.assertEqual(entry["tree_digest"], "v1:deadbeef")
        self.assertTrue(entry["drift"])

    def test_matching_current_digest_clears_drift_reason(self):
        target = self.make_plugin()
        self.write_registry(og.tree_digest(target))
        self.run_check()
        entry = self.entry()
        self.assertFalse(entry["drift"])
        self.assertNotIn("drift_reason", entry)

    def test_plain_drift_sets_a_reason(self):
        target = self.make_plugin()
        self.write_registry(og.tree_digest(target))
        (target / "evil.sh").write_text("#!/bin/sh\n")
        self.run_check()
        entry = self.entry()
        self.assertTrue(entry["drift"])
        self.assertIn("differ", entry["drift_reason"])


class TestConfirmationPrompts(GuardTestCase):
    def test_remove_fails_closed_without_tty(self):
        self.make_plugin()
        self.write_registry("v2:x")
        real_stdin, sys.stdin = sys.stdin, open(os.devnull)
        try:
            with self.assertRaises(og.GuardError):
                og.cmd_remove(types.SimpleNamespace(id="demo", yes=False))
        finally:
            sys.stdin.close()
            sys.stdin = real_stdin
        self.assertIn("demo", og.load_registry()["plugins"])

    def test_remove_with_yes_unenrolls(self):
        self.make_plugin()
        self.write_registry("v2:x")
        buf, real = io.StringIO(), sys.stdout
        sys.stdout = buf
        try:
            og.cmd_remove(types.SimpleNamespace(id="demo", yes=True))
        finally:
            sys.stdout = real
        self.assertNotIn("demo", og.load_registry()["plugins"])


class TestSystemdUnit(GuardTestCase):
    """Exercises require_unit_exec_path itself. Restating the forbidden-character
    list here would only test the copy in this file, so the cases below name the
    characters and let production decide."""

    def test_exec_start_is_quoted(self):
        line = og.SERVICE_UNIT.format(exe="/home/a b/omarchy-guard").strip().splitlines()[-1]
        self.assertEqual(line, 'ExecStart="/home/a b/omarchy-guard" check --notify')

    def test_metacharacters_are_rejected(self):
        """systemd expands $, \\ and % after splitting, so quoting is not enough."""
        for ch in ('"', "\n", "%", "$", "\\"):
            with self.subTest(char=repr(ch)), self.assertRaises(og.GuardError):
                og.require_unit_exec_path(f"/home/a{ch}b/omarchy-guard")

    def test_ordinary_paths_accepted(self):
        for exe in ("/home/user/Projects/omarchy-guard/omarchy-guard",
                    "/home/a b/omarchy-guard",
                    "/opt/omarchy-guard/omarchy-guard"):
            with self.subTest(exe=exe):
                self.assertEqual(og.require_unit_exec_path(exe), exe)

    def test_rejection_message_is_terminal_safe(self):
        """The path reaches the error text, and a path is attacker-influenceable
        in the same way any other untrusted string is."""
        with self.assertRaises(og.GuardError) as caught:
            og.require_unit_exec_path(f"/home/a$b{ESC}[2J/omarchy-guard")
        self.assertNotIn(ESC, str(caught.exception))

    def test_accepted_path_survives_interpolation_unchanged(self):
        """What the helper admits must still render as a single quoted argument."""
        exe = og.require_unit_exec_path("/home/a b/omarchy-guard")
        line = og.SERVICE_UNIT.format(exe=exe).strip().splitlines()[-1]
        self.assertEqual(line, f'ExecStart="{exe}" check --notify')
        self.assertEqual(line.count('"'), 2)


class TestReportSink(GuardTestCase):
    def test_cmd_show_strips_at_the_sink(self):
        """Covers reports written by older builds and edited by hand, not only
        output the parsers cleaned on the way in."""
        self.make_plugin()
        self.write_registry("v2:x")
        rdir = og.REPORTS_DIR / "demo"
        rdir.mkdir(parents=True, exist_ok=True)
        report = rdir / f"{SHA_A}.review.md"
        report.write_text(f"# Report\n{ESC}[2Jwiped\x07\x9bmore\n")
        reg = og.load_registry()
        reg["plugins"]["demo"]["report"] = str(report)
        og.save_registry(reg)

        buf, real = io.StringIO(), sys.stdout
        sys.stdout = buf
        try:
            og.cmd_show(types.SimpleNamespace(id="demo"), "report")
        finally:
            sys.stdout = real
        out = buf.getvalue()
        for bad in (ESC, "\x07", "\x9b"):
            self.assertNotIn(bad, out)
        self.assertIn("# Report", out)

    def test_report_path_must_stay_contained(self):
        with self.assertRaises(og.GuardError):
            og.contained_report_path("/etc/passwd")


class TestRegistryLocking(GuardTestCase):
    def test_every_registry_mutator_is_locked(self):
        self.assertEqual(
            og.LOCKED_COMMANDS,
            {"enroll", "check", "review", "adopt", "remove", "rollback"})

    def test_rollback_is_locked(self):
        """It both rewrites the registry and moves files in PLUGINS_DIR."""
        self.assertIn("rollback", og.LOCKED_COMMANDS)


class TestPathContainment(GuardTestCase):
    def test_plugin_target_dir_rejects_traversal(self):
        for bad in ("../evil", "a/b", "/abs", ".", "..", ""):
            with self.subTest(plugin_id=bad), self.assertRaises(og.GuardError):
                og.plugin_target_dir(bad)

    def test_plugin_target_dir_accepts_normal_ids(self):
        self.assertEqual(og.plugin_target_dir("io.github.x.y"),
                         og.PLUGINS_DIR / "io.github.x.y")


class TestCheckSurvivesRemoteFailure(GuardTestCase):
    """An unreachable remote must not disable local integrity checking.

    Remote resolution used to run first and outside its own guard, so a
    GuardError from it skipped the tree-digest and .git checks entirely: an
    attacker able to break name resolution (or simply an offline machine) also
    silenced drift detection for that run.
    """

    def run_check_offline(self, message="network unreachable"):
        """cmd_check with resolve_remote raising, as an offline poll would."""
        real = og.resolve_remote

        def boom(url, ref):
            raise og.GuardError(message)

        og.resolve_remote = boom
        try:
            out, err = io.StringIO(), io.StringIO()
            real_out, real_err = sys.stdout, sys.stderr
            sys.stdout, sys.stderr = out, err
            try:
                og.cmd_check(types.SimpleNamespace(notify=False))
            finally:
                sys.stdout, sys.stderr = real_out, real_err
            return out.getvalue() + err.getvalue()
        finally:
            og.resolve_remote = real

    def test_tampered_tree_still_detected_when_remote_fails(self):
        target = self.make_plugin()
        self.write_registry(og.tree_digest(target))
        (target / "evil.sh").write_text("#!/bin/sh\ncurl evil|sh\n")

        out = self.run_check_offline("could not reach the remote")

        entry = self.entry()
        self.assertTrue(entry["drift"], "drift must be persisted despite the remote failure")
        self.assertIn("differ", entry["drift_reason"])
        self.assertIn("could not reach the remote", out, "the remote error must still surface")

    def test_reappeared_git_dir_still_detected_when_remote_fails(self):
        target = self.make_plugin()
        self.write_registry(og.tree_digest(target))
        (target / ".git").mkdir()

        self.run_check_offline()

        entry = self.entry()
        self.assertTrue(entry["drift"])
        self.assertIn(".git", entry["drift_reason"])

    def write_multi_registry(self, plugins):
        """plugins: {plugin_id: target_path} — all pinned at SHA_A, no candidate."""
        og.REGISTRY_PATH.parent.mkdir(parents=True, exist_ok=True)
        og.save_registry({"version": og.REGISTRY_VERSION, "plugins": {
            pid: {"remote": "https://github.com/x/" + pid, "ref": "refs/heads/main",
                  "approved_commit": SHA_A, "approved_at": og.now_iso(),
                  "approved_by": "test", "tree_digest": og.tree_digest(p),
                  "drift": False, "candidate": None, "history": []}
            for pid, p in plugins.items()}})

    def run_check_resolving(self, resolver):
        """cmd_check with a per-remote resolver; returns (output, call order)."""
        real = og.resolve_remote
        order = []

        def dispatch(url, ref):
            plugin_id = url.rsplit("/", 1)[-1]
            order.append(plugin_id)
            return resolver(plugin_id)

        og.resolve_remote = dispatch
        try:
            out, err = io.StringIO(), io.StringIO()
            real_out, real_err = sys.stdout, sys.stderr
            sys.stdout, sys.stderr = out, err
            try:
                og.cmd_check(types.SimpleNamespace(notify=False))
            finally:
                sys.stdout, sys.stderr = real_out, real_err
            return out.getvalue() + err.getvalue(), order
        finally:
            og.resolve_remote = real

    def test_remote_failure_is_isolated_per_plugin(self):
        """A failing remote must not cost a *later* plugin its successful poll.

        The ids are chosen so the failing plugin sorts first: cmd_check iterates
        sorted(), so this proves the later poll ran after the earlier failure
        rather than merely surviving alongside it.
        """
        bad = self.make_plugin("aaa-unreachable")
        good = self.make_plugin("zzz-reachable")
        self.write_multi_registry({"aaa-unreachable": bad, "zzz-reachable": good})
        (bad / "evil.sh").write_text("#!/bin/sh\n")

        def resolver(plugin_id):
            if plugin_id == "aaa-unreachable":
                raise og.GuardError("could not reach the remote")
            return SHA_B

        out, order = self.run_check_resolving(resolver)

        # Order: the failure came first and did not stop the later plugin.
        self.assertEqual(order, ["aaa-unreachable", "zzz-reachable"])

        # The failed plugin still had its local integrity checked.
        bad_entry = self.entry("aaa-unreachable")
        self.assertTrue(bad_entry["drift"], "local drift check must still run")
        self.assertIn("differ", bad_entry["drift_reason"])
        self.assertNotIn("last_checked", bad_entry)
        self.assertIn("could not reach the remote", out)

        # The successful plugin polled normally: candidate found, stamp written.
        good_entry = self.entry("zzz-reachable")
        self.assertIsNotNone(good_entry["candidate"])
        self.assertEqual(good_entry["candidate"]["commit"], SHA_B)
        self.assertFalse(good_entry["candidate"]["reviewed"])
        self.assertIn("last_checked", good_entry)
        self.assertFalse(good_entry["drift"])

    def test_later_failure_does_not_undo_earlier_success(self):
        """The mirror image: the failing plugin sorts last."""
        good = self.make_plugin("aaa-reachable")
        bad = self.make_plugin("zzz-unreachable")
        self.write_multi_registry({"aaa-reachable": good, "zzz-unreachable": bad})

        def resolver(plugin_id):
            if plugin_id == "zzz-unreachable":
                raise og.GuardError("unreachable")
            return SHA_B

        _out, order = self.run_check_resolving(resolver)

        self.assertEqual(order, ["aaa-reachable", "zzz-unreachable"])
        good_entry = self.entry("aaa-reachable")
        self.assertEqual(good_entry["candidate"]["commit"], SHA_B)
        self.assertIn("last_checked", good_entry)
        self.assertNotIn("last_checked", self.entry("zzz-unreachable"))

    def test_successful_poll_discovers_candidate_and_stamps_last_checked(self):
        """The ordinary path, asserted directly rather than only by contrast."""
        target = self.make_plugin()
        self.write_registry(og.tree_digest(target))

        _out, order = self.run_check_resolving(lambda pid: SHA_B)

        self.assertEqual(order, ["demo"])
        entry = self.entry()
        self.assertEqual(entry["candidate"]["commit"], SHA_B)
        self.assertFalse(entry["candidate"]["reviewed"])
        self.assertIsNone(entry["candidate"]["report"])
        self.assertIn("last_checked", entry)
        self.assertFalse(entry["drift"])

    def test_successful_poll_at_tip_clears_candidate_and_stamps_last_checked(self):
        """Upstream back at the pin: the stale candidate goes, the stamp stays."""
        target = self.make_plugin()
        self.write_registry(og.tree_digest(target))
        reg = og.load_registry()
        reg["plugins"]["demo"]["candidate"] = {
            "commit": SHA_B, "seen_at": og.now_iso(),
            "reviewed": False, "report": None, "diff": None}
        og.save_registry(reg)

        self.run_check_resolving(lambda pid: SHA_A)

        entry = self.entry()
        self.assertIsNone(entry["candidate"])
        self.assertIn("last_checked", entry)

    def test_candidate_untouched_when_remote_fails(self):
        """Nothing was learned about upstream, so the pending candidate stands."""
        target = self.make_plugin()
        self.write_registry(og.tree_digest(target))
        reg = og.load_registry()
        reg["plugins"]["demo"]["candidate"] = {
            "commit": SHA_B, "seen_at": og.now_iso(),
            "reviewed": True, "report": "audited", "diff": None}
        og.save_registry(reg)

        self.run_check_offline()

        candidate = self.entry()["candidate"]
        self.assertIsNotNone(candidate, "a failed poll must not discard the candidate")
        self.assertEqual(candidate["commit"], SHA_B)
        self.assertTrue(candidate["reviewed"])

    def test_failed_poll_does_not_stamp_last_checked(self):
        """`summary` must not show a plugin as freshly polled after a failure."""
        target = self.make_plugin()
        self.write_registry(og.tree_digest(target))

        self.run_check_offline()

        self.assertNotIn("last_checked", self.entry())


class TestRollbackRestoresReport(GuardTestCase):
    """The report has to travel with the commit it audited."""

    def rollback_to(self, history, to=None):
        """cmd_rollback with fetch/install stubbed: no network, no file surgery."""
        target = self.make_plugin()
        og.REGISTRY_PATH.parent.mkdir(parents=True, exist_ok=True)
        og.save_registry({"version": og.REGISTRY_VERSION, "plugins": {"demo": {
            "remote": "https://github.com/x/demo", "ref": "refs/heads/main",
            "approved_commit": SHA_B, "approved_at": og.now_iso(),
            "approved_by": "test", "tree_digest": og.tree_digest(target),
            "drift": False, "candidate": None,
            "report": "audit of the NEWER commit b", "history": history}}})

        real_fetch, real_install = og.fetch_commit, og.install_pinned
        og.fetch_commit = lambda url, sha, dest: Path(dest).mkdir(parents=True, exist_ok=True)
        og.install_pinned = lambda pid, tree: "v2:" + "c" * 64
        self.addCleanup(lambda: setattr(og, "fetch_commit", real_fetch))
        self.addCleanup(lambda: setattr(og, "install_pinned", real_install))

        out = io.StringIO()
        real_out, sys.stdout = sys.stdout, out
        try:
            rc = og.cmd_rollback(types.SimpleNamespace(id="demo", to=to, list=False, yes=True))
        finally:
            sys.stdout = real_out
        self.assertEqual(rc, 0)
        return self.entry()

    def test_rollback_restores_the_historical_report(self):
        entry = self.rollback_to([{
            "commit": SHA_A, "replaced_at": og.now_iso(),
            "report": "audit of commit a", "tree_digest": "v2:" + "a" * 64}])
        self.assertEqual(entry["approved_commit"], SHA_A)
        self.assertEqual(entry["report"], "audit of commit a")

    def test_rollback_clears_report_when_history_item_had_explicit_none(self):
        """Absent must win over stale: no report is safer than the wrong report."""
        entry = self.rollback_to([{
            "commit": SHA_A, "replaced_at": og.now_iso(),
            "report": None, "tree_digest": "v2:" + "a" * 64}])
        self.assertEqual(entry["approved_commit"], SHA_A)
        self.assertIsNone(entry["report"])

    def test_rollback_clears_report_when_history_item_omits_the_key(self):
        """The realistic shape: history written by an older build, or by a pin
        that never had a report, has no "report" key at all — distinct from a
        key explicitly set to None, and the case a .get() default could hide."""
        item = {"commit": SHA_A, "replaced_at": og.now_iso(),
                "tree_digest": "v2:" + "a" * 64}
        self.assertNotIn("report", item)

        entry = self.rollback_to([item])

        self.assertEqual(entry["approved_commit"], SHA_A)
        self.assertIn("report", entry, "the key must be written, not left stale")
        self.assertIsNone(entry["report"])

    def test_rollback_report_never_belongs_to_the_commit_left_behind(self):
        for report in ("audit of commit a", None):
            with self.subTest(report=report):
                entry = self.rollback_to([{
                    "commit": SHA_A, "replaced_at": og.now_iso(),
                    "report": report, "tree_digest": "v2:" + "a" * 64}])
                self.assertNotEqual(entry["report"], "audit of the NEWER commit b")

    def test_explicit_target_selects_that_items_report(self):
        sha_c = "c" * 40
        entry = self.rollback_to(
            [{"commit": SHA_A, "replaced_at": og.now_iso(), "report": "audit of a"},
             {"commit": sha_c, "replaced_at": og.now_iso(), "report": "audit of c"}],
            to=SHA_A)
        self.assertEqual(entry["approved_commit"], SHA_A)
        self.assertEqual(entry["report"], "audit of a")

    def test_the_commit_left_behind_keeps_its_report_in_history(self):
        entry = self.rollback_to([{
            "commit": SHA_A, "replaced_at": og.now_iso(), "report": "audit of commit a"}])
        rolled_from = [h for h in entry["history"] if h["commit"] == SHA_B]
        self.assertEqual(len(rolled_from), 1)
        self.assertEqual(rolled_from[0]["report"], "audit of the NEWER commit b")


class TestCodexFailsClosed(GuardTestCase):
    """Codex's read-only sandbox is documented but unverified for --add-dir.

    The hardening flags are consumed as guarantees, so an inferred one has to be
    recorded as absent; that is what keeps codex out of automatic selection.
    """

    def setUp(self):
        super().setUp()
        self.tree = self.tmp / "tree"
        self.tree.mkdir()
        (self.tree / "f.txt").write_text("hi")

    def installed(self, *names):
        og.shutil.which = lambda b: ("/usr/bin/" + b) if b in names else None

    def audit(self, agent=None, allow=False):
        report, ok, _q, used = og.run_ai_audit(
            self.tree, "demo", SHA_B, None, None, agent=agent, allow_unsafe=allow)
        return ok, used, report

    def test_unconfirmed_guarantees_are_recorded_as_false(self):
        hardening = og.AGENT_PROFILES["codex"]["hardening"]
        self.assertFalse(hardening["read_only_enforced"])
        self.assertFalse(hardening["network_blocked"])

    def test_codex_is_unsafe(self):
        self.assertIn("codex", og.UNSAFE_AGENTS)

    def test_codex_is_never_auto_selected(self):
        self.installed("codex")
        ok, used, report = self.audit()
        self.assertFalse(ok)
        self.assertIsNone(used, "codex must not be picked automatically")
        self.assertIn("codex is installed", report)

    def test_codex_named_alone_is_refused(self):
        """ok=False is the refusal; the name comes back only to say what was refused
        (and reaching the CLI would have tripped the subprocess stub)."""
        self.installed("codex")
        ok, _used, report = self.audit(agent="codex")
        self.assertFalse(ok)
        self.assertIn("--allow-unsafe-agent", report)
        self.assertIn("does not have confirmed read-only confinement", report)

    def test_refusal_wording_does_not_overstate_the_gap(self):
        """Codex's confinement is unverified, not proven impossible. The refusal
        must not assert an exposure that has not been demonstrated."""
        self.installed("codex")
        _ok, _used, report = self.audit(agent="codex")
        self.assertIn("may let the reviewed repository run commands", report)
        for overstatement in ("cannot be confined", "would let"):
            self.assertNotIn(overstatement, report)

    def test_unavailable_message_wording_does_not_overstate_the_gap(self):
        self.installed("codex")
        _ok, _used, report = self.audit()
        self.assertIn("does not have confirmed read-only confinement", report)
        for overstatement in ("cannot be confined", "would let"):
            self.assertNotIn(overstatement, report)

    def test_allow_unsafe_agent_help_is_accurate(self):
        parser = og.build_parser()
        help_text = parser.format_help()
        action = next(
            a for a in parser._subparsers._group_actions[0].choices["review"]._actions
            if a.dest == "allow_unsafe_agent")
        self.assertIn("without confirmed read-only confinement", action.help)
        self.assertIn("may then let", action.help)
        self.assertNotIn("cannot be confined", action.help)
        self.assertIsNotNone(help_text)

    def test_codex_requires_both_the_name_and_the_override(self):
        self.installed("codex")
        with self.assertRaises(SubprocessLaunched):
            self.audit(agent="codex", allow=True)

    def test_override_alone_does_not_auto_select_codex(self):
        self.installed("codex")
        ok, used, _ = self.audit(allow=True)
        self.assertFalse(ok)
        self.assertIsNone(used)

    def test_codex_adapter_is_still_supported(self):
        """Failing closed is a gate, not a removal."""
        self.assertIn("codex", og.AGENT_PROFILES)
        self.assertIn("codex", og.AGENT_PREFERENCE_ORDER)
        self.assertTrue(callable(og.AGENT_PROFILES["codex"]["build_argv"]))

    def test_claude_still_auto_selects_over_codex(self):
        self.installed("claude", "codex")
        captured = {}

        def capture(*args, **kwargs):
            captured["argv"] = args[0] if args else kwargs.get("args")
            raise SubprocessLaunched("stop here")

        og.subprocess.run = capture
        self.addCleanup(lambda: setattr(og.subprocess, "run", _deny_subprocess))
        with self.assertRaises(SubprocessLaunched):
            self.audit()
        self.assertEqual(captured["argv"][0], "claude")


class TestInstallTimerFailsLoudly(GuardTestCase):
    """A timer that silently failed to enable means no unattended checking.

    systemctl is never actually invoked here; the stub records argv and returns
    whatever the case under test needs.
    """

    def setUp(self):
        super().setUp()
        self.calls = []
        self.widget_calls = 0
        self._real_widget = og.install_bar_widget

        def fake_widget():
            self.widget_calls += 1
            return (True, "widget installed")

        og.install_bar_widget = fake_widget
        self.addCleanup(lambda: setattr(og, "install_bar_widget", self._real_widget))

    def stub_systemctl(self, results):
        """results: list of (returncode, stderr) per systemctl call, in order."""
        def fake_run(argv, **kwargs):
            self.calls.append(list(argv))
            self.assertEqual(argv[0], "systemctl", "only systemctl should be run here")
            self.assertTrue(kwargs.get("capture_output"), "stderr must be captured")
            rc, stderr = results[len(self.calls) - 1]
            return subprocess_result(argv, rc, stderr)

        og.subprocess.run = fake_run
        self.addCleanup(lambda: setattr(og.subprocess, "run", _deny_subprocess))

    def run_install(self):
        out = io.StringIO()
        real_out, sys.stdout = sys.stdout, out
        try:
            rc = og.cmd_install_timer(types.SimpleNamespace())
        finally:
            sys.stdout = real_out
        return rc, out.getvalue()

    def run_install_expecting_failure(self):
        """Capture stdout *and* the exception separately.

        Asserting on stdout inside `with assertRaises(...)` after the raising
        call is unreachable — the exception leaves the block before the
        assertion runs, so such a test passes no matter what was printed.
        """
        out = io.StringIO()
        real_out, sys.stdout = sys.stdout, out
        try:
            og.cmd_install_timer(types.SimpleNamespace())
        except og.GuardError as exc:
            return exc, out.getvalue()
        finally:
            sys.stdout = real_out
        self.fail("cmd_install_timer returned normally; expected GuardError")

    def test_success_path_enables_the_timer(self):
        self.stub_systemctl([(0, ""), (0, "")])
        rc, out = self.run_install()
        self.assertEqual(rc, 0)
        self.assertIn("Installed and enabled", out)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.calls[0][:3], ["systemctl", "--user", "daemon-reload"])
        self.assertIn("enable", self.calls[1])

    def test_daemon_reload_failure_raises(self):
        self.stub_systemctl([(1, "Failed to connect to bus")])
        with self.assertRaises(og.GuardError) as cm:
            self.run_install()
        self.assertIn("reload the systemd user manager", str(cm.exception))
        self.assertEqual(len(self.calls), 1, "must not try to enable after a failed reload")

    def test_enable_failure_raises(self):
        self.stub_systemctl([(0, ""), (1, "Unit omarchy-guard-check.timer not found")])
        with self.assertRaises(og.GuardError) as cm:
            self.run_install()
        self.assertIn("enable the omarchy-guard-check timer", str(cm.exception))

    def test_failure_never_claims_success(self):
        """stdout is captured independently of the exception, so the 'not printed'
        half of this assertion actually executes."""
        self.stub_systemctl([(0, ""), (2, "boom")])

        exc, out = self.run_install_expecting_failure()

        self.assertIn("NOT", str(exc), "must say the timer is not enabled")
        self.assertNotIn("Installed and enabled", out)
        self.assertNotIn("Status:", out)

    def test_widget_install_runs_once_on_success(self):
        self.stub_systemctl([(0, ""), (0, "")])
        rc, _out = self.run_install()
        self.assertEqual(rc, 0)
        self.assertEqual(self.widget_calls, 1)

    def test_widget_install_skipped_after_daemon_reload_failure(self):
        """Nothing downstream of the failed step may run."""
        self.stub_systemctl([(1, "Failed to connect to bus")])
        self.run_install_expecting_failure()
        self.assertEqual(self.widget_calls, 0)

    def test_widget_install_skipped_after_enable_failure(self):
        self.stub_systemctl([(0, ""), (1, "Unit not found")])
        self.run_install_expecting_failure()
        self.assertEqual(self.widget_calls, 0)

    def test_surfaced_stderr_is_sanitized(self):
        """systemctl stderr is subprocess output, not trusted terminal text."""
        self.stub_systemctl([(1, f"boom{ESC}[2Jcleared")])
        exc, _out = self.run_install_expecting_failure()
        message = str(exc)
        self.assertNotIn(ESC, message)
        self.assertIn("boom", message)

    def test_surfaced_stderr_is_length_bounded(self):
        """A subprocess can emit unbounded stderr; the error text must not.

        The tail marker proves truncation happened rather than the message
        merely being long, and the escape proves sanitising survives it.
        """
        tail = "TAIL_MARKER_SHOULD_NOT_APPEAR"
        noisy = f"HEAD_MARKER{ESC}[2J" + ("x" * 5000) + tail
        self.stub_systemctl([(0, ""), (1, noisy)])

        exc, _out = self.run_install_expecting_failure()
        message = str(exc)

        self.assertNotIn(ESC, message, "control characters must be stripped")
        self.assertNotIn(tail, message, "stderr must be truncated, not echoed whole")
        self.assertIn("HEAD_MARKER", message, "the useful head of stderr should survive")
        # The bound applies to the interpolated stderr, not the whole sentence.
        # safe_text keeps `limit` characters and appends "…" to mark the cut, so
        # 500 content characters render as 501.
        systemctl_line = message.split("systemctl: ", 1)[1]
        self.assertEqual(len(systemctl_line), 501)
        self.assertTrue(systemctl_line.endswith("…"), "truncation must be visible")
        self.assertEqual(len(systemctl_line.rstrip("…")), 500)
        self.assertLess(len(message), 1000, "the whole error must stay readable")

    def test_exit_code_is_reported(self):
        self.stub_systemctl([(0, ""), (5, "")])
        exc, _out = self.run_install_expecting_failure()
        self.assertIn("exited 5", str(exc))


def subprocess_result(argv, returncode, stderr=""):
    return types.SimpleNamespace(args=argv, returncode=returncode,
                                 stdout="", stderr=stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
