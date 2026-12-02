"""Tests for the 0.1.0a3 additions: smarter grant refusal (junctions, own state folder, more secrets), optional read-only
grants, suggest_ro, secret-file scan, tamper watch, and the shared container (reuse=True). Any OS, fake Win32 layer."""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import mshbox  # noqa: E402
from test_orchestration import Base, FakeWin32, HOME  # noqa: E402

SYSDIRS = ["C:\\Windows", "C:\\Program Files", "C:\\Program Files (x86)"]


class SmarterRefusalTests(unittest.TestCase):
    def test_new_secret_locations_refused(self):
        for rel in (".mshcode", ".mshcode\\config.json", ".claude", ".gitconfig", ".pypirc", ".cargo\\credentials.toml",
                    "AppData\\Roaming\\Code\\User", "AppData\\Roaming\\Slack", "AppData\\Roaming\\Microsoft\\Vault"):
            with self.subTest(rel=rel):
                self.assertIsNotNone(mshbox.forbidden_grant(HOME + "\\" + rel, HOME))

    def test_toolchain_folders_still_allowed(self):
        for rel in (".cargo\\bin", ".rustup", "AppData\\Local\\Programs\\Python\\Python311", "AppData\\Roaming\\npm"):
            with self.subTest(rel=rel):
                self.assertIsNone(mshbox.forbidden_grant(HOME + "\\" + rel, HOME))

    def test_own_state_folder_refused(self):
        prot = (HOME + "\\AppData\\Local\\mshbox",)
        self.assertIsNotNone(mshbox.forbidden_grant(HOME + "\\AppData\\Local\\mshbox\\journal", HOME, prot))
        self.assertIsNotNone(mshbox.forbidden_grant(HOME + "\\AppData\\Local\\mshbox", HOME, prot))
        self.assertIsNone(mshbox.forbidden_grant("C:\\work", HOME, prot))

    def plan(self, rw, real=mshbox.real_norm, **kw):
        return mshbox.plan_grants(rw, kw.pop("ro", ()), kw.pop("exe_dir", "C:\\Windows\\System32"), kw.pop("cwd", rw[0] if rw else "C:\\w"),
                                  HOME, SYSDIRS, lambda p: True, lambda p: True, real=real, **kw)

    def test_junction_into_secrets_is_refused(self):
        real = lambda p: mshbox.norm_path(HOME + "\\.ssh") if mshbox.path_key(p) == mshbox.path_key("C:\\work\\link") else mshbox.norm_path(p)
        with self.assertRaises(mshbox.SandboxError) as cm:
            self.plan(["C:\\work\\link"], real=real)
        self.assertIn("->", str(cm.exception))

    def test_grant_lands_on_the_resolved_target(self):
        real = lambda p: "D:\\real\\proj" if mshbox.path_key(p) == mshbox.path_key("C:\\work\\link") else mshbox.norm_path(p)
        g = self.plan(["C:\\work\\link"], real=real, cwd="D:\\real\\proj")
        self.assertEqual([x["path"] for x in g], ["D:\\real\\proj"])

    def test_protect_blocks_state_folder(self):
        with self.assertRaises(mshbox.SandboxError):
            self.plan([HOME + "\\AppData\\Local\\mshbox\\journal"], protect=(HOME + "\\AppData\\Local\\mshbox",))


class OptionalGrantTests(unittest.TestCase):
    def plan(self, rw, ro_opt, exists=lambda p: True, **kw):
        return mshbox.plan_grants(rw, (), "C:\\Windows\\System32", kw.pop("cwd", rw[0]), HOME, SYSDIRS, lambda p: True, exists, ro_opt=ro_opt, **kw)

    def test_optional_grants_are_marked(self):
        g = self.plan(["C:\\work\\proj"], ["C:\\tools\\bin"])
        self.assertEqual([x.get("optional") for x in g if x["path"] == "C:\\tools\\bin"], [True])

    def test_missing_or_forbidden_optional_is_skipped_not_fatal(self):
        g = self.plan(["C:\\work\\proj"], [HOME + "\\.ssh", "C:\\nope"], exists=lambda p: p != "C:\\nope")
        self.assertEqual([x["path"] for x in g], ["C:\\work\\proj"])

    def test_required_forbidden_still_fatal(self):
        with self.assertRaises(mshbox.SandboxError):
            mshbox.plan_grants([HOME + "\\.ssh"], (), "C:\\Windows\\System32", HOME + "\\.ssh", HOME, SYSDIRS, lambda p: True, lambda p: True)

    def test_optional_never_covers_required(self):
        # cwd sits in an optional folder only => not covered => refused (the command would have no guaranteed access)
        with self.assertRaises(mshbox.SandboxError):
            self.plan(["C:\\work\\proj"], ["C:\\other"], cwd="C:\\other\\sub")

    def test_optional_does_not_swallow_required_child(self):
        g = mshbox.plan_grants(["C:\\tools\\bin"], (), "C:\\Windows\\System32", "C:\\tools\\bin", HOME, SYSDIRS,
                               lambda p: True, lambda p: True, ro_opt=["C:\\tools"])
        self.assertIn(("C:\\tools\\bin", mshbox.MASK_RW), [(x["path"], x["mask"]) for x in g])


class SuggestRoTests(unittest.TestCase):
    def run_(self, path_env, extra=(), root="C:\\work\\proj"):
        return mshbox.suggest_ro(path_env, extra, root, HOME, SYSDIRS, isdir=lambda p: p != "C:\\missing", sep=";")

    def test_filters(self):
        out = self.run_(";".join(['"C:\\tools\\git\\cmd"', "C:\\Windows\\System32", "C:\\Program Files\\nodejs", "C:\\work\\proj\\node_modules\\.bin",
                                  HOME + "\\.ssh", HOME + "\\AppData\\Local\\Microsoft\\WindowsApps", "C:\\missing", "C:\\tools\\git\\cmd", ""]),
                        extra=["D:\\py"])
        self.assertEqual(out, ["C:\\tools\\git\\cmd", "D:\\py"])

    def test_limit(self):
        env = ";".join("C:\\t\\%d" % i for i in range(30))
        self.assertEqual(len(self.run_(env)), 12)


class ScanAndWatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def touch(self, *parts):
        p = os.path.join(self.root, *parts)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write("x")
        return p

    def test_scan_finds_credentials_but_not_examples(self):
        a, b = self.touch(".env"), self.touch("keys", "id_rsa")
        self.touch(".env.example"), self.touch("keys", "id_rsa.pub"), self.touch("node_modules", "x", ".env"), self.touch("README.md")
        self.assertEqual(mshbox.scan_secrets([self.root]), sorted([a, b]))

    def test_scan_depth_and_budget_are_bounded(self):
        self.touch("a", "b", "c", "d", "e", "f", ".env")
        self.assertEqual(mshbox.scan_secrets([self.root]), [])
        t = iter(range(0, 1000))
        self.touch(".env")
        self.assertEqual(mshbox.scan_secrets([self.root], budget=0.5, clock=lambda: next(t)), [])   # clock jumps past the budget at once

    def test_scan_missing_root_is_quiet(self):
        self.assertEqual(mshbox.scan_secrets([os.path.join(self.root, "nope")]), [])

    def test_watch_detects_created_modified_deleted(self):
        cfg = self.touch(".git", "config")
        hook = self.touch(".git", "hooks", "pre-commit")
        before = mshbox.watch_snapshot([self.root])
        self.assertEqual(sorted(before), sorted([cfg, hook]))
        with open(cfg, "a") as f:
            f.write("[alias]\n")
        os.remove(hook)
        new = self.touch(".git", "hooks", "post-merge")
        self.touch(".vscode", "tasks.json")
        diff = mshbox.watch_diff(before, mshbox.watch_snapshot([self.root]))
        self.assertIn("modified: " + cfg, diff)
        self.assertIn("deleted: " + hook, diff)
        self.assertIn("created: " + new, diff)
        self.assertTrue(any(d.startswith("created:") and "tasks.json" in d for d in diff))

    def test_watch_unchanged_is_empty(self):
        self.touch(".git", "config")
        snap = mshbox.watch_snapshot([self.root])
        self.assertEqual(mshbox.watch_diff(snap, mshbox.watch_snapshot([self.root])), [])


class ParallelFake(FakeWin32):
    parallel_ok = True
    threads = None

    def add_ace(self, path, sid, mask, inherit):
        import threading
        import time
        time.sleep(0.05)                               # long enough that the pool must really use several workers
        (self.threads if self.threads is not None else []).append(threading.current_thread().name)
        super().add_ace(path, sid, mask, inherit)


class SharedBoxTests(Base):
    def setUp(self):
        super().setUp()
        self.addCleanup(mshbox.close_all)
        mshbox.close_all()

    def count(self, f, name):
        return len([c for c in f.calls if c[0] == name])

    def test_two_commands_share_one_container(self):
        f = self.fake()
        a = self.launch(f, reuse=True)
        a.wait(5)
        adds = self.count(f, "add_ace")
        b = self.launch(f, reuse=True)
        b.wait(5)
        self.assertEqual((self.count(f, "create_profile"), self.count(f, "add_ace")), (1, adds), "second command must not touch ACLs")
        self.assertEqual(a.sid, b.sid)
        self.assertEqual(self.count(f, "create_job"), 2, "every command still gets its own job")
        self.assertEqual(self.count(f, "remove_aces"), 0, "the box stays alive between commands")
        self.assertEqual(len(self.journal.read_all()), 1)

    def test_close_all_revokes_everything_once(self):
        f = self.fake()
        self.launch(f, reuse=True).wait(5)
        self.launch(f, reuse=True).wait(5)
        mshbox.close_all()
        mshbox.close_all()
        granted = sorted(c[1] for c in f.calls if c[0] == "add_ace")
        self.assertEqual(sorted(c[1] for c in f.calls if c[0] == "remove_aces"), granted)
        self.assertEqual(self.count(f, "delete_profile"), 1)
        self.assertEqual(self.journal.read_all(), [])

    def test_different_roots_get_different_boxes(self):
        f = self.fake()
        self.launch(f, reuse=True).wait(5)
        self.launch(f, reuse=True, rw=["C:\\work\\other"], cwd="C:\\work\\other").wait(5)
        self.assertEqual(self.count(f, "create_profile"), 2)

    def test_one_shot_is_unchanged_by_the_pool(self):
        f = self.fake()
        self.launch(f).wait(5)
        self.assertEqual(self.count(f, "delete_profile"), 1)
        self.assertEqual(self.journal.read_all(), [])

    def test_extend_adds_only_what_is_missing_and_journals_first(self):
        f = self.fake()
        seen = []
        orig = f.add_ace
        f.add_ace = lambda path, sid, mask, inherit: (seen.append((path, [g["path"] for _, r in self.journal.read_all() for g in r["grants"]])), orig(path, sid, mask, inherit))
        self.launch(f, reuse=True).wait(5)
        n = len(seen)
        with mock.patch.object(mshbox.shutil, "which", return_value="D:\\newtool\\t.exe"):
            self.launch(f, reuse=True, argv=["t"]).wait(5)
        self.assertEqual(len(seen) - n, 1)
        path, journaled = seen[-1]
        self.assertEqual(path, "D:\\newtool")
        self.assertIn("D:\\newtool", journaled, "the journal must list the new grant BEFORE its ACE exists")

    def test_failed_extend_throws_the_box_away(self):
        f = self.fake()
        self.launch(f, reuse=True).wait(5)
        f.fail = {"add_ace": True}
        with mock.patch.object(mshbox.shutil, "which", return_value="D:\\newtool\\t.exe"):
            with self.assertRaises(mshbox.SandboxError):
                self.launch(f, reuse=True, argv=["t"])
        self.assertEqual(self.count(f, "delete_profile"), 1, "fail closed: the half-extended box is torn down")
        f.fail = {}
        self.launch(f, reuse=True).wait(5)
        self.assertEqual(self.count(f, "create_profile"), 2, "the next command builds a fresh box")

    def test_close_kills_running_process(self):
        f = self.fake(wait_results=(0,))
        a = self.launch(f, reuse=True)
        a.wait(5)
        box = a.box
        box.procs.add(a)
        a._released = False
        mshbox.close_all()
        self.assertIn("terminate_job", f.names())

    def test_pool_is_bounded(self):
        f = self.fake()
        for i in range(5):
            d = "C:\\work\\p%d" % i
            self.launch(f, reuse=True, rw=[d], cwd=d).wait(5)
        self.assertLessEqual(len(mshbox._POOL), mshbox._POOL_MAX)
        self.assertEqual(self.count(f, "delete_profile"), 5 - len(mshbox._POOL))


class ParallelAndOptionalTests(Base):
    def test_parallel_grants_all_recorded_and_revoked(self):
        f = ParallelFake(self.journal)
        f.threads = []
        self.launch(f, ro=["C:\\Python311", "D:\\a", "D:\\b"]).wait(5)
        self.assertGreater(len(set(f.threads)), 1, "grants should run in several threads")
        self.assertNotIn("MainThread", f.threads)
        granted = sorted(c[1] for c in f.calls if c[0] == "add_ace")
        self.assertEqual(len(granted), 4)
        self.assertEqual(sorted(c[1] for c in f.calls if c[0] == "remove_aces"), granted)
        self.assertEqual(self.journal.read_all(), [])

    def test_parallel_failure_rolls_back_every_grant(self):
        f = ParallelFake(self.journal, fail={"add_ace": True})
        with self.assertRaises(mshbox.SandboxError):
            self.launch(f, ro=["C:\\Python311", "D:\\a", "D:\\b"])
        self.assertNotIn("spawn", f.names())
        self.assertEqual(len([c for c in f.calls if c[0] == "remove_aces"]), 4)
        self.assertEqual(self.journal.read_all(), [])

    def test_optional_grant_failure_is_a_warning_not_an_error(self):
        f = self.fake()
        orig = f.add_ace

        def add(path, sid, mask, inherit):
            if path == "D:\\tools":
                raise mshbox.SandboxError("denied")
            orig(path, sid, mask, inherit)
        f.add_ace = add
        p = self.launch(f, ro_optional=["D:\\tools"])
        p.wait(5)
        self.assertIn("spawn", f.names())
        self.assertTrue(any("D:\\tools" in w for w in p.warnings), p.warnings)

    def test_required_grant_failure_is_still_fatal(self):
        f = self.fake(fail={"add_ace": True})
        with self.assertRaises(mshbox.SandboxError):
            self.launch(f, ro_optional=["D:\\tools"])
        self.assertNotIn("spawn", f.names())

    def test_secret_scan_notes_reach_the_process(self):
        f = self.fake()
        with mock.patch.object(mshbox, "scan_secrets", return_value=["C:\\work\\proj\\.env"]):
            p = self.launch(f)
        p.wait(5)
        self.assertTrue(any(".env" in w for w in p.warnings))

    def test_tamper_is_reported_after_the_run(self):
        f = self.fake()
        snaps = iter([{"C:\\work\\proj\\.git\\config": (1, 1)}, {"C:\\work\\proj\\.git\\config": (2, 1)}])
        with mock.patch.object(mshbox, "watch_snapshot", side_effect=lambda roots: next(snaps)):
            p = self.launch(f)
            p.wait(5)
        self.assertEqual(p.tampered, ["modified: C:\\work\\proj\\.git\\config"])
        self.assertEqual(p.returncode, 0, "detection only: the exit code is the command's own")

    def test_state_folder_cannot_be_granted(self):
        f = self.fake()
        jd = mshbox.norm_path(self.journal.dir)
        with self.assertRaises(mshbox.SandboxError):
            self.launch(f, rw=[jd], cwd=jd)
        self.assertNotIn("create_profile", f.names())


if __name__ == "__main__":
    unittest.main()
