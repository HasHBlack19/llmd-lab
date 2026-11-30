import copy
import hashlib
import tempfile
import unittest
from pathlib import Path

from validate_evidence import BASE, STAGES, STOPS, AUTH, Invalid, load, validate, verify_artifacts


def h(label):
    return hashlib.sha256(label.encode()).hexdigest()


def fixture():
    source = {"sha": "a" * 40, "archive": h("archive"), "lock": h("lock"), "binary": h("binary")}
    env = {"boot": h("boot"), "guest": h("guest"), "cgroup": h("cgroup"),
           "uid": 1001, "metadata": h("env")}
    stages = []
    for name, checks in STAGES.items():
        row = {"stage": name, "status": "PASS", "reason": None,
               "authorization": h("auth-" + name) if name in AUTH else None,
               "checks": {k: {"ok": True, "evidence": h(name + k)} for k in checks},
               "stops": {}}
        for case in STOPS.get(name, ()):
            row["stops"][case] = {
                "state": "STOPPED_VERIFIED", "scope": h(case), "boot": env["boot"],
                "evidence": h(case + "-effect"), "observer": h(case + "-observer"),
                "observed_scope": h(case), "sealed_empty": True, "root_reaped": True,
                "cleanup": True, "independent": True}
        if name == "E":
            row.update(status="BLOCKED", reason="out_of_scope")
        stages.append(row)
    metrics = [{"run": h(str(i)), "metadata": h("metric-" + str(i)), "startup_ms": 1,
                "idle_ms": 60000, "idle_cpu_ms": 10, "rss_kib": [100] * 60,
                "polls": 10, "window_ms": 1000,
                "samples": [{"ms": 1, "status": "ok"} for _ in range(100)]}
               for i in range(3)]
    return {"schema": 1, "base": BASE, "source": source, "environment": env,
            "stages": stages, "metrics": metrics}, copy.deepcopy(source)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.doc, self.expected = fixture()

    def reject(self):
        with self.assertRaises(Invalid):
            validate(self.doc, self.expected)

    def stage(self, name):
        return next(r for r in self.doc["stages"] if r["stage"] == name)

    def test_valid_synthetic(self):
        self.assertTrue(validate(self.doc, self.expected))

    def test_source_mismatch(self):
        self.doc["source"]["sha"] = "b" * 40
        self.reject()

    def test_base_mismatch(self):
        self.doc["base"] = "b" * 40
        self.reject()

    def test_root(self):
        self.doc["environment"]["uid"] = 0
        self.reject()

    def test_boolean_uid(self):
        self.doc["environment"]["uid"] = True
        self.reject()

    def test_unknown_field_secret(self):
        self.doc["token"] = "synthetic"
        self.reject()

    def test_wrong_order(self):
        self.doc["stages"][0], self.doc["stages"][1] = self.doc["stages"][1], self.doc["stages"][0]
        self.reject()

    def test_missing_check(self):
        del self.stage("B_pty")["checks"]["durable_handoff"]
        self.reject()

    def test_failed_check(self):
        self.stage("A")["checks"]["sqlite_smoke"]["ok"] = False
        self.reject()

    def test_missing_auth(self):
        self.stage("B_pty")["authorization"] = None
        self.reject()

    def test_reused_auth(self):
        self.stage("B_file")["authorization"] = self.stage("B_pty")["authorization"]
        self.reject()

    def test_auth_as_observation(self):
        self.stage("B_file")["authorization"] = self.stage("A")["checks"]["sqlite_smoke"]["evidence"]
        self.reject()

    def test_wrong_scope(self):
        self.stage("B_pty")["stops"]["close"]["observed_scope"] = h("other")
        self.reject()

    def test_wrong_boot(self):
        self.stage("B_pty")["stops"]["close"]["boot"] = h("other")
        self.reject()

    def test_eof_not_stop(self):
        self.stage("B_pty")["stops"]["close"]["root_reaped"] = False
        self.reject()

    def test_same_observer_evidence(self):
        stop = self.stage("B_pty")["stops"]["close"]
        stop["observer"] = stop["evidence"]
        self.reject()

    def test_unknown_not_pass(self):
        self.stage("B_fault")["stops"]["timeout"]["state"] = "UNKNOWN"
        self.reject()

    def test_unknown_blocks_and_restore(self):
        row = self.stage("B_fault")
        row.update(status="FAIL", reason="unknown_stop")
        stop = row["stops"]["timeout"]
        stop.update(state="UNKNOWN", observer=None, observed_scope=None, sealed_empty=None,
                    root_reaped=None, cleanup=None, independent=None)
        self.reject()  # later attempted effects
        for name in ("C", "D", "P"):
            self.stage(name).update(status="BLOCKED", reason="unknown_stop",
                                    authorization=None, checks={}, stops={})
        self.doc["metrics"] = []
        self.assertTrue(validate(self.doc, self.expected))
        self.stage("restore").update(status="NOT_RUN", reason="not_attempted", checks={})
        self.reject()

    def test_not_run_explicit(self):
        for row in self.doc["stages"][:-1]:
            row.update(status="NOT_RUN", reason="not_attempted", authorization=None, checks={}, stops={})
        self.doc["metrics"] = []
        self.assertTrue(validate(self.doc, self.expected))

    def test_cloud_never_pass(self):
        self.stage("E").update(status="PASS", reason=None)
        self.reject()

    def test_missing_measurement(self):
        self.doc["metrics"].pop()
        self.reject()

    def test_timeout_not_hidden(self):
        self.doc["metrics"][0]["samples"][0]["status"] = "timeout"
        self.reject()

    def test_serial_duration(self):
        self.doc["metrics"][0]["window_ms"] = 1
        self.reject()

    def test_duplicate_json_key(self):
        with self.assertRaises(Invalid):
            load(b'{"x":1,"x":2}')

    def test_oversize_json(self):
        with self.assertRaises(Invalid):
            load(b" " * (512 * 1024 + 1))

    def test_nonfinite(self):
        with self.assertRaises(Invalid):
            load(b'{"x":NaN}')

    def test_artifact_hash(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / h("raw")
            path.write_bytes(b"raw")
            verify_artifacts(Path(folder), {h("raw")})
            path.write_bytes(b"wrong")
            with self.assertRaises(Invalid):
                verify_artifacts(Path(folder), {h("raw")})

    def test_artifact_symlink(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "actual").write_bytes(b"raw")
            (root / h("raw")).symlink_to(root / "actual")
            with self.assertRaises(OSError):
                verify_artifacts(root, {h("raw")})


if __name__ == "__main__":
    unittest.main()
