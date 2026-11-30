"""Production-path logic only. No systemd, root, or kernel effects in CI."""
import concurrent.futures
import json
import threading
import pathlib
import tempfile
import unittest
from unittest.mock import patch

import session_broker as j
import session_systemd as s


class SystemdSessionTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        state = patch.object(s, "STATE", pathlib.Path(tmp.name))
        state.start()
        self.addCleanup(state.stop)
        self.db = s.open_production(str(pathlib.Path(tmp.name) / "journal"), True)
        self.addCleanup(self.db.close)
        self.now, self.tick = j.wall(), max(j.mono(), 50000)
        wire = json.dumps({"request": {"protocol_version": {"major": 0, "minor": 2},
            "request_id": "r", "agent_id": "a", "job_id": "j", "deadline": self.now+10000,
            "operation": {"kind": "terminal_open", "payload": {"profile_id": "personal-shell",
            "rows": 24, "cols": 80, "ttl_ms": 5000}}},
            "lease": {"lease_id": "l", "fencing_token": 1, "expires_at": self.now+4000}}).encode().hex()
        _, sess, scope = j.dispatch(self.db, ["ALLOC", "actor", wire]).split()
        self.fields = ["actor", sess, scope, "boot", "broker", "policy", str(self.now),
                       str(self.tick), str(self.now+5000), str(self.tick+5000), wire]
        self.b = s.parse_binding(self.fields)
        self.db.execute("UPDATE records SET binding=?,state='ARMED' WHERE session=?",
                        (self.b["binding"], sess))
        self.db.execute("INSERT INTO scope_meta(session,inode,mem,tasks,cpu,seq,seen,seen_wall) VALUES(?,?,?,?,?,?,?,?)",
                        (sess, 1, 64*1024*1024, 8, 100, 1, self.tick, self.now))

    def next_wire(self):
        job = j.job(self.b["wire"])
        job["request"]["job_id"] = "j2"
        job["request"]["request_id"] = "r2"
        job["lease"]["lease_id"] = "l2"
        job["lease"]["fencing_token"] = 2
        return json.dumps(job).encode().hex()

    def test_allocation_requires_exact_verified_tombstone(self):
        backend = s.Backend(self.db)
        self.db.execute("UPDATE records SET state='STOPPED' WHERE session=?", (self.b["session"],))
        with self.assertRaises(ValueError):
            backend.dispatch(["ALLOC", "actor", self.next_wire()])
        self.db.execute("UPDATE records SET state='ARMED' WHERE session=?", (self.b["session"],))
        no_work = dict(LoadState="not-found", ActiveState="inactive", MainPID="0", Job="")
        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "kill_exact"), patch.object(s.finite, "populated", return_value=False), patch.object(s, "properties", return_value=no_work), patch.object(s, "stop_timer"), patch.object(s, "finish_slice"):
            self.assertEqual(backend.stop(self.b)[0], "STOPPED")
        with self.assertRaises(ValueError):
            backend.dispatch(["ALLOC", "actor", self.b["wire"]])
        with s.contextlib.closing(s.open_production(self.db.execute("PRAGMA database_list").fetchone()[2])) as restarted:
            reply, _ = s.Backend(restarted).dispatch(["ALLOC", "actor", self.next_wire()])
            self.assertTrue(reply.startswith("ALLOC "))
            self.assertNotIn(self.b["session"], reply)
            self.assertEqual(restarted.execute("SELECT COUNT(*) FROM records").fetchone()[0], 2)
            with self.assertRaises(ValueError):
                s.Backend(restarted).dispatch(["ALLOC", "actor", self.next_wire()])

    def test_concurrent_allocations_have_one_winner(self):
        backend = s.Backend(self.db)
        no_work = dict(LoadState="not-found", ActiveState="inactive", MainPID="0", Job="")
        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "kill_exact"), patch.object(s.finite, "populated", return_value=False), patch.object(s, "properties", return_value=no_work), patch.object(s, "stop_timer"), patch.object(s, "finish_slice"):
            backend.stop(self.b)
        first = self.next_wire()
        second = j.job(first)
        second["request"].update(request_id="r3", job_id="j3")
        second["lease"].update(lease_id="l3", fencing_token=3)
        path = self.db.execute("PRAGMA database_list").fetchone()[2]
        barrier = threading.Barrier(2)
        def attempt(wire):
            with s.contextlib.closing(s.open_production(path)) as db:
                barrier.wait(timeout=2)
                try:
                    return s.allocate(db, "actor", wire)
                except (ValueError, s.sqlite3.OperationalError):
                    return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, (first, json.dumps(second).encode().hex())))
        self.assertEqual(sum(r is not None for r in results), 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM records").fetchone()[0], 2)

    def test_two_successive_verified_stops(self):
        backend = s.Backend(self.db)
        no_work = dict(LoadState="not-found", ActiveState="inactive", MainPID="0", Job="")
        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "kill_exact"), patch.object(s.finite, "populated", return_value=False), patch.object(s, "properties", return_value=no_work), patch.object(s, "stop_timer"), patch.object(s, "finish_slice"):
            backend.stop(self.b)
            wire = self.next_wire()
            _, session, scope = s.allocate(self.db, "actor", wire).split()
            fields = self.fields.copy()
            fields[1:3] = [session, scope]
            fields[-1] = wire
            b = s.parse_binding(fields)
            path = pathlib.Path(self.db.execute("PRAGMA database_list").fetchone()[2]).parent
            lim = dict(mem=64*1024*1024, tasks=8, cpu=100)
            with patch.object(s, "local_id", return_value="boot"), patch.object(s, "generation", return_value="new-generation"), patch.object(s, "CG", path):
                with self.assertRaises(ValueError):
                    backend.bind(b, lim)
            child_path = path / s.scope_slice(b["scope"])
            def start_slice(*args):
                if args[0] == "start":
                    child_path.mkdir()
            with patch.object(s, "local_id", return_value="boot"), patch.object(s, "generation", return_value="broker"), patch.object(s, "CG", path), patch.object(s, "wall", return_value=self.now), patch.object(s, "mono", return_value=self.tick), patch.object(s.finite, "root_dir"), patch.object(s.finite, "finite_limits"), patch.object(s, "ctl", side_effect=start_slice), patch.object(s, "guard_identity", return_value="a"*32):
                self.assertEqual(backend.bind(b, lim)[0], "PREPARED")
                self.assertEqual(backend.stop(b)[0], "STOPPED")
            self.assertEqual(self.db.execute("SELECT COUNT(*) FROM verified_stops").fetchone()[0], 2)
            third = j.job(wire)
            third["request"].update(request_id="r3", job_id="j3")
            third["lease"].update(lease_id="l3", fencing_token=3)
            reply = s.allocate(self.db, "actor", json.dumps(third).encode().hex())
            self.assertTrue(reply.startswith("ALLOC "))
            self.assertNotIn(session, reply)

    def test_unknown_tombstone_never_releases(self):
        backend = s.Backend(self.db)
        self.db.execute("UPDATE records SET state='UNKNOWN' WHERE session=?", (self.b["session"],))
        no_work = dict(LoadState="not-found", ActiveState="inactive", MainPID="0", Job="")
        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "kill_exact"), patch.object(s.finite, "populated", return_value=False), patch.object(s, "properties", return_value=no_work), patch.object(s, "stop_timer"), patch.object(s, "finish_slice"):
            self.assertEqual(backend.stop(self.b)[0], "STOPPED")
        with self.assertRaises(ValueError):
            backend.dispatch(["ALLOC", "actor", self.next_wire()])

    def test_effect_parser_exact_scope_and_data(self):
        job = j.job(self.next_wire())
        job["request"]["operation"] = {"kind": "terminal_write", "payload": {
            "session_id": self.b["session"], "write_id": "w1",
            "data": {"encoding": "hex", "data": "ff00"}}}
        wire = lambda: json.dumps(job).encode().hex()
        self.assertEqual(s.followup(self.b, wire()), job)
        job["request"]["operation"]["payload"]["session_id"] = "foreign"
        with self.assertRaises(ValueError):
            s.followup(self.b, wire())

    def test_strict_open_and_followup_numbers(self):
        job = j.job(self.b["wire"])
        job["request"]["protocol_version"]["major"] = False
        with self.assertRaises(ValueError):
            j.job(json.dumps(job).encode().hex())
        job = j.job(self.next_wire())
        job["request"]["operation"] = {"kind": "terminal_read", "payload": {
            "session_id": self.b["session"], "cursor": 0, "max_bytes": 4}}
        raw = json.dumps(job).replace('"cursor": 0', '"cursor": -0')
        with self.assertRaises(ValueError):
            s.followup(self.b, raw.encode().hex())

    def test_effect_boundary_full_and_replay(self):
        backend = s.Backend(self.db)
        self.db.execute("UPDATE records SET state='RUNNING' WHERE session=?", (self.b["session"],))
        self.db.execute("UPDATE scope_meta SET handoff=1,released=1,attempted=1 WHERE session=?", (self.b["session"],))
        backend.terminals[self.b["session"]] = [123, 0, False]
        job = j.job(self.next_wire())
        job["request"]["operation"] = {"kind": "terminal_write", "payload": {
            "session_id": self.b["session"], "write_id": "w1",
            "data": {"encoding": "hex", "data": "ff00"}}}
        wire = lambda: json.dumps(job).encode().hex()
        with patch.object(backend, "observe"), patch.object(backend, "active", return_value=s.lookup(self.db, self.b)[1]), patch.object(backend, "clock", return_value=(self.now, self.tick)), patch.object(backend, "stop"), patch.object(s.os, "write", return_value=2) as effect:
            reply, _ = backend.effect(self.b, "actor", self.now+100, wire())
            self.assertTrue(reply.startswith("EFFECT r2 j2 l2 2 "))
            self.assertEqual(effect.call_count, 1)
            with self.assertRaises(s.sqlite3.IntegrityError):
                backend.effect(self.b, "actor", self.now+100, wire())
            self.assertEqual(effect.call_count, 1)
            self.assertEqual(s.lookup(self.db, self.b)[0]["state"], "UNKNOWN")

    def effect_setup(self, operation):
        backend = s.Backend(self.db)
        self.db.execute("UPDATE records SET state='RUNNING' WHERE session=?", (self.b["session"],))
        self.db.execute("UPDATE scope_meta SET handoff=1,released=1,attempted=1 WHERE session=?", (self.b["session"],))
        backend.terminals[self.b["session"]] = [123, 0, False]
        job = j.job(self.next_wire())
        job["request"]["operation"] = operation
        for obj, method, value in ((backend, "observe", None),
                                   (backend, "active", s.lookup(self.db, self.b)[1]),
                                   (backend, "stop", None)):
            mock = patch.object(obj, method, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)
        return backend, json.dumps(job).encode().hex()

    def test_partial_write_is_pending_and_quarantined(self):
        backend, wire = self.effect_setup({"kind": "terminal_write", "payload": {
            "session_id": self.b["session"], "write_id": "w1",
            "data": {"encoding": "hex", "data": "0102"}}})
        with patch.object(backend, "clock", return_value=(self.now, self.tick)), patch.object(s.os, "write", return_value=1) as effect:
            with self.assertRaises(ValueError):
                backend.effect(self.b, "actor", self.now+100, wire)
            self.assertEqual(effect.call_count, 1)
        self.assertIsNone(self.db.execute("SELECT outcome FROM effect_attempts").fetchone()[0])
        self.assertEqual(s.lookup(self.db, self.b)[0]["state"], "UNKNOWN")
        self.assertTrue(self.db.execute("SELECT 1 FROM quarantined").fetchone())

    def test_deadline_crossing_before_inner_resize(self):
        backend, wire = self.effect_setup({"kind": "terminal_resize", "payload": {
            "session_id": self.b["session"], "rows": 30, "cols": 90}})
        samples = [(self.now, self.tick), (self.now, self.tick), (self.now+100, self.tick+100)]
        with patch.object(backend, "clock", side_effect=samples), patch.object(s.fcntl, "ioctl") as effect:
            with self.assertRaises(ValueError):
                backend.effect(self.b, "actor", self.now+100, wire)
            effect.assert_not_called()
        self.assertEqual(s.lookup(self.db, self.b)[0]["state"], "UNKNOWN")

    def test_deadline_crossing_before_inner_write(self):
        backend, wire = self.effect_setup({"kind": "terminal_write", "payload": {
            "session_id": self.b["session"], "write_id": "w1",
            "data": {"encoding": "hex", "data": "0102"}}})
        samples = [(self.now, self.tick), (self.now, self.tick), (self.now+100, self.tick+100)]
        with patch.object(backend, "clock", side_effect=samples), patch.object(s.os, "write") as effect:
            with self.assertRaises(ValueError):
                backend.effect(self.b, "actor", self.now+100, wire)
            effect.assert_not_called()

    def test_lost_response_after_effect_retains_evidence(self):
        backend, wire = self.effect_setup({"kind": "terminal_read", "payload": {
            "session_id": self.b["session"], "cursor": 0, "max_bytes": 4}})
        with patch.object(backend, "clock", return_value=(self.now, self.tick)), patch.object(s.os, "read", return_value=b"\xff\x00"):
            reply, _ = backend.effect(self.b, "actor", self.now+100, wire)
        result = json.loads(bytes.fromhex(reply.split()[-1]))
        self.assertEqual(result["payload"]["data"]["data"], "ff00")
        self.assertEqual(result["payload"]["next_cursor"], 2)
        self.assertEqual(backend.dispatch(["AMBIGUOUS", *self.fields])[0], "UNKNOWN")
        self.assertEqual(s.lookup(self.db, self.b)[0]["state"], "UNKNOWN")
        self.assertTrue(self.db.execute("SELECT outcome FROM effect_attempts").fetchone()[0])
        with self.assertRaises(ValueError):
            backend.dispatch(["ALLOC", "actor", self.next_wire()])

    def test_revoked_between_attempt_and_syscall(self):
        backend, wire = self.effect_setup({"kind": "terminal_write", "payload": {
            "session_id": self.b["session"], "write_id": "w1",
            "data": {"encoding": "hex", "data": "0102"}}})
        m = s.lookup(self.db, self.b)[1]
        def guard_transition():
            self.db.execute("UPDATE records SET state='STOPPING' WHERE session=?", (self.b["session"],))
            return m
        # Simulate the stop state becoming visible immediately before the
        # second transaction's final guard. No actual syscall.
        active_calls = iter((lambda: m, guard_transition))
        with patch.object(backend, "active", side_effect=lambda *_: next(active_calls)()), patch.object(backend, "clock", return_value=(self.now, self.tick)), patch.object(s.os, "write") as effect:
            with self.assertRaises(ValueError):
                backend.effect(self.b, "actor", self.now+100, wire)
            effect.assert_not_called()

    def test_exact_binding_and_expiry(self):
        _, m = s.lookup(self.db, self.b)
        self.assertTrue(s.fresh(self.b, m, self.now, self.tick))
        self.assertFalse(s.fresh(self.b, m, self.now+4000, self.tick+4000))
        bad = self.fields.copy()
        bad[5] = "other"
        with self.assertRaises(ValueError):
            s.lookup(self.db, s.parse_binding(bad))

    def test_guard_latches_and_calls_kill(self):
        killed = []
        s.guardian_step(self.db, (self.now, self.tick), self.now+4000, self.tick+4000,
                        lambda b, m: True, lambda b, m: killed.append(b["scope"]))
        self.assertEqual(killed, [self.b["scope"]])
        self.assertEqual(s.lookup(self.db, self.b)[0]["state"], "STOPPING")

    def test_rollback_and_wrong_identity(self):
        for identity, now in ((True, self.now-1), (False, self.now)):
            killed = []
            s.guardian_step(self.db, (self.now, self.tick), now, self.tick,
                            lambda b, m: identity, lambda b, m: killed.append(b["scope"]))
            self.assertEqual(killed, [self.b["scope"]])

    def test_control_replay_and_handoff_do_not_extend(self):
        backend = s.Backend(self.db)
        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "generation", return_value="broker"), patch.object(backend, "clock", return_value=(self.now, self.tick)):
            self.assertEqual(backend.control(self.b, "AUTH", 2, "receipt", self.tick+30000, self.now+30000)[0], "CONTROL")
            _, m = s.lookup(self.db, self.b)
            seen = m["seen"]
            self.assertEqual(seen, self.tick)
            self.assertEqual(m["seen_wall"], self.now)
            with self.assertRaises(ValueError):
                backend.control(self.b, "AUTH", 3, "receipt", self.tick+30000, self.now+30000)
            self.assertEqual(s.lookup(self.db, self.b)[1]["seen"], seen)
            self.db.execute("UPDATE records SET state='RUNNING' WHERE session=?", (self.b["session"],))
            self.assertEqual(backend.control(self.b, "HANDOFF", 3)[0], "CONTROL")
            self.assertEqual(s.lookup(self.db, self.b)[1]["seen"], seen)

    def test_retained_auth_beyond_old_capacity(self):
        backend = s.Backend(self.db)
        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "generation", return_value="broker"), patch.object(backend, "clock", return_value=(self.now, self.tick)):
            for i in range(1300):
                self.assertEqual(backend.control(self.b, "AUTH", i+2, f"receipt-{i}",
                                                 self.tick+30000, self.now+30000)[0], "CONTROL")
            with self.assertRaises(ValueError):
                backend.control(self.b, "AUTH", 1302, "receipt-0",
                                self.tick+30000, self.now+30000)
            with patch.object(s, "MAX_AUTH_RECEIPTS", 1300):
                with self.assertRaises(ValueError):
                    backend.control(self.b, "AUTH", 1302, "new-receipt",
                                    self.tick+30000, self.now+30000)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM accepted_receipts").fetchone()[0], 1300)
        path = self.db.execute("PRAGMA database_list").fetchone()[2]
        with s.contextlib.closing(s.open_production(path)) as reopened:
            self.assertEqual(reopened.execute("SELECT COUNT(*) FROM accepted_receipts").fetchone()[0], 1300)

    def test_effect_capacity_and_stop_reserve(self):
        backend, wire = self.effect_setup({"kind": "terminal_write", "payload": {
            "session_id": self.b["session"], "write_id": "initial",
            "data": {"encoding": "hex", "data": "ff00"}}})
        job = j.strict_job_json(wire)
        with patch.object(backend, "clock", return_value=(self.now, self.tick)), patch.object(s.os, "write", return_value=2) as effect:
            for i in range(1050):
                job["request"].update(request_id=f"r-{i}", job_id=f"j-{i}")
                job["lease"].update(lease_id=f"l-{i}", fencing_token=i+2)
                job["request"]["operation"]["payload"]["write_id"] = f"w-{i}"
                backend.effect(self.b, "actor", self.now+100, json.dumps(job).encode().hex())
            self.assertEqual(effect.call_count, 1050)
            with patch.object(s, "JOURNAL_ADMISSION_BYTES", 1):
                job["request"].update(request_id="last-r", job_id="last-j")
                job["lease"].update(lease_id="last-l", fencing_token=2000)
                job["request"]["operation"]["payload"]["write_id"] = "last-w"
                with self.assertRaises(ValueError):
                    backend.effect(self.b, "actor", self.now+100, json.dumps(job).encode().hex())
            self.assertEqual(effect.call_count, 1050)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM effect_attempts").fetchone()[0], 1050)
        self.assertEqual(s.lookup(self.db, self.b)[0]["state"], "UNKNOWN")
        backend.stop.assert_called_once_with(self.b)

    def test_absolute_auth_boundaries_and_replay(self):
        backend = s.Backend(self.db)
        self.db.execute("UPDATE scope_meta SET seq=0,seen=0,seen_wall=0")
        self.db.execute("UPDATE records SET state='PREPARED'")
        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "generation", return_value="broker"), patch.object(backend, "clock", return_value=(self.now, self.tick)) as clock:
            def auth(seq, receipt, mono_end, wall_end):
                return backend.dispatch(["AUTH", *self.fields, str(seq), receipt, str(mono_end), str(wall_end)])
            for end in (self.tick-1, self.tick):
                with self.assertRaises(ValueError):
                    auth(1, "late", end, self.now+end-self.tick)
            with self.assertRaises(ValueError):
                backend.dispatch(["AUTH", *self.fields, "1", "legacy", "1000"])
            self.assertEqual(s.lookup(self.db, self.b)[1]["seq"], 0)
            self.assertEqual(self.db.execute("SELECT COUNT(*) FROM accepted_receipts").fetchone()[0], 0)
            self.assertEqual(auth(1, "first", self.tick+1, self.now+1)[0], "CONTROL")
            m = s.lookup(self.db, self.b)[1]
            self.assertEqual((m["seen"], m["seen_wall"]), (self.tick-29999, self.now-29999))
            for receipt, mono_end, wall_end in (
                    ("first", self.tick+30000, self.now+30000),
                    ("reordered", self.tick, self.now),
                    ("disagree", self.tick+100, self.now+200)):
                with self.assertRaises(ValueError):
                    auth(2, receipt, mono_end, wall_end)
            clock.return_value = (self.now+1, self.tick+1)
            with self.assertRaises(ValueError):
                auth(2, "renew", self.tick+30000, self.now+30000)
            self.assertEqual(s.lookup(self.db, self.b)[1]["seq"], 1)
            self.assertEqual(self.db.execute("SELECT COUNT(*) FROM accepted_receipts").fetchone()[0], 1)

    def test_auth_resamples_after_transaction_entry(self):
        # First AUTH has no earlier receipt that could independently deny it.
        self.db.execute("UPDATE scope_meta SET seq=0,seen=0,seen_wall=0")
        self.db.execute("UPDATE records SET state='PREPARED'")
        path = self.db.execute("PRAGMA database_list").fetchone()[2]
        waiting = threading.Event()
        clock = [self.now, self.tick]

        def attempt():
            with s.contextlib.closing(s.sqlite3.connect(path, timeout=1, isolation_level=None)) as db:
                db.row_factory = s.sqlite3.Row
                db.set_trace_callback(lambda sql: waiting.set() if sql == "BEGIN IMMEDIATE" else None)
                with self.assertRaises(ValueError):
                    s.Backend(db).control(self.b, "AUTH", 1, "delayed",
                                          self.tick+10, self.now+10)

        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "generation", return_value="broker"), patch.object(s.Backend, "clock", side_effect=lambda: tuple(clock)):
            self.db.execute("BEGIN IMMEDIATE")
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(attempt)
                try:
                    self.assertTrue(waiting.wait(1))
                    # Deadline crosses while the writer lock is still held.
                    clock[:] = [self.now+10, self.tick+10]
                finally:
                    self.db.execute("COMMIT")
                future.result(timeout=2)
        self.assertEqual(s.lookup(self.db, self.b)[1]["seq"], 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM accepted_receipts").fetchone()[0], 0)

    def test_auth_reordered_source_identity_and_latch(self):
        backend = s.Backend(self.db)
        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "generation", return_value="broker") as generation, patch.object(backend, "clock", return_value=(self.now, self.tick)):
            def auth(b):
                return backend.control(b, "AUTH", 2, "next", self.tick+30000, self.now+30000)
            with self.assertRaises(ValueError):
                backend.control(self.b, "AUTH", 2, "old", self.tick+29999, self.now+29999)
            fields = self.fields.copy()
            fields[3] = "oldboot"
            with self.assertRaises(ValueError):
                auth(s.parse_binding(fields))
            generation.return_value = "newbroker"
            with self.assertRaises(ValueError):
                auth(self.b)
            generation.return_value = "broker"
            s.latch_stop(self.b)
            with self.assertRaises(ValueError):
                auth(self.b)
        self.assertEqual(s.lookup(self.db, self.b)[1]["seq"], 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM accepted_receipts").fetchone()[0], 0)

    def test_auth_denies_clock_rollback_and_disagreement(self):
        backend = s.Backend(self.db)
        backend.clock_sample = (self.now, self.tick)
        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "generation", return_value="broker"):
            for now, tick in ((self.now-1, self.tick), (self.now+10, self.tick+1)):
                with patch.object(s, "wall", return_value=now), patch.object(s, "mono", return_value=tick):
                    with self.assertRaises(ValueError):
                        backend.control(self.b, "AUTH", 2, "next",
                                        self.tick+30000, self.now+30000)
        self.assertEqual(s.lookup(self.db, self.b)[1]["seq"], 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM accepted_receipts").fetchone()[0], 0)

    def test_observe_prepared_and_armed(self):
        backend = s.Backend(self.db)
        self.db.execute("UPDATE records SET state='PREPARED' WHERE session=?", (self.b["session"],))
        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "generation", return_value="broker"), patch.object(s, "guard_matches", return_value=True), patch.object(backend, "clock", return_value=(self.now, self.tick)), patch.object(s, "mono", return_value=self.tick), patch.object(s.finite, "populated", return_value=False), patch.object(s.finite, "finite_limits"), patch.object(s, "ctl", return_value="active"):
            self.assertEqual(backend.observe(self.b)[0], "PREPARED")
            self.db.execute("UPDATE records SET state='ARMED' WHERE session=?", (self.b["session"],))
            self.assertEqual(backend.observe(self.b)[0], "ARMED")
            self.db.execute("UPDATE scope_meta SET attempted=1 WHERE session=?", (self.b["session"],))
            with self.assertRaises(ValueError):
                backend.observe(self.b)

    def test_start_marker_precedes_os_effect_and_is_never_replayed(self):
        backend = s.Backend(self.db)
        def denied_openpty():
            r, m = s.lookup(self.db, self.b)
            self.assertEqual(r["state"], "STARTING")
            self.assertEqual(m["attempted"], 1)
            raise OSError("inert test failure")
        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "generation", return_value="broker"), patch.object(s, "guard_matches", return_value=True), patch.object(backend, "clock", return_value=(self.now, self.tick)), patch.object(s, "mono", return_value=self.tick), patch.object(s.finite, "populated", return_value=False), patch.object(s.finite, "finite_limits"), patch.object(s, "ctl", return_value="active"), patch.object(s.os, "openpty", side_effect=denied_openpty) as effect, patch.object(backend, "stop", side_effect=lambda b: s.seal(self.db, b)):
            with self.assertRaises(OSError):
                backend.start(self.b)
            self.assertEqual(s.lookup(self.db, self.b)[0]["state"], "STOPPING")
            with self.assertRaises(ValueError):
                backend.start(self.b)
            self.assertEqual(effect.call_count, 1)

    def test_transient_unit_without_pid_stays_ambiguous_and_never_retries(self):
        # A03-R2: timer is armed, transient service is loaded but MainPID=0.
        # No actual systemd, privileges, gate, or shell are used.
        backend = s.Backend(self.db)
        master, slave = s.os.pipe()
        unit = dict(LoadState="loaded", ActiveState="inactive", SubState="dead",
                    MainPID="0", Job="", InvocationID="",
                    Untrusted="credential-canary")
        ticks = iter((self.tick, self.tick, self.tick+1200))
        with patch.object(s, "scope_ok", return_value=True), \
             patch.object(s, "generation", return_value="broker"), \
             patch.object(s, "guard_matches", return_value=True), \
             patch.object(backend, "clock", return_value=(self.now, self.tick)), \
             patch.object(s, "mono", side_effect=lambda: next(ticks, self.tick+1200)), \
             patch.object(s.finite, "populated", return_value=False), \
             patch.object(s.finite, "finite_limits"), \
             patch.object(s, "ctl", return_value="active"), \
             patch.object(s.os, "openpty", return_value=(master, slave)), \
             patch("tty.setraw"), patch.object(s.fcntl, "ioctl"), \
             patch.object(s, "session_properties", return_value=[]), \
             patch.object(s.pwd, "getpwnam") as user, \
             patch.object(s.subprocess, "Popen") as launch, \
             patch.object(s, "properties", return_value=unit), \
             patch.object(s.time, "sleep"), \
             patch.object(s, "kill_exact") as kill, \
             patch.object(s.os, "write") as gate_write, \
             patch.object(s.sys, "stderr") as stderr:
            user.return_value.pw_uid = 997
            with self.assertRaises(ValueError):
                backend.start(self.b)
            r, m = s.lookup(self.db, self.b)
            self.assertEqual(r["state"], "STOPPING")
            self.assertEqual((m["attempted"], m["released"], m["invocation"]), (1, 0, ""))
            self.assertTrue(s.stopped_intent(self.b))
            self.assertIsNotNone(self.db.execute("SELECT 1 FROM quarantined WHERE session=?",
                                                (self.b["session"],)).fetchone())
            self.assertIsNone(self.db.execute("SELECT 1 FROM verified_stops").fetchone())
            with self.assertRaises(ValueError):
                backend.start(self.b)
            launch.assert_called_once()
            kill.assert_called_once()
            gate_write.assert_not_called()
            output = "".join(str(call.args[0]) for call in stderr.write.call_args_list)
            self.assertIn("event=start ", output)
            self.assertIn("LoadState=loaded ActiveState=inactive SubState=dead main_pid=zero", output)
            self.assertIn("event=start_cleanup", output)
            self.assertNotIn("credential-canary", output)
            self.assertNotIn(self.b["wire"], output)

    def test_failure_diagnostic_never_formats_exception_or_changes_result(self):
        with patch.object(s.sys, "stderr") as stderr:
            try:
                raise OSError("credential-canary")
            except OSError as error:
                s.failure_diagnostic("start", error)
            output = "".join(str(call.args[0]) for call in stderr.write.call_args_list)
            self.assertIn("failure=os@", output)
            self.assertNotIn("credential-canary", output)
            stderr.write.side_effect = OSError("unavailable journal")
            s.failure_diagnostic("start", ValueError("secret"))

    def test_stop_refuses_wrong_invocation(self):
        backend = s.Backend(self.db)
        self.db.execute("UPDATE scope_meta SET attempted=1, invocation=? WHERE session=?",
                        ("a"*32, self.b["session"]))
        v = dict(InvocationID="b"*32, LoadState="loaded", MainPID="0", ExecMainPID="1",
                 ExecMainCode="2", ActiveState="active", SubState="exited")
        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "kill_exact"), patch.object(s.finite, "populated", return_value=False), patch.object(s, "properties", return_value=v):
            with self.assertRaises(ValueError):
                backend.stop(self.b)
        self.assertEqual(s.lookup(self.db, self.b)[0]["state"], "STOPPING")

    def test_stalled_writer_does_not_prevent_signal(self):
        path = self.db.execute("PRAGMA database_list").fetchone()[2]
        other = s.sqlite3.connect(path, timeout=0, isolation_level=None)
        other.row_factory = s.sqlite3.Row
        self.addCleanup(other.close)
        self.db.execute("BEGIN IMMEDIATE")
        signals = []
        try:
            s.guardian_step(other, (self.now, self.tick), self.now+4000,
                            self.tick+4000, lambda *_: True,
                            lambda b, m: signals.append(b["scope"]))
            self.assertEqual(signals, [self.b["scope"]])
            self.assertTrue(s.stopped_intent(self.b))
        finally:
            self.db.execute("ROLLBACK")
        self.assertEqual(s.lookup(self.db, self.b)[0]["state"], "ARMED")

    def test_old_signal_cannot_reach_successor(self):
        root = s.STATE / "cg"
        root.mkdir()
        a = self.b
        backend = s.Backend(self.db)
        no_work = dict(LoadState="not-found", ActiveState="inactive", MainPID="0", Job="")
        def ctl(*args):
            if args[0] == "start":
                path = root / args[1]
                path.mkdir()
                (path / "cgroup.kill").write_text("0")
        with patch.object(s, "CG", root), patch.object(s, "local_id", return_value="boot"), patch.object(s, "generation", return_value="broker"), patch.object(s, "wall", return_value=self.now), patch.object(s, "mono", return_value=self.tick), patch.object(s, "ctl", side_effect=ctl), patch.object(s, "properties", return_value=no_work), patch.object(s, "stop_timer"), patch.object(s, "finish_slice"), patch.object(s, "guard_identity", return_value="a"*32), patch.object(s.finite, "root_dir"), patch.object(s.finite, "populated", return_value=False), patch.object(s.finite, "finite_limits"):
            ap = s.scope_path(a)
            ap.mkdir()
            (ap / "cgroup.kill").write_text("0")
            s.register_scope(a, ap.stat().st_ino)
            self.db.execute("UPDATE scope_meta SET inode=? WHERE session=?",
                            (ap.stat().st_ino, a["session"]))
            # Retain the old signal snapshot, then finish A and admit B
            # through the actual journal allocation and binding paths.
            old = s.seal(self.db, a)
            self.assertEqual(backend.stop(a)[0], "STOPPED")
            wire = self.next_wire()
            _, session, scope = s.allocate(self.db, "actor", wire).split()
            fields = self.fields.copy()
            fields[1:3] = [session, scope]
            fields[-1] = wire
            b = s.parse_binding(fields)
            lim = dict(mem=64*1024*1024, tasks=8, cpu=100)
            self.assertEqual(backend.bind(b, lim)[0], "PREPARED")
            bp = s.scope_path(b)
            s.kill_exact(a, old)
            self.assertEqual((ap / "cgroup.kill").read_text(), "1")
            self.assertEqual((bp / "cgroup.kill").read_text(), "0")
            self.assertEqual(s.lookup(self.db, b)[0]["state"], "PREPARED")
            (ap / "cgroup.kill").unlink()
            ap.rmdir()
            with self.assertRaises(OSError):
                s.kill_exact(a, old)
            self.assertEqual((bp / "cgroup.kill").read_text(), "0")

    def test_lost_allocation_restart_tombstone(self):
        self.db.execute("DELETE FROM scope_meta")
        self.db.execute("UPDATE records SET state='ALLOCATED',binding=NULL")
        path = self.db.execute("PRAGMA database_list").fetchone()[2]
        with patch.object(s, "properties", return_value={"LoadState": "not-found"}), patch.object(s, "slice_idle", return_value=True):
            with s.contextlib.closing(s.open_production(path)) as restarted:
                s.recover_unbound(restarted)
                row = restarted.execute("SELECT * FROM records").fetchone()
                self.assertTrue(s.cancelled_allocation(restarted, row))
                with self.assertRaises(ValueError):
                    s.allocate(restarted, "actor", self.b["wire"])
                reply = s.allocate(restarted, "actor", self.next_wire())
                self.assertNotIn(self.b["scope"], reply)

    def test_unbound_with_attempt_or_scope_is_not_cancelled(self):
        self.db.execute("UPDATE records SET state='ALLOCATED',binding=NULL")
        s.recover_unbound(self.db)
        self.assertTrue(self.db.execute("SELECT 1 FROM quarantined").fetchone())
        self.db.execute("DELETE FROM scope_meta")
        s.register_scope(self.b, 1)
        s.recover_unbound(self.db)
        self.assertTrue(self.db.execute("SELECT 1 FROM quarantined").fetchone())
        self.assertEqual(self.db.execute("SELECT state FROM records").fetchone()[0], "ALLOCATED")

    def test_fresh_wal_guard_reads_committed_authority_during_exclusive_writer(self):
        self.assertEqual(self.db.execute("PRAGMA journal_mode").fetchone()[0], "wal")
        self.assertEqual(self.db.execute("PRAGMA synchronous").fetchone()[0], 2)
        path = self.db.execute("PRAGMA database_list").fetchone()[2]
        other = s.sqlite3.connect(path, timeout=0, isolation_level=None)
        other.row_factory = s.sqlite3.Row
        self.addCleanup(other.close)
        self.db.execute("BEGIN EXCLUSIVE")
        killed = []
        try:
            self.db.execute("UPDATE scope_meta SET seq=seq+1 WHERE session=?",
                            (self.b["session"],))
            self.assertEqual(s.lookup(other, self.b)[1]["seq"], 1)
            with patch.object(s, "emergency_fallback") as fallback:
                s.guardian_step(other, (self.now, self.tick), self.now, self.tick,
                                lambda *_: True, lambda b, m: killed.append(b["scope"]))
                fallback.assert_not_called()
            self.assertEqual(killed, [])
            self.assertFalse(s.stopped_intent(self.b))
            # A stalled WAL writer cannot delay an independent expiry signal.
            s.guardian_step(other, (self.now, self.tick), self.now+4000, self.tick+4000,
                            lambda *_: True, lambda b, m: killed.append(b["scope"]))
            self.assertEqual(killed, [self.b["scope"]])
            self.assertTrue(s.stopped_intent(self.b))
        finally:
            self.db.execute("ROLLBACK")

    def test_exclusive_writer_fallback_uses_registered_scope(self):
        # Exercise genuine read failure in legacy rollback-journal mode.
        # Production provisioning uses WAL; fallback itself must still fail closed.
        self.assertEqual(self.db.execute("PRAGMA journal_mode=DELETE").fetchone()[0], "delete")
        root = s.STATE / "cg"
        root.mkdir()
        path = self.db.execute("PRAGMA database_list").fetchone()[2]
        other = s.sqlite3.connect(path, timeout=0, isolation_level=None)
        other.row_factory = s.sqlite3.Row
        self.addCleanup(other.close)
        with patch.object(s, "CG", root), patch.object(s, "local_id", return_value="boot"), patch.object(s, "ctl"):
            scope = s.scope_path(self.b)
            scope.mkdir()
            (scope / "cgroup.kill").write_text("0")
            s.register_scope(self.b, scope.stat().st_ino)
            self.db.execute("BEGIN EXCLUSIVE")
            try:
                s.guardian_step(other, (self.now, self.tick), self.now,
                                self.tick, lambda *_: True, s.kill_exact)
                self.assertEqual((scope / "cgroup.kill").read_text(), "1")
                self.assertTrue(s.stopped_intent(self.b))
            finally:
                self.db.execute("ROLLBACK")

    def test_cancelled_identity_and_capacity_are_retained(self):
        self.db.execute("DELETE FROM scope_meta")
        self.db.execute("UPDATE records SET state='ALLOCATED',binding=NULL")
        with patch.object(s, "properties", return_value={"LoadState": "not-found"}), patch.object(s, "slice_idle", return_value=True):
            s.recover_unbound(self.db)
        changed = j.job(self.b["wire"])
        changed["request"]["deadline"] += 1
        with self.assertRaises(ValueError):
            s.allocate(self.db, "other-actor", json.dumps(changed).encode().hex())
        with patch.object(s, "MAX_ALLOCATIONS", 1):
            with self.assertRaises(ValueError):
                s.allocate(self.db, "actor", self.next_wire())
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM cancelled_allocations").fetchone()[0], 1)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM verified_stops").fetchone()[0], 0)

    def test_revoke_signals_before_writer_lock(self):
        path = self.db.execute("PRAGMA database_list").fetchone()[2]
        other = s.sqlite3.connect(path, timeout=0, isolation_level=None)
        other.row_factory = s.sqlite3.Row
        self.addCleanup(other.close)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            with patch.object(s, "scope_ok", return_value=True), patch.object(s, "generation", return_value="broker"), patch.object(s, "wall", return_value=self.now), patch.object(s, "mono", return_value=self.tick), patch.object(s, "kill_exact") as kill:
                with self.assertRaises(ValueError):
                    s.Backend(other).revoke(self.b, 1)
                kill.assert_not_called()
                with self.assertRaises(s.sqlite3.OperationalError):
                    s.Backend(other).revoke(self.b, 2)
                self.assertEqual(kill.call_count, 1)
                self.assertEqual(kill.call_args[0][0]["binding"], self.b["binding"])
                self.assertTrue(s.stopped_intent(self.b))
        finally:
            self.db.execute("ROLLBACK")

    def live_binding(self, end=None):
        job = j.job(self.b["wire"])
        op = job["request"]["operation"]
        op["kind"] = "terminal_open_live"
        del op["payload"]["ttl_ms"]
        wire = json.dumps(job).encode().hex()
        fields = self.fields.copy()
        fields[8:10] = ["-", "-"] if end is None else [str(self.now+end), str(self.tick+end)]
        fields[-1] = wire
        b = s.parse_binding(fields)
        self.db.execute("UPDATE records SET wire=?,binding=?,state='RUNNING',expires=?,mono_end=?",
                        (wire, b["binding"], b["expires"], b["end"]))
        self.db.execute("UPDATE scope_meta SET attempted=1,released=1,handoff=0")
        return b, fields

    def test_live_exact_mode_and_legacy_denial(self):
        b, fields = self.live_binding()
        self.assertIsNone(b["expires"])
        self.assertEqual(b["opening_mono"], self.tick+4000)
        with self.assertRaises(ValueError):
            j.job(b["wire"])
        for ends in (["-", str(self.tick+4000)], ["0", "0"],
                     [str(self.now+4000), str(self.tick+4001)]):
            bad = fields.copy()
            bad[8:10] = ends
            with self.assertRaises(ValueError):
                s.parse_binding(bad)
        old = self.fields.copy()
        old[8:10] = ["-", "-"]
        with self.assertRaises(ValueError):
            s.parse_binding(old)

    def test_live_handoff_and_guard_beyond_five_minutes(self):
        b, _ = self.live_binding()
        backend = s.Backend(self.db)
        clock = [self.now, self.tick]
        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "generation", return_value="broker"), patch.object(backend, "clock", side_effect=lambda: tuple(clock)):
            backend.control(b, "HANDOFF", 2)
            for i in range(1, 33):
                old = tuple(clock)
                clock[:] = [self.now+i*10000, self.tick+i*10000]
                backend.control(b, "AUTH", i+2, f"live-{i}", clock[1]+30000, clock[0]+30000)
                s.guardian_step(self.db, old, *clock, lambda *_: True, lambda *_: self.fail("early stop"))
            with self.assertRaises(ValueError):
                backend.control(b, "AUTH", 35, "live-1", clock[1]+30000, clock[0]+30000)
            signals = []
            s.guardian_step(self.db, tuple(clock), clock[0]+30000, clock[1]+30000,
                            lambda *_: True, lambda b, m: signals.append(b["scope"]))
            self.assertEqual(signals, [b["scope"]])

    def test_live_opening_and_optional_end_exclusive(self):
        b, _ = self.live_binding(400000)
        self.assertFalse(s.within_lifetime(b, self.now+4000, self.tick+4000, False))
        self.assertTrue(s.within_lifetime(b, self.now+4000, self.tick+4000, True))
        self.assertFalse(s.within_lifetime(b, self.now+400000, self.tick+400000, True))
        self.assertFalse(s.within_lifetime(b, self.now+399999, self.tick+400000, True))

    def test_live_runtime_property_does_not_remove_gate_budget(self):
        properties = ["RuntimeMaxSec=4000ms", "TimeoutStartSec=4000ms",
                      "NoNewPrivileges=yes", "MemoryMax=64M"]
        with patch.object(s.finite, "properties", return_value=properties):
            self.assertEqual(s.session_properties({}, 4000, False), properties)
            self.assertEqual(s.session_properties({}, 4000, True), properties[1:])

    def test_ambiguous_writer_lock_signals_first(self):
        path = self.db.execute("PRAGMA database_list").fetchone()[2]
        other = s.sqlite3.connect(path, timeout=0, isolation_level=None)
        other.row_factory = s.sqlite3.Row
        self.addCleanup(other.close)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            with patch.object(s, "kill_exact") as kill:
                with self.assertRaises(s.sqlite3.OperationalError):
                    s.Backend(other).latch_effect(self.b)
                kill.assert_called_once()
                self.assertTrue(s.stopped_intent(self.b))
        finally:
            self.db.execute("ROLLBACK")

    def test_live_arm_has_no_opening_timer(self):
        b, _ = self.live_binding()
        self.db.execute("UPDATE records SET state='PREPARED'")
        self.db.execute("UPDATE scope_meta SET attempted=0,released=0")
        backend = s.Backend(self.db)
        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "generation", return_value="broker"), patch.object(s, "guard_matches", return_value=True), patch.object(backend, "clock", return_value=(self.now, self.tick)), patch.object(s.finite, "populated", return_value=False), patch.object(s.finite, "finite_limits"), patch.object(s.finite, "command") as command:
            self.assertEqual(backend.arm(b)[0], "ARMED")
            command.assert_not_called()
            self.db.execute("UPDATE records SET state='RUNNING'")
            self.db.execute("UPDATE scope_meta SET attempted=1,released=1")
            backend.control(b, "HANDOFF", 2)
        killed = []
        s.guardian_step(self.db, (self.now, self.tick), self.now+4000, self.tick+4000,
                        lambda *_: True, lambda b, m: killed.append(b["scope"]))
        self.assertEqual(killed, [])

    def test_live_optional_end_guard_stops_with_fresh_auth(self):
        b, _ = self.live_binding(10000)
        backend = s.Backend(self.db)
        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "generation", return_value="broker"), patch.object(backend, "clock", return_value=(self.now, self.tick)):
            backend.control(b, "HANDOFF", 2)
        killed = []
        s.guardian_step(self.db, (self.now, self.tick), self.now+10000, self.tick+10000,
                        lambda *_: True, lambda b, m: killed.append(b["scope"]))
        self.assertEqual(killed, [b["scope"]])

    def test_live_stale_auth_after_effect_commit_never_reports_success(self):
        b, _ = self.live_binding()
        self.db.execute("UPDATE scope_meta SET handoff=1")
        backend = s.Backend(self.db)
        backend.terminals[b["session"]] = [123, 0, False]
        job = s.opening_job(b["wire"])
        job["request"].update(request_id="live-r", job_id="live-j", deadline=self.now+60000,
                              operation={"kind": "terminal_write", "payload": {
                                  "session_id": b["session"], "write_id": "live-w",
                                  "data": {"encoding": "hex", "data": "ff00"}}})
        job["lease"].update(lease_id="live-l", fencing_token=2, expires_at=self.now+60000)
        samples = [(self.now, self.tick)] * 4 + [(self.now+30000, self.tick+30000)]
        with patch.object(backend, "observe"), patch.object(backend, "active", return_value=s.lookup(self.db, b)[1]), patch.object(backend, "clock", side_effect=samples), patch.object(backend, "stop"), patch.object(s, "kill_exact") as kill, patch.object(s.os, "write", return_value=2) as effect:
            with self.assertRaises(ValueError):
                backend.effect(b, "actor", self.now+60000, json.dumps(job).encode().hex())
            effect.assert_called_once()
            kill.assert_called_once()
        self.assertTrue(s.stopped_intent(b))
        self.assertTrue(self.db.execute("SELECT outcome FROM effect_attempts").fetchone()[0])
        self.assertTrue(self.db.execute("SELECT 1 FROM quarantined").fetchone())

    def test_opening_budget_is_not_runtime_budget(self):
        end, wall, start, lifetime = s.launch_budgets(self.b, self.now, self.tick)
        self.assertEqual((end, wall, start, lifetime),
                         (self.tick+4000, self.now+4000, 4000, 5000))
        with self.assertRaises(ValueError):
            s.launch_budgets(self.b, self.now+4000, self.tick+4000)
        with self.assertRaises(ValueError):
            s.launch_budgets(self.b, self.now+3999, self.tick+4000)
        with patch.object(s.finite, "properties", return_value=["RuntimeMaxSec=4000ms", "TimeoutStartSec=4000ms"]):
            self.assertEqual(s.session_properties({}, start, False, lifetime),
                             ["TimeoutStartSec=4000ms", "RuntimeMaxSec=5000ms"])

    def test_restart_partial_bind_recovers_exact_never_started_scope(self):
        self.db.execute("DELETE FROM scope_meta")
        self.db.execute("UPDATE records SET state='ALLOCATED',binding=NULL")
        self.db.execute("INSERT INTO bind_intents VALUES(?,?,?,?,?,?)",
                        (self.b["session"], self.b["binding"], "a"*32, 64*1024*1024, 8, 100))
        root = s.STATE / "cg"
        root.mkdir()
        with patch.object(s, "CG", root), patch.object(s, "local_id", return_value="boot"), patch.object(s.finite, "root_dir"), patch.object(s.finite, "populated", return_value=False), patch.object(s, "properties", return_value={"LoadState": "not-found"}):
            path = s.scope_path(self.b)
            path.mkdir()
            s.recover_unbound(self.db)
            row, meta = s.lookup(self.db, self.b)
            self.assertEqual(row["state"], "STOPPING")
            self.assertEqual(meta["inode"], path.stat().st_ino)
            self.assertFalse(meta["attempted"])
            self.assertTrue(s.stopped_intent(self.b))
            self.assertEqual(s.read_scope(s.scope_record(self.b["scope"]))[0]["binding"], self.b["binding"])
            with self.assertRaises(ValueError):
                s.allocate(self.db, "actor", self.next_wire())

    def test_restart_before_slice_creation_cancels_exact_allocation(self):
        self.db.execute("DELETE FROM scope_meta")
        self.db.execute("UPDATE records SET state='ALLOCATED',binding=NULL")
        self.db.execute("INSERT INTO bind_intents VALUES(?,?,?,?,?,?)",
                        (self.b["session"], self.b["binding"], "a"*32, 64*1024*1024, 8, 100))
        with patch.object(s, "local_id", return_value="boot"), patch.object(s, "properties", return_value={"LoadState": "not-found"}), patch.object(s, "slice_idle", return_value=True):
            s.recover_unbound(self.db)
        self.assertTrue(s.cancelled_allocation(self.db, self.db.execute("SELECT * FROM records").fetchone()))
        self.assertTrue(self.db.execute("SELECT 1 FROM bind_intents").fetchone())

    def test_stop_cleanup_retry_after_slice_removed(self):
        backend = s.Backend(self.db)
        no_work = dict(LoadState="not-found", ActiveState="inactive", MainPID="0", Job="")
        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "kill_exact") as kill, patch.object(s.finite, "populated", return_value=False), patch.object(s, "properties", return_value=no_work), patch.object(s, "stop_timer"), patch.object(s, "finish_slice", side_effect=[OSError("interrupted teardown"), None]):
            with self.assertRaises(OSError):
                backend.stop(self.b)
            self.assertEqual(s.lookup(self.db, self.b)[0]["state"], "STOPPING")
            self.assertEqual(self.db.execute("SELECT cleanup FROM stop_progress").fetchone()[0], 1)
            self.assertEqual(s.Backend(self.db).stop(self.b)[0], "STOPPED")
            self.assertEqual(s.Backend(self.db).stop(self.b)[0], "STOPPED")
            kill.assert_called_once()

    def test_unknown_invocation_remains_quarantined(self):
        self.db.execute("UPDATE scope_meta SET attempted=1")
        with patch.object(s, "scope_ok", return_value=True), patch.object(s, "kill_exact") as kill, patch.object(s.finite, "populated", return_value=False):
            with self.assertRaises(ValueError):
                s.Backend(self.db).stop(self.b)
            kill.assert_called_once()
        self.assertTrue(self.db.execute("SELECT 1 FROM quarantined").fetchone())
        self.assertFalse(self.db.execute("SELECT 1 FROM verified_stops").fetchone())

    def test_generation_stale_staging_and_replace_failure(self):
        generation = s.STATE / "generation"
        generation.write_text("a"*32+"\n")
        staged = s.STATE / "generation.next"
        staged.write_text("partial")
        with patch.object(s, "generation", side_effect=lambda: generation.read_text().strip()):
            with patch.object(s.os, "replace", side_effect=OSError("interrupted")):
                with self.assertRaises(OSError):
                    s.rotate_generation()
            self.assertEqual(generation.read_text().strip(), "a"*32)
            self.assertTrue(staged.exists())
            s.rotate_generation()
        self.assertNotEqual(generation.read_text().strip(), "a"*32)
        self.assertFalse(staged.exists())

    def test_guard_rechecks_auth_committed_after_snapshot(self):
        b, _ = self.live_binding()
        self.db.execute("UPDATE scope_meta SET handoff=1")
        changed = []
        def identity(*_):
            if not changed:
                changed.append(True)
                self.db.execute("UPDATE scope_meta SET seq=seq+1,seen=?,seen_wall=?",
                                (self.tick+29999, self.now+29999))
            return True
        s.guardian_step(self.db, (self.now, self.tick), self.now+30000, self.tick+30000,
                        identity, lambda *_: self.fail("stale snapshot stopped renewed authority"))
        self.assertFalse(s.stopped_intent(b))

    def test_restart_after_scope_record_before_binding_commit(self):
        self.db.execute("DELETE FROM scope_meta")
        self.db.execute("UPDATE records SET state='ALLOCATED',binding=NULL")
        self.db.execute("INSERT INTO bind_intents VALUES(?,?,?,?,?,?)",
                        (self.b["session"], self.b["binding"], "a"*32, 64*1024*1024, 8, 100))
        root = s.STATE / "cg"
        root.mkdir()
        with patch.object(s, "CG", root), patch.object(s, "local_id", return_value="boot"), patch.object(s.finite, "root_dir"), patch.object(s.finite, "populated", return_value=False), patch.object(s, "properties", return_value={"LoadState": "not-found"}):
            path = s.scope_path(self.b)
            path.mkdir()
            s.register_scope(self.b, path.stat().st_ino)
            original = s.scope_record(self.b["scope"]).read_bytes()
            s.recover_unbound(self.db)
            self.assertEqual(s.lookup(self.db, self.b)[0]["state"], "STOPPING")
            self.assertEqual(s.scope_record(self.b["scope"]).read_bytes(), original)

    def test_slice_teardown_checks_identity_and_absence(self):
        root = s.STATE / "cg"
        root.mkdir()
        with patch.object(s, "CG", root), patch.object(s, "local_id", return_value="boot"), patch.object(s.finite, "populated", return_value=False):
            path = s.scope_path(self.b)
            path.mkdir()
            inode = path.stat().st_ino
            s.register_scope(self.b, inode)
            with patch.object(s, "ctl") as ctl, patch.object(s, "slice_idle", return_value=True):
                with self.assertRaises(ValueError):
                    s.finish_slice(self.b, {"inode": inode+1})
                ctl.assert_not_called()
                with self.assertRaises(ValueError):
                    s.finish_slice(self.b, {"inode": inode})
                ctl.assert_called_once_with("stop", s.scope_slice(self.b["scope"]))
            with patch.object(s, "ctl", side_effect=lambda *_: path.rmdir()) as ctl, patch.object(s, "slice_idle", return_value=True):
                s.finish_slice(self.b, {"inode": inode})
                ctl.assert_called_once_with("stop", s.scope_slice(self.b["scope"]))
                s.finish_slice(self.b, {"inode": inode})
                self.assertEqual(ctl.call_count, 1)

    def test_acceptance_read_attempt_precedes_unlocked_accumulation(self):
        backend, wire = self.effect_setup({"kind": "terminal_read", "payload": {
            "session_id": self.b["session"], "cursor": 0, "max_bytes": 256}})
        chunks = iter([b"echo\r\nLL", b"MD_OK\r\n"])
        def read(fd, cap):
            self.assertFalse(self.db.in_transaction)
            self.assertIsNone(self.db.execute("SELECT outcome FROM effect_attempts").fetchone()[0])
            self.assertEqual(fd, 123)
            self.assertLessEqual(cap, 256)
            return next(chunks)
        with patch.object(backend, "clock", return_value=(self.now, self.tick)), patch.object(s.select, "poll"), patch.object(s.os, "read", side_effect=read) as effect:
            reply, _ = backend.effect(self.b, "actor", self.now+100, wire, acceptance=True)
        payload = json.loads(bytes.fromhex(reply.split()[-1]))["payload"]
        self.assertEqual(payload["data"]["data"], b"echo\r\nLLMD_OK\r\n".hex())
        self.assertEqual(payload["next_cursor"], len(b"echo\r\nLLMD_OK\r\n"))
        self.assertEqual(effect.call_count, 2)
        self.assertTrue(self.db.execute("SELECT outcome FROM effect_attempts").fetchone()[0])

    def test_acceptance_read_consumption_then_latch_is_unknown(self):
        backend, wire = self.effect_setup({"kind": "terminal_read", "payload": {
            "session_id": self.b["session"], "cursor": 0, "max_bytes": 256}})
        def read(*_):
            self.assertFalse(self.db.in_transaction)
            s.latch_stop(self.b)
            return b"LL"
        with patch.object(backend, "clock", return_value=(self.now, self.tick)), patch.object(s.select, "poll"), patch.object(s.os, "read", side_effect=read) as effect, patch.object(s, "kill_exact"):
            with self.assertRaises(ValueError):
                backend.effect(self.b, "actor", self.now+100, wire, acceptance=True)
        effect.assert_called_once()
        self.assertIsNone(self.db.execute("SELECT outcome FROM effect_attempts").fetchone()[0])
        self.assertEqual(s.lookup(self.db, self.b)[0]["state"], "UNKNOWN")
        self.assertTrue(self.db.execute("SELECT 1 FROM quarantined").fetchone())

    def test_guard_fresh_clock_after_snapshot(self):
        b, _ = self.live_binding()
        self.db.execute("UPDATE scope_meta SET handoff=1")
        samples = iter([(self.now+29999, self.tick+29999),
                        (self.now+30000, self.tick+30000)])
        killed = []
        s.guardian_step(self.db, (self.now, self.tick), self.now, self.tick,
                        lambda *_: True, lambda b, m: killed.append(b["scope"]),
                        clock=lambda: next(samples))
        self.assertEqual(killed, [b["scope"]])

    def test_direct_stop_unreadable_journal_signals_registry(self):
        # Exercise genuine read failure in legacy rollback-journal mode.
        # Production provisioning uses WAL; fallback itself must still fail closed.
        self.assertEqual(self.db.execute("PRAGMA journal_mode=DELETE").fetchone()[0], "delete")
        path = self.db.execute("PRAGMA database_list").fetchone()[2]
        other = s.sqlite3.connect(path, timeout=0, isolation_level=None)
        other.row_factory = s.sqlite3.Row
        self.addCleanup(other.close)
        s.register_scope(self.b, 1)
        self.db.execute("BEGIN EXCLUSIVE")
        try:
            with patch.object(s, "kill_exact") as kill:
                with self.assertRaises(s.sqlite3.OperationalError):
                    s.Backend(other).stop(self.b)
                kill.assert_called_once()
                self.assertTrue(s.stopped_intent(self.b))
        finally:
            self.db.execute("ROLLBACK")

    def test_reap_requires_exact_invocation(self):
        v = dict(InvocationID="a"*32, LoadState="loaded", MainPID="0", ExecMainPID="1",
                 ExecMainCode="2", ActiveState="active", SubState="exited")
        self.assertTrue(s.finite.reap_proof(v, "a"*32))
        self.assertFalse(s.finite.reap_proof(v, "b"*32))
        v["MainPID"] = "1"
        self.assertFalse(s.finite.reap_proof(v, "a"*32))



class AcceptanceReadTest(unittest.TestCase):
    def read(self, chunks, ticks=None):
        checkpoints = iter(ticks) if ticks is not None else None
        with patch.object(s.select, "poll") as poll, patch.object(s.os, "read", side_effect=chunks):
            result = s.acceptance_read(123, False, lambda: next(checkpoints) if checkpoints else 1, 200)
            return result, poll.return_value.poll.call_count

    def test_fragmented_echo_and_eagain(self):
        result, waits = self.read([BlockingIOError(), b"echo\r\nLL", b"MD_", b"OK\r\n"])
        self.assertEqual(result, (b"echo\r\nLLMD_OK\r\n", False))
        self.assertGreater(waits, 0)

    def test_cap_and_eof(self):
        self.assertEqual(self.read([b"x"*256])[0], (b"x"*256, False))
        self.assertEqual(self.read([b"partial", b""])[0], (b"partial", True))

    def test_wait_bound(self):
        self.assertEqual(self.read([BlockingIOError()], [1, 200, 200, 200])[0], (b"", False))

    def test_revoked_after_consumption(self):
        with patch.object(s.select, "poll"), patch.object(s.os, "read", return_value=b"partial"):
            with self.assertRaises(ValueError):
                s.acceptance_read(123, False, unittest.mock.Mock(side_effect=[1, ValueError("revoked")]), 200)


class AcceptanceGateTest(unittest.TestCase):
    def config(self):
        return dict(version="llmd-session-acceptance-v1", source_sha="a"*40,
                    client_sha256="b"*64, evidence_sha256="c"*64,
                    ca_sha256="d"*64, boot="boot", broker="e"*32, guardian="f"*32,
                    broker_pid=123, agent_uid=1001, agent_gid=1001,
                    session_uid=1002, operator_uid=1003, time_namespace=42,
                    port=8443, expires_at=61000)

    def test_config_requires_distinct_users_and_fresh_bounded_review(self):
        c = self.config()
        s.validate_acceptance(c, 1000)
        for bad in (dict(c, expires_at=1000), dict(c, expires_at=121001),
                    dict(c, session_uid=c["agent_uid"]), dict(c, agent_uid=0),
                    dict(c, client_sha256="bad"), dict(c, extra=True)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                s.validate_acceptance(bad, 1000)

    def test_guard_denies_missing_review_without_client(self):
        with patch.object(s.finite, "root_dir"), patch.object(s, "acceptance_file", side_effect=FileNotFoundError):
            self.assertFalse(s.acceptance_guard({}))

    def test_fixed_acceptance_open_only(self):
        op = dict(kind="terminal_open", payload=dict(profile_id="personal-shell",
                  rows=24, cols=80, ttl_ms=30000))
        job = dict(request=dict(agent_id="device-a", operation=op))
        s.acceptance_open("actor-a", job)
        with self.assertRaises(ValueError):
            s.acceptance_open("wrong", job)
        for bad in (dict(op, kind="terminal_open_live"),
                    dict(op, payload=dict(op["payload"], ttl_ms=30001)),
                    dict(op, payload=dict(op["payload"], profile_id="other"))):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                s.acceptance_open("actor-a", dict(request=dict(agent_id="device-a", operation=bad)))



class HostedAcceptanceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        for key in ("STATE", "RUN"):
            p = patch.object(s, key, root)
            p.start()
            self.addCleanup(p.stop)
        self.db = s.open_production(str(root / "journal"), True)
        self.addCleanup(self.db.close)
        self.now, self.tick = j.wall(), j.mono()
        self.c = dict(version=s.SITE_VERSION, source_sha="a"*40,
                      client_sha256="b"*64, evidence_sha256="c"*64,
                      boot="boot", broker="d"*32, guardian="e"*32,
                      broker_pid=123, agent_uid=1001, agent_gid=1001,
                      session_uid=1002, operator_uid=1003, time_namespace=42,
                      expires_at=self.now+60000, origin="https://reviewed.invalid",
                      actor="real-actor", agent="real-agent", epoch="real-epoch",
                      operator_generation="op-generation", device_generation="dev-generation",
                      device_hash="f"*64, profile="fixed-real-v1")
        self.job = dict(request=dict(protocol_version=dict(major=0, minor=2),
                        request_id="request", agent_id=self.c["agent"], job_id="job",
                        deadline=self.now+20000,
                        operation=dict(kind="terminal_open", payload=dict(
                            profile_id="personal-shell", rows=24, cols=80, ttl_ms=30000))),
                        lease=dict(lease_id="lease", fencing_token=1, expires_at=self.now+10000))
        self.wire = json.dumps(self.job).encode().hex()

    def pin(self):
        c = dict(self.c, _namespace="namespace", _marker="marker",
                 _peer_pid=456, _peer_identity="peer-start-and-executable")
        with patch.object(s, "site_authority", return_value=c):
            _, session, scope = s.allocate(self.db, c["actor"], self.wire, c).split()
        b = s.parse_binding([c["actor"], session, scope, c["boot"], c["broker"], c["guardian"],
                            str(self.now), str(self.tick), str(self.now+30000),
                            str(self.tick+30000), self.wire])
        return c, b

    def test_exact_schema_bounds_and_legacy_separation(self):
        s.validate_site_acceptance(self.c, self.now)
        for change in (dict(port=8443), dict(ca_sha256="a"*64),
                       dict(actor="actor-a"), dict(agent="device-a"),
                       dict(epoch="invalid epoch"), dict(operator_generation=7),
                       dict(device_generation=""), dict(device_hash="F"*64),
                       dict(profile="synthetic"), dict(origin="http://reviewed.invalid"),
                       dict(origin="https://reviewed.invalid/path"),
                       dict(origin="https://u@reviewed.invalid"),
                       dict(origin="https://reviewed.invalid:443"),
                       dict(session_uid=1001), dict(agent_gid=True),
                       dict(expires_at=self.now), dict(expires_at=self.now+120001)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                s.validate_site_acceptance(dict(self.c, **change), self.now)
        s.acceptance_open(self.c["actor"], self.job, self.c)
        with self.assertRaises(ValueError):
            s.acceptance_open("caller-supplied", self.job, self.c)
        with self.assertRaises(ValueError):
            s.acceptance_open(self.c["actor"], self.job)
        with self.assertRaises(ValueError):
            s.acceptance_open(self.c["actor"], dict(request=dict(
                self.job["request"], agent_id="other-agent")), self.c)

    def test_marker_symlink_denied_even_if_target_exists(self):
        target = s.RUN / "target"
        target.write_text("{}")
        (s.RUN / s.SITE_MARKER).symlink_to(target)
        with self.assertRaises(OSError):
            s.site_file(s.SITE_MARKER, 8192)

    def test_conflicting_markers_and_invalid_site_never_fallback(self):
        (s.RUN / s.SITE_MARKER).write_text("{}")
        (s.RUN / "acceptance-v1.json").write_text("{}")
        with patch.object(s.finite, "root_dir"), patch.object(s, "acceptance_file") as old:
            with self.assertRaises(ValueError):
                s.acceptance_peer(456, 1001, 1001)
            old.assert_not_called()
        (s.RUN / "acceptance-v1.json").unlink()
        with patch.object(s.finite, "root_dir"), patch.object(s, "site_file", side_effect=ValueError), \
                patch.object(s, "acceptance_file") as old:
            with self.assertRaises(ValueError):
                s.acceptance_peer(456, 1001, 1001)
            old.assert_not_called()

    def test_duplicate_json_and_evidence_substitution(self):
        data = json.dumps(self.c).encode()
        duplicate = data[:-1] + b', "epoch":"replacement"}'
        with patch.object(s.finite, "root_dir"), patch.object(s, "site_file", return_value=(duplicate, (1,))):
            with self.assertRaises(ValueError):
                s.site_authority(456, 1001, 1001)
        with patch.object(s.finite, "root_dir"), patch.object(s, "site_file",
                side_effect=[(data, (1,)), (b"incorrect evidence", (2,))]), \
                patch.object(s, "wall", return_value=self.now), patch.object(s, "local_id", return_value="boot"), \
                patch.object(s, "generation", return_value=self.c["broker"]), \
                patch.object(s.os, "getpid", return_value=123), \
                patch.object(s, "guard_identity", return_value=self.c["guardian"]), \
                patch.object(s, "ctl", return_value="321"), patch.object(s.os, "stat") as st:
            st.return_value.st_ino = 42
            with self.assertRaises(ValueError):
                s.site_authority(456, 1001, 1001)

    def test_pin_survives_restart_and_rejects_substitution(self):
        c, b = self.pin()
        client = unittest.mock.Mock(pw_uid=1001, pw_gid=1001)
        with patch.object(s.pwd, "getpwnam", return_value=client), \
                patch.object(s, "site_authority", return_value=c) as auth:
            self.assertTrue(s.site_pin_check(self.db, b, peer_config=c))
            self.assertTrue(s.acceptance_guard(b, self.db))
            auth.assert_called_with(456, 1001, 1001, True)
            dbpath = self.db.execute("PRAGMA database_list").fetchone()[2]
            with s.contextlib.closing(s.open_production(dbpath)) as restarted:
                self.assertTrue(s.site_pin_check(restarted, b))
            for change in (dict(_marker="replacement", epoch="new-epoch"),
                           dict(_marker="replacement", operator_generation="new-op"),
                           dict(_marker="replacement", device_generation="new-dev"),
                           dict(_peer_identity="restarted-pid"),
                           dict(_namespace="other-namespace"),
                           dict(expires_at=b["expires"]-1)):
                auth.return_value = dict(c, **change)
                with self.subTest(change=change), self.assertRaises(ValueError):
                    s.site_pin_check(self.db, b)
                self.assertFalse(s.acceptance_guard(b, self.db))
            auth.return_value = c
            with self.assertRaises(ValueError):
                s.site_pin_check(self.db, b, peer_config=dict(c, _peer_pid=777))
            auth.side_effect = FileNotFoundError
            # A legacy marker cannot authorize the same session after removal.
            (s.RUN / "acceptance-v1.json").write_text("{}")
            with patch.object(s, "acceptance_file") as legacy:
                self.assertFalse(s.acceptance_guard(b, self.db))
                legacy.assert_not_called()

    def test_guard_latches_on_revoked_local_marker_and_on_clock_rollback(self):
        c, b = self.pin()
        self.db.execute("UPDATE records SET binding=?, state='RUNNING' WHERE session=?",
                        (b["binding"], b["session"]))
        self.db.execute("INSERT INTO scope_meta(session,inode,guardian,mem,tasks,cpu,seq,seen,seen_wall,handoff) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (b["session"], 1, c["guardian"], 134217728, 16, 500, 1, self.tick, self.now, 1))
        with patch.object(s.pwd, "getpwnam", return_value=unittest.mock.Mock(pw_uid=1001, pw_gid=1001)), \
                patch.object(s, "site_authority", side_effect=FileNotFoundError), \
                patch.object(s, "emergency_stop") as stop:
            s.guardian_step(self.db, (self.now,self.tick), self.now,self.tick,
                            lambda binding, _: s.acceptance_guard(binding,self.db), lambda *_: None)
            stop.assert_called_once()
            self.assertTrue(s.stopped_intent(b))
        s.stop_record(b).unlink()
        with patch.object(s, "emergency_stop") as stop:
            s.guardian_step(self.db, (self.now+1,self.tick), self.now,self.tick,
                            lambda *_: True, lambda *_: None)
            stop.assert_called_once()
            self.assertTrue(s.stopped_intent(b))

    def test_missing_durable_pin_is_not_legacy(self):
        _, b = self.pin()
        self.db.execute("DELETE FROM site_acceptance_pins WHERE session=?", (b["session"],))
        with self.assertRaises(ValueError):
            s.site_pin_check(self.db, b)
        self.assertFalse(s.acceptance_guard(b, self.db))

    def test_guard_independently_reads_marker_and_evidence_identity(self):
        evidence = b"reviewed sanitized evidence"
        c = dict(self.c, evidence_sha256=s.hashlib.sha256(evidence).hexdigest())
        data = json.dumps(c).encode()
        with patch.object(s.finite, "root_dir"), \
                patch.object(s, "wall", return_value=self.now), \
                patch.object(s, "local_id", return_value="boot"), \
                patch.object(s, "generation", return_value=c["broker"]), \
                patch.dict(s.os.environ, {"INVOCATION_ID": c["guardian"]}), \
                patch.object(s.os, "getpid", return_value=321), \
                patch.object(s, "ctl", return_value="123"), \
                patch.object(s.os, "stat") as st, \
                patch.object(s, "site_peer_identity", return_value="peer") as peer, \
                patch.object(s, "site_file") as files:
            st.return_value.st_ino = 42
            def values(marker_stamp):
                return [(data, marker_stamp), (evidence, (2,)),
                        (data, marker_stamp), (evidence, (2,))]
            files.side_effect = values((1,))
            first = s.site_authority(456, 1001, 1001, guardian=True)
            peer.assert_called_with(first, 456, 1001, 1001, 321)
            files.side_effect = values((3,))
            changed = s.site_authority(456, 1001, 1001, guardian=True)
            self.assertNotEqual(first["_marker"], changed["_marker"])
            self.assertEqual(first["_namespace"], changed["_namespace"])
            files.side_effect = [(data, (1,)), (evidence, (2,)),
                                 (data, (3,))]
            with self.assertRaises(ValueError):
                s.site_authority(456, 1001, 1001, guardian=True)

    def test_cleanup_dispatch_does_not_consult_site_authority(self):
        _, b = self.pin()
        backend = s.Backend(self.db, installed=True)
        with patch.object(s, "site_authority", side_effect=FileNotFoundError), \
                patch.object(backend, "stop", return_value=("UNKNOWN", [])) as stop:
            # Unknown or missing stop proof stays unknown; no synthetic success.
            self.assertEqual(backend.dispatch(["STOP"] + b["binding"].split(" ")), ("UNKNOWN", []))
            stop.assert_called_once()


if __name__ == "__main__":
    unittest.main()
