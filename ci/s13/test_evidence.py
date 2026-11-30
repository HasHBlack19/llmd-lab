import json
import tempfile
import unittest
from pathlib import Path
from evidence import (authority, primary_projection, PRIMARY_SQL, verify_effective_unit,
                      verify_guest_timing, verify_pin, authenticated, TrustedSource,
                      final_gate, namespace, sha, verify_native, verify_negative_cleanup)
from unittest.mock import patch

class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.c=dict(agent="new",actor="actor",epoch="epoch",operator_generation="og",
                    device_generation="dg",device_hash="a"*64,evidence_sha256=sha(b"evidence"),
                    time_namespace=12)
        self.owner="b"*64
        self.row=dict(agent_id="new",actor="actor",epoch="epoch",operator_generation="og",
                      device_generation="dg",bound_operator_generation="og",
                      bound_device_generation="dg",device_hash="a"*64,owner_id=self.owner,
                      operator_enabled=1,device_enabled=1,profile="fixed-real-v1")

    def test_authority(self):
        authority(self.row,self.c,self.owner,1)
        for key in self.row:
            with self.subTest(key=key):
                bad=dict(self.row); del bad[key]
                with self.assertRaises(ValueError):
                    authority(bad,self.c,self.owner,1)
        for k,v in (("bound_device_generation","old"),("device_hash","c"*64),
                    ("owner_id","c"*64),("operator_enabled",0),("device_enabled",True),
                    ("profile","synthetic")):
            with self.assertRaises(ValueError):
                authority(dict(self.row,**{k:v}),self.c,self.owner,1)

    def test_primary(self):
        legacy=dict(self.row,agent_id="legacy",epoch="legacy",profile="synthetic",
                    operator_enabled=0,device_enabled=0)
        plan=dict(run_id="r",database_id="db",deployment_sha256="d"*64,owner=self.owner,
                  legacy_authority=legacy)
        projection=dict(agent_id="new",rev=1,data=dict(owner="actor",siteEpoch="epoch",
                        realAuthority=dict(operator="og",device="dg"),receipts=[]))
        export=dict(run_id="r",database_id="db",deployment_sha256="d"*64,phase="initial",
                    primary="first-primary",statement=PRIMARY_SQL,authority=self.row,
                    snapshot_profile="fixed-real-v1",snapshot=projection,legacy_authority=legacy)
        primary_projection(export,self.c,plan,"initial",projection,1)
        for k,val in (("primary","replica"),("run_id","old"),("snapshot_profile","synthetic"),
                      ("snapshot",dict(projection,rev=2)),("legacy_authority",dict(legacy,operator_enabled=1))):
            with self.assertRaises(ValueError):
                primary_projection(dict(export,**{k:val}),self.c,plan,"initial",projection,1)

    def test_network_properties(self):
        p=dict(PrivateNetwork="yes",ProtectHome="yes",RestrictAddressFamilies="AF_UNIX",
               InaccessiblePaths="/run/llmd-session -/run/llmd-personal")
        verify_effective_unit(p)
        for k in p:
            with self.assertRaises(ValueError):
                verify_effective_unit(dict(p,**{k:""}))

    def test_time(self):
        records=[dict(mono_ns=x) for x in range(2,7)]
        obs=[dict(mono_ns=1),dict(mono_ns=7)]
        verify_guest_timing(records,obs)
        with self.assertRaises(ValueError):
            verify_guest_timing(records,[dict(mono_ns=8),dict(mono_ns=9)])
        with self.assertRaises(ValueError):
            verify_guest_timing(records[::-1],obs)

    def test_pin_and_substitution(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d); marker=json.dumps(self.c).encode()
            (out/"marker.json").write_bytes(marker)
            (out/"site-evidence-v1").write_bytes(b"evidence")
            ms=[1,2,0o100644,0,0,1,len(marker),1,1]
            es=[1,3,0o100644,0,0,1,8,1,1]
            exe=[1,4,0o100755,0,10,1,1]
            p=dict(marker_stamp=ms,evidence_stamp=es,peer_pid=2,peer_start=10,exe_stamp=exe)
            (out/"peer-pin.json").write_text(json.dumps(p))
            pin=dict(session="s",namespace=namespace(self.c),
                     marker=sha(marker+repr((tuple(ms),tuple(es))).encode("ascii")),
                     peer_pid=2,peer_identity=sha(repr((2,10,tuple(exe))).encode("ascii")))
            data=dict(records=[dict(session="s")],site_acceptance_pins=[pin])
            obs=[dict(processes=[dict(pid=2,start="10",exe="/opt/llmd-astra03/llmd-cli",
                                     time_ns="time:[12]",exe_stamp=exe)])]
            verify_pin(out,self.c,data,obs)
            with self.assertRaises(ValueError):
                verify_pin(out,self.c,dict(data,site_acceptance_pins=[]),obs)
            with self.assertRaises(ValueError):
                verify_pin(out,self.c,dict(data,site_acceptance_pins=[dict(pin,marker="0"*64)]),obs)
            (out/"site-evidence-v1").write_bytes(b"forged!!")
            with self.assertRaises(ValueError):
                verify_pin(out,self.c,data,obs)

    def test_untrusted_or_changed_transcript(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d); (out/"native-transcript.jsonl").write_bytes(b"forged")
            with self.assertRaises(NotImplementedError):
                authenticated(TrustedSource(),"platform",dict(run_id="r"),out,"native-transcript.jsonl")
            class FixtureSource(TrustedSource):
                def read_verified(self,*args): return b"original"
            with self.assertRaises(ValueError):
                authenticated(FixtureSource(),"platform",dict(run_id="r"),out,"native-transcript.jsonl")
            (out/"driver.jsonl").write_text('{"name":"forged"}\n')
            with patch("hosted.verify_native_transcript",return_value=[dict(name="real")],create=True):
                with self.assertRaises(ValueError):
                    verify_native(out,self.c)

    def test_failed_cleanup_blocks(self):
        before=dict(mono_ns=100,cleanup="active")
        after=dict(mono_ns=200,cleanup="stopped_verified")
        verify_negative_cleanup(before,after)
        for state in ("unknown","quarantined","active",None):
            with self.assertRaises(ValueError):
                verify_negative_cleanup(before,dict(after,cleanup=state))
        with self.assertRaises(ValueError):
            verify_negative_cleanup(before,dict(after,mono_ns=30_000_000_101))
        with self.assertRaises(ValueError):
            verify_negative_cleanup(before,dict(after,mono_ns=99))

    def test_missing_cases_blocks(self):
        with self.assertRaises(ValueError):
            final_gate({},TrustedSource())

if __name__=="__main__":
    unittest.main()
