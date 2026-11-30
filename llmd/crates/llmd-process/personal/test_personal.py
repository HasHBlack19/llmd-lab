"""Pure parser/descriptor contract fixtures; never constructs the broker."""
import fcntl
import json
import os
import select
import struct
import threading
import time
import tty
import unittest
from broker import Relay, mono, parse_prepare, wall

def request(kind, payload, profile, rows=0, cols=0):
    job = {"request":{"protocol_version":{"major":0,"minor":2},"request_id":"r",
        "agent_id":"a","job_id":"j","deadline":2000,"operation":{"kind":kind,"payload":payload}},
        "lease":{"lease_id":"l","fencing_token":1,"expires_at":1900}}
    return ["PREPARE","actor",profile,str(rows),str(cols),"67108864","8","100","1000","1800",
            json.dumps(job).encode().hex()]

class ParserTests(unittest.TestCase):
    def test_shell(self):
        p = {"profile_id":"personal-shell","rows":24,"cols":80,"ttl_ms":1000}
        self.assertEqual(parse_prepare(request("terminal_open",p,"tty",24,80))["profile"],"tty")
        for bad in ["fixture-tty","/bin/sh","sudo","personal-shell;id"]:
            with self.assertRaises(ValueError):
                parse_prepare(request("terminal_open",dict(p,profile_id=bad),"tty",24,80))
        with self.assertRaises(ValueError):
            parse_prepare(request("terminal_open",dict(p,rows=25),"tty",24,80))
        with self.assertRaises(ValueError):
            parse_prepare(request("terminal_open",dict(p,argv=["sh"]),"tty",24,80))

    def test_browser(self):
        p = {"timeout_ms":1000,"actions":[]}
        self.assertEqual(parse_prepare(request("browser_batch",p,"browser"))["profile"],"browser")
        for bad in [dict(p,timeout_ms=999),dict(p,timeout_ms=True),dict(p,actions=[{}]*17),
                    dict(p,executable="/bin/sh")]:
            with self.assertRaises(ValueError):
                parse_prepare(request("browser_batch",bad,"browser"))
        with self.assertRaises(ValueError):
            parse_prepare(request("ping",p,"browser"))

    def test_bounds_and_admin_denial(self):
        p = {"timeout_ms":1000,"actions":[]}
        for index, value in [(2,"admin"),(5,"536870913"),(6,"129"),(7,"1001"),(9,"1901")]:
            parts = request("browser_batch",p,"browser")
            parts[index] = value
            with self.assertRaises(ValueError):
                parse_prepare(parts)

class RelayTests(unittest.TestCase):
    def test_forward_and_quota_without_child(self):
        read, write = os.pipe()
        sink, out = os.pipe()
        killed = threading.Event()
        relay = Relay([(read, out, True)], False, mono()+1000, wall()+1000,
                      killed.set, limit=8)
        relay.thread.start()
        try:
            os.write(write,b"12345678")
            self.assertEqual(os.read(sink,8),b"12345678")
            os.write(write,b"x")
            self.assertTrue(killed.wait(1))
            self.assertTrue(relay.failed)
            self.assertEqual(os.read(sink,1),b"")
        finally:
            os.close(write)
            os.close(sink)
            relay.stop()

    def test_pty_relay_with_no_child(self):
        inner, child = os.openpty()
        agent, outer = os.openpty()
        tty.setraw(child)
        tty.setraw(outer)
        killed = threading.Event()
        relay = Relay([(outer, inner, False), (inner, outer, True)], True,
                      mono()+1500, wall()+1500, killed.set, limit=32)
        relay.thread.start()
        try:
            size = struct.pack("HHHH", 31, 90, 0, 0)
            fcntl.ioctl(agent, 0x5414, size)
            until = time.monotonic()+0.5
            while fcntl.ioctl(child, 0x5413, bytes(8)) != size and time.monotonic() < until:
                time.sleep(0.005)
            self.assertEqual(fcntl.ioctl(child, 0x5413, bytes(8)), size)
            os.write(agent,b"in")
            self.assertTrue(select.select([child],[],[],0.5)[0])
            self.assertEqual(os.read(child,2),b"in")
            os.write(child,b"out")
            self.assertTrue(select.select([agent],[],[],0.5)[0])
            self.assertEqual(os.read(agent,3),b"out")
            self.assertFalse(killed.is_set())
        finally:
            relay.stop()
            os.close(agent)
            os.close(child)

    def test_eof_drains_and_no_kill(self):
        read, write = os.pipe()
        sink, out = os.pipe()
        killed = threading.Event()
        relay = Relay([(read, out, True)], False, mono()+1000, wall()+1000,
                      killed.set, limit=32)
        relay.thread.start()
        try:
            os.write(write,b"hello")
            os.close(write)
            self.assertEqual(os.read(sink,32),b"hello")
            self.assertEqual(os.read(sink,1),b"")
            self.assertFalse(killed.is_set())
        finally:
            os.close(sink)
            relay.stop()

if __name__ == "__main__":
    unittest.main()
