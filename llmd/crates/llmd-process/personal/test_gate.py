"""Unprivileged regression: fake clocks and exec, no gate activation."""
import pathlib
import subprocess
import tempfile
import unittest


class GateTest(unittest.TestCase):
    def test_preexec_check_on_both_branches(self):
        source = pathlib.Path(__file__).with_name("gate.c").read_text()
        self.assertEqual(source.count("if (!before(end, wall)) return 122;\n        execve"), 2)
        # Compile the real predicate with a deterministic clock, rather
        # than launching the privileged containment fixture.
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            harness = p / "test.c"
            harness.write_text('''#define _GNU_SOURCE
#include <time.h>
static int fake_clock(clockid_t, struct timespec *);
#define clock_gettime fake_clock
#define main gate_main
#include "gate.c"
#undef main
#undef clock_gettime
static unsigned long mono_ms, wall_ms;
static int fake_clock(clockid_t id, struct timespec *t) {
    unsigned long ms = id == CLOCK_MONOTONIC ? mono_ms : wall_ms;
    t->tv_sec = ms / 1000; t->tv_nsec = (ms % 1000) * 1000000;
    return 0;
}
int main(void) {
    mono_ms = 99; wall_ms = 199;
    if (!before(100, 200)) return 1;
    mono_ms = 100;
    if (before(100, 200)) return 2;
    mono_ms = 99; wall_ms = 200;
    if (before(100, 200)) return 3;
    return 0;
}
''')
            binary = p / "test"
            subprocess.run(["gcc", "-std=gnu17", "-Wall", "-Wextra", "-Werror",
                            "-I", str(pathlib.Path(__file__).resolve().parent),
                            str(harness), "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)
