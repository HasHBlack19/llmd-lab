/* Trusted gate: fixed non-root shell or reviewed local browser worker only.
 * No command supplied by the wire; never used for administrative execution. */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/statvfs.h>
#include <sys/ioctl.h>
#include <termios.h>

static uint64_t now(clockid_t clock) {
    struct timespec t;
    if (clock_gettime(clock, &t)) _exit(120);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}
static int before(uint64_t end, uint64_t wall) {
    return now(CLOCK_MONOTONIC) < end && now(CLOCK_REALTIME) < wall;
}
static int bounded(const char *path, uint64_t max) {
    struct statvfs fs;
    return !statvfs(path, &fs) && fs.f_frsize && fs.f_blocks <= max / fs.f_frsize;
}
int main(int argc, char **argv) {
    if (argc != 5 || clearenv() || close_range(3, ~0U, 0)) return 120;
    if (!getuid() || getuid() != geteuid() || !getgid() || getgid() != getegid()
        || prctl(PR_GET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) != 1) return 120;
    if (chdir("/work") || !bounded("/work", 67108864) || !bounded("/tmp", 33554432)
        || !bounded("/dev/shm", 33554432)) return 120;
    int terminal = !strcmp(argv[1], "tty");
    if (!terminal && strcmp(argv[1], "browser")) return 121;
    char *tail;
    uint64_t end = strtoull(argv[2], &tail, 10);
    if (*tail || end <= now(CLOCK_MONOTONIC) || end - now(CLOCK_MONOTONIC) > 300000) return 121;
    uint64_t wall = strtoull(argv[3], &tail, 10);
    if (*tail || !before(end, wall)) return 121;
    char gate = 0;
    while (before(end, wall)) {
        struct pollfd p = {0, POLLIN, 0};
        int result = poll(&p, 1, 25);
        if (result < 0 && errno != EINTR) return 122;
        if (result > 0) {
            if (!(p.revents & POLLIN) || read(0, &gate, 1) != 1) return 122;
            break;
        }
    }
    if (gate != 'G' || !before(end, wall)) return 122;
    char origin[64];
    unsigned long port = strtoul(argv[4], &tail, 10);
    if (*tail || (terminal ? port != 0 : (port < 1024 || port > 65535))) return 121;
    int n = snprintf(origin, sizeof(origin), "LLMD_FIXTURE_ORIGIN=http://127.0.0.1:%lu", port);
    if (n < 0 || (size_t)n >= sizeof(origin)) return 121;
    char *env[] = {"PATH=/usr/bin:/bin", "HOME=/work", "TMPDIR=/tmp", "LANG=C.UTF-8",
                   "TERM=xterm", "XDG_CACHE_HOME=/work", "XDG_CONFIG_HOME=/work",
                   terminal ? NULL : origin,
                   "PLAYWRIGHT_BROWSERS_PATH=/opt/llmd-personal/browsers", NULL};
    if (terminal) {
        if (!isatty(0) || !isatty(1) || !isatty(2)) return 123;
        if (getsid(0) != getpid() && setsid() < 0) return 123;
        if (ioctl(0, TIOCSCTTY, 0) || tcsetpgrp(0, getpgrp())) return 123;
        struct termios t;
        if (tcgetattr(0, &t)) return 123;
        t.c_iflag |= ICRNL | IXON;
        t.c_oflag |= OPOST | ONLCR;
        t.c_lflag |= ISIG | ICANON | ECHO | ECHOE | ECHOK;
        t.c_cc[VINTR] = 3; t.c_cc[VEOF] = 4; t.c_cc[VERASE] = 127;
        if (tcsetattr(0, TCSANOW, &t)) return 123;
        char *args[] = {"/bin/sh", "-i", NULL};
        if (!before(end, wall)) return 122;
        execve(args[0], args, env);
    } else {
        char *args[] = {"/usr/bin/node", "/opt/llmd-personal/worker/worker.mjs", NULL};
        if (!before(end, wall)) return 122;
        execve(args[0], args, env);
    }
    return 127;
}
