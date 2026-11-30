/* Fixed static synthetic fixture. No shell, path, or command interpretation. */
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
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

static uint64_t clock_ms(clockid_t clock) {
    struct timespec t;
    if (clock_gettime(clock, &t)) _exit(120);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

static int before_end(uint64_t end, uint64_t wall) {
    return clock_ms(CLOCK_MONOTONIC) < end && clock_ms(CLOCK_REALTIME) < wall;
}

static int ready(int fd, short events, uint64_t end, uint64_t wall) {
    while (before_end(end, wall)) {
        struct pollfd p = {fd, events, 0};
        uint64_t current = clock_ms(CLOCK_MONOTONIC);
        if (current >= end) return 0;
        uint64_t left = end - current;
        int result = poll(&p, 1, (int)(left > 50 ? 50 : left));
        if (result > 0) return (p.revents & events) != 0;
        if (result < 0 && errno != EINTR) return 0;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (clearenv() != 0 || close_range(3, ~0U, 0) != 0) return 120;
    if (!getuid() || !geteuid() || !getgid() || !getegid() || prctl(PR_GET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) != 1) return 120;
    struct statvfs fs;
    if (statvfs("/", &fs) != 0 || !(fs.f_flag & ST_RDONLY)) return 120;
    if (statvfs("/tmp", &fs) != 0 || fs.f_frsize == 0 || fs.f_blocks > 8388608U / fs.f_frsize) return 120;
    if (argc != 4) return 121;
    if (strcmp(argv[1], "echo") && strcmp(argv[1], "tty") && strcmp(argv[1], "tree")) return 121;
    char *tail;
    uint64_t end = strtoull(argv[2], &tail, 10);
    if (*tail || end <= clock_ms(CLOCK_MONOTONIC) || end - clock_ms(CLOCK_MONOTONIC) > 300000) return 121;
    uint64_t wall = strtoull(argv[3], &tail, 10);
    if (*tail || !before_end(end, wall)) return 121;
    char gate;
    if (!ready(0, POLLIN, end, wall) || read(0, &gate, 1) != 1 || gate != 'G' || !before_end(end, wall)) return 122;
    if (!strcmp(argv[1], "tree")) {
        pid_t child = fork();
        if (child < 0) return 123;
        if (child == 0) {
            if (setsid() < 0) _exit(124);
            pid_t orphan = fork();
            if (orphan < 0) _exit(123);
            if (orphan > 0) _exit(0);
            while (before_end(end, wall)) {
                struct timespec t = {0, 10000000};
                nanosleep(&t, NULL);
            }
            _exit(0);
        }
    }
    char data[256];
    while (ready(0, POLLIN, end, wall) && before_end(end, wall)) {
        ssize_t n = read(0, data, sizeof data);
        if (n <= 0) break;
        ssize_t sent = 0;
        while (sent < n && ready(1, POLLOUT, end, wall) && before_end(end, wall)) {
            ssize_t w = write(1, data+sent, (size_t)(n-sent));
            if (w <= 0) return 125;
            sent += w;
        }
        if (sent != n) return 125;
    }
    return 0;
}
