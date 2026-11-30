# CI persistence

Only public project inputs may enter this repository, cache, or artifacts. No credentials, private repository configuration, personal data or mutable guest disks.

- Cargo registry archives and index: keyed by pinned Rust and lockfile. Tests run locked and offline after dependency fetch.
- Ubuntu base: exact signed vendor image, verified SHA-256 on every use.
- KVM smoke and Ubuntu preflight are separate finite workflows. No networking or host shares inside the guest.
- Test evidence and release binaries are retained as seven-day artifacts; binaries have source commit, compiler version and SHA-256.
- No cache of compiled executables or writable guest disks.
- Actual terminal acceptance remains pending; do not infer it from the preflight or ordinary unit tests.
