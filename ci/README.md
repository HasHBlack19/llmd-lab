# CI persistence

Only public project inputs may enter this repository, cache, or artifacts. Do not place credentials, private repositories, private configuration, personal data, or mutable guest disks in shared caches.

- Cargo registry archives and index: keyed by the pinned Rust version and lockfile; fetch is locked and tests run offline.
- Ubuntu base: exact previously reviewed SHA-256 and signed vendor manifest checked on both cache hit and miss. Do not silently advance the image pin.
- Guest KVM smoke: runs a fixed 512-byte boot sector, no network or shares. This proves guest instruction execution, not Ubuntu boot or LLMD acceptance.
- Test evidence and eventual release binaries: 7-day artifacts; binary output has source commit, compiler version and SHA-256. The release stage is conditional until the CLI is imported.
- No cache of compiled executables or writable guest disks. Future Ubuntu tests should use fresh overlays, with a verified immutable base.
- The initial workspace remains limited to protocol and security; the full client and actual VM acceptance are not yet imported.
