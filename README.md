# LLMD Lab

Public development and isolated integration-test repository for LLMD.

The Rust client workspace, broker, simulator and synthetic test fixtures are imported from reviewed source snapshot `0a6a8cd460b63f17e2da56785323e8fafbe78841`. The 153 imported files match the source Git blob SHA and file mode. Private history, operational configuration, internal reports, credentials and unrelated projects are excluded. Import screening is a targeted automated check, not a comprehensive secret audit.

GitHub Actions tests the Rust workspace and Python simulator/broker, builds a release client and saves checksums and diagnostics. A separate workflow boots an isolated Ubuntu guest using a verified cached base image. Passing these checks does not establish deployment readiness or real terminal acceptance.

No production or personal machine access is configured. No distribution license has been selected. See ci/README.md.
