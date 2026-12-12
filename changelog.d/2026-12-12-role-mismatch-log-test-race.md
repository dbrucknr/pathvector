## 2026-12-12 (ironbgp-session tests: Role Mismatch log test lost `peer=` under `cargo test`)

`an_unassigned_role_is_refused_counted_and_logged` (from #535) sometimes found
its WARN line without the `session{peer=...}` span: 4 failures in 2000 runs at
`cargo test`'s default parallelism. tracing-core caches per process whether a
span is wanted. While one subscriber is registered, it decides from the
default subscriber of the thread that reaches the span first, and the control
test in the same binary has none. The test now installs a global subscriber,
which every test in the binary sets up first. It also makes another thread reach
the span first on purpose; with the old thread-local subscriber that fails 20
runs in 20, and with the fix there were 0 failures in 4000 runs. Lesson 19 in
`TESTING_LESSONS.md`.
