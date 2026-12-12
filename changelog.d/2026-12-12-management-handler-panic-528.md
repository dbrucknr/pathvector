## 2026-12-12 (ironbgpd: a panic in a management handler ends the daemon as a lost required task — Closes #528)

A gRPC handler changes the daemon's state under a tokio lock, which a panic
does not poison. A handler that panicked left its change half made (a batch run
in the Loc-RIB but not sent to peers, a policy in the ledger but not in force),
and only its connection's task unwound: the daemon ran on, with nothing in the
logs, metrics or `/readyz` to say so.

The management server now catches a panic in any request, answers it
`INTERNAL`, and reports it to the supervisor as the loss of a required task:
an ERROR line names the RPC and the panic message,
`ironbgpd_task_failures_total{task="management_handler"}` counts it,
`/readyz` gives `management_handler_panicked`, and the process exits with
status 1. A policy change, which runs in a task of its own, reports its panic
the same way, also when its caller has gone. The panic strategy stays
`unwind`, so a session task's panic is still recovered (ADR-032). ADR-087.

Tests with test-only mutants: a batch that panics after its first run is
fatal, named and counted, and goes unnoticed without the layer; a policy change
that panics is reported, awaited or abandoned; a child process exits 1 with the
ERROR line. A panic while a `WatchRoutes`/`WatchPeers` stream is polled is not
caught.
