## 2026-12-12 (ironbgp-e2e: every test image can run under a tag of its own)

Parallel checkouts on one Docker host shared the `latest` tags of the e2e
images, so one worktree's `just e2e-images` could replace the images another
run was about to start, and that run tested the other branch's binary.
`IRONBGP_E2E_DAEMON_IMAGE` moved only the daemon: the mock peers were started
as `GenericImage::new(NAME, "latest")`, which nothing could change.

Every image now resolves through `tools/ironbgp-e2e/src/images.rs`. A new
variable, `IRONBGP_E2E_IMAGE_TAG` (default `latest`, so CI is unchanged), sets
the tag for all of them; the Justfile's image recipes tag what they build with
it, so `IRONBGP_E2E_IMAGE_TAG=lane-x just e2e-images` and a test run with the
same variable agree. Each image also has its own variable (`name:tag`, or a
bare `name` that takes the run's tag), with `IRONBGP_E2E_DAEMON_IMAGE` keeping
its meaning. Each test logs the image ID it resolved for every image, and
`just e2e-image-ids` (run by `just e2e`) prints them, so a report can name the
builds it ran.

Unit tests check the resolution rule, that no harness names a tag of its own
(a source scan), and that the Justfile builds every listed image under the
shared tag; each check has a control that makes it fail. TESTING_LESSONS.md
entry 20 records the lesson.

The mock peers also kept their sessions alive unreliably. Most sent
KEEPALIVEs from a `sleep` created inside a `select!` loop, so every message
from ironbgpd restarted it; with the 9 s hold time they advertise, ironbgpd
sends a KEEPALIVE every 3 s, and messages arriving under 3 s apart stopped
the mock from sending any. The AS4_PATH observer sent none at all while it
waited for its route. They now use an interval that messages don't reset,
and the AS4_PATH observer sends KEEPALIVEs while it reads (as PR #540 does
for the attribute observer). A paused-time test shows the old loop sends
nothing while messages arrive 2.9 s apart and the new one sends every 3 s.
