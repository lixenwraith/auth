# To Do

Planned work, in order. Each item names what to build, how it fits the seams
in place, and how to verify it. Finished items leave this list for the
[design](design-v0.7.0.md), which holds the API and the reasons of both.

1. **`runtime/secret` around `apart`.** `apart` in `internal/argon2` misses a
   stack a collection moves and registers a signal saves while H0 or the key
   passes there. `secret.Do` reaches both, on Linux: elsewhere it is a plain
   call, so `apart` stays inside it. Take it once it is in a build without
   `GOEXPERIMENT`, which Go 1.28's branch still asks for, and verify by a search
   of the process at `GOGC=1`.
