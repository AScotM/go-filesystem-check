# go-filesystem-check 2.0

Read-only Linux storage diagnostics. Intended for Go 1.27; tested with Go 1.23.2. No third-party Go modules. Optional smartmontools and util-linux dmesg.

```sh
go build -o go-filesystem-check main.go
./go-filesystem-check --self-test
./go-filesystem-check --mount /
./go-filesystem-check --smart --verbose
./go-filesystem-check --json
./go-filesystem-check --prometheus
./go-filesystem-check --watch 5s
./go-filesystem-check --doctor
```

Exit codes: 0 pass, 1 warning, 2 critical or invalid options, 3 unknown, 130 interrupted. Watch JSON is newline-delimited. Watch repeats after each scan. Prometheus output is a text snapshot; use without watch for collection.

Capacity uses used/(used+available), excluding reserved blocks from available capacity. Mount rows are not physical disk counts. SMART is opt-in and virtual/logical devices are skipped heuristically. Missing telemetry is unknown, not healthy. Kernel messages may be historical and access may be restricted. No fsck or repair commands are run. Statfs may block in the kernel; external command timeouts do not bound that syscall. Mount discovery is not an atomic snapshot. Device classification is heuristic. No root required for basic metrics.

GPL-3.0-only.
