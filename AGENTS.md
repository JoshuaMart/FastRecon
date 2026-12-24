# AGENTS.md

Instructions for coding agents working on this repository. What FastRecon does is in the
[README](README.md); why it is built this way is in the [design notes](docs/05-design.md).
Read the relevant design section before changing a stage: most oddities are deliberate, and
the rejected alternatives are listed there.

## Commands

```sh
make build   # bin/fastrecon
make test    # go test -race ./...
make lint    # golangci-lint, v2 configuration
make fmt     # gofmt
make static  # assert the linux binary is statically linked
make docker  # build the image
```

One package: `go test -race ./internal/probe`. One test: add `-run TestName`.

Before calling a change done: `make fmt vet lint test`. After touching dependencies, also:

```sh
go mod tidy -diff
make static
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 -format json ./... | python3 .github/scripts/vulncheck-gate.py
```

CI runs all of it, plus gitleaks over the full history; `.github/workflows/ci.yml` pins the
scanner versions.

## Where things are

The run is a ladder, `enumerate → exclude → resolve → portscan → httpprobe`. Each stage is an
interface in `internal/pipeline` with one implementation in its own package. `internal/app`
assembles a run for both the CLI (`cmd/fastrecon`) and the HTTP handler (`internal/serve`):
put shared behaviour there, never in one of the two. Full map:
[Project layout](docs/05-design.md#project-layout).

## Rules that must hold

- **Static binary, unprivileged.** No cgo, no `dlopen`, no external tool, no raw socket. A
  dependency that breaks this passes every test and fails only when the image runs.
- **stdout is the report, stderr is the logs.** Nothing else prints to stdout during a run.
- **No secret in a log, a report, an error or the image.** Text that may hold a key or a
  credentialed URL goes through `internal/secrets`; log header names, never their values.
- **Never narrow a run silently.** What was skipped, capped or cut short reaches the report
  as a warning, and as a `degraded` code when a machine should act on it. A host is `dead`
  only when an answer says so.
- **Exclusions apply before any network activity reaches a host**, and a `serve` request can
  only add to them.
- **Bad input is refused whole**, not scanned in part (resolver lists are the exception).
- **Honour the context.** Every stage stops at its deadline and returns partial results.
- **One run at a time per process.** The enumeration engine keeps keys and counters in
  globals.
- **The engines can call `os.Exit`** on ordinary input such as an empty source list.
  Validate before calling them, and avoid their CLI runners.

## Common changes

- **An option**: define it in `internal/config/flags.go`, the only place for defaults, then
  read it in `resolve.go` and check it in `validate.go`. The environment variable and the
  config key derive from the flag name. A value that may contain a comma belongs in
  `newlineOnlyFlags`; a new slice field must be copied in `Config.Clone`.
- **A report field**: `internal/report`. Adding one is a minor `SchemaVersion` bump;
  removing or repurposing one is a major bump. Update the example in `docs/03-output.md`.
- **An exit code or HTTP status**: schedulers key their retries on them. Treat the tables in
  `docs/03-output.md` and `docs/04-deployment.md` as a contract.

## Tests

Plain `testing`, no assertion library, next to the code. They must not depend on the public network: use
`httptest`, local listeners and stub stages. A bug fix comes with a regression test. Never
scan a real domain to check a change; use a host you were told is in scope.

## Style

- Code, comments, docs and commits are in English.
- Comments say **why** (a constraint, a trap, a measurement), not what the code does.
- Each fact lives on one docs page and the others link to it. Options are listed by
  `fastrecon --help`, so the docs do not repeat them. Behaviour and docs change together.
- Commits: `type(scope): summary` (`feat`, `fix`, `perf`, `docs`, `ci`, `chore`), with a body
  explaining the reason.
- A fake credential in a fixture is exempted by its literal value in `.gitleaks.toml`, never
  by path.
