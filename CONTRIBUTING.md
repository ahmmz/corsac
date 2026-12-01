# Contributing to Corsac

This guide explains how to work on Corsac and how to submit changes.

## Before you start

Keep real target data out of the project. Do not put credentials, private keys,
host addresses, or personal information anywhere in the project. This includes
issues, pull requests, test fixtures, and build logs.

If you find a security bug in Corsac, do not open a public issue. Follow
the reporting process in [SECURITY.md](SECURITY.md).

## Development setup

Corsac requires Go 1.27.4 or later. The project builds with `CGO_ENABLED=0`, so a C
compiler is not required.

Build the binary:

```bash
make build
```

Run these checks before you open a pull request:

```bash
go test ./...
go test -race -short ./...
go vet ./...
make fmt-check
make lint
```

Install `golangci-lint` before you run `make lint`. CI also checks import
grouping with `goimports`.

If you change a command, flag, configuration field, or default value, regenerate
the reference files:

```bash
make docs
git diff --exit-code -- docs/cli-reference.md docs/configuration-reference.md
```

If you intentionally change CLI or terminal view output, update the golden
snapshots and review the diff:

```bash
make golden
```

## Report a bug

Check the open issues first to avoid a duplicate. Then open an issue with this
information:

- A clear, descriptive title.
- The steps that reproduce the problem.
- The expected result and the actual result.
- Your operating system and Go version.
- Any relevant log output.

## Suggest a feature

Open an issue that describes the problem the feature solves and your proposed
approach. For a large change, wait for feedback before you start work.

## Pull requests

Keep each pull request focused on one change. Add or update tests for changed
behavior. When you fix a bug, add a test that reproduces it.

In the pull request, describe the user-visible effects and any compatibility
concerns. Explain what the change does and why you made it. Reference any
related issue, for example "Fixes #42".

Do not commit generated binaries, assessment data, or local databases.

Run `go fmt` before you commit. Keep functions short and give them clear names.
Document non-obvious contracts and invariants rather than restating the code.
