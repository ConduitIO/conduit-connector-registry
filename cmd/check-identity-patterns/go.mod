module github.com/ConduitIO/conduit-connector-registry/cmd/check-identity-patterns

// Separate module on purpose: run.sh builds main.go against each conduit ref in a
// scratch module, so the registry go.mod and go.sum stay untouched.
go 1.26.11
