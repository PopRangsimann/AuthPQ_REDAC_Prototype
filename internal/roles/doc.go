// Package roles holds the state and logic of each protocol role (VPS, committee member,
// issuer). Each role only calls the phase functions in internal/protocol; the binaries in
// cmd/ and the in-process cluster (internal/cluster) run these roles.
package roles
