// Package payload is the per-node payload store: content by TID, staging by RID, replacement
// and deletion after finalization. Memory keeps it in memory (tests, in-process runs); Bolt
// keeps it on disk (sidecar processes).
package payload
