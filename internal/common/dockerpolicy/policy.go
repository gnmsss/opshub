// Package dockerpolicy defines the exact guarded Agent status understood by
// the server without affecting unrelated generic Exec fallback behavior.
package dockerpolicy

const ReadPinOnly = "OpsHub pinned Docker endpoint is read-only; Compose CLI not qualified"
