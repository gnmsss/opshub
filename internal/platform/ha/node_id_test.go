package ha

import (
	"os"
	"path/filepath"
	"testing"
)

// [BUG-V21-07] Verifies LoadOrCreateNodeID persists a stable 0600 <dataDir>/node.id
// across restarts while honoring explicit --ha-node-id and OPSHUB_NODE_ID precedence.
func TestLoadOrCreateNodeIDPersistenceAndPrecedence(t *testing.T) {
	t.Setenv("OPSHUB_NODE_ID", "")
	dir := t.TempDir()

	id1, err := LoadOrCreateNodeID(dir, "")
	if err != nil || id1 == "" {
		t.Fatalf("first LoadOrCreateNodeID failed: id=%q err=%v", id1, err)
	}
	info, err := os.Stat(filepath.Join(dir, NodeIDFileName))
	if err != nil {
		t.Fatalf("expected %s to exist: %v", NodeIDFileName, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected %s mode 0600, got %o", NodeIDFileName, perm)
	}

	// Simulated process restart: must return the EXACT same node_id!
	id2, err := LoadOrCreateNodeID(dir, "")
	if err != nil || id2 != id1 {
		t.Fatalf("expected identical node_id after restart: first=%q second=%q err=%v", id1, id2, err)
	}

	// OPSHUB_NODE_ID overrides persisted file.
	t.Setenv("OPSHUB_NODE_ID", "env-pinned-node-1")
	idEnv, err := LoadOrCreateNodeID(dir, "")
	if err != nil || idEnv != "env-pinned-node-1" {
		t.Fatalf("expected OPSHUB_NODE_ID precedence, got %q err=%v", idEnv, err)
	}

	// Explicit --ha-node-id overrides both env and file.
	idFlag, err := LoadOrCreateNodeID(dir, "flag-pinned-node-2")
	if err != nil || idFlag != "flag-pinned-node-2" {
		t.Fatalf("expected explicit flag precedence, got %q err=%v", idFlag, err)
	}
}
