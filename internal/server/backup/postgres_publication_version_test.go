package backup

import (
	"context"
	"os/exec"
	"slices"
	"strconv"
	"testing"
)

// Match the nested publisher's relevant environment and arguments. Keep
// --version first: upstream exits before getopt/DB connection, but Debian's
// wrapper scans the host/port flags before choosing the installed client.
func publicationVersionProbe(ctx context.Context, binary, backupDir string, port int) *exec.Cmd {
	cmd := exec.CommandContext(ctx, binary, "--version", "--no-password", "--format=plain",
		"--host=127.0.0.1", "--port="+strconv.Itoa(port),
		"--username="+publicationFixtureRole, "--dbname="+publicationFixtureDB)
	cmd.Dir = backupDir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "PGPASSFILE=/dev/null"}
	return cmd
}

func TestPostgresPublicationVersionProbeMatchesWrapperSelectors(t *testing.T) {
	t.Setenv("PGCLUSTER", "unexpected/synthetic")
	t.Setenv("PGHOST", "outside.example.test")
	t.Setenv("PGSERVICE", "synthetic")
	t.Setenv("PGPASSWORD", "synthetic-do-not-inherit")
	dir := t.TempDir()
	for _, binary := range []string{"/usr/bin/pg_dump", "/usr/lib/postgresql/17/bin/pg_dump"} {
		cmd := publicationVersionProbe(t.Context(), binary, dir, 43117)
		wantArgs := []string{binary, "--version", "--no-password", "--format=plain", "--host=127.0.0.1",
			"--port=43117", "--username=" + publicationFixtureRole, "--dbname=" + publicationFixtureDB}
		wantEnv := []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "PGPASSFILE=/dev/null"}
		if cmd.Path != binary || cmd.Dir != dir || !slices.Equal(cmd.Args, wantArgs) || !slices.Equal(cmd.Env, wantEnv) || cmd.Stdin != nil {
			t.Fatal("version probe introduced an ambient selector, credential or different target")
		}
	}
}
