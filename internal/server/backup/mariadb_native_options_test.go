package backup

import (
	"bytes"
	"fmt"
	"io"
	"regexp"
	"testing"

	"opshub/internal/server/database"
)

// A deliberately small synthetic subset, not an authentication encoder.
var mariaDBFixtureSafeValue = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

func mariaDBOptionsFixtureFile(c database.Client, s Spec) ([]byte, bool) {
	i := c.Inst
	if i == nil || s.JobID != nil || s.Kind != "mysql" || s.Source.Path != "" || s.Source.InstanceID != i.ID || s.ServerID != i.ServerID ||
		i.Type != "mysql" || i.Mode != "host" || i.Host != "127.0.0.1" || i.Port != 39123 ||
		s.Source.Database != "fixture_db" || !mariaDBFixtureSafeValue.MatchString(i.Username) || !mariaDBFixtureSafeValue.MatchString(c.Password) {
		return nil, false
	}
	return []byte(fmt.Sprintf("[client]\nuser=\"%s\"\npassword=\"%s\"\nhost=127.0.0.1\nport=%d\nprotocol=tcp\n[mariadb-dump]\nquick\n", i.Username, c.Password, i.Port)), true
}

func TestMariaDBNativeOptionsFixtureFrozenInputs(t *testing.T) {
	ctx := t.Context()
	m, spec, inst, storage := newDatabasePlanFixture(t, "mysql", 39123)
	plan, err := m.prepareBackupPlan(ctx, spec)
	if err != nil {
		t.Fatal("could not freeze synthetic plan")
	}
	c, err := m.plannedDatabaseClient(plan)
	if err != nil {
		t.Fatal("could not unseal synthetic credential")
	}
	raw, ok := mariaDBOptionsFixtureFile(c, plan.spec)
	const expected = "[client]\nuser=\"synthetic_user\"\npassword=\"fixture-only-password\"\nhost=127.0.0.1\nport=39123\nprotocol=tcp\n[mariadb-dump]\nquick\n"
	if !ok || !bytes.Equal(raw, []byte(expected)) {
		t.Fatal("unexpected synthetic option file")
	}
	for _, bad := range []string{"x\n!include file", "has space", "double\"quote", "back\\slash", "#directive", "has\x00nul"} {
		badClient := c
		badClient.Password = bad
		if _, ok := mariaDBOptionsFixtureFile(badClient, plan.spec); ok {
			t.Fatal("fixture should decline non-demonstrated password encodings")
		}
	}
	for _, edit := range []func(*database.Client, *Spec){
		func(c *database.Client, _ *Spec) { c.Inst.Mode = "container" },
		func(c *database.Client, _ *Spec) { c.Inst.Host = "127.0.0.2" },
		func(c *database.Client, _ *Spec) { c.Inst.Port++ },
		func(_ *database.Client, s *Spec) { s.Source.Database = "" },
		func(_ *database.Client, s *Spec) { id := int64(1); s.JobID = &id },
		func(_ *database.Client, s *Spec) { s.ServerID += "other" },
	} {
		client, selected := c, plan.spec
		copied := *c.Inst
		client.Inst = &copied
		edit(&client, &selected)
		if _, ok := mariaDBOptionsFixtureFile(client, selected); ok {
			t.Fatal("fixture accepted out-of-scope input")
		}
	}

	dest, err := m.plannedBackupStorage(ctx, plan)
	if err != nil || dest.Type != "server" || dest.Revision != storage.Revision || dest.Config.Dir != "/synthetic/original" {
		t.Fatal("wrong frozen synthetic storage")
	}
	dest.Config.Dir = "/synthetic/redirected"
	if err := m.store.SaveStorage(ctx, dest); err != nil {
		t.Fatal(err)
	}
	if _, err := m.plannedBackupStorage(ctx, plan); err != errMySQLDestChanged {
		t.Fatal("changed storage was still authorized")
	}
	original := inst
	inst.Password = m.box.Encrypt("different-synthetic-password")
	if err := m.store.SaveDBInstance(ctx, &inst); err != nil {
		t.Fatal(err)
	}
	if err := m.store.SaveDBInstance(ctx, &original); err != nil {
		t.Fatal(err)
	}
	if _, err := m.plannedBackupStorage(ctx, plan); err != errMySQLSourceChanged {
		t.Fatal("source credential ABA was still authorized")
	}
}

type mariaDBFixtureOutput struct {
	data     [2048]byte
	n        int
	overflow bool
}

func (o *mariaDBFixtureOutput) Len() int      { return o.n }
func (o *mariaDBFixtureOutput) Bytes() []byte { return o.data[:o.n] }

func (o *mariaDBFixtureOutput) Write(p []byte) (int, error) {
	if len(p) > len(o.data)-o.n {
		o.overflow = true
		return 0, io.ErrShortWrite
	}
	n := copy(o.data[o.n:], p)
	o.n += n
	return n, nil
}

func TestMariaDBNativeOptionsFixtureOutputBound(t *testing.T) {
	for _, n := range []int{2048, 2049} {
		out := new(mariaDBFixtureOutput)
		// Hide WriterTo so the regression also detects a promoted ReaderFrom
		// that would bypass Write, as in os/exec piping child diagnostics.
		in := io.LimitReader(bytes.NewReader(make([]byte, n)), int64(n))
		count, err := io.Copy(out, in)
		if n == 2048 {
			if err != nil || count != int64(n) || out.Len() != n || out.overflow {
				t.Fatal("exact output bound was not accepted")
			}
		} else if err != io.ErrShortWrite || !out.overflow || out.Len() > 2048 {
			t.Fatal("copy bypassed the child output bound")
		}
	}
}
