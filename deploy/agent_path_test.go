package deploy

import (
	"os"
	"strings"
	"testing"
)

func TestAgentUnitIncludesStandardSbinPath(t *testing.T) {
	b, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin") {
		t.Fatal("agent unit lacks standard PATH")
	}
}
