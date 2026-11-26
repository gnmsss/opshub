package docker

import (
	"strings"
	"testing"
)

func TestComposeHealthRejectsAmbiguousJSON(t *testing.T) {
	if !exactComposeHealthJSON([]byte("{\"State\":{\"Health\":{\"Status\":\"healthy\"}},\"Id\":\"fixture\"}")) {
		t.Fatal("valid wire shape rejected")
	}
	for _, body := range []string{
		"{\"Id\":1,\"id\":2}", "{\"State\":{\"Health\":{\"Status\":\"healthy\",\"Status\":\"unhealthy\"}}}",
		"[]{}", "{\"unfinished\":", strings.Repeat("[", 60) + "null" + strings.Repeat("]", 60),
	} {
		if exactComposeHealthJSON([]byte(body)) {
			t.Fatal("ambiguous response admitted")
		}
	}
}
