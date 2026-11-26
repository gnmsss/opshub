package apps

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestTemplatesAreValid(t *testing.T) {
	if len(List()) < 10 {
		t.Fatalf("expected the built-in templates, got %d", len(List()))
	}
	for _, tpl := range List() {
		var compose struct {
			Services map[string]struct {
				Image string `yaml:"image"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal([]byte(tpl.Compose), &compose); err != nil {
			t.Errorf("%s: compose is not valid YAML: %v", tpl.ID, err)
			continue
		}
		if len(compose.Services) == 0 {
			t.Errorf("%s: no services", tpl.ID)
		}
		for name, s := range compose.Services {
			if s.Image == "" {
				t.Errorf("%s/%s: missing image", tpl.ID, name)
			}
		}
		keys := map[string]bool{}
		for _, p := range tpl.Params {
			keys[p.Key] = true
			if !strings.Contains(tpl.Compose, "${"+p.Key+"}") {
				t.Errorf("%s: param %s is never used in compose", tpl.ID, p.Key)
			}
		}
		if tpl.WebPort != "" && !keys[tpl.WebPort] {
			t.Errorf("%s: web_port %s is not a param", tpl.ID, tpl.WebPort)
		}
		if _, _, err := tpl.Env(nil); err != nil {
			t.Errorf("%s: defaults must be valid: %v", tpl.ID, err)
		}
	}
}

func TestEnvValidation(t *testing.T) {
	tpl, _ := Get("mysql")
	if minioTpl, ok := Get("minio"); !ok || strings.Contains(minioTpl.Compose, "minio/minio:latest") || !strings.Contains(minioTpl.Compose, "cgr.dev/chainguard/minio:latest") {
		t.Fatalf("minio template must use public pullable image instead of deprecated minio/minio:latest; got ok=%v compose=%s", ok, minioTpl.Compose)
	}
	env, resolved, err := tpl.Env(map[string]string{"MYSQL_PORT": "13306"})
	if err != nil {
		t.Fatal(err)
	}
	if resolved["MYSQL_PORT"] != "13306" || len(resolved["MYSQL_ROOT_PASSWORD"]) != 20 {
		t.Fatalf("unexpected resolved params: %v", resolved)
	}
	if !strings.Contains(env, "MYSQL_PORT='13306'\n") {
		t.Fatalf("env not rendered as quoted KEY='value': %q", env)
	}

	bad := []map[string]string{
		{"MYSQL_PORT": "70000"},
		{"MYSQL_PORT": "abc"},
		{"MYSQL_ROOT_PASSWORD": "short"},
		{"MYSQL_ROOT_PASSWORD": "abcdefgh'\nEVIL=1"}, // breaking out of quotes / injecting a line
		{"MYSQL_ROOT_PASSWORD": "abcdefgh${HOME}"},   // compose interpolation
	}
	for _, v := range bad {
		if _, _, err := tpl.Env(v); err == nil {
			t.Errorf("expected rejection for %q", v)
		}
	}
}

func TestValidName(t *testing.T) {
	for _, ok := range []string{"mysql", "my-app_2", "a"} {
		if !ValidName(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "-x", "My", "a/b", "../x", "a b", strings.Repeat("a", 64)} {
		if ValidName(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}
