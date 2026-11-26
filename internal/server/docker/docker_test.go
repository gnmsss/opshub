package docker

import "testing"

func TestSplitRef(t *testing.T) {
	cases := map[string][2]string{
		"nginx":                          {"nginx", "latest"},
		"nginx:1.27":                     {"nginx", "1.27"},
		"registry.example.com:5000/app":  {"registry.example.com:5000/app", "latest"},
		"registry.example.com:5000/a:v2": {"registry.example.com:5000/a", "v2"},
		"redis@sha256:abc":               {"redis", "sha256:abc"},
		"  redis:7  ":                    {"redis", "7"},
	}
	for in, want := range cases {
		img, tag := SplitRef(in)
		if img != want[0] || tag != want[1] {
			t.Errorf("SplitRef(%q) = %q, %q; want %q, %q", in, img, tag, want[0], want[1])
		}
	}
}
