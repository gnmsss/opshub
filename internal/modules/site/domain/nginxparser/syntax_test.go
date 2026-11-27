package nginxparser

import (
	"slices"
	"testing"
)

func TestEmptyQuotedKeysAreNestedStatements(t *testing.T) {
	for _, block := range []string{"map $upgrade $connection", "geo $country", "split_clients $key $backend"} {
		for _, quote := range []string{"''", "\"\""} {
			file, err := Parse("/nginx.conf", "/nginx.conf", block+" { default upgrade; "+quote+" close; }")
			if err != nil || len(file.Nodes) != 1 || len(file.Nodes[0].Children) != 2 {
				t.Fatalf("%s %s: incomplete map: %v", block, quote, err)
			}
			last := file.Nodes[0].Children[1]
			if last.Name != "" || !slices.Equal(last.Args, []string{"close"}) {
				t.Fatalf("unexpected empty-key statement: %+v", last)
			}
		}
	}
	for _, source := range []string{"'' close;", "\"\" close;", "map $a $b { ''; }"} {
		if _, err := Parse("/nginx.conf", "/nginx.conf", source); err == nil {
			t.Errorf("accepted malformed directive %q", source)
		}
	}
}

func TestLexHashesRegexBlockAndBracedVariables(t *testing.T) {
	body := "server {\n" +
		" return 301 https://example.com/app#login; # actual comment ; }\n" +
		" location ~ \\.php${ fastcgi_pass unix:/php.sock; }\n" +
		" set $target ${_proxy};\n}\n"
	file, err := Parse("/nginx.conf", "/nginx.conf", body)
	if err != nil {
		t.Fatal(err)
	}
	children := file.Nodes[0].Children
	if len(children) != 3 || !slices.Equal(children[0].Args, []string{"301", "https://example.com/app#login"}) ||
		!slices.Equal(children[1].Args, []string{"~", "\\.php$"}) || !children[1].Block ||
		!slices.Equal(children[2].Args, []string{"$target", "${_proxy}"}) {
		t.Fatalf("unexpected directive tokens or blocks: %#v", children)
	}
}
