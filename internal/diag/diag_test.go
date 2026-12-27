package diag

import "testing"

func TestSourceErrorf(t *testing.T) {
	s := Source{File: "b.yaml", Prefix: "bindings[1]", Lines: map[string]int{
		"bindings[1]":                  7,
		"bindings[1].parameters.rules": 9,
	}}
	for field, want := range map[string]string{
		"parameters.rules":         "b.yaml:9: bindings[1].parameters.rules: bad",
		"parameters.rules[0].host": "b.yaml:9: bindings[1].parameters.rules[0].host: bad",
		"id":                       "b.yaml:7: bindings[1].id: bad",
		"":                         "b.yaml:7: bindings[1]: bad",
	} {
		if got := s.Errorf(field, "bad").Error(); got != want {
			t.Errorf("Errorf(%q) = %q, want %q", field, got, want)
		}
	}
	if got := (Source{File: "x"}).Errorf("id", "bad").Error(); got != "x: id: bad" {
		t.Errorf("without lines: %q", got)
	}
}
