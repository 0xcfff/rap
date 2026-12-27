package policy

import (
	"fmt"
	"strings"
	"testing"
)

func TestParameterHidesSecret(t *testing.T) {
	b := &ResolvedBinding{Parameters: []Parameter{{Name: "token", Value: "s3cret", Secret: true}}}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		if got := fmt.Sprintf(verb, b.Parameters); strings.Contains(got, "s3cret") || !strings.Contains(got, "<secret>") {
			t.Errorf("%s prints %q", verb, got)
		}
	}
}
