package sopscompat_test

import (
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"

	. "github.com/onsi/ginkgo/v2"
)

// generator makes random documents. The same seed gives the same ones.
type generator struct{ *rand.Rand }

var letters = []rune("abz:#-'\"\\ \t\n\r{}[],&*!|>%@`0159.é\u0085\u2028\ufeff\U0001f600~=<?_\x00\x7f")

func (g generator) text() string {
	if g.IntN(3) == 0 {
		return texts[g.IntN(len(texts))].text
	}
	var b strings.Builder
	for range g.IntN(40) {
		b.WriteRune(letters[g.IntN(len(letters))])
	}
	return b.String()
}

func (g generator) scalar() string {
	switch g.IntN(8) {
	case 0:
		return strconv.FormatInt(int64(g.Uint64())>>g.IntN(64), 10)
	case 1:
		return strconv.FormatFloat(g.NormFloat64(), 'e', -1, 64)
	case 2:
		return strconv.FormatFloat(float64(g.IntN(2000)-1000)/8, 'f', 3, 64)
	case 3:
		return fmt.Sprintf("%04d-%02d-%02dT%02d:%02d:%02d.%dZ", g.IntN(9999)+1, g.IntN(12)+1, g.IntN(28)+1, g.IntN(24), g.IntN(60), g.IntN(60), g.IntN(1000))
	case 4:
		return []string{"null", "true", "false", "~", "True", "0", "0.0", "1.0", "0x10", "2026-01-01", `!!binary bWFkZS11cA==`}[g.IntN(11)]
	}
	return strconv.QuoteToASCII(g.text())
}

func (g generator) value(depth int) string {
	var items []string
	switch kind := g.IntN(6); {
	case depth > 0 && kind < 2:
		for range g.IntN(5) {
			items = append(items, g.value(depth-1))
		}
		return "[" + strings.Join(items, ", ") + "]"
	case depth > 0 && kind < 4:
		return g.object(depth - 1)
	}
	return g.scalar()
}

func (g generator) object(depth int) string {
	var items []string
	seen := map[string]bool{"sops": true}
	add := func(name, value string) {
		if !seen[name] {
			seen[name] = true
			items = append(items, "? "+strconv.QuoteToASCII(name)+" : "+value)
		}
	}
	for range g.IntN(5) {
		if g.IntN(3) == 0 {
			add("secretValue", strconv.QuoteToASCII(g.text()))
			continue
		}
		name := g.text()
		if name != "secretValue" {
			add(name, g.value(depth))
		}
	}
	return "{" + strings.Join(items, ", ") + "}"
}

var _ = It("Random files mean the same to rap and sops, in both directions", func() {
	seed := uint64(GinkgoRandomSeed())
	count := randomCount(100)
	AddReportEntry("random files", fmt.Sprintf("%d files with seed %d", count, seed))
	g := generator{rand.New(rand.NewPCG(seed, 1))}
	for range count {
		seals(block(g.object(5)))
	}
})
