package document

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Numbers are an int or a float64. One that neither holds exactly is refused: it
// must not change on the way. For the same reason only decimal numbers are taken:
// YAML makes 493 of 0755, and other programs 755.

var (
	decimal        = regexp.MustCompile(`^[-+]?([0-9]+\.?[0-9]*|\.[0-9]+)([eE][-+]?[0-9]+)?$`)
	integer        = regexp.MustCompile(`^[-+]?[0-9]+$`)
	leadingZero    = regexp.MustCompile(`^[-+]?0[0-9]`)
	hexOrNotFinite = regexp.MustCompile(`^[-+]?(0x[0-9a-fA-F]+|\.inf|\.Inf|\.INF|\.nan|\.NaN|\.NAN)$`)
)

func isPlainDecimal(text string) bool {
	return decimal.MatchString(text) && !leadingZero.MatchString(text)
}

// ParseNumber reads a number from a text. The error does not contain the text.
func ParseNumber(text string) (any, error) {
	switch {
	case !decimal.MatchString(text):
		return nil, errors.New("the value is not a number")
	case leadingZero.MatchString(text):
		return nil, errors.New("the value starts with a zero, so it may not be meant as a decimal number; leave the zero out, or use a variable of type string")
	}
	if n, err := strconv.Atoi(text); err == nil {
		return n, nil
	}
	if f, err := strconv.ParseFloat(text, 64); err == nil && isExact(text, f) {
		return f, nil
	}
	return nil, errors.New("the value is too large or has too many digits for a number, so it would change; only a variable of type string can hold it")
}

// isExact reports whether f, as it is printed, is the decimal number in text.
func isExact(text string, f float64) bool {
	got, ok := parseDecimal(text)
	want, _ := parseDecimal(strconv.FormatFloat(f, 'e', -1, 64))
	return ok && got == want
}

// Decimal is the value of a number of any size, however it is written: digits
// without zeros around them, with the sign, multiplied with a power of ten.
// There are none for zero.
type Decimal struct {
	digits   string
	exponent int
}

// Len returns how many digits the number has without an exponent.
func (n Decimal) Len() int {
	return max(len(strings.TrimPrefix(n.digits, "-"))+max(n.exponent, 0), -n.exponent)
}

func (n Decimal) String() string {
	if n.exponent >= 0 && n.exponent <= 20 {
		return n.digits + strings.Repeat("0", n.exponent)
	}
	return n.digits + "e" + strconv.Itoa(n.exponent)
}

// parseDecimal reads a text that matches decimal.
func parseDecimal(text string) (Decimal, bool) {
	text = strings.ToLower(text)
	sign := ""
	if strings.HasPrefix(text, "-") {
		sign = "-"
	}
	text, power, hasPower := strings.Cut(strings.TrimLeft(text, "+-"), "e")
	whole, fraction, _ := strings.Cut(text, ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	if digits == "" {
		return Decimal{}, true
	}
	exponent := 0
	if hasPower {
		var err error
		if exponent, err = strconv.Atoi(power); err != nil {
			return Decimal{}, false
		}
	}
	short := strings.TrimRight(digits, "0")
	return Decimal{sign + short, exponent - len(fraction) + len(digits) - len(short)}, true
}

// maxNumber is the length up to which ReadDecimals looks at a text: a number of
// many digits is slow to read, and no other program writes it either.
const maxNumber = 400

// ReadDecimals returns the numbers that some program can read in a text, to find
// one in another notation. It knows those of YAML and Go, and 0755 is two: 755
// and, as an octal number, 493.
func ReadDecimals(text string) []Decimal {
	if len(text) > maxNumber {
		return nil
	}
	var r []Decimal
	if plain := strings.ReplaceAll(text, "_", ""); decimal.MatchString(plain) {
		if n, ok := parseDecimal(plain); ok {
			r = append(r, n)
		}
	}
	if i, ok := new(big.Int).SetString(text, 0); ok {
		if n, ok := parseDecimal(i.String()); ok && !slices.Contains(r, n) {
			r = append(r, n)
		}
	}
	return r
}

// ScalarDecimals is ReadDecimals for a text or number.
func ScalarDecimals(v any) []Decimal {
	switch v := v.(type) {
	case string:
		return ReadDecimals(strings.TrimSpace(v))
	case int:
		return ReadDecimals(strconv.Itoa(v))
	case float64:
		return ReadDecimals(strconv.FormatFloat(v, 'e', -1, 64))
	}
	return nil
}

// Texts returns the usual ways to write a number.
func (n Decimal) Texts() []string {
	text := n.String()
	v, err := ParseNumber(text)
	if err != nil {
		return []string{text}
	}
	return append(ScalarTexts(v), text)
}

// ScalarTexts returns every way in which a text, number or boolean is written:
// in a profile, in a text that contains it, by templates, and as JSON.
func ScalarTexts(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case int:
		r := []string{strconv.Itoa(v)}
		if f := float64(v); math.Abs(f) < 1<<53 { // JSON knows no other numbers
			r = append(r, ScalarTexts(f)...)
		}
		return r
	case float64:
		r := []string{strconv.FormatFloat(v, 'f', -1, 64), strconv.FormatFloat(v, 'e', -1, 64), strconv.FormatFloat(v, 'g', -1, 64), fmt.Sprint(v)}
		if data, err := json.Marshal(v); err == nil { // not for infinity
			r = append(r, string(data))
		}
		return r
	}
	return []string{fmt.Sprint(v)}
}
