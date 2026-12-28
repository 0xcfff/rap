package document

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Numbers are an int or a float64. One that neither holds exactly is refused: it
// must not change on the way.

var decimal = regexp.MustCompile(`^[-+]?([0-9]+\.?[0-9]*|\.[0-9]+)([eE][-+]?[0-9]+)?$`)

// ParseNumber reads a number from a text. The error does not contain the text.
func ParseNumber(text string) (any, error) {
	if n, err := strconv.Atoi(text); err == nil {
		return n, nil
	}
	if !decimal.MatchString(text) {
		return nil, errors.New("the value is not a number")
	}
	if f, err := strconv.ParseFloat(text, 64); err == nil && isExact(text, f) {
		return f, nil
	}
	return nil, errors.New("the value is too large or has too many digits for a number, so it would change; only a variable of type string can hold it")
}

// isExact reports whether f, as it is printed, is the decimal number in text.
func isExact(text string, f float64) bool {
	digits, exponent, ok := normalNumber(text)
	want, wantExponent, _ := normalNumber(strconv.FormatFloat(f, 'e', -1, 64))
	return ok && digits == want && exponent == wantExponent
}

// normalNumber splits a decimal number into its digits, without zeros around
// them, and the exponent of ten that they are multiplied with. The sign is part
// of the digits. There are none for zero.
func normalNumber(text string) (digits string, exponent int, ok bool) {
	text = strings.ToLower(strings.ReplaceAll(text, "_", "")) // YAML has 1_000
	sign := ""
	if strings.HasPrefix(text, "-") {
		sign = "-"
	}
	text, power, hasPower := strings.Cut(strings.TrimLeft(text, "+-"), "e")
	whole, fraction, _ := strings.Cut(text, ".")
	digits = strings.TrimLeft(whole+fraction, "0")
	if digits == "" {
		return "", 0, true
	}
	if hasPower {
		var err error
		if exponent, err = strconv.Atoi(power); err != nil {
			return "", 0, false
		}
	}
	short := strings.TrimRight(digits, "0")
	return sign + short, exponent - len(fraction) + len(digits) - len(short), true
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
