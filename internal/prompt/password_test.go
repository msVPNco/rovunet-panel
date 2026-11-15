package prompt

import (
	"strings"
	"testing"
)

func TestPasswordPreservesUnicodeAndWhitespaceAndNextAnswer(t *testing.T) {
	r := strings.NewReader(" رمز-آزمایشی \nnext\n")
	got, e := readSecret(r)
	if e != nil || got != " رمز-آزمایشی " {
		t.Fatalf("password changed: err=%v", e)
	}
	next, e := readSecret(r)
	if e != nil || next != "next" {
		t.Fatal("next answer swallowed")
	}
}
func TestPasswordRejectsMalformedAndControlInput(t *testing.T) {
	for _, s := range []string{"bad\x00value\n", "bad\xffvalue\n", strings.Repeat("a", 4097) + "\n"} {
		if _, e := readSecret(strings.NewReader(s)); e == nil {
			t.Fatal("unsafe password accepted")
		}
	}
	if s, e := readSecret(strings.NewReader("\n")); e != nil || s != "" {
		t.Fatal("blank generate option changed")
	}
}
