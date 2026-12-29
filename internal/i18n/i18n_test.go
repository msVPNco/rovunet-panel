package i18n

import "testing"

// TestCatalogueComplete: every key has both languages, and neither falls back
// to the key name. A missing translation is what makes a bilingual menu look
// half-finished.
func TestCatalogueComplete(t *testing.T) {
	original := Current()
	defer Set(original)

	for _, key := range Keys() {
		if !HasKey(key) {
			t.Errorf("key %q is missing a language", key)
			continue
		}
		for _, lang := range []Lang{EN, FA} {
			Set(lang)
			if got := T(key); got == "" || got == string(key) {
				t.Errorf("key %q has no %s text", key, lang)
			}
		}
	}
}

// TestParse: an operator can pick a language by code or name.
func TestParse(t *testing.T) {
	cases := map[string]Lang{
		"fa":      FA,
		"فارسی":   FA,
		"Persian": FA,
		"en":      EN,
		"English": EN,
	}
	for in, want := range cases {
		got, ok := Parse(in)
		if !ok || got != want {
			t.Errorf("Parse(%q) = %q,%v want %q", in, got, ok, want)
		}
	}
	if _, ok := Parse("de"); ok {
		t.Error("Parse accepted an unsupported language")
	}
}

// TestLanguageSwitch: switching changes the menu text and the default is
// English when nothing is configured.
func TestLanguageSwitch(t *testing.T) {
	original := Current()
	defer Set(original)

	Set(FA)
	if got := T(MenuQuit); got != "خروج" {
		t.Errorf("Persian quit = %q", got)
	}
	Set(EN)
	if got := T(MenuQuit); got != "Quit" {
		t.Errorf("English quit = %q", got)
	}
	Set("xx") // ignored
	if Current() != EN {
		t.Errorf("invalid language changed the current one to %q", Current())
	}
}

// TestUnknownKeyFallsBackToItsName so a typo shows up instead of blank text.
func TestUnknownKeyFallsBackToItsName(t *testing.T) {
	if got := T(Key("no.such.key")); got != "no.such.key" {
		t.Errorf("unknown key = %q", got)
	}
}
