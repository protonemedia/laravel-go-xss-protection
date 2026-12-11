package xssprotection_test

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	xssprotection "github.com/protonemedia/laravel-go-xss-protection"
)

// corpusCase is a case of voku/anti-xss's own test suite, recorded from its PHPUnit suite running
// on PHP: the input, the configuration the test used, voku's expected output, and what PHP
// returns.
type corpusCase struct {
	Test                 string   `json:"test"`
	Input                string   `json:"input"`
	PHPOutput            string   `json:"php_output"`
	VokuExpected         string   `json:"voku_expected"`
	XSSFound             bool     `json:"xss_found"`
	Replacement          string   `json:"replacement"`
	AddEvilAttributes    []string `json:"add_evil_attributes"`
	RemoveEvilAttributes []string `json:"remove_evil_attributes"`
	AddEvilHTMLTags      []string `json:"add_evil_html_tags"`
	RemoveEvilHTMLTags   []string `json:"remove_evil_html_tags"`
	Strip4ByteChars      bool     `json:"strip_4byte_chars"`
}

func readFixture[T any](t *testing.T, name string) T {
	t.Helper()

	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var value T
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatal(err)
	}

	return value
}

func preview(value string) string {
	if len(value) > 300 {
		return fmt.Sprintf("%q… (%d bytes)", value[:300], len(value))
	}

	return fmt.Sprintf("%q", value)
}

func TestTheCleanerMatchesPHPOnVokusCorpus(t *testing.T) {
	if testing.Short() {
		t.Skip("the corpus takes a while to clean")
	}
	cases := readFixture[[]corpusCase](t, "voku_corpus.json")
	if len(cases) < 800 {
		t.Fatalf("the corpus has %d cases", len(cases))
	}

	// Compiling a cleaner takes a while, so cases with the same configuration share one.
	cleaners := map[string]*xssprotection.AntiXSS{}
	var failures []string
	for _, c := range cases {
		// voku takes evil attributes as patterns, such as foo\d+. The cleaner takes names.
		if slices.ContainsFunc(c.AddEvilAttributes, func(name string) bool { return regexp.QuoteMeta(name) != name }) {
			continue
		}
		key := fmt.Sprintf("%q %q %q %q %q %t", c.Replacement, c.AddEvilAttributes, c.RemoveEvilAttributes, c.AddEvilHTMLTags, c.RemoveEvilHTMLTags, c.Strip4ByteChars)
		cleaner, ok := cleaners[key]
		if !ok {
			cleaner = xssprotection.NewAntiXSS().
				Replacement(c.Replacement).
				EvilAttributes(c.AddEvilAttributes...).
				WithoutEvilAttributes(c.RemoveEvilAttributes...).
				EvilTags(c.AddEvilHTMLTags...).
				WithoutEvilTags(c.RemoveEvilHTMLTags...)
			if c.Strip4ByteChars {
				cleaner.Strip4ByteChars()
			}
			cleaners[key] = cleaner
		}

		output, found := cleaner.Clean(c.Input), cleaner.IsXSS(c.Input)
		matchesPHP := output == c.PHPOutput && found == c.XSSFound
		// Where PHP 8.5's PCRE fails voku's own expectation (on its largest fixtures), the cleaner
		// must return what voku expects.
		matchesVoku := c.PHPOutput != c.VokuExpected && output == c.VokuExpected
		if !matchesPHP && !matchesVoku {
			failures = append(failures, fmt.Sprintf("%s\n   input: %s\n     php: %s (xss found: %t)\n      go: %s (xss found: %t)",
				c.Test, preview(c.Input), preview(c.PHPOutput), c.XSSFound, preview(output), found))
		}
	}

	if len(failures) > 0 {
		t.Errorf("%d of %d corpus cases differ from PHP:\n\n%s", len(failures), len(cases), strings.Join(failures, "\n\n"))
	}
}

// benignCase is an input and what voku/anti-xss returned for it on PHP.
type benignCase struct {
	Input     string `json:"input"`
	PHPOutput string `json:"php_output"`
	XSSFound  bool   `json:"xss_found"`
}

func TestTheCleanerFlagsExactlyWhatPHPFlags(t *testing.T) {
	cleaner := xssprotection.NewAntiXSS()
	benign := 0

	for _, c := range readFixture[[]benignCase](t, "benign.json") {
		output, found := cleaner.Clean(c.Input), cleaner.IsXSS(c.Input)
		if output != c.PHPOutput || found != c.XSSFound {
			t.Errorf("%q: got %q (xss found: %t), PHP returns %q (xss found: %t)", c.Input, output, found, c.PHPOutput, c.XSSFound)
		}
		if !c.XSSFound {
			benign++
		}
	}

	if benign < 250 {
		t.Errorf("only %d benign inputs were checked", benign)
	}
}

func TestBenignTextSurvivesTheCleanFunction(t *testing.T) {
	for _, c := range readFixture[[]benignCase](t, "benign.json") {
		if c.XSSFound || strings.Contains(c.Input, "{{") || strings.Contains(c.Input, "{%") || strings.Contains(c.Input, "{#") {
			continue
		}
		if got := xssprotection.Clean(t.Context(), c.Input); got != c.Input {
			t.Errorf("Clean(%q) = %q", c.Input, got)
		}
	}
}

// voku's AntiXSS treats a < followed by a letter or by some punctuation as the start of a tag, so
// this text is flagged and changed, on every backend. The middleware would null these fields.
func TestVokusFalsePositivesAreKept(t *testing.T) {
	cleaner := xssprotection.NewAntiXSS()

	for input, want := range map[string]string{
		"a<b":                "a&lt;b",
		"a < b & c":          "a &lt; b & c",
		"1 < 2 > 0":          "1 &lt; 2 &gt; 0",
		"Option<&str>":       "Option&lt;&str&gt;",
		"<?php":              "&lt;?php",
		"<!-- not a comment": "&lt;!-- not a comment",
	} {
		if !cleaner.IsXSS(input) || cleaner.Clean(input) != want {
			t.Errorf("%q: got %q (xss found: %t), want %q", input, cleaner.Clean(input), cleaner.IsXSS(input), want)
		}
	}
}

func TestCleanInputComesBackByteForByte(t *testing.T) {
	// Decoding would change these, but without XSS the input is returned as it was.
	for _, input := range []string{"%41%42", "&lt;b&gt;", "caf\u00e9", "+ADw-", "a\u200bb", "\ufeffBOM", "\xffbroken"} {
		cleaner := xssprotection.NewAntiXSS()
		if cleaner.IsXSS(input) || cleaner.Clean(input) != input {
			t.Errorf("%q: got %q (xss found: %t)", input, cleaner.Clean(input), cleaner.IsXSS(input))
		}
	}
}

func TestEncodedAttacksAreDecodedAndRemoved(t *testing.T) {
	cleaner := xssprotection.NewAntiXSS()

	for _, input := range []string{
		"%3Cscript%3Ealert(1)%3C/script%3E",
		`<a href="&#106;avascript:alert(1)">x</a>`,
		`<a href="j a v a s c r i p t:alert(1)">x</a>`,
		"+ADw-script+AD4-alert(1)+ADw-/script+AD4-",
		"<img src=x onerror=alert(1)>",
		`<div style="background:url(javascript:alert(1))">x</div>`,
		`<iframe src="https://evil.example"></iframe>`,
		"<svg onload=alert(1)>",
		"<scr\xffipt>alert(1)</script>",
	} {
		output := cleaner.Clean(input)
		if !cleaner.IsXSS(input) || strings.Contains(strings.ToLower(output), "<script") || strings.Contains(output, "alert(1)") {
			t.Errorf("%q -> %q (xss found: %t)", input, output, cleaner.IsXSS(input))
		}
	}
}

// The rules voku/anti-xss added up to 4.1.50, with what PHP returns, for the -short run, which
// skips the corpus.
func TestTheCleanerFollowsVokusNewerRules(t *testing.T) {
	cleaner := xssprotection.NewAntiXSS()

	for _, c := range []struct {
		input, want string
		found       bool
	}{
		// Every on... attribute, also events that aren't on voku's list.
		{`<div ongesturestart="alert(1)">x</div>`, "<div >x</div>", true},
		// A script with an XML namespace prefix runs on XHTML pages.
		{"<x:script>alert(1)</x:script>", "", true},
		// Browsers decoding ISO-2022-JP drop the escape sequence, which makes this <script>.
		{"<scr\x1B(Bipt>", "<scr(Bipt>", true},
		// Browsers drop tabs in URLs, so this is data:.
		{"<a href=\"da\tta:text/html;base64,PHNjcmlwdD4=\">x</a>", `<a href="PHNjcmlwdD4=">x</a>`, true},
		{"javascript&colon;alert(1)", "(1)", true},
		{"JavaScript: The Good Parts", "JavaScript: The Good Parts", false},
		{`<div data-onclick="example" class="onboarding">x</div>`, `<div data-onclick="example" class="onboarding">x</div>`, false},
		{"<o:Title>Report</o:Title>", "<o:Title>Report</o:Title>", false},
		{"a < b\nsecond line", "a < b\nsecond line", false},
	} {
		if got, found := cleaner.Clean(c.input), cleaner.IsXSS(c.input); got != c.want || found != c.found {
			t.Errorf("%q: got %q (xss found: %t), PHP returns %q (xss found: %t)", c.input, got, found, c.want, c.found)
		}
	}
}

func TestTheBuilderTakesVokusOptions(t *testing.T) {
	cleaner := xssprotection.NewAntiXSS().EvilAttributes("href").EvilTags("marquee").Replacement("[removed]")

	for input, want := range map[string]string{
		`<a href="/">x</a>`:     `<a [removed]>x</a>`,
		"<marquee>hi</marquee>": "&lt;marquee&gt;hi&lt;/marquee&gt;",
		"a<script>b</script>":   "a[removed]",
	} {
		if got := cleaner.Clean(input); got != want {
			t.Errorf("Clean(%q) = %q, want %q", input, got, want)
		}
	}

	styled := `<b style="color: red">x</b>`
	if got := xssprotection.NewAntiXSS().WithoutEvilAttributes("style").Clean(styled); got != styled {
		t.Errorf("without style: %q", got)
	}
	if !xssprotection.NewAntiXSS().IsXSS(styled) {
		t.Error("style should be evil by default")
	}

	iframe := `<iframe src="https://www.youtube.com/embed/x"></iframe>`
	if got := xssprotection.NewAntiXSS().WithoutEvilTags("iframe").Clean(iframe); got != iframe {
		t.Errorf("without iframe: %q", got)
	}
}

func TestFourByteCharactersCanBeStripped(t *testing.T) {
	cleaner := xssprotection.NewAntiXSS().Strip4ByteChars()

	// Stripping only shows when XSS was found: clean input comes back as it was.
	if got := cleaner.Clean("hi 👋"); got != "hi 👋" {
		t.Errorf("got %q", got)
	}
	if got := cleaner.Clean("hi 👋<script>x</script>"); got != "hi " {
		t.Errorf("got %q", got)
	}
}

func TestManyEvilAttributesInOneTagStayFast(t *testing.T) {
	if testing.Short() {
		t.Skip("the input takes a while to clean")
	}
	// voku removes one attribute per tag per pass; past a bound the cleaner removes the rest at once.
	input := strings.Repeat("<b style=x onclick=y ", 5_000)
	started := time.Now()

	output := xssprotection.NewAntiXSS().Clean(input)

	if strings.Contains(output, "style=") || strings.Contains(output, "onclick=") {
		t.Error("evil attributes are left")
	}
	if elapsed := time.Since(started); elapsed > 20*time.Second {
		t.Errorf("took %v", elapsed)
	}
}
