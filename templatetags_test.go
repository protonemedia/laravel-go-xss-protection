package xssprotection_test

import (
	"testing"

	xssprotection "github.com/protonemedia/laravel-go-xss-protection"
)

func TestTemplateTagsStripEveryMatchUntilNoneAreLeft(t *testing.T) {
	for _, c := range []struct {
		tags        *xssprotection.TemplateTags
		input, want string
	}{
		{xssprotection.GoTags(), "a {{ .B }} c {{ .D }} e", "a  c  e"},
		// Removing @{{ x }} reassembles {{ y }}, which goes too.
		{xssprotection.GoTags(), "{@{{ x }}{ y }}", ""},
		{xssprotection.GoTags(), "@{{ escaped }}\nnext", "next"},
		{xssprotection.GoTags(), "{!! $test !!}", "{!! $test !!}"},
		{xssprotection.BladeTags(), "e{!! $test !!}", "e"},
		{xssprotection.BladeTags(), "{{{ $test }}}", ""},
		{xssprotection.NewTemplateTags([2]string{"{%", "%}"}, [2]string{"", "}}"}), "{% if x %}{{ y }}", "{{ y }}"},
	} {
		if got := c.tags.Clean(c.input); got != c.want {
			t.Errorf("Clean(%q) = %q, want %q", c.input, got, c.want)
		}
	}
}

func TestTemplateTagsLeaveOtherBracesAlone(t *testing.T) {
	for _, text := range []string{"{}", "{{}}", "{ x }", `{"json": true}`, "50% off", "#tag", "map[string]int{}"} {
		if got := xssprotection.GoTags().Clean(text); got != text {
			t.Errorf("Clean(%q) = %q", text, got)
		}
	}
}

func TestLongerTemplateTagsAreMatchedFirst(t *testing.T) {
	pairs := xssprotection.BladeTags().Pairs()
	if len(pairs[0][0]) != 3 || pairs[len(pairs)-1] != [2]string{"{{", "}}"} {
		t.Errorf("got %q", pairs)
	}
}
