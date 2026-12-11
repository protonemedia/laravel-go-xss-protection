package xssprotection

import (
	"cmp"
	"regexp"
	"slices"
)

// TemplateTags strips template tags, such as {{ name }} or {% if admin %}, from strings.
//
// [GoTags] holds the {{ }} actions of Go's html/template, which Laravel Go's views use, and
// [BladeTags] holds Blade's echoes, for data that a Laravel PHP application renders too. Every match of every pair is removed, again
// until none are left, so removing one tag can't leave another one behind, as "{{# x #}# y #}"
// would.
type TemplateTags struct {
	pairs    [][2]string
	patterns []*regexp.Regexp
}

// NewTemplateTags strips these opening and closing tag pairs, such as {"{{", "}}"}. Longer tags
// are matched first, so {{{ x }}} is removed whole rather than as {{ x }} plus braces. Pairs with
// an empty tag are left out.
func NewTemplateTags(pairs ...[2]string) *TemplateTags {
	pairs = slices.DeleteFunc(slices.Clone(pairs), func(pair [2]string) bool { return pair[0] == "" || pair[1] == "" })
	// PHP sorts its patterns by length, longest first, keeping the order of equal lengths.
	slices.SortStableFunc(pairs, func(a, b [2]string) int {
		return cmp.Compare(len(b[0])+len(b[1]), len(a[0])+len(a[1]))
	})

	tags := &TemplateTags{pairs: pairs}
	for _, pair := range pairs {
		// /(@)?OPEN\s*(.+?)\s*CLOSE(\r?\n)?/s, as Blade compiles echoes.
		tags.patterns = append(tags.patterns, compile(`(?s)(@)?`+regexp.QuoteMeta(pair[0])+`\s*(.+?)\s*`+regexp.QuoteMeta(pair[1])+`(\r?\n)?`))
	}

	return tags
}

// GoTags returns the tags of Go's html/template: {{ }}, which also covers {{- -}} and
// {{/* */}}. They are the default.
func GoTags() *TemplateTags {
	return NewTemplateTags([2]string{"{{", "}}"})
}

// BladeTags returns Blade's echoes: {!! !!}, {{ }} and {{{ }}}.
func BladeTags() *TemplateTags {
	return NewTemplateTags([2]string{"{!!", "!!}"}, [2]string{"{{", "}}"}, [2]string{"{{{", "}}}"})
}

// Pairs returns the tag pairs, longest first.
func (t *TemplateTags) Pairs() [][2]string {
	return slices.Clone(t.pairs)
}

// Clean removes every template tag from the string.
func (t *TemplateTags) Clean(value string) string {
	for {
		changed := false
		for _, pattern := range t.patterns {
			if pattern.MatchString(value) {
				value = pattern.ReplaceAllLiteralString(value, "")
				changed = true
			}
		}
		if !changed {
			return value
		}
	}
}
