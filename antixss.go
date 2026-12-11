package xssprotection

// The cleaner follows the cleaning rules of voku/anti-xss 4.1.50.
//
// It doesn't parse HTML. It decodes the string the ways a browser might (URL encoding, HTML
// entities, UTF-7, exploded words such as "j a v a s c r i p t"), then removes or neutralizes
// the constructs that run code: <script> tags, javascript: links, event handler attributes, style
// attributes, dangerous tags such as <iframe>, and calls such as alert(..). It repeats until the
// string stops changing.

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

const (
	placeholderLT = "voku::anti-xss::lt"
	placeholderGT = "voku::anti-xss::gt"
)

// AntiXSS removes cross-site scripting from strings.
//
// The cleaner removes or neutralizes what could run code, such as <script> tags, javascript:
// links and event handler attributes, after decoding the string the ways a browser might. A string
// without XSS comes back exactly as it was, so text such as "Tom & Jerry" or "5 > 3" isn't
// re-encoded.
//
// The builder methods add to the cleaner's own lists, or choose what replaces the removed parts.
// They change the cleaner and return it, so call them before the cleaner is shared.
//
// The cleaner treats a < followed by a letter, and some other characters, as the start of a tag.
// Text such as "a<b", "Option<&str>" or "<?php" therefore counts as XSS.
type AntiXSS struct {
	settings settings
	engine   atomic.Pointer[engine]
}

type settings struct {
	addedAttributes   []string
	removedAttributes []string
	addedTags         []string
	removedTags       []string
	replacement       string
	strip4ByteChars   bool
}

// NewAntiXSS returns a cleaner with its own lists of evil attributes and tags, which removes what
// it finds without a replacement.
func NewAntiXSS() *AntiXSS {
	return &AntiXSS{}
}

// EvilAttributes also removes these attributes from tags, such as href.
func (a *AntiXSS) EvilAttributes(attributes ...string) *AntiXSS {
	return a.change(func(s *settings) { s.addedAttributes = append(s.addedAttributes, attributes...) })
}

// WithoutEvilAttributes leaves these attributes of the cleaner's own list alone, such as style for
// rich text that keeps its colors.
func (a *AntiXSS) WithoutEvilAttributes(attributes ...string) *AntiXSS {
	return a.change(func(s *settings) { s.removedAttributes = append(s.removedAttributes, attributes...) })
}

// EvilTags also neutralizes these tags, such as marquee, by encoding their brackets.
func (a *AntiXSS) EvilTags(tags ...string) *AntiXSS {
	return a.change(func(s *settings) { s.addedTags = append(s.addedTags, tags...) })
}

// WithoutEvilTags leaves these tags of the cleaner's own list alone, such as iframe for embedded
// videos.
func (a *AntiXSS) WithoutEvilTags(tags ...string) *AntiXSS {
	return a.change(func(s *settings) { s.removedTags = append(s.removedTags, tags...) })
}

// Replacement puts this string where the cleaner removes something. It's inserted as it is.
func (a *AntiXSS) Replacement(replacement string) *AntiXSS {
	return a.change(func(s *settings) { s.replacement = replacement })
}

// Strip4ByteChars also removes every character outside the Basic Multilingual Plane, such as
// emoji, from strings that hold XSS. Your database may need this when it stores utf8 rather than
// utf8mb4.
func (a *AntiXSS) Strip4ByteChars() *AntiXSS {
	return a.change(func(s *settings) { s.strip4ByteChars = true })
}

func (a *AntiXSS) change(change func(s *settings)) *AntiXSS {
	change(&a.settings)
	a.engine.Store(nil)

	return a
}

// Clean returns the cleaned string. Without XSS, it's the input, unchanged.
func (a *AntiXSS) Clean(input string) string {
	output, _ := a.inspect(input)

	return output
}

// IsXSS reports whether the string holds XSS that [AntiXSS.Clean] would remove.
func (a *AntiXSS) IsXSS(input string) bool {
	_, found := a.inspect(input)

	return found
}

// inspect returns the cleaned string and whether it held XSS.
func (a *AntiXSS) inspect(input string) (string, bool) {
	e := a.engine.Load()
	if e == nil {
		e = compiledEngine(a.settings)
		a.engine.Store(e)
	}

	r := &run{engine: e}
	output := r.xssClean(input)

	return output, r.found == foundYes
}

// engine is the compiled configuration. Patterns that don't depend on the configuration are
// package variables.
type engine struct {
	replacement     string
	strip4ByteChars bool
	neverAllowedStr [][2]string
	styleIsEvil     bool
	// evilAttributeName matches where an evil attribute's or an event's name may start.
	evilAttributeName *regexp.Regexp
	// evilAttributeNames holds $_evil_attributes_regex, in its order.
	evilAttributeNames []string
	// plainEvilAttributes reports whether every evil attribute is a plain name, so that a string
	// without any of them can skip _remove_evil_attributes.
	plainEvilAttributes bool
	// evilHTMLTag is <(?<start>/*\s*)(?<prefix>...)(?<tagName>TAGS)(?<end>[^><]*), or nil. Its
	// possessive rest is matched in code, by replaceEvilHTMLTags.
	evilHTMLTag *regexp.Regexp
	// evilTags holds $_evil_html_tags as they were given, for the prefixed tags' in_array check.
	evilTags []string
}

var engines struct {
	sync.Mutex
	cache []cachedEngine
}

type cachedEngine struct {
	key    string
	engine *engine
}

// compiledEngine returns the engine for these settings, reused while its entry is in the
// process cache.
func compiledEngine(s settings) *engine {
	key := fmt.Sprintf("%q %q %q %q %q %t", s.addedAttributes, s.removedAttributes, s.addedTags, s.removedTags, s.replacement, s.strip4ByteChars)

	engines.Lock()
	defer engines.Unlock()

	for _, cached := range engines.cache {
		if cached.key == key {
			return cached.engine
		}
	}
	e := newEngine(s)
	if len(engines.cache) >= 16 {
		engines.cache = engines.cache[1:]
	}
	engines.cache = append(engines.cache, cachedEngine{key, e})

	return e
}

func newEngine(s settings) *engine {
	// Added entries go first, as voku's array_merge($strings, $this->list) puts them. They're
	// escaped, so a name can't change the patterns.
	list := func(added, own, removed []string) []string {
		var out []string
		for _, item := range added {
			out = append(out, regexp.QuoteMeta(item))
		}
		out = append(out, own...)

		return slices.DeleteFunc(out, func(item string) bool {
			return slices.ContainsFunc(removed, func(r string) bool { return regexp.QuoteMeta(r) == item })
		})
	}
	attributesList := list(s.addedAttributes, evilAttributes, s.removedAttributes)
	tagsList := list(s.addedTags, evilHTMLTags, s.removedTags)

	e := &engine{
		replacement:     s.replacement,
		strip4ByteChars: s.strip4ByteChars,
		styleIsEvil:     slices.Contains(attributesList, "style"),
		// Where a name starts, overlapping starts included.
		evilAttributeName: compile(`(?i)(?:` + strings.Join(slices.Concat(attributesList, events), "|") + `)`),
		evilTags:          slices.Concat(s.addedTags, evilHTMLTags),
	}
	e.evilAttributeNames = slices.DeleteFunc(slices.Concat(s.addedAttributes, evilAttributes), func(name string) bool {
		return slices.Contains(s.removedAttributes, name)
	})
	e.plainEvilAttributes = !slices.ContainsFunc(e.evilAttributeNames, func(name string) bool { return !plainAttributeName.MatchString(name) })
	if len(tagsList) > 0 {
		// Longest names first, so that a short added name such as s doesn't take <style> as s and
		// tyle. PHP's usort is stable.
		sorted := slices.Clone(tagsList)
		slices.SortStableFunc(sorted, func(a, b string) int { return len(b) - len(a) })
		e.evilHTMLTag = compile(`(?is)<(?P<start>/*\s*)(?P<prefix>(?:[\p{L}_][\p{L}\p{N}_.-]*:)?)(?P<tagName>` + strings.Join(sorted, "|") + `)(?P<end>[^><]*)`)
	}
	e.evilTags = slices.DeleteFunc(e.evilTags, func(tag string) bool { return slices.Contains(s.removedTags, tag) })

	r := s.replacement
	e.neverAllowedStr = [][2]string{
		{"document.cookie", r},
		{"(document).cookie", r},
		{"document.write", r},
		{"(document).write", r},
		{".parentNode", r},
		{".innerHTML", r},
		{".appendChild", r},
		{"-moz-binding", r},
		{"<?", "&lt;?"},
		{"?>", "?&gt;"},
		{"<![CDATA[", "&lt;![CDATA["},
		{"<!ENTITY", "&lt;!ENTITY"},
		{"<!DOCTYPE", "&lt;!DOCTYPE"},
		{"<!ATTLIST", "&lt;!ATTLIST"},
	}

	return e
}

// Patterns that don't depend on the configuration. PCRE's $ (the end, or before a final newline)
// becomes \n?\z, which matches at the same places; where it consumes that newline, the newline
// lands in a group that is written back, so the output is the same.

const spacing = `(?:\s|"|'|\+|&#x0[9A-F];|%0[9a-f])*?`

var (
	// exploded holds _compact_exploded_javascript's patterns: one per word, its letters separated
	// by the spacing pattern.
	exploded = func() []*regexp.Regexp {
		var patterns []*regexp.Regexp
		for _, word := range explodedWords {
			var letters []string
			for _, r := range word {
				letters = append(letters, regexp.QuoteMeta(string(r)))
			}
			patterns = append(patterns, compile(`(?is)(?P<before>[^\p{L}]|^)(?P<word>`+strings.Join(letters, spacing)+`)(?P<after>[^\p{L}@.!?' ]|\z)`))
		}

		return patterns
	}()

	// spacingItem is one item of $_spacing_regex. Replacing the lazy pattern globally in PCRE
	// removes each item.
	spacingItem = compile(`(?is)(?:\s|"|'|\+|&#x0[9A-F];|%0[9a-f])`)

	// decodeAttribute is /[?|&]?[\p{L}\d_\-\[\]]+\s*=\s*(["'])(?<attr>[^\1]*?)\1/u, with the
	// backreference spelled out.
	decodeAttribute = compile(`[?|&]?[\p{L}\d_\-\[\]]+\s*=\s*(?:"(?P<double>[^\x01]*?)"|'(?P<single>[^\x01]*?)')`)

	// filterAttribute also keeps a value in escaped quotes, as JSON holds it: \"...\".
	filterAttribute = compile(`\s*[\p{L}\d_\-\[\]]+\s*=\s*(?:"[^\x01]*?"|'[^\x01]*?'|\\"[^"]*?\\")`)

	entity = regexp.MustCompile(`&[A-Za-z]{2,}`)

	utf7 = compile(`(?i)\+([\p{L}\d]+)-`)

	comment     = compile(`(?is)<!--(.*?)-->`)
	commentOpen = compile(`(?is)<!--`)

	// neverAllowedCombined holds $_never_allowed_regex's entries whose replacement is the
	// replacement string, combined as voku combines them. The data URI's lookahead,
	// (?!image\s*+/\s*+(?!s[\t\n\r]*+v[\t\n\r]*+g)), is checked in code by dataURIBlocked, and
	// its trailing [^\1]*?\1? always matches nothing, so it's left out. Browsers drop tabs and
	// newlines in URLs, so "da\tta:" is "data:".
	neverAllowedCombined = compile(`(?is)(\(?:?document\)?|\(?:?window\)?(?:\.document)?)\.(?:location|on\w*)` +
		`|(["'])?d[\t\n\r]*a[\t\n\r]*t[\t\n\r]*a\s*:(?P<space>\s*)[^\x01]*?base64[^\x01]*?,` +
		`|expres(?:\\|\s)*sion\s*(?:\(|&#40;)` +
		`|src=(?:'.*\.js'|\|.*\.js\||".*\.js")`)

	link   = compile(`(?i)<a[^\p{L}@>]+([^>]*?)(?:>|\n?\z)`)
	image  = compile(`(?i)<img[^\p{L}@>]+([^>]*?)(?:\s?/?>|\n?\z)`)
	audio  = compile(`(?i)<audio[^\p{L}@>]+([^>]*?)(?:\s?/?>|\n?\z)`)
	video  = compile(`(?i)<video[^\p{L}@>]+([^>]*?)(?:\s?/?>|\n?\z)`)
	source = compile(`(?i)<source[^\p{L}@>]+([^>]*)(?:\s?/?>|\n?\z)`)
	// base64ImageType is the start of a data URI with an image type, for _is_base64_image.
	base64ImageType = compile(`(?i)data\s*:\s*image\s*/`)
	// The script patterns also take an XML namespace prefix, such as <x:script>, which is a script
	// on XHTML pages.
	scriptTag = compile(`(?i)(?:%3C|¼|<)\s*(?:[\p{L}_][\p{L}\p{N}_.-]*:)?script[^\p{L}@]+(?:[^>]*)(?:\s?/?(?:%3E|¾|>)|\n?\z)`)
	// scriptFragment is
	// (?:%3C|¼|<)[^\p{L}@]*/*[^\p{L}@]*(?:[\p{L}_][\p{L}\p{N}_.-]*+:)?(?:script[^\p{L}@]+).*(?:%3E|¾|>)?
	// with the ungreedy flag: the lazy tail matches nothing.
	scriptFragment = compile(`(?is)(?:%3C|¼|<)[^\p{L}@]*?/*?[^\p{L}@]*?(?:[\p{L}_][\p{L}\p{N}_.-]*:)??script[^\p{L}@]`)

	styleAttributeFallback = compile(`(?i)style\s*=\s*"(?:[^"]*?)"|style\s*=\s*'(?:[^']*?)'`)
	styleAttribute         = compile(`(?i)(<[^>]*[^>\p{L}])(style\s*=\s*"(?:[^"]*?)"|style\s*=\s*'(?:[^']*?)')`)

	// naughtyCall is (?<!\p{L})(FUNCTIONS)(\s*)\((.*)\) with the ungreedy flag, and
	// naughtyCallStrict the same without the whitespace. The lookbehind is checked in code.
	naughtyCall       = compile(`(?is)(` + strings.Join(naughtyJavaScript, "|") + `)(\s*?)\((.*?)\)`)
	naughtyCallStrict = compile(`(?is)(` + strings.Join(naughtyJavaScriptStrict, "|") + `)()\((.*?)\)`)

	// neverAllowedCall is the start of _do_never_allowed's call pattern, up to the colon, also
	// an encoded one. The rest is matched in code, by replaceNeverAllowedCalls.
	neverAllowedCall = compile(`(?is)([^\p{L}]|^)(?:` + strings.Join(neverAllowedCallStrings, "|") + `)\s*(:|&colon;|&#0*58;?|&#x0*3a;?)`)

	// The values of an evil attribute, after its name.
	evilAttributeQuotedValue   = compile(`(?s)^\s*=\s*(?:'.*?'|".*?")`)
	evilAttributeUnquotedValue = compile(`^\s*=\s*[^\s>]*`)

	// These patterns are ASCII case-insensitive, as PHP's #i without u is.
	//
	// eventHandlerQuickCheck is _remove_event_handler_attributes's check for a possible event
	// handler: "on" and ASCII letters after whitespace, / or a quote, then =.
	eventHandlerQuickCheck = regexp.MustCompile(`[\t\n\f\r /"'][oO][nN][a-zA-Z]+[\t\n\f\r ]*=`)
	// eventHandlerFallback is _remove_event_handler_attributes_fail_closed's pattern. Its
	// lookbehind, (?<=[\t\n\f\r /"']), is checked in code.
	eventHandlerFallback = regexp.MustCompile(`([oO][nN][a-zA-Z]+)[\t\n\f\r ]*=[\t\n\f\r ]*(?:"[^"]*"?|'[^']*'?|[^\t\n\f\r >]*)`)

	// encodedScriptTag is _do_never_allowed_afterwards's pattern for the encoded spellings of
	// <script> and </script> that a browser decodes, in a srcdoc attribute for example. Its
	// lookahead, encodedTagEnd, is checked in code.
	encodedScriptTag = regexp.MustCompile(`(?:&[lL][tT];?|&#0*60;?|&#[xX]0*3[cC];?)(?:/|&[sS][oO][lL];|&#0*47;?|&#[xX]0*2[fF];?)?[sS][cC][rR][iI][pP][tT]`)
	encodedTagEnd    = regexp.MustCompile(`^(?:[\t\n\x0B\f\r />]|&(?:[gG][tT]|[sS][oO][lL];|[tT][aA][bB];|[nN][eE][wW][lL][iI][nN][eE];|#0*(?:62|47|9|10|12|13|32)|#[xX]0*(?:3[eE]|2[fF]|9|[aA]|[cC]|[dD]|20)))`)

	plainAttributeName = regexp.MustCompile(`^[\p{L}\p{Nd}:_-]+$`)

	// openTag is <(?!!--|!\[)((?<start>/*\s*)((?<tagName>[\p{L}:]+)(?=[^\p{L}]|$|)|.+)[^\s"'\p{L}>/=]*[^>]*)(?<closeTag>>)?.
	// The lookahead after the tag name always matches, and the one after < is checked in code.
	openTag = compile(`(?is)<((?P<start>/*\s*)((?P<tagName>[\p{L}:]+)|.+)[^\s"'\p{L}>/=]*[^>]*)(?P<closeTag>>)?`)

	// notATag is _close_html_callback's pattern for text such as "< $2.20" or "< 1 year".
	notATag = func() *regexp.Regexp {
		const currency = ` .,\d=%€$₢₣£₤₶ℳ₥₦₧₨රුரூ௹रू₹૱₩₪₸₫֏₭₺₼₮₯₰₷₱﷼₲₾₳₴₽₵₡¢¥円৳元៛₠¤฿؋`

		return compile(`^[` + currency + `]*\n?\z|^[` + currency + `]+[\p{L}\d\s]*\n?\z`)
	}()

	// eventGroups holds _do_never_allowed_afterwards's events, grouped by their first three
	// characters, longest names first, so that onLoadEnd isn't matched as onLoad and End.
	eventGroups = func() []eventGroup {
		var groups []eventGroup
		for _, event := range events {
			i := slices.IndexFunc(groups, func(g eventGroup) bool { return g.prefix == event[:3] })
			if i < 0 {
				groups = append(groups, eventGroup{prefix: event[:3]})
				i = len(groups) - 1
			}
			groups[i].events = append(groups[i].events, event)
		}
		for i := range groups {
			slices.SortStableFunc(groups[i].events, func(a, b string) int { return len(b) - len(a) })
			groups[i].pattern = compile(`(?is)(?P<before>[^\p{L}@.!?>-]|^)(?P<name>` + strings.Join(groups[i].events, "|") + `)`)
		}

		return groups
	}()

	href = newLinkPatterns("href")
	src  = newLinkPatterns("src")
)

type eventGroup struct {
	prefix  string
	events  []string
	pattern *regexp.Regexp
}

type linkPatterns struct {
	search string
	// quoted is #$search([ \t]*)=([ \t]*)(['"])(.*)(?:\3)#isU.
	quoted *regexp.Regexp
	// javascript is #$search=.*(?:CALLS:|JS_CALLBACKS)#ius.
	javascript *regexp.Regexp
}

func newLinkPatterns(search string) linkPatterns {
	var calls []string
	for _, call := range neverAllowedCallStrings {
		calls = append(calls, regexp.QuoteMeta(call)+":")
	}
	calls = append(calls, neverAllowedJSCallbackRegex...)

	return linkPatterns{
		search:     search,
		quoted:     compile(`(?is)` + search + `([ \t]*)=([ \t]*)(?:'(?P<single>.*?)'|"(?P<double>.*?)")`),
		javascript: compile(`(?is)` + search + `=.*(?:` + strings.Join(calls, "|") + `)`),
	}
}

// The states of voku's $_xss_found: undecided until a pass decides.
const (
	foundUndecided = iota
	foundNo
	foundYes
)

// maxNestedDepth is MAX_NESTED_CLEAN_DEPTH: how deep attribute values are cleaned by nested
// cleaners. Deeper values count as XSS.
const maxNestedDepth = 2

// run is one xss_clean call.
type run struct {
	engine *engine
	found  int
	// depth is the nesting depth of this clean, 0 for the outer one.
	depth int
}

func (r *run) markFound() { r.found = foundYes }

func (r *run) alreadyFound() bool { return r.found == foundYes }

// xssClean is xss_clean: run _do until the string stops changing. Without XSS, the input comes
// back unchanged, even if decoding changed it.
func (r *run) xssClean(input string) string {
	r.found = foundUndecided

	current := input
	for {
		next := r.cleanOnce(current)
		if next == current {
			break
		}
		current = next
	}

	// On pages decoded as ISO-2022-JP, browsers drop the escape sequences ESC ( and ESC $, so
	// "<scr\x1B(Bipt>" becomes "<script>". The input can't come back unchanged then.
	if strings.Contains(input, "\x1B(") || strings.Contains(input, "\x1B$") {
		r.markFound()
	}

	if r.alreadyFound() {
		return current
	}

	return input
}

// nested is a nested xss_clean on a clone, as voku runs on attributes and links: only whether it
// found XSS, and its output.
func (r *run) nested(input string) (bool, string) {
	other := &run{engine: r.engine, depth: r.depth + 1}
	output := other.xssClean(input)

	return other.alreadyFound(), output
}

// cleanOnce is _do.
func (r *run) cleanOnce(input string) string {
	if input == "" || isPHPNumber(input) {
		if !r.alreadyFound() {
			r.found = foundNo
		}

		return input
	}

	// PHP's replace_diamond_question_mark drops bytes that aren't valid UTF-8 before the /u
	// patterns run.
	value := strings.ToValidUTF8(input, "")
	value = removeBOM(value)
	value = removeDiamondQuestionMarks(value)
	value = terminateNumericReferences(value)
	value = removeInvisibleAndEncodedControls(value)
	value = r.repackUTF7(value)
	value = r.decodeString(value)
	if !utf8.ValidString(value) {
		// Decoding produced bytes that aren't valid UTF-8, which PHP's /u patterns can't take, and
		// the first of them fails closed.
		value = r.failClosedNeutralize(value)
	}
	if r.engine.strip4ByteChars {
		value = strings.Map(func(c rune) rune {
			if c >= 0x10000 {
				return -1
			}

			return c
		}, value)
	}

	backup := value
	for {
		before := value
		value = r.compactExplodedJavaScript(value)
		value = r.removeDisallowedJavaScript(value)
		value = r.doNeverAllowed(value)
		value = r.removeEventHandlerAttributes(value)
		value = r.removeEvilAttributes(value)
		value = r.sanitizeNaughtyJavaScript(value)
		value = r.sanitizeNaughtyHTML(value)
		value = r.doNeverAllowedAfterwards(value)
		if value == before {
			break
		}
	}

	if !r.alreadyFound() {
		if backup != value {
			r.found = foundYes
		} else {
			r.found = foundNo
		}
	}

	return value
}

// failClosedNeutralize is _failClosedNeutralize, voku's last resort when PHP's patterns fail:
// decode the entities, remove colons, plus signs and control characters, and encode the rest
// as HTML. It reports XSS.
func (r *run) failClosedNeutralize(value string) string {
	r.markFound()

	value = phpHTMLEntityDecode(value)
	value = strings.Map(func(c rune) rune {
		if c == ':' || c == '+' || c < 0x20 && c != '\t' && c != '\n' && c != '\r' || c == 0x7F {
			return -1
		}

		return c
	}, value)

	return htmlSpecialChars(value)
}

// repackUTF7 is _repack_utf7: decode UTF-7's +...- runs that encode ASCII.
func (r *run) repackUTF7(value string) string {
	if !strings.Contains(value, "-") {
		return value
	}

	return replaceFunc(utf7, value, func(m match) string {
		return repackUTF7Run(m.text(0), m.text(1))
	})
}

// decodeString is _decode_string: decode the entities inside tags, or the whole string when it
// holds no tags.
func (r *run) decodeString(value string) string {
	if strings.Contains(value, "<") {
		var out strings.Builder
		offset := 0
		for _, tag := range findHTMLTags(value) {
			out.WriteString(value[offset:tag[0]])
			out.WriteString(r.decodeEntity(value[tag[0]:tag[1]]))
			offset = tag[1]
		}
		if offset > 0 {
			return out.String() + value[offset:]
		}
	}

	return rawurldecode(value)
}

// decodeEntity is _decode_entity: in a tag, clean the quoted attribute values that hold XSS, or
// decode the whole tag when it has none.
func (r *run) decodeEntity(tag string) string {
	out := tag

	if strings.Contains(tag, "=") && r.depth < maxNestedDepth {
		remaining := tag
		var attributes []string
		for {
			m := findMatch(decodeAttribute, remaining)
			if m == nil {
				break
			}
			value, ok := m.group(decodeAttribute.SubexpIndex("double"))
			if !ok {
				value = m.named("single")
			}
			attributes = append(attributes, value)
			remaining = strings.ReplaceAll(remaining, m.text(0), "")

			if strings.Count(remaining, `"`) <= 1 && strings.Count(remaining, "'") <= 1 {
				break
			}
		}

		if remaining != tag {
			for _, attribute := range attributes {
				if attribute == "" {
					continue
				}
				if found, cleaned := r.nested(attribute); found {
					r.markFound()
					cleaned = strings.ReplaceAll(strings.ReplaceAll(cleaned, "&lt;", placeholderLT), "&gt;", placeholderGT)
					out = strIreplace(out, attribute, unprotect(rawurldecode(cleaned)))
				}
			}

			return out
		}
	}

	protected := strings.ReplaceAll(strings.ReplaceAll(out, "&lt;", placeholderLT), "&gt;", placeholderGT)

	return unprotect(entityDecode(rawurldecode(protected)))
}

// compactExplodedJavaScript is _compact_exploded_javascript: "j a v a s c r i p t" becomes
// "javascript". A word never starts on the last character of an encoded spacing such as %0d:
// voku's (?<!%0) is checked in code.
func (r *run) compactExplodedJavaScript(value string) string {
	for _, pattern := range exploded {
		current := value
		value, _ = replaceFiltered(pattern, current, func(m match) bool {
			word, _ := m.groupStart(pattern.SubexpIndex("word"))

			return word < 2 || current[word-2:word] != "%0"
		}, func(m match) string {
			return m.named("before") + spacingItem.ReplaceAllLiteralString(m.named("word"), "") + m.named("after")
		})
	}

	return value
}

// removeDisallowedJavaScript is _remove_disallowed_javascript: clean links, images and media,
// and remove script tags.
func (r *run) removeDisallowedJavaScript(value string) string {
	for {
		original := value

		if containsFold(value, "<a") {
			value = r.replaceTags(link, value, href, false)
		}
		if containsFold(value, "<img") {
			value = r.replaceTags(image, value, src, true)
		}
		if containsFold(value, "<audio") {
			value = r.replaceTags(audio, value, src, false)
		}
		if containsFold(value, "<video") {
			value = r.replaceTags(video, value, src, false)
		}
		if containsFold(value, "<source") {
			value = r.replaceTags(source, value, src, false)
		}
		if containsFold(value, "script") {
			value = scriptTag.ReplaceAllLiteralString(value, r.engine.replacement)
		}
		if containsFold(value, "script") {
			value = scriptFragment.ReplaceAllLiteralString(value, r.engine.replacement)
		}

		if value == original {
			return value
		}
	}
}

func (r *run) replaceTags(pattern *regexp.Regexp, value string, link linkPatterns, allowBase64Images bool) string {
	return replaceFunc(pattern, value, func(m match) string {
		whole, attributes := m.text(0), m.text(1)
		if allowBase64Images && isBase64Image(attributes) {
			return whole
		}

		return r.jsRemoval(whole, attributes, link)
	})
}

// isBase64Image is _is_base64_image: the first data:image/ is followed by base64 and then a
// comma.
func isBase64Image(attributes string) bool {
	if !strings.Contains(attributes, "base64") {
		return false
	}
	found := base64ImageType.FindStringIndex(attributes)
	if found == nil {
		return false
	}
	base64 := strings.Index(attributes[found[1]:], "base64")
	if base64 < 0 {
		return false
	}

	return strings.Contains(attributes[found[1]+base64+len("base64"):], ",")
}

// jsRemoval is _js_removal_callback: keep a tag's well-formed attributes, and replace a link
// attribute that runs JavaScript.
func (r *run) jsRemoval(whole, attributes string, link linkPatterns) string {
	search := link.search
	replacer := filterAttributes(attributes)

	if hasLinkAttribute(attributes, search) {
		foundSomethingBad, isURL := false, false

		if inner := findMatch(link.quoted, attributes); inner != nil {
			target, ok := inner.group(link.quoted.SubexpIndex("single"))
			if !ok {
				target = inner.named("double")
			}
			isURL = isURLForCallbackBypass(target)

			if !isURL {
				found := true
				if r.depth < maxNestedDepth {
					found, _ = r.nested(inner.text(0))
				}
				if found {
					foundSomethingBad = true
					r.markFound()
					replacer = replaceFunc(link.quoted, replacer, func(m match) string {
						return search + m.text(1) + "=" + m.text(2) + `"` + r.engine.replacement + `"`
					})
				}
			}
		}

		if !foundSomethingBad && !isURL && link.javascript.MatchString(attributes) {
			replacer = link.javascript.ReplaceAllLiteralString(replacer, search+`="`+r.engine.replacement+`"`)
		}
	}

	switch {
	case strings.HasSuffix(whole, " />") && strings.HasSuffix(attributes, " /") && !strings.HasSuffix(replacer, " /"):
		replacer += " /"
	case strings.HasSuffix(whole, "/>") && strings.HasSuffix(attributes, "/") && !strings.HasSuffix(replacer, "/"):
		replacer += "/"
	}

	return strIreplace(whole, attributes, replacer)
}

// hasLinkAttribute is preg_match('#(?:^|[ \t])SEARCH[ \t]*=#iu'): the attribute starts the
// attributes or follows a space or tab.
func hasLinkAttribute(attributes, search string) bool {
	for from := 0; ; {
		i := findFold(attributes, search, from)
		if i < 0 {
			return false
		}
		if i == 0 || attributes[i-1] == ' ' || attributes[i-1] == '\t' {
			if rest := strings.TrimLeft(attributes[i+len(search):], " \t"); strings.HasPrefix(rest, "=") {
				return true
			}
		}
		from = i + 1
	}
}

// isURLForCallbackBypass is _isValidUrlForCallbackBypass: a link that is a valid URL, or a path
// or query without a scheme or "script", isn't checked further.
func isURLForCallbackBypass(value string) bool {
	value = strings.ReplaceAll(value, " ", "%20")
	if isValidURL(value) {
		return true
	}
	if containsFold(value, "script") || strings.Contains(value, ":") {
		return false
	}

	return strings.ContainsAny(value, "/?#")
}

// doNeverAllowed is _do_never_allowed: remove strings and patterns that are never allowed.
func (r *run) doNeverAllowed(value string) string {
	replacement := r.engine.replacement
	for {
		before := value
		value = strIreplaceAll(value, r.engine.neverAllowedStr...)
		if value == before {
			break
		}
	}

	if slices.ContainsFunc(neverAllowedCallStrings, func(call string) bool { return containsFold(value, call) }) {
		value = replaceNeverAllowedCalls(value, replacement)
	}

	value = replaceFunc(comment, value, func(m match) string { return "&lt;!--" + m.text(1) + "--&gt;" })
	value = commentOpen.ReplaceAllLiteralString(value, "&lt;!--")

	space := neverAllowedCombined.SubexpIndex("space")
	out, _ := replaceFiltered(neverAllowedCombined, value, func(m match) bool {
		start, ok := m.groupStart(space)

		return !ok || !dataURIBlocked(value, start, m.index[2*space+1])
	}, func(match) string { return replacement })

	return out
}

// replaceNeverAllowedCalls is voku's
// ([^\p{L}]|^)(?:CALLS)\s*(?::|&colon;|&#0*+58;?|&#x0*+3a;?)(?!\s[\p{L}\p{N}\s]*$)(?:.*?([/\\;()'">]|$))
// → $1REPLACEMENT$2. The lookahead keeps prose such as "JavaScript: The Good Parts". When it
// rejects an optional ; after a numeric reference, PCRE tries again without the ;.
func replaceNeverAllowedCalls(value, replacement string) string {
	var out strings.Builder
	last, search := 0, 0
	for search <= len(value) {
		index := neverAllowedCall.FindStringSubmatchIndex(value[search:])
		if index == nil {
			break
		}
		start, colonStart, colonEnd := search+index[0], search+index[4], search+index[5]

		ends := []int{colonEnd}
		if value[colonEnd-1] == ';' && value[colonStart+1] == '#' {
			ends = append(ends, colonEnd-1)
		}
		end := -1
		for _, candidate := range ends {
			if !isProseAfterColon(value[candidate:]) {
				end = candidate
				break
			}
		}
		if end < 0 {
			search = start + nextRuneLength(value, start)
			continue
		}

		// The lazy .*? stops at the first terminator, or at $.
		terminator, matchEnd := "", len(value)
		for k := end; k <= len(value); k++ {
			if k < len(value) && strings.IndexByte(`/\;()'">`, value[k]) >= 0 {
				terminator, matchEnd = value[k:k+1], k+1
				break
			}
			if k == len(value) || k == len(value)-1 && value[k] == '\n' {
				matchEnd = k
				break
			}
		}

		out.WriteString(value[last:start])
		out.WriteString(value[search+index[2] : search+index[3]])
		out.WriteString(replacement)
		out.WriteString(terminator)
		last = matchEnd
		if matchEnd == start {
			search = matchEnd + nextRuneLength(value, matchEnd)
		} else {
			search = matchEnd
		}
	}
	if last == 0 {
		return value
	}
	out.WriteString(value[last:])

	return out.String()
}

// isProseAfterColon is the lookahead \s[\p{L}\p{N}\s]*$: one whitespace, then only letters,
// numbers and whitespace.
func isProseAfterColon(rest string) bool {
	first, size := utf8.DecodeRuneInString(rest)
	if rest == "" || !isWhitespace(first) {
		return false
	}

	return !strings.ContainsFunc(rest[size:], func(c rune) bool {
		return !isLetter(c) && !unicode.IsNumber(c) && !isWhitespace(c)
	})
}

// dataURIBlocked reports whether the lookahead (?!image\s*+/\s*+(?!s[\t\n\r]*+v[\t\n\r]*+g))
// rejects every way the data URI's \s* after its colon may match the whitespace from start to
// end. PCRE backtracks into that \s*, so with any whitespace the lookahead sees a space and
// passes. Without it, an image type other than SVG blocks the match.
func dataURIBlocked(value string, start, end int) bool {
	if end > start {
		return false
	}

	rest := value[end:]
	if !hasPrefixFold(rest, "image") {
		return false
	}
	rest = strings.TrimLeftFunc(rest[len("image"):], isWhitespace)
	if !strings.HasPrefix(rest, "/") {
		return false
	}
	rest = strings.TrimLeftFunc(rest[1:], isWhitespace)

	for _, letter := range "svg" {
		if rest == "" || unicode.ToLower(rune(rest[0])) != letter {
			return true
		}
		rest = strings.TrimLeft(rest[1:], "\t\n\r")
	}

	return false
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// removeEventHandlerAttributes is _remove_event_handler_attributes: remove every attribute named
// "on" and ASCII letters with a value, also events that aren't on voku's list. It follows the
// HTML tokenizer from every < and ASCII letter, as a browser would from wherever a tag may start.
func (r *run) removeEventHandlerAttributes(value string) string {
	if !strings.Contains(value, "<") || !eventHandlerQuickCheck.MatchString(value) {
		return value
	}

	const whitespace = " \t\n\f\r"
	length := len(value)
	budget := 8*length + 4096
	var ranges [][2]int
	var visited []bool

	tagNameEnd := -1
	for position := 0; ; {
		lt := strings.IndexByte(value[position:], '<')
		if lt < 0 {
			break
		}
		position += lt + 1
		if position >= length {
			break
		}
		if c := value[position]; !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
			continue
		}
		if position < tagNameEnd {
			continue
		}

		i := position + strcspn(value, whitespace+"/>", position)
		tagNameEnd = i
		budget -= i - position

		for i < length {
			if budget < 0 || len(ranges) > 10000 {
				return r.removeEventHandlerAttributesFailClosed(value)
			}

			skipped := strspn(value, whitespace+"/", i)
			i += skipped
			budget -= skipped + 1
			if i >= length || value[i] == '>' {
				break
			}

			if visited == nil {
				visited = make([]bool, length)
			} else if visited[i] {
				break
			}
			visited[i] = true

			nameStart := i
			i += 1 + strcspn(value, whitespace+"/>=", i+1)
			nameLength := i - nameStart

			i += strspn(value, whitespace, i)
			budget -= i - nameStart
			if i >= length || value[i] != '=' {
				continue
			}

			equalsSign := i
			i++
			i += strspn(value, whitespace, i)
			var valueEnd int
			switch {
			case i >= length:
				valueEnd = length
			case value[i] == '"' || value[i] == '\'':
				if closing := strings.IndexByte(value[i+1:], value[i]); closing >= 0 {
					valueEnd = i + 1 + closing + 1
				} else {
					valueEnd = length
				}
			case value[i] == '>':
				valueEnd = i
			default:
				valueEnd = i + strcspn(value, whitespace+">", i)
			}
			budget -= valueEnd - equalsSign
			i = valueEnd

			if nameLength > 2 && hasPrefixFold(value[nameStart:], "on") && allBytes(value[nameStart+2:nameStart+nameLength], isASCIILetter) {
				ranges = append(ranges, [2]int{nameStart, valueEnd})
			}
		}
	}

	if len(ranges) == 0 {
		return value
	}

	slices.SortStableFunc(ranges, func(a, b [2]int) int { return a[0] - b[0] })
	var out strings.Builder
	offset := 0
	for _, attribute := range ranges {
		if attribute[1] <= offset {
			continue
		}
		if attribute[0] >= offset {
			out.WriteString(value[offset:attribute[0]])
			out.WriteString(r.engine.replacement)
		}
		offset = attribute[1]
	}

	return out.String() + value[offset:]
}

// removeEventHandlerAttributesFailClosed is _remove_event_handler_attributes_fail_closed, for
// input past the tokenizer's budget: remove every on...= after whitespace, / or a quote.
func (r *run) removeEventHandlerAttributesFailClosed(value string) string {
	out, _ := replaceFiltered(eventHandlerFallback, value, func(m match) bool {
		return m.index[0] > 0 && strings.IndexByte("\t\n\f\r /\"'", value[m.index[0]-1]) >= 0
	}, func(match) string { return r.engine.replacement })

	return out
}

// removeEvilAttributes is _remove_evil_attributes: remove style, event handlers and the other
// evil attributes.
func (r *run) removeEvilAttributes(value string) string {
	if !strings.Contains(value, "<") || !strings.Contains(value, "=") || !r.mayHoldEvilAttribute(value) {
		return value
	}

	replacement := r.engine.replacement
	always := func(match) string { return replacement }

	// Each pass of these loops removes one attribute per tag (the greedy patterns pick the last),
	// so a tag with thousands of evil attributes makes voku quadratic. PHP's regex engine gives up
	// on such input and voku falls back to simpler patterns that remove every match at once; past
	// passes, the cleaner falls back to those patterns too.
	const passes = 32

	if r.engine.styleIsEvil && containsFold(value, "style") {
		for pass := 0; ; pass++ {
			var count int
			if pass < passes {
				value, count = replaceCounting(styleAttribute, value, func(m match) string { return m.text(1) + replacement })
			} else {
				value, count = replaceCounting(styleAttributeFallback, value, always)
			}
			if count == 0 {
				break
			}
		}
	}

	for pass := 0; ; pass++ {
		var count int
		if pass < passes {
			if quoted, ok := r.removeLastQuotedEvilAttribute(value); ok {
				value = quoted
				count++
			}
			var unquoted int
			value, unquoted = r.removeUnquotedEvilAttributes(value)
			count += unquoted
		} else {
			var quoted, unquoted int
			value, quoted = r.removeEvilAttributesEverywhere(value, true)
			value, unquoted = r.removeEvilAttributesEverywhere(value, false)
			count = quoted + unquoted
		}
		if count == 0 {
			break
		}
	}

	return value
}

// mayHoldEvilAttribute is voku's quick check: an evil attribute's name, or "on", appears in the
// string. It only applies when every evil attribute is a plain name.
func (r *run) mayHoldEvilAttribute(value string) bool {
	if !r.engine.plainEvilAttributes {
		return true
	}

	return containsFold(value, "on") || slices.ContainsFunc(r.engine.evilAttributeNames, func(name string) bool { return containsFold(value, name) })
}

// evilAttributeEnd matches (?:ATTRIBUTES|(?<![\w-])(?:EVENTS)(?:[\w-]|:(?!on))*+) at start, then
// \s*=\s* and a quoted or an unquoted value, and returns where the match ends.
func (r *run) evilAttributeEnd(value string, start int, quoted bool) (int, bool) {
	tail := evilAttributeUnquotedValue
	if quoted {
		tail = evilAttributeQuotedValue
	}

	// The names are tried in order, so a longer name can follow a shorter one that doesn't lead
	// to a value.
	for _, name := range r.engine.evilAttributeNames {
		if hasPrefixFold(value[start:], name) {
			if end := tail.FindStringIndex(value[start+len(name):]); end != nil {
				return start + len(name) + end[1], true
			}
		}
	}

	nameEnd, ok := eventAttributeEnd(value, start)
	if !ok {
		return 0, false
	}
	end := tail.FindStringIndex(value[nameEnd:])
	if end == nil {
		return 0, false
	}

	return nameEnd + end[1], true
}

// eventAttributeEnd matches (?<![\w-])(?:EVENTS)(?:[\w-]|:(?!on))*+ at start.
func eventAttributeEnd(value string, start int) (int, bool) {
	if before, ok := lastRune(value[:start]); ok && (isWordCharacter(before) || before == '-') {
		return 0, false
	}
	if !slices.ContainsFunc(events, func(event string) bool { return hasPrefixFold(value[start:], event) }) {
		return 0, false
	}

	end := start
	for end < len(value) {
		c, size := utf8.DecodeRuneInString(value[end:])
		if !isWordCharacter(c) && c != '-' && (c != ':' || hasPrefixFold(value[end+1:], "on")) {
			break
		}
		end += size
	}

	return end, true
}

// isWordCharacter reports whether \w matches c with the u flag.
func isWordCharacter(c rune) bool {
	return unicode.IsLetter(c) || unicode.IsMark(c) || unicode.Is(unicode.Nd, c) || unicode.Is(unicode.Pc, c)
}

// removeLastQuotedEvilAttribute is voku's
// (.*)((?:<[^>]+)(?<!\p{L}))(?:ATTRIBUTES)(?:\s*=\s*)(?:'(?:.*?)'|"(?:.*?)")(.*) → $1$2REPLACEMENT$3.
// The greedy (.*) makes this one replacement of the last evil attribute that sits in a tag.
func (r *run) removeLastQuotedEvilAttribute(value string) (string, bool) {
	candidates := attributeCandidates(r.engine.evilAttributeName, value)
	b := bracketsOf(value)
	for i := len(candidates) - 1; i >= 0; i-- {
		start := candidates[i]
		if !b.inTag(value, start, 0) {
			continue
		}
		end, ok := r.evilAttributeEnd(value, start, true)
		if !ok {
			continue
		}

		return value[:start] + r.engine.replacement + value[end:], true
	}

	return value, false
}

// removeUnquotedEvilAttributes is voku's (.*?)(<[^>]+)(?<!\p{L})(?:ATTRIBUTES)\s*=\s*(?:[^\s>]*) →
// $1$2REPLACEMENT, replacing globally: each match ends at the last evil attribute in the first
// tag that has one.
func (r *run) removeUnquotedEvilAttributes(value string) (string, int) {
	candidates := attributeCandidates(r.engine.evilAttributeName, value)
	b := bracketsOf(value)
	valid := func(start, from int) bool {
		if !b.inTag(value, start, from) {
			return false
		}
		_, ok := r.evilAttributeEnd(value, start, false)

		return ok
	}

	var out strings.Builder
	position, count := 0, 0
	for index := 0; index < len(candidates); {
		start := candidates[index]
		if start < position || !valid(start, position) {
			index++
			continue
		}
		// The tag runs to the next >; the greedy [^>]* picks its last evil attribute.
		tagEnd := len(value)
		if end := strings.IndexByte(value[start:], '>'); end >= 0 {
			tagEnd = start + end
		}
		last, next := start, index+1
		for next < len(candidates) && candidates[next] < tagEnd {
			if valid(candidates[next], position) {
				last = candidates[next]
			}
			next++
		}
		end, _ := r.evilAttributeEnd(value, last, false)
		out.WriteString(value[position:last])
		out.WriteString(r.engine.replacement)
		position = end
		count++
		index = next
	}

	if count == 0 {
		return value, 0
	}
	out.WriteString(value[position:])

	return out.String(), count
}

// removeEvilAttributesEverywhere is voku's fallback when PHP gives up: remove every quoted, or
// every unquoted, evil attribute, also outside tags. An unquoted one mustn't follow a letter or =.
func (r *run) removeEvilAttributesEverywhere(value string, quoted bool) (string, int) {
	var out strings.Builder
	position, count := 0, 0
	for _, start := range attributeCandidates(r.engine.evilAttributeName, value) {
		if start < position {
			continue
		}
		if !quoted {
			if before, ok := lastRune(value[:start]); ok && (isLetter(before) || before == '=') {
				continue
			}
		}
		end, ok := r.evilAttributeEnd(value, start, quoted)
		if !ok {
			continue
		}
		out.WriteString(value[position:start])
		out.WriteString(r.engine.replacement)
		position = end
		count++
	}
	if count == 0 {
		return value, 0
	}
	out.WriteString(value[position:])

	return out.String(), count
}

// sanitizeNaughtyJavaScript is _sanitize_naughty_javascript: eval('code') becomes
// eval&#40;'code'&#41;. Names that are also English words, such as system, only count right
// before the parenthesis.
func (r *run) sanitizeNaughtyJavaScript(value string) string {
	if !strings.Contains(value, "(") {
		return value
	}

	for _, pass := range []struct {
		names   []string
		pattern *regexp.Regexp
	}{{naughtyJavaScript, naughtyCall}, {naughtyJavaScriptStrict, naughtyCallStrict}} {
		if !slices.ContainsFunc(pass.names, func(name string) bool { return strings.Contains(value, name) }) {
			continue
		}
		current := value
		value, _ = replaceFiltered(pass.pattern, current, func(m match) bool {
			before, ok := lastRune(current[:m.index[0]])

			return !ok || !isLetter(before)
		}, func(m match) string {
			return m.text(1) + m.text(2) + "&#40;" + m.text(3) + "&#41;"
		})
	}

	return value
}

// sanitizeNaughtyHTML is _sanitize_naughty_html: encode the brackets of evil tags, and of < that
// doesn't start a tag.
func (r *run) sanitizeNaughtyHTML(value string) string {
	last := ""
	for {
		original := value

		if !strings.Contains(value, "<") && !strings.Contains(value, ">") {
			return value
		}

		if r.engine.evilHTMLTag != nil {
			value = r.replaceEvilHTMLTags(value)
		}

		if !strings.Contains(value, "<") {
			return value
		}

		if r.alreadyFound() && trimPHP(value) == "<" {
			return ""
		}

		current := value
		value, _ = replaceFiltered(openTag, current, func(m match) bool {
			rest := current[m.index[0]+1:]

			return !strings.HasPrefix(rest, "!--") && !strings.HasPrefix(rest, "![")
		}, closeHTML)

		if value == last {
			return value
		}
		last = value

		if value == original {
			return value
		}
	}
}

// replaceEvilHTMLTags runs _sanitize_naughty_html_callback on every evil tag. The match ends with
// the possessive (?<rest>>*+(?:<(?![\p{L}/!?])>*+)*+): the > and the < that don't start a tag.
func (r *run) replaceEvilHTMLTags(value string) string {
	var out strings.Builder
	last := 0
	for search := 0; search <= len(value); {
		index := r.engine.evilHTMLTag.FindStringSubmatchIndex(value[search:])
		if index == nil {
			break
		}
		for i := range index {
			if index[i] >= 0 {
				index[i] += search
			}
		}
		restEnd := index[1]
		for restEnd < len(value) {
			if value[restEnd] == '>' {
				restEnd++
				continue
			}
			if value[restEnd] == '<' {
				next, _ := utf8.DecodeRuneInString(value[restEnd+1:])
				if restEnd+1 == len(value) || !isLetter(next) && !strings.ContainsRune("/!?", next) {
					restEnd++
					continue
				}
			}
			break
		}
		m := match{r.engine.evilHTMLTag, value, index}
		out.WriteString(value[last:index[0]])
		out.WriteString(r.naughtyHTMLTag(m, value[index[1]:restEnd], value[index[0]:restEnd]))
		last = restEnd
		search = restEnd
	}
	if last == 0 {
		return value
	}
	out.WriteString(value[last:])

	return out.String()
}

// naughtyHTMLTag is _sanitize_naughty_html_callback.
func (r *run) naughtyHTMLTag(m match, rest, whole string) string {
	start, prefix, tag, end := m.named("start"), m.named("prefix"), m.named("tagName"), m.named("end")

	// <x:script> is a script on XHTML pages, but XML names are case-sensitive and end at a
	// character that can't be in a name, so <o:Title> or <x:Header> aren't evil tags.
	if prefix != "" {
		next, _ := utf8.DecodeRuneInString(end)
		if !slices.Contains(r.engine.evilTags, tag) || end != "" && (isLetter(next) || unicode.IsNumber(next) || strings.ContainsRune("_.:-", next)) {
			return whole
		}
	}

	isPlainText := !strings.ContainsAny(whole, "= \t\n\x0B\f\r:/\\") &&
		stripos(whole, "<"+tag+">") != 0 &&
		stripos(whole, "</"+tag+">") != 0 &&
		stripos(whole, "<"+tag+"<") != 0
	// /<\/?TAG\p{L}+>/: a longer tag name, such as <scripts>.
	isLongerName := (start == "" || start == "/") && prefix == "" && end != "" &&
		!strings.ContainsFunc(end, func(c rune) bool { return !isLetter(c) }) &&
		strings.HasPrefix(rest, ">")

	if isPlainText || isLongerName {
		return whole
	}

	return "&lt;" + start + prefix + tag + end + strings.ReplaceAll(rest, ">", "&gt;")
}

// doNeverAllowedAfterwards is _do_never_allowed_afterwards: remove event handlers outside tags
// too, and every spelling of an encoded <script> tag.
func (r *run) doNeverAllowedAfterwards(value string) string {
	replacement := r.engine.replacement

	if containsFold(value, "on") {
		for _, group := range eventGroups {
			if !containsFold(value, group.prefix) || !slices.ContainsFunc(group.events, func(event string) bool { return containsFold(value, event) }) {
				continue
			}
			// voku repeats until nothing changes. The limit only guards against a replacement
			// string that contains an event name.
			for range 100 {
				before := value
				value = r.removeEventNames(value, group.pattern)
				if value == before {
					break
				}
			}
		}
	}

	value = strIreplaceAll(value, [2]string{"&lt;script&gt;", replacement}, [2]string{"&lt;/script&gt;", replacement})

	if strings.Contains(value, "&") && containsFold(value, "script") {
		current := value
		value, _ = replaceFiltered(encodedScriptTag, current, func(m match) bool {
			return encodedTagEnd.MatchString(current[m.index[1]:])
		}, func(match) string { return replacement })
	}

	return value
}

// removeEventNames is _remove_never_allowed_on_events_afterwards: remove each event name that is
// followed by something that makes it an event handler: (...), =, a later > or the end. The names
// are checked from the end, each against the text after it as it reads once the later names are
// removed.
func (r *run) removeEventNames(value string, pattern *regexp.Regexp) string {
	value = strings.NewReplacer("\x01", "", "\x02", "").Replace(value)

	matches := pattern.FindAllStringSubmatchIndex(value, -1)
	if len(matches) == 0 {
		return value
	}
	name := pattern.SubexpIndex("name")
	lastGT := strings.LastIndexByte(value, '>')
	lastParenthesis := strings.LastIndexByte(value, ')')

	remove := make([]bool, len(matches))
	tail := emptyEventsTail()
	gapEnd := len(value)
	for i := len(matches) - 1; i >= 0; i-- {
		nameStart, nameEnd := matches[i][2*name], matches[i][2*name+1]
		gap := value[nameEnd:gapEnd]
		tailAfterName := composeEventsTail(gap, tail)

		isEvent := lastGT >= nameEnd ||
			strings.HasPrefix(gap, "(") && lastParenthesis >= nameEnd ||
			tailAfterName.a || tailAfterName.b || tailAfterName.c

		if isEvent {
			remove[i] = true
			tail = composeEventsTail(r.engine.replacement, tailAfterName)
		} else {
			tail = composeEventsTail(value[nameStart:nameEnd], tailAfterName)
		}
		gapEnd = nameStart
	}

	var out strings.Builder
	offset := 0
	for i, m := range matches {
		nameStart, nameEnd := m[2*name], m[2*name+1]
		out.WriteString(value[offset:nameStart])
		if remove[i] {
			out.WriteString(r.engine.replacement)
		} else {
			out.WriteString(value[nameStart:nameEnd])
		}
		offset = nameEnd
	}

	return out.String() + value[offset:]
}

// eventsTail summarizes the text after an event name, as voku's _events_tail_summary does:
//
//   - a: it starts with [^\p{L}]*?(?:=|&equals;)
//   - b: it starts with (?:\s|\[[^\]]*\])*(?:=|&equals;)
//   - inside: like b, but starting inside [...]
//   - c: it holds only whitespace
//   - pre: its first characters, to find &equals; across the border
type eventsTail struct {
	a, b, inside, c bool
	pre             string
}

func emptyEventsTail() eventsTail {
	return eventsTail{c: true}
}

// composeEventsTail summarizes prefix followed by the text that tail summarizes.
func composeEventsTail(prefix string, tail eventsTail) eventsTail {
	if prefix == "" {
		return tail
	}

	text := prefix + tail.pre

	// a: skip what isn't a letter, = or &, and & that doesn't start &equals;.
	position := 0
	for position < len(text) {
		c, size := utf8.DecodeRuneInString(text[position:])
		if c == '&' && !hasPrefixFold(text[position:], "&equals;") || c != '&' && c != '=' && !isLetter(c) {
			position += size
			continue
		}
		break
	}
	a := tail.a
	if position < len(prefix) {
		a = text[position] == '=' || text[position] == '&'
	}

	// The first 16 characters.
	pre := text
	for i, count := 0, 0; i < len(text); count++ {
		if count == 16 {
			pre = text[:i]
			break
		}
		_, size := utf8.DecodeRuneInString(text[i:])
		i += size
	}

	return eventsTail{
		a:      a,
		b:      scanEventsTailB(prefix, false, tail),
		inside: scanEventsTailB(prefix, true, tail),
		c:      tail.c && !strings.ContainsFunc(prefix, func(c rune) bool { return !isWhitespace(c) }),
		pre:    pre,
	}
}

// scanEventsTailB is _events_tail_scan_b.
func scanEventsTailB(prefix string, inside bool, tail eventsTail) bool {
	text := prefix + tail.pre
	for i := range len(prefix) {
		c := text[i]
		if inside {
			if c == ']' {
				inside = false
			}
			continue
		}
		switch {
		case c == '[':
			inside = true
		case c == '=':
			return true
		case c == '&':
			return hasPrefixFold(text[i:], "&equals;")
		case strings.IndexByte(" \t\n\r\f\v", c) >= 0:
		default:
			return false
		}
	}
	if inside {
		return tail.inside
	}

	return tail.b
}

// attributeCandidates returns every position where an evil attribute's name starts, overlapping
// ones included.
func attributeCandidates(names *regexp.Regexp, value string) []int {
	var candidates []int
	for search := 0; search <= len(value); {
		found := names.FindStringIndex(value[search:])
		if found == nil {
			break
		}
		start := search + found[0]
		candidates = append(candidates, start)
		search = start + nextRuneLength(value, start)
	}

	return candidates
}

// brackets holds the positions of a string's < and >, to tell whether a position is inside a tag
// without scanning back for each candidate.
type brackets struct {
	opens, closes []int
}

func bracketsOf(value string) brackets {
	var b brackets
	for i := range len(value) {
		switch value[i] {
		case '<':
			b.opens = append(b.opens, i)
		case '>':
			b.closes = append(b.closes, i)
		}
	}

	return b
}

// inTag reports whether an attribute starting at start follows <[^>]+ whose last character isn't
// a letter (voku's (<[^>]+)(?<!\p{L})), with the < at or after from.
func (b brackets) inTag(value string, start, from int) bool {
	before, ok := lastRune(value[:start])
	if !ok || before == '>' || isLetter(before) {
		return false
	}
	// The < must come before the character before the attribute, after the last >.
	end := start - utf8.RuneLen(before)
	lastBefore := func(positions []int) int {
		i, _ := slices.BinarySearch(positions, end)
		if i == 0 {
			return -1
		}

		return positions[i-1]
	}
	open, closing := lastBefore(b.opens), lastBefore(b.closes)

	return open >= 0 && open >= from && closing < open
}

// isPHPNumber reports whether PHP's (string) (int) $str === $str or (string) (float) $str ===
// $str holds, which makes _do return early. It never changes the result, since numbers hold no
// XSS.
func isPHPNumber(value string) bool {
	if len(value) > 20 {
		return false
	}
	digits := strings.TrimPrefix(value, "-")
	if digits == "" || digits != "0" && digits[0] == '0' || value == "-0" {
		return false
	}

	return allBytes(digits, isDecimal)
}

func allBytes(s string, accept func(c byte) bool) bool {
	for i := range len(s) {
		if !accept(s[i]) {
			return false
		}
	}

	return true
}

func unprotect(value string) string {
	return strings.ReplaceAll(strings.ReplaceAll(value, placeholderLT, "&lt;"), placeholderGT, "&gt;")
}

// repackUTF7Run handles one +...- run for _repack_utf7_callback.
func repackUTF7Run(whole, encoded string) string {
	decoded, ok := base64DecodeStrict(encoded)
	if !ok || base64EncodeUnpadded(decoded) != strings.TrimRight(encoded, "=") {
		return whole
	}
	// The decoded bytes go through /u patterns, which fail on invalid UTF-8.
	if !utf8.ValidString(decoded) {
		return ""
	}

	// ^((?:\x00.)*?)((?:[^\x00].)+): re-encode the first run of pairs that aren't \0X...
	characters := []rune(decoded)
	repacked := characters
	for prefix := 0; ; {
		end := prefix
		for end+1 < len(characters) && characters[end] != 0 {
			end += 2
		}
		if end > prefix {
			repacked = slices.Concat(characters[:prefix], []rune("+"+base64EncodeUnpadded(string(characters[prefix:end]))+"-"), characters[end:])

			break
		}
		if prefix+1 < len(characters) && characters[prefix] == 0 {
			prefix += 2
		} else {
			break
		}
	}

	// ...then \x00(.) becomes the character.
	var out strings.Builder
	for i := 0; i < len(repacked); i++ {
		if repacked[i] == 0 && i+1 < len(repacked) {
			i++
		}
		out.WriteRune(repacked[i])
	}

	return out.String()
}

// entityDecode is _entity_decode: decode the named entities that AntiXSS's own table knows,
// ignoring case when replacing, as str_ireplace does.
func entityDecode(value string) string {
	if !strings.Contains(value, "&") {
		return value
	}

	var replacements [][2]string
	for _, found := range entity.FindAllString(value, -1) {
		key := found + ";"
		if slices.ContainsFunc(replacements, func(r [2]string) bool { return r[0] == key }) {
			continue
		}
		if decoded, ok := antiXSSEntities[key]; ok {
			replacements = append(replacements, [2]string{key, decoded})
		}
	}

	return strIreplaceAll(value, replacements...)
}

// filterAttributes is _filter_attributes: keep only the name="value" attributes.
func filterAttributes(attributes string) string {
	if attributes == "" || !strings.Contains(attributes, "=") {
		return attributes
	}

	remaining := attributes
	var kept strings.Builder
	for {
		attribute := filterAttribute.FindString(remaining)
		if attribute == "" {
			break
		}
		kept.WriteString(attribute)
		remaining = strings.ReplaceAll(remaining, attribute, "")

		if strings.Count(remaining, `"`) <= 1 && strings.Count(remaining, "'") <= 1 {
			break
		}
	}

	return kept.String()
}

// closeHTML is _close_html_callback.
func closeHTML(m match) string {
	inner := m.text(1)
	escaped := strings.ReplaceAll(strings.ReplaceAll(inner, ">", "&gt;"), "<", "&lt;")

	if m.named("closeTag") != "" {
		return "<" + escaped + ">"
	}
	if notATag.MatchString(inner) {
		return "<" + escaped
	}

	return "&lt;" + escaped
}

// findMatch returns the first match of re in subject, or nil.
func findMatch(re *regexp.Regexp, subject string) *match {
	index := re.FindStringSubmatchIndex(subject)
	if index == nil {
		return nil
	}

	return &match{re, subject, index}
}
