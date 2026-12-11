package xssprotection

// The cleaner follows the cleaning rules of voku/anti-xss 4.1.42.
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
	// evilAttributeName matches where an evil attribute's name may start.
	evilAttributeName *regexp.Regexp
	// evilAttributeQuoted matches an evil attribute with a quoted value, at the start.
	evilAttributeQuoted *regexp.Regexp
	// evilAttributeUnquoted matches an evil attribute with an unquoted value, at the start.
	evilAttributeUnquoted *regexp.Regexp
	// evilAttributeQuotedFallback is voku's fallback when PHP gives up.
	evilAttributeQuotedFallback *regexp.Regexp
	// evilAttributeUnquotedFallback is voku's fallback when PHP gives up. Its lookbehind is
	// checked in code.
	evilAttributeUnquotedFallback *regexp.Regexp
	// evilHTMLTag is <(?<start>/*\s*)(?<tagName>TAGS)(?<end>[^><]*)(?<rest>[><]*), or nil.
	evilHTMLTag *regexp.Regexp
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

	// implode('|', $attributes) . '|' . implode('\w*|', $events): the last event has no \w*.
	attributes := strings.Join(attributesList, "|") + "|" + strings.Join(events, `\w*|`)
	// Where a name starts doesn't depend on the events' \w* suffix.
	names := strings.Join(slices.Concat(attributesList, events), "|")

	e := &engine{
		replacement:                   s.replacement,
		strip4ByteChars:               s.strip4ByteChars,
		styleIsEvil:                   slices.Contains(attributesList, "style"),
		evilAttributeName:             compile(`(?i)(?:` + names + `)`),
		evilAttributeQuoted:           compile(`(?is)^(?:` + attributes + `)\s*=\s*(?:'.*?'|".*?")`),
		evilAttributeUnquoted:         compile(`(?is)^(?:` + attributes + `)\s*=\s*[^\s>]*`),
		evilAttributeQuotedFallback:   compile(`(?is)(?:` + attributes + `)(?:\s*=\s*)(?:'(?:.*?)'|"(?:.*?)")`),
		evilAttributeUnquotedFallback: compile(`(?is)(?:` + attributes + `)\s*=\s*(?:[^\s>]*)`),
	}
	if len(tagsList) > 0 {
		e.evilHTMLTag = compile(`(?is)<(?P<start>/*\s*)(?P<tagName>` + strings.Join(tagsList, "|") + `)(?P<end>[^><]*)(?P<rest>[><]*)`)
	}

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

	decodeHTMLTag = compile(`(?s)<\p{L}+?(?:[^>"']|".*?"|'.*?')*?>`)

	// decodeAttribute is /[?|&]?[\p{L}\d_\-\[\]]+\s*=\s*(["'])(?<attr>[^\1]*?)\1/u, with the
	// backreference spelled out.
	decodeAttribute = compile(`[?|&]?[\p{L}\d_\-\[\]]+\s*=\s*(?:"(?P<double>[^\x01]*?)"|'(?P<single>[^\x01]*?)')`)

	filterAttribute = compile(`\s*[\p{L}\d_\-\[\]]+\s*=\s*(?:"[^\x01]*?"|'[^\x01]*?')`)

	entity = regexp.MustCompile(`&[A-Za-z]{2,}`)

	utf7 = compile(`(?i)\+([\p{L}\d]+)-`)

	neverAllowedCalls = compile(`(?is)([^\p{L}]|^)(?:` + strings.Join(neverAllowedCallStrings, "|") + `)\s*:(?:.*?([/\\;()'">]|\n?\z))`)

	comment     = compile(`(?is)<!--(.*?)-->`)
	commentOpen = compile(`(?is)<!--`)

	// neverAllowedCombined holds $_never_allowed_regex's entries whose replacement is the
	// replacement string, combined as voku combines them. The data URI's lookahead,
	// (?!image\s*/\s*(?!svg.*?)), is checked in code by dataURIBlocked, and its trailing
	// [^\1]*?\1? always matches nothing, so it's left out.
	neverAllowedCombined = compile(`(?is)(\(?:?document\)?|\(?:?window\)?(?:\.document)?)\.(?:location|on\w*)` +
		`|(["'])?data\s*:(?P<space>\s*)[^\x01]*?base64[^\x01]*?,` +
		`|expression\s*(?:\(|&#40;)` +
		`|src=(?:'.*\.js'|\|.*\.js\||".*\.js")`)

	link        = compile(`(?i)<a[^\p{L}@>]+([^>]*?)(?:>|\n?\z)`)
	image       = compile(`(?i)<img[^\p{L}@]+([^>]*?)(?:\s?/?>|\n?\z)`)
	audio       = compile(`(?i)<audio[^\p{L}@]+([^>]*?)(?:\s?/?>|\n?\z)`)
	video       = compile(`(?i)<video[^\p{L}@]+([^>]*?)(?:\s?/?>|\n?\z)`)
	source      = compile(`(?i)<source[^\p{L}@]+([^>]*)(?:\s?/?>|\n?\z)`)
	base64Image = compile(`(?is)(["'])?data\s*:\s*(?:image\s*/.*?)[^\x01]*?base64[^\x01]*?,`)
	scriptTag   = compile(`(?i)(?:%3C|¼|<)\s*script[^\p{L}@]+(?:[^>]*)(?:\s?/?(?:%3E|¾|>)|\n?\z)`)
	// scriptFragment is (?:%3C|¼|<)[^\p{L}@]*/*[^\p{L}@]*(?:script[^\p{L}@]+).*(?:%3E|¾|>)? with
	// the ungreedy flag: the lazy tail matches nothing.
	scriptFragment = compile(`(?is)(?:%3C|¼|<)[^\p{L}@]*?/*?[^\p{L}@]*?script[^\p{L}@]`)

	href = newLinkPatterns("href")
	src  = newLinkPatterns("src")

	styleAttributeFallback = compile(`(?i)style\s*=\s*"(?:[^"]*?)"|style\s*=\s*'(?:[^']*?)'`)
	styleAttribute         = compile(`(?i)(<[^>]*[^>\p{L}])(style\s*=\s*"(?:[^"]*?)"|style\s*=\s*'(?:[^']*?)')`)

	// naughtyCall is (?<!\p{L})(FUNCTIONS)(\s*)\((.*)\) with the ungreedy flag. The lookbehind is
	// checked in code.
	naughtyCall = compile(`(?is)(` + strings.Join(naughtyJavaScript, "|") + `)(\s*?)\((.*?)\)`)

	// openTag is <(?!!--|!\[)((?<start>/*\s*)((?<tagName>[\p{L}:]+)(?=[^\p{L}]|$|)|.+)[^\s"'\p{L}>/=]*[^>]*)(?<closeTag>>)?.
	// The lookahead after the tag name always matches, and the one after < is checked in code.
	openTag = compile(`(?is)<((?P<start>/*\s*)((?P<tagName>[\p{L}:]+)|.+)[^\s"'\p{L}>/=]*[^>]*)(?P<closeTag>>)?`)

	// notATag is _close_html_callback's pattern for text such as "< $2.20" or "< 1 year".
	notATag = func() *regexp.Regexp {
		const currency = ` .,\d=%€$₢₣£₤₶ℳ₥₦₧₨රුரூ௹रू₹૱₩₪₸₫֏₭₺₼₮₯₰₷₱﷼₲₾₳₴₽₵₡¢¥円৳元៛₠¤฿؋`

		return compile(`^[` + currency + `]*\n?\z|^[` + currency + `]+\p{L}*\s*\n?\z`)
	}()

	// eventGroups holds _do_never_allowed_afterwards's events, grouped by their first three
	// characters.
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
			groups[i].pattern = compile(`(?is)(?P<before>[^\p{L}@.!?>]|^)(?:` + strings.Join(groups[i].events, "|") +
				`)(?P<after>\(.*?\)|.*?>|(?:\s|\[.*?\])*?=(?:\s|\[.*?\])*?|(?:\s|\[.*?\])*?&equals;(?:\s|\[.*?\])*?|[^\p{L}]*?=[^\p{L}]*?|[^\p{L}]*?&equals;[^\p{L}]*?|\n?\z|\s*?>*?\n?\z)`)
		}

		return groups
	}()
)

type eventGroup struct {
	prefix  string
	events  []string
	pattern *regexp.Regexp
}

type linkPatterns struct {
	search string
	// quoted is #$search=(?<wrapper>['|"])(?<link>.*)(?:\g{wrapper})#isU.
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
		quoted:     compile(`(?is)` + search + `=(?:'(?P<single>.*?)'|\|(?P<pipe>.*?)\||"(?P<double>.*?)")`),
		javascript: compile(`(?is)` + search + `=.*(?:` + strings.Join(calls, "|") + `)`),
	}
}

// The states of voku's $_xss_found: undecided until a pass decides.
const (
	foundUndecided = iota
	foundNo
	foundYes
)

// run is one xss_clean call.
type run struct {
	engine *engine
	found  int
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

	if r.alreadyFound() {
		return current
	}

	return input
}

// nested is a nested xss_clean on a clone, as voku runs on attributes and links: only whether it
// found XSS, and its output.
func (r *run) nested(input string) (bool, string) {
	other := &run{engine: r.engine}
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
	value = removeInvisibleCharacters(value, true, false)
	value = r.repackUTF7(value)
	value, ok := r.decodeString(value)
	if !ok {
		// PHP hands bytes that aren't valid UTF-8 to /u patterns, which fail, and the string
		// becomes empty.
		r.markFound()

		return ""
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
// holds no tags. It reports false when decoding produced bytes that aren't valid UTF-8.
func (r *run) decodeString(value string) (string, bool) {
	var decoded string
	if strings.Contains(value, "<") && decodeHTMLTag.MatchString(value) {
		decoded = replaceFunc(decodeHTMLTag, value, func(m match) string {
			return r.decodeEntity(m.text(0))
		})
	} else {
		decoded = rawurldecode(value)
	}

	return decoded, utf8.ValidString(decoded)
}

// decodeEntity is _decode_entity: in a tag, clean the quoted attribute values that hold XSS, or
// decode the whole tag when it has none.
func (r *run) decodeEntity(tag string) string {
	out := tag

	if strings.Contains(tag, "=") {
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
// "javascript".
func (r *run) compactExplodedJavaScript(value string) string {
	for _, pattern := range exploded {
		value = replaceFunc(pattern, value, func(m match) string {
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
		if allowBase64Images && strings.Contains(attributes, "base64") && base64Image.MatchString(attributes) {
			return whole
		}

		return r.jsRemoval(whole, attributes, link)
	})
}

// jsRemoval is _js_removal_callback: keep a tag's well-formed attributes, and replace a link
// attribute that runs JavaScript.
func (r *run) jsRemoval(whole, attributes string, link linkPatterns) string {
	search := link.search
	replacer := filterAttributes(attributes)

	if containsFold(attributes, search+"=") {
		foundSomethingBad := false
		replaced := search + `="` + r.engine.replacement + `"`

		if inner := findMatch(link.quoted, attributes); inner != nil {
			wholeLink := inner.text(0)
			target, ok := inner.group(link.quoted.SubexpIndex("single"))
			if !ok {
				target, ok = inner.group(link.quoted.SubexpIndex("pipe"))
			}
			if !ok {
				target = inner.named("double")
			}
			target = strings.ReplaceAll(target, " ", "%20")

			withoutSchemes := strings.ReplaceAll(strings.ReplaceAll(wholeLink, "http://", ""), "https://", "")
			isPlainURL := !strings.Contains(wholeLink, "script") &&
				!strings.Contains(withoutSchemes, ":") &&
				allBytes(target, isURLCharacter)

			if !isPlainURL {
				if found, _ := r.nested(wholeLink); found {
					foundSomethingBad = true
					r.markFound()
					replacer = link.quoted.ReplaceAllLiteralString(replacer, replaced)
				}
			}
		}

		if !foundSomethingBad && link.javascript.MatchString(attributes) {
			replacer = link.javascript.ReplaceAllLiteralString(replacer, replaced)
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

// doNeverAllowed is _do_never_allowed: remove strings and patterns that are never allowed.
func (r *run) doNeverAllowed(value string) string {
	replacement := r.engine.replacement
	value = strIreplaceAll(value, r.engine.neverAllowedStr...)

	if slices.ContainsFunc(neverAllowedCallStrings, func(call string) bool { return containsFold(value, call) }) {
		value = replaceFunc(neverAllowedCalls, value, func(m match) string {
			return m.text(1) + replacement + m.text(2)
		})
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

// dataURIBlocked reports whether the lookahead (?!image\s*/\s*(?!svg.*?)) rejects every way the
// data URI's \s* after its colon may match the whitespace from start to end. PCRE backtracks into
// that \s*, so with any whitespace the lookahead sees a space and passes. Without it, an image
// type other than SVG blocks the match, and so does whitespace after the slash.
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
	rest = rest[1:]
	if c, _ := utf8.DecodeRuneInString(rest); rest != "" && isWhitespace(c) {
		return true
	}

	return !hasPrefixFold(rest, "svg")
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// removeEvilAttributes is _remove_evil_attributes: remove style, event handlers and the other
// evil attributes.
func (r *run) removeEvilAttributes(value string) string {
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
			value, quoted = replaceCounting(r.engine.evilAttributeQuotedFallback, value, always)
			current := value
			value, unquoted = replaceFiltered(r.engine.evilAttributeUnquotedFallback, current, func(m match) bool {
				before, ok := lastRune(current[:m.index[0]])

				return !ok || !isLetter(before)
			}, always)
			count = quoted + unquoted
		}
		if count == 0 {
			break
		}
	}

	return value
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
		attribute := r.engine.evilAttributeQuoted.FindStringIndex(value[start:])
		if attribute == nil {
			continue
		}

		return value[:start] + r.engine.replacement + value[start+attribute[1]:], true
	}

	return value, false
}

// removeUnquotedEvilAttributes is voku's (.*?)(<[^>]+)(?<!\p{L})(?:ATTRIBUTES)\s*=\s*(?:[^\s>]*) →
// $1$2REPLACEMENT, replacing globally: each match ends at the last evil attribute in the first
// tag that has one.
func (r *run) removeUnquotedEvilAttributes(value string) (string, int) {
	pattern := r.engine.evilAttributeUnquoted
	candidates := attributeCandidates(r.engine.evilAttributeName, value)
	b := bracketsOf(value)
	valid := func(start, from int) bool {
		return b.inTag(value, start, from) && pattern.MatchString(value[start:])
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
		end := last
		if attribute := pattern.FindStringIndex(value[last:]); attribute != nil {
			end += attribute[1]
		}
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

// sanitizeNaughtyJavaScript is _sanitize_naughty_javascript: eval('code') becomes
// eval&#40;'code'&#41;.
func (r *run) sanitizeNaughtyJavaScript(value string) string {
	if !strings.Contains(value, "(") || !slices.ContainsFunc(naughtyJavaScript, func(name string) bool { return strings.Contains(value, name) }) {
		return value
	}

	out, _ := replaceFiltered(naughtyCall, value, func(m match) bool {
		before, ok := lastRune(value[:m.index[0]])

		return !ok || !isLetter(before)
	}, func(m match) string {
		return m.text(1) + m.text(2) + "&#40;" + m.text(3) + "&#41;"
	})

	return out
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
			value = replaceFunc(r.engine.evilHTMLTag, value, naughtyHTMLTag)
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

// doNeverAllowedAfterwards is _do_never_allowed_afterwards: remove event handlers outside tags
// too.
func (r *run) doNeverAllowedAfterwards(value string) string {
	replacement := r.engine.replacement

	if containsFold(value, "on") {
		for _, group := range eventGroups {
			if !containsFold(value, group.prefix) || !slices.ContainsFunc(group.events, func(event string) bool { return containsFold(value, event) }) {
				continue
			}
			// voku repeats until nothing matches. The limit only guards against a replacement
			// string that contains an event name.
			for range 10_000 {
				var count int
				value, count = replaceCounting(group.pattern, value, func(m match) string {
					return m.named("before") + replacement + m.named("after")
				})
				if count == 0 {
					break
				}
			}
		}
	}

	return strIreplaceAll(value, [2]string{"&lt;script&gt;", replacement}, [2]string{"&lt;/script&gt;", replacement})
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

// naughtyHTMLTag is _sanitize_naughty_html_callback.
func naughtyHTMLTag(m match) string {
	whole, start, tag, end, rest := m.text(0), m.named("start"), m.named("tagName"), m.named("end"), m.named("rest")

	isPlainText := !strings.ContainsAny(whole, `= :/\`) &&
		stripos(whole, "<"+tag+">") != 0 &&
		stripos(whole, "</"+tag+">") != 0 &&
		stripos(whole, "<"+tag+"<") != 0
	// /<\/?TAG\p{L}+>/: a longer tag name, such as <scripts>.
	isLongerName := (start == "" || start == "/") && end != "" &&
		!strings.ContainsFunc(end, func(c rune) bool { return !isLetter(c) }) &&
		strings.HasPrefix(rest, ">")

	if isPlainText || isLongerName {
		return whole
	}

	return "&lt;" + start + tag + end + strings.ReplaceAll(rest, ">", "&gt;")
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
