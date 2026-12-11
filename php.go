package xssprotection

// The PHP built-ins and voku/portable-utf8 and voku/portable-ascii helpers that the cleaner
// relies on, with PHP's semantics. Go strings are byte strings, as PHP's are, so these helpers
// may produce bytes that aren't valid UTF-8, and the cleaner checks validity where PHP would hand
// the bytes to a /u pattern.

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// whitespace is the body of a character class that matches Unicode's White_Space characters, as
// \s does in PCRE with the u flag. Go's own \s only matches ASCII whitespace.
const whitespace = `\t\n\x{0B}\f\r \x{85}\x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}`

// compile compiles a built-in pattern, with \s, \d and \w matching Unicode characters as they do
// in PCRE with the u flag.
func compile(pattern string) *regexp.Regexp {
	return regexp.MustCompile(unicodeClasses(pattern))
}

// unicodeClasses rewrites \s, \d and \w to their Unicode classes, inside character classes too.
func unicodeClasses(pattern string) string {
	classes := map[byte]string{
		's': whitespace,
		'd': `\p{Nd}`,
		'w': `\p{L}\p{M}\p{Nd}\p{Pc}`,
	}

	var out strings.Builder
	inClass := false
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch {
		case c == '\\' && i+1 < len(pattern):
			if class, ok := classes[pattern[i+1]]; ok {
				if inClass {
					out.WriteString(class)
				} else {
					out.WriteString("[" + class + "]")
				}
			} else {
				out.WriteString(pattern[i : i+2])
			}
			i++
		case c == '[' && !inClass:
			inClass = true
			out.WriteByte(c)
			// A ] right after [ or [^ is a literal.
			if i+1 < len(pattern) && pattern[i+1] == '^' {
				out.WriteByte('^')
				i++
			}
			if i+1 < len(pattern) && pattern[i+1] == ']' {
				out.WriteByte(']')
				i++
			}
		case c == ']' && inClass:
			inClass = false
			out.WriteByte(c)
		default:
			out.WriteByte(c)
		}
	}

	return out.String()
}

// isWhitespace reports whether r is one of Unicode's White_Space characters.
func isWhitespace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0x85, 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000:
		return true
	}

	return r >= 0x2000 && r <= 0x200A
}

// stripos is PHP's stripos: an ASCII case-insensitive search.
func stripos(haystack, needle string) int {
	return findFold(haystack, needle, 0)
}

// containsFold reports whether haystack contains needle, ignoring ASCII case.
func containsFold(haystack, needle string) bool {
	return stripos(haystack, needle) >= 0
}

func findFold(haystack, needle string, from int) int {
	if needle == "" {
		return min(from, len(haystack))
	}
	for start := from; start+len(needle) <= len(haystack); start++ {
		if equalFoldASCII(haystack[start:start+len(needle)], needle) {
			return start
		}
	}

	return -1
}

func equalFoldASCII(a, b string) bool {
	for i := range len(a) {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}

	return true
}

func lowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}

	return c
}

// strIreplace is PHP's str_ireplace with one search string: replace every occurrence, ignoring
// ASCII case, from left to right. An empty search leaves the subject as it is.
func strIreplace(subject, search, replace string) string {
	if search == "" {
		return subject
	}

	var out strings.Builder
	position := 0
	for {
		found := findFold(subject, search, position)
		if found < 0 {
			break
		}
		out.WriteString(subject[position:found])
		out.WriteString(replace)
		position = found + len(search)
	}
	if position == 0 {
		return subject
	}
	out.WriteString(subject[position:])

	return out.String()
}

// strIreplaceAll is PHP's str_ireplace with arrays: each pair runs over the result of the
// previous one.
func strIreplaceAll(subject string, pairs ...[2]string) string {
	for _, pair := range pairs {
		subject = strIreplace(subject, pair[0], pair[1])
	}

	return subject
}

// trimPHP is PHP's trim with its default characters.
func trimPHP(value string) string {
	return strings.Trim(value, " \t\n\r\x00\x0B")
}

// removeBOM is UTF8::remove_bom: strip each known byte-order mark from the start, in voku's order.
func removeBOM(value string) string {
	// The UTF-16 and UTF-32 marks hold bytes that can't occur in valid UTF-8, so only these match.
	for _, bom := range []string{"\ufeff", "ï»¿", "  þÿ", "ÿþ  ", "þÿ", "ÿþ"} {
		value = strings.TrimPrefix(value, bom)
	}

	return value
}

// removeDiamondQuestionMarks is UTF8::replace_diamond_question_mark($str, ”): the input is
// valid UTF-8 already, so only the replacement character itself is removed.
func removeDiamondQuestionMarks(value string) string {
	return strings.ReplaceAll(value, "\ufffd", "")
}

var (
	urlEncodedControlLow  = compile(`%0[0-8bcefBCEF]`)
	urlEncodedControlHigh = compile(`%1[0-9a-fA-F]`)
	basicControl          = compile(`[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]+`)
	otherThanWhitespace   = compile(`[^\P{C}\s]`)
)

// removeInvisibleCharacters is ASCII::remove_invisible_characters($str, $url_encoded, ”,
// $keep_basic_control_characters).
//
// It removes control characters, and with urlEncoded their %XX forms too, until none are left.
// With keepBasicControlCharacters off, it first normalizes whitespace and then removes every
// character in Unicode's "Other" category that isn't whitespace.
func removeInvisibleCharacters(value string, urlEncoded, keepBasicControlCharacters bool) string {
	if !keepBasicControlCharacters {
		value = normalizeWhitespace(value)
	}

	var patterns []*regexp.Regexp
	if urlEncoded {
		patterns = append(patterns, urlEncodedControlLow, urlEncodedControlHigh)
	}
	if keepBasicControlCharacters {
		patterns = append(patterns, basicControl)
	} else {
		patterns = append(patterns, otherThanWhitespace)
	}

	for {
		replaced := false
		for _, pattern := range patterns {
			if pattern.MatchString(value) {
				value = pattern.ReplaceAllLiteralString(value, "")
				replaced = true
			}
		}
		if !replaced {
			return value
		}
	}
}

// removeControlCharacters removes the control characters, and their URL-encoded forms, that the
// middleware removes from a string without XSS.
func removeControlCharacters(value string) string {
	return removeInvisibleCharacters(value, true, true)
}

// normalizeWhitespace is ASCII::normalize_whitespace($str, false, false, true).
func normalizeWhitespace(value string) string {
	for _, pair := range [][2]string{{"\r\x0c", "\n"}, {"\u2028", "\n"}, {"\u2029", "\n"}, {"\x0c", "\n"}, {"\x0b", "\t"}} {
		value = strings.ReplaceAll(value, pair[0], pair[1])
	}

	return strings.Map(func(r rune) rune {
		switch r {
		case 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069:
			return -1
		case 0xA0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008,
			0x2009, 0x200A, 0x2028, 0x2029, 0x200B, 0x202F, 0x205F, 0x3000, 0xFFA0:
			return ' '
		}

		return r
	}, value)
}

// rawurldecode is UTF8::rawurldecode($str): decode %uXXXX, then repeat to_utf8,
// UTF8::html_entity_decode and PHP's rawurldecode until nothing changes, then fix common
// double-encoded characters. The result may hold bytes that aren't valid UTF-8, as it may in PHP.
func rawurldecode(value string) string {
	if value == "" {
		return ""
	}

	value = decodePercentU(value)
	for {
		decoded := phpRawurldecode(utf8HTMLEntityDecode(toUTF8(value)))
		if decoded == value {
			break
		}
		value = decoded
	}

	return fixSimpleUTF8(value)
}

var percentU = regexp.MustCompile(`%u([0-9a-fA-F]{3,4})`)

// decodePercentU turns %uXXXX into &#xXXXX;, for the entity decoder to pick up.
func decodePercentU(value string) string {
	if !strings.Contains(value, "%u") {
		return value
	}

	return percentU.ReplaceAllString(value, "&#x${1};")
}

// phpRawurldecode is PHP's rawurldecode: %XX becomes the byte, and + stays a plus.
func phpRawurldecode(value string) string {
	if !strings.Contains(value, "%") {
		return value
	}

	out := make([]byte, 0, len(value))
	for i := 0; i < len(value); i++ {
		if value[i] == '%' && i+2 < len(value) {
			high, okHigh := hexValue(value[i+1])
			low, okLow := hexValue(value[i+2])
			if okHigh && okLow {
				out = append(out, high<<4|low)
				i += 2
				continue
			}
		}
		out = append(out, value[i])
	}

	return string(out)
}

func hexValue(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}

	return 0, false
}

var unicodeEscapes = regexp.MustCompile(`\\u([dD][89abAB][0-9a-fA-F]{2})\\u([dD][cdefCDEF][0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})`)

// toUTF8 is UTF8::to_utf8_string: keep what looks like UTF-8, convert other bytes from
// Windows-1252, then decode \uXXXX escapes and surrogate pairs.
func toUTF8(value string) string {
	at := func(i int) byte {
		if i < len(value) {
			return value[i]
		}

		return 0
	}
	continuation := func(c byte) bool { return c >= 0x80 && c <= 0xBF }

	buffer := make([]byte, 0, len(value))
	for i := 0; i < len(value); {
		first := value[i]
		length := 1
		switch {
		case first >= 0xC0 && first <= 0xDF && continuation(at(i+1)):
			length = 2
		case first >= 0xE0 && first <= 0xEF && continuation(at(i+1)) && continuation(at(i+2)):
			length = 3
		case first >= 0xF0 && first <= 0xF7 && continuation(at(i+1)) && continuation(at(i+2)) && continuation(at(i+3)):
			length = 4
		case first >= 0xC0, first&0xC0 == 0x80:
			length = 0
		}
		if length == 0 {
			if utf8, ok := win1252ToUTF8[first]; ok {
				buffer = append(buffer, utf8...)
			} else {
				buffer = append(buffer, first>>6|0xC0, first&0x3F|0x80)
			}
			i++
		} else {
			buffer = append(buffer, value[i:i+length]...)
			i += length
		}
	}

	out := string(buffer)
	if !strings.Contains(out, `\u`) {
		return out
	}

	return replaceFunc(unicodeEscapes, out, func(m match) string {
		var codePoint uint32
		if single, ok := m.group(3); ok {
			codePoint = parseHex(single)
		} else {
			high, _ := m.group(1)
			low, _ := m.group(2)
			codePoint = (parseHex(high) << 10) + parseHex(low) + 0x10000 - (0xD800 << 10) - 0xDC00
		}

		return escapedCodePoint(codePoint)
	})
}

func parseHex(digits string) uint32 {
	var value uint32
	for i := range len(digits) {
		digit, _ := hexValue(digits[i])
		value = value*16 + uint32(digit)
	}

	return value
}

// escapedCodePoint is what voku's \uXXXX decoding produces for a code point, quirks included.
func escapedCodePoint(codePoint uint32) string {
	if codePoint < 0x80 {
		// UTF8::chr(0) is null, which casts to an empty string.
		if codePoint == 0 {
			return ""
		}

		return string([]byte{byte(codePoint)})
	}
	if codePoint < 0xA0 {
		// voku passes the UTF-8 bytes through chr(), which encodes each one as a character of its
		// own, except 0x80, which chr() returns as the raw byte.
		return chr(0xC0|codePoint>>6) + chr(0x80|codePoint&0x3F)
	}

	// UTF8::decimal_to_chr goes through html_entity_decode("&#$code;").
	return phpHTMLEntityDecode("&#" + strconv.FormatUint(uint64(codePoint), 10) + ";")
}

// chr is UTF8::chr() for 1 to 0xFF.
func chr(codePoint uint32) string {
	if codePoint <= 0x80 {
		return string([]byte{byte(codePoint)})
	}

	return string(rune(codePoint))
}

// fixSimpleUTF8 is UTF8::fix_simple_utf8.
func fixSimpleUTF8(value string) string {
	for _, pair := range utf8Fix {
		if strings.Contains(value, pair[0]) {
			value = strings.ReplaceAll(value, pair[0], pair[1])
		}
	}

	return value
}

// utf8HTMLEntityDecode is UTF8::html_entity_decode($str, ENT_QUOTES | ENT_HTML5): add the
// missing ; to numeric entities, then decode with PHP's html_entity_decode, until nothing
// changes.
func utf8HTMLEntityDecode(value string) string {
	if len(value) < 4 || !strings.Contains(value, "&") {
		return value
	}

	for {
		previous := value
		if strings.Contains(value, "&") {
			if strings.Contains(value, "&#") {
				value = terminateNumericEntities(value)
			}
			value = phpHTMLEntityDecode(value)
		}
		if value == previous {
			return value
		}
	}
}

// terminateNumericEntities is
// preg_replace('/(&#(?:x0*[0-9a-fA-F]{2,6}(?![0-9a-fA-F;])|(?:0*\d{2,6}(?![0-9;]))))/S', '$1;'),
// written out because Go's patterns have no lookahead.
//
// A branch matches a whole run of digits: stopping early leaves a digit next, which the
// lookahead rejects. The run may start with zeros that 0* takes, so it matches when it has 2 to
// 6 digits after some of its leading zeros, and isn't followed by ;.
func terminateNumericEntities(value string) string {
	var out strings.Builder
	last := 0
	for i := 0; i+2 < len(value); i++ {
		if value[i] != '&' || value[i+1] != '#' {
			continue
		}

		start, digit := i+2, isDecimal
		if value[start] == 'x' {
			start, digit = start+1, isHex
		}
		end := start
		for end < len(value) && digit(value[end]) {
			end++
		}
		zeros := 0
		for start+zeros < end && value[start+zeros] == '0' {
			zeros++
		}
		run := end - start
		if run < 2 || max(0, run-6) > min(zeros, run-2) || end < len(value) && value[end] == ';' {
			continue
		}

		out.WriteString(value[last:end])
		out.WriteByte(';')
		last = end
		i = end - 1
	}
	if last == 0 {
		return value
	}
	out.WriteString(value[last:])

	return out.String()
}

func isDecimal(c byte) bool { return c >= '0' && c <= '9' }

func isHex(c byte) bool {
	_, ok := hexValue(c)

	return ok
}

func isAlphanumeric(c byte) bool {
	return isDecimal(c) || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// phpHTMLEntityDecode is PHP's html_entity_decode($str, ENT_QUOTES | ENT_HTML5, 'UTF-8'),
// following php-src's traverse_for_entities.
func phpHTMLEntityDecode(value string) string {
	if !strings.Contains(value, "&") {
		return value
	}

	out := make([]byte, 0, len(value))
	for position := 0; position < len(value); {
		if value[position] != '&' || position+3 >= len(value) {
			out = append(out, value[position])
			position++
			continue
		}

		var decoded string
		var ok bool
		var next int
		if value[position+1] == '#' {
			decoded, ok, next = numericEntity(value, position+2)
		} else {
			decoded, ok, next = namedEntity(value, position+1)
		}

		if ok {
			out = append(out, decoded...)
			position = next + 1
		} else {
			out = append(out, value[position:next]...)
			position = next
		}
	}

	return string(out)
}

func numericEntity(value string, cursor int) (string, bool, int) {
	at := func(i int) byte {
		if i < len(value) {
			return value[i]
		}

		return 0
	}

	hexadecimal := at(cursor) == 'x' || at(cursor) == 'X'
	if hexadecimal {
		cursor++
	}
	digit, base := isDecimal, uint64(10)
	if hexadecimal {
		digit, base = isHex, 16
	}
	if !digit(at(cursor)) {
		return "", false, cursor
	}

	var code uint64
	for digit(at(cursor)) {
		d, _ := hexValue(at(cursor))
		if code <= 0x10FFFF {
			code = code*base + uint64(d)
		}
		cursor++
	}

	if at(cursor) != ';' || code > 0x10FFFF || !html5Allows(uint32(code)) || code == 0x0D {
		return "", false, cursor
	}

	return string(rune(code)), true, cursor
}

func html5Allows(code uint32) bool {
	return code >= 0x20 && code <= 0x7E ||
		code >= 0x09 && code <= 0x0D && code != 0x0B ||
		code >= 0xA0 && code <= 0xD7FF ||
		code >= 0xE000 && code <= 0x10FFFF && code&0xFFFF < 0xFFFE && (code < 0xFDD0 || code > 0xFDEF)
}

func namedEntity(value string, start int) (string, bool, int) {
	cursor := start
	for cursor < len(value) && isAlphanumeric(value[cursor]) {
		cursor++
	}
	if cursor == start || cursor >= len(value) || value[cursor] != ';' {
		return "", false, cursor
	}

	decoded, ok := html5Entities[value[start:cursor]]

	return decoded, ok, cursor
}

// isURLCharacter reports whether PHP's FILTER_SANITIZE_URL keeps the byte. filter_var(..,
// FILTER_VALIDATE_URL) fails for any other byte, because sanitizing changes the length.
func isURLCharacter(c byte) bool {
	return isAlphanumeric(c) || strings.IndexByte("$-_.+!*'(),{}|\\^~[]`<>#%\";/?:@&=", c) >= 0
}

const base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// base64DecodeStrict is PHP's strict base64_decode for the [\p{L}\d]+ runs that UTF-7 decoding
// passes it: only ASCII letters and digits, and never a lone character in the last group.
func base64DecodeStrict(value string) (string, bool) {
	if len(value)%4 == 1 {
		return "", false
	}

	out := make([]byte, 0, len(value)*3/4)
	var accumulator uint32
	bits := 0
	for i := range len(value) {
		sextet := strings.IndexByte(base64Alphabet, value[i])
		if sextet < 0 {
			return "", false
		}
		accumulator = accumulator<<6 | uint32(sextet)
		bits += 6
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(accumulator>>bits))
			accumulator &= 1<<bits - 1
		}
	}

	return string(out), true
}

// base64EncodeUnpadded is PHP's base64_encode, without the = padding.
func base64EncodeUnpadded(value string) string {
	var out strings.Builder
	for start := 0; start < len(value); start += 3 {
		chunk := value[start:min(start+3, len(value))]
		var group uint32
		for i := range len(chunk) {
			group |= uint32(chunk[i]) << (16 - 8*i)
		}
		for i := 0; i <= len(chunk); i++ {
			out.WriteByte(base64Alphabet[group>>(18-6*i)&0x3F])
		}
	}

	return out.String()
}

// isLetter reports whether r is in Unicode's Letter category, as \p{L} matches.
func isLetter(r rune) bool {
	return unicode.IsLetter(r)
}

// lastRune returns the last character of s, and whether s has one.
func lastRune(s string) (rune, bool) {
	if s == "" {
		return 0, false
	}
	r, _ := utf8.DecodeLastRuneInString(s)

	return r, true
}

// match is one match of a pattern, with its groups.
type match struct {
	re      *regexp.Regexp
	subject string
	index   []int
}

// group returns the text of group i, and whether it took part in the match.
func (m match) group(i int) (string, bool) {
	start, ok := m.groupStart(i)
	if !ok {
		return "", false
	}

	return m.subject[start:m.index[2*i+1]], true
}

// groupStart returns where group i starts, and whether it took part in the match.
func (m match) groupStart(i int) (int, bool) {
	if i < 0 || 2*i >= len(m.index) || m.index[2*i] < 0 {
		return 0, false
	}

	return m.index[2*i], true
}

// text returns the text of group i, or "" when it took no part in the match.
func (m match) text(i int) string {
	text, _ := m.group(i)

	return text
}

// named returns the text of the named group, or "" when it took no part in the match.
func (m match) named(name string) string {
	return m.text(m.re.SubexpIndex(name))
}

// replaceFunc is preg_replace_callback: it replaces every match with what replace returns.
func replaceFunc(re *regexp.Regexp, subject string, replace func(m match) string) string {
	out, _ := replaceCounting(re, subject, replace)

	return out
}

// replaceCounting is replaceFunc that also returns the number of replacements.
func replaceCounting(re *regexp.Regexp, subject string, replace func(m match) string) (string, int) {
	matches := re.FindAllStringSubmatchIndex(subject, -1)
	if len(matches) == 0 {
		return subject, 0
	}

	var out strings.Builder
	last := 0
	for _, index := range matches {
		out.WriteString(subject[last:index[0]])
		out.WriteString(replace(match{re, subject, index}))
		last = index[1]
	}
	out.WriteString(subject[last:])

	return out.String(), len(matches)
}

// replaceFiltered is preg_replace_callback for a pattern that starts with a zero-width check Go's
// patterns can't express, such as a lookbehind: accept rejects a match, and the search continues
// one character after its start, as PCRE's would.
func replaceFiltered(re *regexp.Regexp, subject string, accept func(m match) bool, replace func(m match) string) (string, int) {
	var out strings.Builder
	last, search, replaced := 0, 0, 0
	for search <= len(subject) {
		index := re.FindStringSubmatchIndex(subject[search:])
		if index == nil {
			break
		}
		for i := range index {
			if index[i] >= 0 {
				index[i] += search
			}
		}
		start, end := index[0], index[1]
		m := match{re, subject, index}
		if !accept(m) {
			search = start + nextRuneLength(subject, start)
			continue
		}
		replaced++
		out.WriteString(subject[last:start])
		out.WriteString(replace(m))
		last = end
		if end == start {
			search = end + nextRuneLength(subject, end)
		} else {
			search = end
		}
	}
	if replaced == 0 {
		return subject, 0
	}
	out.WriteString(subject[last:])

	return out.String(), replaced
}

func nextRuneLength(s string, at int) int {
	if at >= len(s) {
		return 1
	}
	_, size := utf8.DecodeRuneInString(s[at:])

	return size
}
