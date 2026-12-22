package xssprotection

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"

	"go.laravel.com/event"
	"go.laravel.com/web"
)

// CleanInput is the middleware that removes cross-site scripting from request input.
//
// Every string in the query string and in form, JSON and multipart input runs through
// [AntiXSS], including strings in nested lists and objects. The middleware also strips template
// tags and invisible control characters. By default a changed string becomes nil. Booleans,
// numbers and nil are left alone, and so are the top-level password, password_confirmation and
// current_password fields.
//
// The package's [Config] sets the options, and Configure changes them for one registration.
// Attach the middleware to the routes that handle forms:
//
//	route.Post("/account", accounts.Store).Middleware(xssprotection.CleanInput{})
//
// Or append it to the web and api groups, to clean every request. When a route runs several
// registrations, the one closest to the handler replaces the others, so a route's own
// registration replaces its group's. A registration in the global middleware runs before routing
// and always cleans, and the middleware logs a warning the first time a route's own registration
// runs after it.
//
// Like the framework's TrimStrings, the middleware transforms input that's already read at once,
// and later input as it's read. It reads the body before the handler only when it must act first:
// to reject the request, to dispatch [MaliciousInputFound], to run SkipKeyWhen, or to look for
// uploads that aren't allowed. Input the middleware cleans is what r.Bind, r.Validate, r.Query and
// r.JSON return. A JSON body whose top level is a list or a single value is keyed 0, 1 and so on,
// so the title of its first item is 0.title. The raw body, which r.Body reads, stays as the client
// sent it.
type CleanInput struct {
	// Except lists the dot-notation keys to leave alone, such as bio or post.body. A key must
	// match in full, so post doesn't skip post.body.
	Except []string
	// SkipWhen skips the requests it accepts, such as the requests to an admin area.
	SkipWhen func(r *web.Request) bool
	// SkipKeyWhen leaves a field alone when it accepts the field's dot-notation key, its value,
	// and the request. The upload check passes nil for a file's key. The callback needs every
	// value before the handler runs, so the middleware reads the body first.
	SkipKeyWhen func(key string, value any, r *web.Request) bool
	// Configure changes the package's settings for this registration.
	Configure func(cfg *Config)
	// AntiXSS cleans with this cleaner instead of the one the settings describe.
	AntiXSS *AntiXSS
}

// passedKey holds how many of the route's registrations a request has passed without cleaning.
type passedKey struct{}

// cleanedGloballyKey marks a request that a global registration cleaned.
type cleanedGloballyKey struct{}

// warnedRoutes holds the routes warnAfterGlobal has warned about.
var warnedRoutes sync.Map

// warnAfterGlobal warns once per route that its own registration runs on input a global
// registration already cleaned, so the route's settings can't keep what the global one removed.
func warnAfterGlobal(r *web.Request) {
	route := r.Route()
	key := strings.Join(route.Methods, "|") + " " + route.Domain + route.URI
	if _, warned := warnedRoutes.LoadOrStore(key, true); warned {
		return
	}

	slog.WarnContext(r.Context(), "xssprotection: a global CleanInput cleaned the input before this route's own CleanInput, so the route's settings can't keep what the global one removed. Register the global CleanInput in the web or api group instead, where the route's registration replaces it.", "route", route.URI)
}

// middlewareName is the name the router gives CleanInput in a route's middleware list.
var middlewareName = reflect.TypeFor[CleanInput]().PkgPath() + ".CleanInput"

// registrationsOn counts the registrations on the request's route, which is the zero route
// before routing.
func registrationsOn(r *web.Request) int {
	count := 0
	for _, name := range r.Route().Middleware {
		if name == middlewareName {
			count++
		}
	}

	return count
}

// Handle cleans the request's input and calls next, or rejects the request.
func (m CleanInput) Handle(r *web.Request, next web.Next) *web.Response {
	// A route may run several registrations, such as one in the api group and one on the route.
	// Only the one closest to the handler cleans, so a route's own registration replaces its
	// group's. Global registrations run before routing, so they always clean.
	registered := registrationsOn(r)
	if registered > 1 {
		passed, _ := r.Value(passedKey{}).(int)
		if passed++; passed < registered {
			return next(r.WithContext(context.WithValue(r.Context(), passedKey{}, passed)))
		}
	}
	if m.SkipWhen != nil && m.SkipWhen(r) {
		return next(r)
	}
	if registered == 0 {
		r = r.WithContext(context.WithValue(r.Context(), cleanedGloballyKey{}, true))
	} else if r.Value(cleanedGloballyKey{}) != nil {
		warnAfterGlobal(r)
	}

	cfg, antiXSS := DefaultConfig(), defaultAntiXSS
	if service := installedIn(r); service != nil {
		cfg, antiXSS = service.config, service.antiXSS
	}
	if m.Configure != nil {
		cfg = cfg.clone()
		m.Configure(&cfg)
		antiXSS = cfg.AntiXSS()
	}
	if m.AntiXSS != nil {
		antiXSS = m.AntiXSS
	}
	cleaner := &inputCleaner{antiXSS: antiXSS, skipped: m.Except, completelyReplace: cfg.CompletelyReplaceMaliciousInput}
	if !cfg.AllowTemplateTags {
		cleaner.templateTags = cfg.TemplateTags
	}

	// A global middleware that reads the body reads it under the default request limits, before
	// a route's own limits apply. So the body is only read here when something must happen before
	// the handler runs. Otherwise the cleaner runs as an input transform, as TrimStrings does,
	// when the request reads its input.
	checksFiles := !cfg.AllowFileUploads && isMultipart(r)
	eager := cfg.TerminateRequestOnMaliciousInput || cfg.DispatchEventOnMaliciousInput || m.SkipKeyWhen != nil || checksFiles
	if !eager {
		r.Transform(cleaner.transform)

		return next(r)
	}

	if err := r.ParseInput(); err != nil {
		return web.Fail(err)
	}
	var body map[string]any
	if err := r.BindInto(&body); err != nil {
		return web.Fail(err)
	}
	// Binding shares nested values with the request's input, which the cleaner changes in place.
	body = deepCopy(body).(map[string]any)
	items := jsonItems(r)
	for i, item := range items {
		body[strconv.Itoa(i)] = item
	}

	// Uploads sit in the body next to its fields. They're listed, then left out of the input.
	var files []string
	if checksFiles {
		files = uploadKeys(body, "")
	}
	removeUploads(body)

	original := queryInput(r.URL.Query())
	for key, value := range body {
		original[key] = value
	}

	skipped := slices.Clone(m.Except)
	if m.SkipKeyWhen != nil {
		eachLeaf(original, "", func(key string, value any) {
			if m.SkipKeyWhen(key, value, r) {
				skipped = append(skipped, key)
			}
		})
		for _, key := range files {
			if m.SkipKeyWhen(key, nil, r) {
				skipped = append(skipped, key)
			}
		}
	}
	files = slices.DeleteFunc(files, func(key string) bool { return slices.Contains(skipped, key) })
	cleaner.skipped = skipped

	// The query string is parsed on demand, so the transform runs on it when the request reads
	// it. The transform reports the keys of the body it cleans now; the query's come from a copy.
	sanitizedQuery := deepCopy(queryInput(r.URL.Query())).(map[string]any)
	keys := cleaner.clean(sanitizedQuery)
	cleaner.record = true
	r.Transform(cleaner.transform)
	if items != nil {
		// r.JSON runs the transform each time it reads the body, so reading it now reports its keys.
		items = jsonItems(r)
	}
	cleaner.mu.Lock()
	cleaner.record = false
	keys = append(keys, cleaner.recorded...)
	cleaner.mu.Unlock()
	slices.Sort(keys)
	keys = slices.Compact(keys)

	// A file can't be taken out of a request, so a request with files that aren't allowed is
	// rejected rather than passed on with the files still attached.
	xssFound := len(keys) > 0
	keys = append(keys, files...)
	if len(keys) == 0 {
		return next(r)
	}

	if cfg.DispatchEventOnMaliciousInput {
		var sanitizedBody map[string]any
		if err := r.BindInto(&sanitizedBody); err != nil {
			return web.Fail(err)
		}
		sanitizedBody = deepCopy(sanitizedBody).(map[string]any)
		removeUploads(sanitizedBody)
		for key, value := range sanitizedBody {
			sanitizedQuery[key] = value
		}
		for i, item := range items {
			sanitizedQuery[strconv.Itoa(i)] = item
		}

		err := event.Dispatch(r, MaliciousInputFound{
			SanitizedKeys:  keys,
			OriginalInput:  original,
			SanitizedInput: sanitizedQuery,
			Method:         r.Method,
			Path:           r.URL.Path,
			IP:             r.IP(),
		})
		if err != nil {
			return web.Fail(err)
		}
	}

	if cfg.TerminateRequestOnMaliciousInput && xssFound {
		return web.Abortf(http.StatusForbidden, "Malicious input found.")
	}
	if len(files) > 0 {
		return web.Abortf(http.StatusForbidden, "File uploads are not allowed.")
	}

	return next(r)
}

// inputCleaner is the transform the middleware registers.
type inputCleaner struct {
	antiXSS           *AntiXSS
	templateTags      *TemplateTags
	skipped           []string
	completelyReplace bool

	mu       sync.Mutex
	record   bool
	recorded []string
}

// transform cleans one value of the input, by its dot-notation key.
func (c *inputCleaner) transform(key string, value any) any {
	text, ok := value.(string)
	if !ok || slices.Contains(passwordFields, key) || slices.Contains(c.skipped, key) {
		return value
	}

	cleaned := cleanString(c.antiXSS, c.templateTags, text)
	if cleaned == text {
		return value
	}

	c.mu.Lock()
	if c.record {
		c.recorded = append(c.recorded, key)
	}
	c.mu.Unlock()

	if c.completelyReplace {
		return nil
	}

	return cleaned
}

// clean cleans every string of input in place, and returns the keys that changed.
func (c *inputCleaner) clean(input map[string]any) []string {
	var keys []string
	var walk func(value any, key string) any
	walk = func(value any, key string) any {
		switch value := value.(type) {
		case map[string]any:
			for k, v := range value {
				value[k] = walk(v, key+"."+k)
			}

			return value
		case []any:
			for i, v := range value {
				value[i] = walk(v, key+"."+strconv.Itoa(i))
			}

			return value
		}
		cleaned := c.transform(key, value)
		if cleaned != value {
			keys = append(keys, key)
		}

		return cleaned
	}
	for key, value := range input {
		input[key] = walk(value, key)
	}

	return keys
}

func isMultipart(r *web.Request) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "multipart/")
}

// jsonItems returns what r.JSON reads from a JSON body whose top level is a list or a single value,
// which r.Bind can't read: the list's items, or the value as the only item. It returns nil for an
// object, null, or any other body.
func jsonItems(r *web.Request) []any {
	var body any
	if !r.IsJSON() || r.JSONInto(&body) != nil {
		return nil
	}
	switch body := body.(type) {
	case []any:
		return body
	case map[string]any, nil:
		return nil
	default:
		return []any{body}
	}
}

// uploadKeys returns the dot-notation keys of the uploads in input: photos.0 for the first file of
// photos[], and user.avatar for user[avatar].
func uploadKeys(value any, key string) []string {
	join := func(child string) string {
		if key == "" {
			return child
		}

		return key + "." + child
	}

	var keys []string
	switch value := value.(type) {
	case *web.Upload:
		keys = append(keys, key)
	case []any:
		for i, item := range value {
			keys = append(keys, uploadKeys(item, join(strconv.Itoa(i)))...)
		}
	case map[string]any:
		for child, item := range value {
			keys = append(keys, uploadKeys(item, join(child))...)
		}
	}
	slices.Sort(keys)

	return keys
}

// removeUploads takes the uploads out of input.
func removeUploads(input map[string]any) {
	for key, value := range input {
		switch value := value.(type) {
		case *web.Upload:
			delete(input, key)
		case map[string]any:
			removeUploads(value)
		case []any:
			input[key] = slices.DeleteFunc(value, func(item any) bool {
				_, upload := item.(*web.Upload)

				return upload
			})
		}
	}
}

// maxNesting is how many brackets deep the framework reads a query parameter. It leaves out
// parameters nested deeper, and so does queryInput.
const maxNesting = 64

// queryInput nests the query string's parameters as the framework reads them: filter[name]
// becomes filter.name, and tags[] a list.
func queryInput(query url.Values) map[string]any {
	input := map[string]any{}
	for name, values := range query {
		for _, value := range values {
			first, rest, _ := strings.Cut(name, "[")
			segments := []string{first}
			for rest != "" {
				if len(segments) > maxNesting {
					segments = nil
					break
				}
				segment, after, ok := strings.Cut(rest, "]")
				if !ok {
					break
				}
				segments = append(segments, segment)
				rest = strings.TrimPrefix(after, "[")
			}
			insert(input, segments, value)
		}
	}

	return input
}

func insert(object map[string]any, segments []string, value string) {
	if len(segments) == 0 || segments[0] == "" {
		return
	}
	first, rest := segments[0], segments[1:]
	if len(rest) == 0 {
		object[first] = value

		return
	}
	if rest[0] == "" {
		items, _ := object[first].([]any)
		if len(rest) == 1 {
			object[first] = append(items, value)
		}

		return
	}
	nested, ok := object[first].(map[string]any)
	if !ok {
		nested = map[string]any{}
		object[first] = nested
	}
	insert(nested, rest, value)
}

func deepCopy(value any) any {
	switch value := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(value))
		for key, item := range value {
			out[key] = deepCopy(item)
		}

		return out
	case []any:
		out := make([]any, len(value))
		for i, item := range value {
			out[i] = deepCopy(item)
		}

		return out
	}

	return value
}

func eachLeaf(value any, key string, visit func(key string, value any)) {
	join := func(child string) string {
		if key == "" {
			return child
		}

		return key + "." + child
	}

	switch value := value.(type) {
	case map[string]any:
		for child, item := range value {
			eachLeaf(item, join(child), visit)
		}
	case []any:
		for i, item := range value {
			eachLeaf(item, join(strconv.Itoa(i)), visit)
		}
	default:
		visit(key, value)
	}
}
