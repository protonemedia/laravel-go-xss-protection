package xssprotection_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/eventtest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	xssprotection "github.com/protonemedia/laravel-go-xss-protection"
)

const malicious = "test<script>script</script>"

type search struct {
	Search *string `json:"search"`
	Page   *string `json:"page"`
}

// echoInput returns the body input the handler sees, and the search and page query parameters.
func echoInput(r *web.Request) *web.Response {
	var input map[string]any
	if err := r.BindInto(&input); err != nil {
		return web.Fail(err)
	}
	query, err := r.Query[search]()
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"input": input, "query": query})
}

type review struct {
	Body string `json:"body"`
}

func (f *review) Rules() validation.Rules {
	return validation.For(f, rule.Field(&f.Body, rule.Required))
}

// storeReview returns the review the handler received after validation.
func storeReview(r *web.Request) *web.Response {
	form, err := r.Validate[review]()
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"body": form.Body})
}

type upload struct {
	Name *string     `json:"name"`
	Key  *web.Upload `json:"key"`
}

// storeUpload returns the upload and the name the handler received.
func storeUpload(r *web.Request) *web.Response {
	form, err := r.Bind[upload]()
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"name": form.Name, "uploaded": form.Key != nil})
}

// decodeBody returns what r.JSON decodes, next to the raw body that r.Body reads.
func decodeBody(r *web.Request) *web.Response {
	decoded, err := r.JSON[any]()
	if err != nil {
		return web.Fail(err)
	}
	var raw any
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"json": decoded, "raw": raw})
}

// newApp installs the package, configured by configure, and the routes behind middleware.
func newApp(t *testing.T, middleware xssprotection.CleanInput, configure func(cfg *xssprotection.Config), with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	var configures []func(cfg *xssprotection.Config)
	if configure != nil {
		configures = append(configures, configure)
	}

	return laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{xssprotection.New(configures...)},
		Routes: laravel.Routes{API: func(route *routing.Router, _ *config.Config) {
			route.Post("/echo", echoInput).Middleware(middleware)
			route.Post("/review", storeReview).Middleware(middleware)
			route.Post("/upload", storeUpload).Middleware(middleware)
			route.Post("/json", decodeBody).Middleware(middleware)
			route.Post("/clean", func(r *web.Request) *web.Response {
				var form struct {
					Bio string `json:"bio"`
				}
				if err := r.BindInto(&form); err != nil {
					return web.Fail(err)
				}

				return web.JSON(map[string]any{"bio": xssprotection.Clean(r, form.Bio)})
			})
		}},
	}, with...)
}

func TestAReplacedRequiredFieldFailsValidationAsMissing(t *testing.T) {
	res := newApp(t, xssprotection.CleanInput{}, nil).PostJSON("/api/review", map[string]any{"body": malicious})
	res.AssertStatus(http.StatusUnprocessableEntity)
	if !strings.Contains(res.Body, "The body field is required.") {
		t.Errorf("got %s", res.Body)
	}

	newApp(t, xssprotection.CleanInput{}, func(cfg *xssprotection.Config) { cfg.CompletelyReplaceMaliciousInput = false }).
		PostJSON("/api/review", map[string]any{"body": malicious}).
		AssertOK().
		AssertJSONPath("body", "test")
}

func TestItCanPartlyReplaceTheMaliciousInput(t *testing.T) {
	newApp(t, xssprotection.CleanInput{}, func(cfg *xssprotection.Config) { cfg.CompletelyReplaceMaliciousInput = false }).
		PostJSON("/api/echo", map[string]any{"key": malicious}).
		AssertOK().
		AssertJSONPath("input.key", "test")
}

func TestItCanDispatchAnEventWithTheTransformedKeysAndRequest(t *testing.T) {
	client := newApp(t, xssprotection.CleanInput{}, func(cfg *xssprotection.Config) { cfg.DispatchEventOnMaliciousInput = true })
	dispatched := eventtest.New(client)

	client.PostJSON("/api/echo?key=query&safe=query", map[string]any{"key": malicious, "safe": "hello"}).
		AssertOK().
		AssertJSONPath("input.key", nil)

	dispatched.AssertDispatchedTimes[xssprotection.MaliciousInputFound](1)
	dispatched.AssertDispatched(func(e xssprotection.MaliciousInputFound) bool {
		return slices.Equal(e.SanitizedKeys, []string{"key"}) &&
			e.OriginalInput["key"] == malicious &&
			e.SanitizedInput["key"] == nil &&
			e.SanitizedInput["safe"] == "hello" &&
			e.Method == "POST" &&
			e.Path == "/api/echo"
	})
}

func TestItCanAddACallbackToSkipARequest(t *testing.T) {
	newApp(t, xssprotection.CleanInput{SkipWhen: func(*web.Request) bool { return true }}, nil).
		PostJSON("/api/echo", map[string]any{"key": malicious}).
		AssertJSONPath("input.key", malicious)
}

func TestItDoesntInterfereWithBooleansNumbersAndNullValues(t *testing.T) {
	newApp(t, xssprotection.CleanInput{}, nil).
		PostJSON("/api/echo", map[string]any{"yes": true, "no": false, "one": 1, "pi": 3.14, "null": nil}).
		AssertExactJSON(map[string]any{
			"input": map[string]any{"yes": true, "no": false, "one": 1, "pi": 3.14, "null": nil},
			"query": map[string]any{"search": nil, "page": nil},
		})
}

func TestItCanCompletelyReplaceTheMaliciousInput(t *testing.T) {
	newApp(t, xssprotection.CleanInput{}, nil).
		PostJSON("/api/echo", map[string]any{"key": malicious}).
		AssertJSONPath("input.key", nil)
}

func TestItCanTerminateTheRequestOnMaliciousInput(t *testing.T) {
	client := newApp(t, xssprotection.CleanInput{}, func(cfg *xssprotection.Config) { cfg.TerminateRequestOnMaliciousInput = true })

	res := client.PostJSON("/api/echo", map[string]any{"key": malicious}).AssertForbidden()
	if !strings.Contains(res.Body, "Malicious input found.") {
		t.Errorf("got %s", res.Body)
	}

	client.PostJSON("/api/echo", map[string]any{"key": "hello"}).AssertOK()
}

func image(field, name string) webtest.File {
	return webtest.File{Field: field, Name: name, Content: []byte("\x89PNG\r\n\x1a\n")}
}

// A request can't drop a file, so on Laravel Rust and Laravel Go a request with a disallowed
// upload is rejected, and the handler never sees the file.
func TestItCanDisallowFileUploads(t *testing.T) {
	client := newApp(t, xssprotection.CleanInput{}, func(cfg *xssprotection.Config) {
		cfg.AllowFileUploads = false
		cfg.DispatchEventOnMaliciousInput = true
	})
	dispatched := eventtest.New(client)
	lastKeys := func() []string {
		events := dispatched.Dispatched[xssprotection.MaliciousInputFound]()
		if len(events) == 0 {
			return nil
		}

		return events[len(events)-1].SanitizedKeys
	}

	res := client.Upload("/api/echo", url.Values{"name": {"Taylor"}}, image("key", "avatar.png")).AssertForbidden()
	if !strings.Contains(res.Body, "File uploads are not allowed.") {
		t.Errorf("got %s", res.Body)
	}
	if keys := lastKeys(); !slices.Equal(keys, []string{"key"}) {
		t.Errorf("got keys %q", keys)
	}

	client.Upload("/api/echo", nil, image("photos[]", "one.png"), image("photos[]", "two.png")).AssertForbidden()
	if keys := lastKeys(); !slices.Equal(keys, []string{"photos.0", "photos.1"}) {
		t.Errorf("got keys %q", keys)
	}

	client.Upload("/api/echo", nil, image("user[avatar]", "one.png")).AssertForbidden()
	if keys := lastKeys(); !slices.Equal(keys, []string{"user.avatar"}) {
		t.Errorf("got keys %q", keys)
	}

	// A form without files still goes through.
	client.Upload("/api/echo", url.Values{"name": {"Taylor"}}).AssertOK().AssertJSONPath("input.name", "Taylor")

	// So does a file input the user left empty, which browsers send without a name or content.
	client.Upload("/api/echo", url.Values{"name": {"Taylor"}}, webtest.File{Field: "key"}).
		AssertOK().
		AssertJSONPath("input.name", "Taylor")
}

func TestASkippedUploadIsAllowed(t *testing.T) {
	newApp(t, xssprotection.CleanInput{
		SkipKeyWhen: func(key string, value any, _ *web.Request) bool { return key == "key" && value == nil },
	}, func(cfg *xssprotection.Config) { cfg.AllowFileUploads = false }).
		Upload("/api/upload", url.Values{"name": {"Taylor"}}, image("key", "avatar.png")).
		AssertOK().
		AssertJSONPath("uploaded", true)
}

func TestARejectedRequestNamesXSSBeforeUploads(t *testing.T) {
	client := newApp(t, xssprotection.CleanInput{}, func(cfg *xssprotection.Config) {
		cfg.AllowFileUploads = false
		cfg.TerminateRequestOnMaliciousInput = true
	})

	res := client.Upload("/api/echo", url.Values{"name": {malicious}}, image("key", "avatar.png")).AssertForbidden()
	if !strings.Contains(res.Body, "Malicious input found.") {
		t.Errorf("got %s", res.Body)
	}

	res = client.Upload("/api/echo", url.Values{"name": {"Taylor"}}, image("key", "avatar.png")).AssertForbidden()
	if !strings.Contains(res.Body, "File uploads are not allowed.") {
		t.Errorf("got %s", res.Body)
	}
}

func TestItCanAllowFileUploads(t *testing.T) {
	newApp(t, xssprotection.CleanInput{}, nil).
		Upload("/api/upload", url.Values{"name": {malicious}}, image("key", "avatar.png")).
		AssertOK().
		AssertJSONPath("uploaded", true).
		AssertJSONPath("name", nil)
}

func TestItCanSkipAKey(t *testing.T) {
	newApp(t, xssprotection.CleanInput{Except: []string{"allow", "nested.allowed"}}, nil).
		PostJSON("/api/echo", map[string]any{
			"key":    malicious,
			"allow":  malicious,
			"nested": map[string]any{"key": malicious, "allowed": malicious},
		}).
		AssertJSONPath("input.key", nil).
		AssertJSONPath("input.nested.key", nil).
		AssertJSONPath("input.allow", malicious).
		AssertJSONPath("input.nested.allowed", malicious)
}

func TestItCanTrimBladeEchoes(t *testing.T) {
	newApp(t, xssprotection.CleanInput{}, func(cfg *xssprotection.Config) {
		cfg.TemplateTags = xssprotection.BladeTags()
		cfg.CompletelyReplaceMaliciousInput = false
	}).
		PostJSON("/api/echo", map[string]any{
			"key": "test",
			"a":   "{{ $test }}",
			"b":   "{!! $test !!}",
			"c":   "{{{ $test }}}",
			"d":   "d{{ $test }}",
			"e":   "e{!! $test !!}",
			"f":   "f{{{ $test }}}",
		}).
		AssertJSONPath("input", map[string]any{"key": "test", "a": "", "b": "", "c": "", "d": "d", "e": "e", "f": "f"})
}

func TestItCanSkipAKeyByACallback(t *testing.T) {
	type call struct {
		key   string
		value any
		path  string
	}
	var seen []call
	middleware := xssprotection.CleanInput{SkipKeyWhen: func(key string, value any, r *web.Request) bool {
		seen = append(seen, call{key, value, r.URL.Path})

		return key == "allow" || key == "nested.allowed"
	}}

	newApp(t, middleware, nil).
		PostJSON("/api/echo", map[string]any{
			"key":    malicious,
			"allow":  malicious,
			"nested": map[string]any{"key": malicious, "allowed": malicious},
		}).
		AssertJSONPath("input.key", nil).
		AssertJSONPath("input.nested.key", nil).
		AssertJSONPath("input.allow", malicious).
		AssertJSONPath("input.nested.allowed", malicious)

	if len(seen) != 4 {
		t.Fatalf("the callback ran %d times", len(seen))
	}
	for _, c := range seen {
		if c.value != malicious || c.path != "/api/echo" {
			t.Errorf("got %+v", c)
		}
	}
}

func TestTemplateTagsCanBeAllowed(t *testing.T) {
	newApp(t, xssprotection.CleanInput{}, func(cfg *xssprotection.Config) { cfg.AllowTemplateTags = true }).
		PostJSON("/api/echo", map[string]any{"a": "{{ .Name }}"}).
		AssertJSONPath("input.a", "{{ .Name }}")
}

func TestGoTemplateTagsAreStripped(t *testing.T) {
	newApp(t, xssprotection.CleanInput{}, func(cfg *xssprotection.Config) { cfg.CompletelyReplaceMaliciousInput = false }).
		PostJSON("/api/echo", map[string]any{
			"a": "Hi {{ .User.Password }}!",
			"b": "{{- template \"secret\" -}}x",
			"c": "{{/* note */}}y",
			"d": "{% if admin %}",
		}).
		AssertJSONPath("input.a", "Hi !").
		AssertJSONPath("input.b", "x").
		AssertJSONPath("input.c", "y").
		AssertJSONPath("input.d", "{% if admin %}")
}

func TestNestedListsAndQueryStringsAreCleaned(t *testing.T) {
	newApp(t, xssprotection.CleanInput{}, nil).
		PostJSON("/api/echo?search=%3Cscript%3Ealert(1)%3C/script%3E&page=2", map[string]any{
			"tags": []any{"ok", "<img src=x onerror=alert(1)>"},
			"user": map[string]any{"bio": "<b>hi</b>"},
		}).
		AssertJSONPath("query.search", nil).
		AssertJSONPath("query.page", "2").
		AssertJSONPath("input.tags.0", "ok").
		AssertJSONPath("input.tags.1", nil).
		AssertJSONPath("input.user.bio", "<b>hi</b>")
}

func TestFormInputIsCleaned(t *testing.T) {
	newApp(t, xssprotection.CleanInput{}, nil).
		Post("/api/echo", url.Values{"comment": {`<a href="javascript:alert(1)">x</a>`}, "name": {"Tom & Jerry"}}).
		AssertJSONPath("input.comment", nil).
		AssertJSONPath("input.name", "Tom & Jerry")
}

func TestBenignTextIsLeftAlone(t *testing.T) {
	benign := map[string]any{
		"a": "5 > 3 and 2 < 4",
		"b": "Tom & Jerry",
		"c": "日本語 👋 café",
		"d": "https://example.com/?a=1&b=2",
		"e": "**bold** and `code`",
		"f": "x² + y² = z²",
	}

	newApp(t, xssprotection.CleanInput{}, nil).PostJSON("/api/echo", benign).AssertJSONPath("input", benign)
}

func TestControlCharactersAreRemovedFromCleanInput(t *testing.T) {
	newApp(t, xssprotection.CleanInput{}, nil).
		PostJSON("/api/echo", map[string]any{"a": "Hello\x00World", "b": "tab\tkept"}).
		AssertJSONPath("input.a", nil).
		AssertJSONPath("input.b", "tab\tkept")
}

func TestConfigureOverridesTheSettingsForOneRegistration(t *testing.T) {
	middleware := xssprotection.CleanInput{Configure: func(cfg *xssprotection.Config) {
		cfg.CompletelyReplaceMaliciousInput = false
		cfg.TerminateRequestOnMaliciousInput = false
	}}

	newApp(t, middleware, func(cfg *xssprotection.Config) { cfg.TerminateRequestOnMaliciousInput = true }).
		PostJSON("/api/echo", map[string]any{"key": malicious}).
		AssertOK().
		AssertJSONPath("input.key", "test")
}

func TestARegistrationMayUseACleanerOfItsOwn(t *testing.T) {
	middleware := xssprotection.CleanInput{
		AntiXSS:   xssprotection.NewAntiXSS().WithoutEvilAttributes("style"),
		Configure: func(cfg *xssprotection.Config) { cfg.CompletelyReplaceMaliciousInput = false },
	}

	newApp(t, middleware, nil).
		PostJSON("/api/echo", map[string]any{"styled": `<b style="color: red">x</b>`, "script": malicious}).
		AssertJSONPath("input.styled", `<b style="color: red">x</b>`).
		AssertJSONPath("input.script", "test")
}

func TestTheAntiXSSSettingsAreApplied(t *testing.T) {
	newApp(t, xssprotection.CleanInput{}, func(cfg *xssprotection.Config) {
		cfg.CompletelyReplaceMaliciousInput = false
		cfg.EvilAttributes = []string{"href"}
		cfg.Replacement = "*redacted*"
	}).
		PostJSON("/api/echo", map[string]any{"link": `<a href="https://example.com">x</a>`, "script": "a<script>b</script>"}).
		AssertJSONPath("input.link", "<a *redacted*>x</a>").
		AssertJSONPath("input.script", "a*redacted*")
}

func TestTheSettingsAreReadFromTheEnvironment(t *testing.T) {
	var cfg xssprotection.Config
	client := newApp(t, xssprotection.CleanInput{}, func(c *xssprotection.Config) { cfg = *c }, laraveltest.Env(map[string]string{
		"XSS_PROTECTION_TERMINATE_REQUEST_ON_MALICIOUS_INPUT": "true",
		"XSS_PROTECTION_EVIL_TAGS":                            "video, marquee",
	}))

	if !cfg.TerminateRequestOnMaliciousInput || !cfg.AllowFileUploads || !slices.Equal(cfg.EvilTags, []string{"video", "marquee"}) {
		t.Errorf("got %+v", cfg)
	}
	client.PostJSON("/api/echo", map[string]any{"key": malicious}).AssertForbidden()
}

func TestTheMiddlewareWorksWithoutThePackage(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{
		Routes: laravel.Routes{API: func(route *routing.Router, _ *config.Config) {
			route.Post("/echo", echoInput).Middleware(xssprotection.CleanInput{})
		}},
	})

	client.PostJSON("/api/echo", map[string]any{"key": malicious}).AssertJSONPath("input.key", nil)
}

func TestARoutesOwnRegistrationReplacesItsGroups(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{xssprotection.New()},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.API.Append(xssprotection.CleanInput{Except: []string{"html"}})
		},
		Routes: laravel.Routes{API: func(route *routing.Router, _ *config.Config) {
			route.Post("/echo", echoInput)
			route.Post("/strict", echoInput).Middleware(xssprotection.CleanInput{
				Except:    []string{"snippet"},
				Configure: func(cfg *xssprotection.Config) { cfg.TerminateRequestOnMaliciousInput = true },
			})

			scoped := route.Middleware(xssprotection.CleanInput{Except: []string{"bio"}})
			scoped.Post("/scoped", echoInput)
			scoped.Post("/scoped/route", echoInput).Middleware(xssprotection.CleanInput{Except: []string{"html"}})
		}},
	})

	client.PostJSON("/api/echo", map[string]any{"html": malicious, "key": malicious}).
		AssertJSONPath("input.html", malicious).
		AssertJSONPath("input.key", nil)

	client.PostJSON("/api/strict", map[string]any{"snippet": malicious}).
		AssertOK().
		AssertJSONPath("input.snippet", malicious)
	client.PostJSON("/api/strict", map[string]any{"key": malicious}).AssertForbidden()
	client.PostJSON("/api/strict", map[string]any{"html": malicious}).AssertForbidden()

	client.PostJSON("/api/scoped", map[string]any{"html": malicious, "bio": malicious}).
		AssertJSONPath("input.html", nil).
		AssertJSONPath("input.bio", malicious)
	client.PostJSON("/api/scoped/route", map[string]any{"html": malicious, "bio": malicious}).
		AssertJSONPath("input.html", malicious).
		AssertJSONPath("input.bio", nil)
}

func TestARouteRegistrationAfterAGlobalOneIsReportedOnce(t *testing.T) {
	// An application makes its logger the default slog logger, which the warning goes to.
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	client := laraveltest.New(t, laravel.Options{
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Global.Append(xssprotection.CleanInput{})
		},
		Routes: laravel.Routes{API: func(route *routing.Router, _ *config.Config) {
			route.Post("/echo", echoInput)
			route.Post("/stacked", echoInput).Middleware(xssprotection.CleanInput{Except: []string{"allow"}})
		}},
	})

	client.PostJSON("/api/echo", map[string]any{"allow": malicious}).AssertJSONPath("input.allow", nil)
	if strings.Contains(logs.String(), "global CleanInput") {
		t.Fatalf("a route without its own registration was reported:\n%s", logs.String())
	}

	for range 2 {
		client.PostJSON("/api/stacked", map[string]any{"allow": malicious}).AssertJSONPath("input.allow", nil)
	}
	if got := strings.Count(logs.String(), "xssprotection: a global CleanInput"); got != 1 {
		t.Fatalf("want one warning, got %d:\n%s", got, logs.String())
	}
	if !strings.Contains(logs.String(), "route=/api/stacked") {
		t.Fatalf("the warning doesn't name the route:\n%s", logs.String())
	}
}

func TestItCanBeRegisteredGloballyReplacedAndRemoved(t *testing.T) {
	global := func(change func(m *laravel.Middleware)) *laraveltest.Client {
		return laraveltest.New(t, laravel.Options{
			Middleware: func(m *laravel.Middleware, _ *config.Config) {
				m.Global.Append(xssprotection.CleanInput{})
				change(m)
			},
			Routes: laravel.Routes{API: func(route *routing.Router, _ *config.Config) {
				route.Post("/echo", echoInput)
			}},
		})
	}

	global(func(*laravel.Middleware) {}).
		PostJSON("/api/echo", map[string]any{"key": malicious, "allow": malicious}).
		AssertJSONPath("input.key", nil).
		AssertJSONPath("input.allow", nil)

	global(func(m *laravel.Middleware) { m.Replace(xssprotection.CleanInput{Except: []string{"allow"}}) }).
		PostJSON("/api/echo", map[string]any{"key": malicious, "allow": malicious}).
		AssertJSONPath("input.key", nil).
		AssertJSONPath("input.allow", malicious)

	global(func(m *laravel.Middleware) { m.Remove(xssprotection.CleanInput{}) }).
		PostJSON("/api/echo", map[string]any{"key": malicious}).
		AssertJSONPath("input.key", malicious)
}

// Bound, validated and decoded input is cleaned, whether the middleware reads the body early or
// not. The raw body, which r.Body reads, stays as the client sent it.
func TestInputIsCleanedAndTheRawBodyIsNot(t *testing.T) {
	for name, configure := range map[string]func(cfg *xssprotection.Config){
		"lazy":  nil,
		"eager": func(cfg *xssprotection.Config) { cfg.DispatchEventOnMaliciousInput = true },
	} {
		t.Run(name, func(t *testing.T) {
			client := newApp(t, xssprotection.CleanInput{}, configure)
			eventtest.New(client)

			client.PostJSON("/api/review", map[string]any{"body": "<b>hi</b>" + malicious}).AssertStatus(http.StatusUnprocessableEntity)
			client.PostJSON("/api/echo", map[string]any{"body": malicious}).AssertJSONPath("input.body", nil)
			client.PostJSON("/api/json", map[string]any{"body": malicious}).
				AssertJSONPath("json.body", nil).
				AssertJSONPath("raw.body", malicious)
			client.PostJSON("/api/json", []any{map[string]any{"body": malicious, "title": "ok"}, malicious}).
				AssertJSONPath("json", []any{map[string]any{"body": nil, "title": "ok"}, nil}).
				AssertJSONPath("raw.0.body", malicious)
		})
	}
}

// The event holds a JSON list's items under the keys 0, 1 and so on, as r.JSON keys them.
func TestTheEventHoldsTheItemsOfAJSONList(t *testing.T) {
	client := newApp(t, xssprotection.CleanInput{}, func(cfg *xssprotection.Config) { cfg.DispatchEventOnMaliciousInput = true })
	dispatched := eventtest.New(client)

	client.PostJSON("/api/json?search=hello", []any{"hello", map[string]any{"body": malicious, "title": "ok"}}).AssertOK()

	dispatched.AssertDispatched(func(e xssprotection.MaliciousInputFound) bool {
		original, _ := e.OriginalInput["1"].(map[string]any)
		sanitized, _ := e.SanitizedInput["1"].(map[string]any)

		return slices.Equal(e.SanitizedKeys, []string{"1.body"}) &&
			e.OriginalInput["0"] == "hello" && original["body"] == malicious &&
			e.SanitizedInput["0"] == "hello" && sanitized["title"] == "ok" && sanitized["body"] == nil &&
			e.SanitizedInput["search"] == "hello"
	})
}

// The framework reads a query parameter nested up to 64 brackets deep and leaves out deeper ones,
// so the event leaves them out too.
func TestQueryParametersNestedTooDeepAreLeftOut(t *testing.T) {
	client := newApp(t, xssprotection.CleanInput{}, func(cfg *xssprotection.Config) { cfg.DispatchEventOnMaliciousInput = true })
	dispatched := eventtest.New(client)

	read, left := "a"+strings.Repeat("[b]", 64), "c"+strings.Repeat("[d]", 65)
	client.PostJSON("/api/echo?"+read+"=%3Cscript%3Ex%3C/script%3E&"+left+"=%3Cscript%3Ex%3C/script%3E", map[string]any{}).AssertOK()

	dispatched.AssertDispatched(func(e xssprotection.MaliciousInputFound) bool {
		_, found := e.OriginalInput["c"]

		return slices.Equal(e.SanitizedKeys, []string{"a" + strings.Repeat(".b", 64)}) && !found
	})
}

func TestPasswordFieldsAreLeftAlone(t *testing.T) {
	newApp(t, xssprotection.CleanInput{}, nil).
		PostJSON("/api/echo", map[string]any{
			"password":              "pa<ss",
			"password_confirmation": "pa<ss",
			"current_password":      "<script>x</script>",
			"account":               map[string]any{"password": "pa<ss"},
		}).
		AssertJSONPath("input.password", "pa<ss").
		AssertJSONPath("input.password_confirmation", "pa<ss").
		AssertJSONPath("input.current_password", "<script>x</script>").
		AssertJSONPath("input.account.password", nil)
}

func TestTheCleanFunctionUsesTheSettings(t *testing.T) {
	newApp(t, xssprotection.CleanInput{}, func(cfg *xssprotection.Config) { cfg.Replacement = "[removed]" }).
		PostJSON("/api/clean", map[string]any{"bio": "hey <script>alert(1)</script>"}).
		AssertJSONPath("bio", "hey [removed]")

	// Outside an application, the defaults apply, template tags included.
	if got := xssprotection.Clean(context.Background(), "hey <script>alert(1)</script>"); got != "hey " {
		t.Errorf("got %q", got)
	}
	if got := xssprotection.Clean(context.Background(), "Hi {{ .Name }}!"); got != "Hi !" {
		t.Errorf("got %q", got)
	}
}

func TestTheCleanFunctionCleansLikeTheMiddleware(t *testing.T) {
	client := newApp(t, xssprotection.CleanInput{}, func(cfg *xssprotection.Config) { cfg.CompletelyReplaceMaliciousInput = false })

	for input, cleaned := range map[string]string{
		malicious:             "test",
		"Hi {{ .Name }}!":     "Hi !",
		"{{/* note */}} more": " more",
		"Hello\x00World":      "HelloWorld",
		"tab\tkept":           "tab\tkept",
		"Tom & Jerry":         "Tom & Jerry",
	} {
		client.PostJSON("/api/echo", map[string]any{"bio": input}).AssertJSONPath("input.bio", cleaned)
		client.PostJSON("/api/clean", map[string]any{"bio": input}).AssertJSONPath("bio", cleaned)
	}
}

func TestTheCleanFunctionFollowsTheTemplateTagSettings(t *testing.T) {
	newApp(t, xssprotection.CleanInput{}, func(cfg *xssprotection.Config) { cfg.AllowTemplateTags = true }).
		PostJSON("/api/clean", map[string]any{"bio": "Hi {{ .Name }}!"}).
		AssertJSONPath("bio", "Hi {{ .Name }}!")

	newApp(t, xssprotection.CleanInput{}, func(cfg *xssprotection.Config) { cfg.TemplateTags = xssprotection.BladeTags() }).
		PostJSON("/api/clean", map[string]any{"bio": "{% if admin %}Hi {!! $name !!}!"}).
		AssertJSONPath("bio", "{% if admin %}Hi !")
}

func TestKeysEndingInHTMLAreSkippedByACallback(t *testing.T) {
	newApp(t, xssprotection.CleanInput{SkipKeyWhen: func(key string, _ any, _ *web.Request) bool { return strings.HasSuffix(key, "_html") }}, nil).
		PostJSON("/api/echo", map[string]any{"intro_html": malicious, "intro": malicious}).
		AssertJSONPath("input.intro_html", malicious).
		AssertJSONPath("input.intro", nil)
}

func TestListedKeysMustMatchTheFullDotNotationKey(t *testing.T) {
	newApp(t, xssprotection.CleanInput{Except: []string{"bio", "post"}}, nil).
		PostJSON("/api/echo", map[string]any{"bio": malicious, "post": map[string]any{"body": malicious}}).
		AssertJSONPath("input.bio", malicious).
		AssertJSONPath("input.post.body", nil)
}

func TestRequestsThatMatchThePatternAreSkipped(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Global.Append(xssprotection.CleanInput{SkipWhen: func(r *web.Request) bool { return r.Is("admin/*") }})
		},
		Routes: laravel.Routes{Bare: func(route *routing.Router, _ *config.Config) {
			route.Post("/admin/users", echoInput)
			route.Post("/users", echoInput)
		}},
	})

	client.PostJSON("/admin/users", map[string]any{"key": malicious}).AssertJSONPath("input.key", malicious)
	client.PostJSON("/users", map[string]any{"key": malicious}).AssertJSONPath("input.key", nil)
}

func TestMaliciousQueryParametersCountAsMaliciousInput(t *testing.T) {
	client := newApp(t, xssprotection.CleanInput{}, func(cfg *xssprotection.Config) {
		cfg.TerminateRequestOnMaliciousInput = true
		cfg.DispatchEventOnMaliciousInput = true
	})
	dispatched := eventtest.New(client)

	client.PostJSON("/api/echo?search=%3Cscript%3Ealert(1)%3C/script%3E&filter[name]=%3Cscript%3Ex%3C/script%3E", map[string]any{"safe": "hello"}).
		AssertForbidden()

	dispatched.AssertDispatched(func(e xssprotection.MaliciousInputFound) bool {
		return slices.Equal(e.SanitizedKeys, []string{"filter.name", "search"}) &&
			e.OriginalInput["search"] == "<script>alert(1)</script>" &&
			e.SanitizedInput["search"] == nil &&
			e.SanitizedInput["safe"] == "hello"
	})
}

func TestTheEventRedactsPasswordFieldsWhenPrinted(t *testing.T) {
	input := map[string]any{"password": "hunter2", "current_password": "hunter1", "bio": "<b>hi</b>"}
	e := xssprotection.MaliciousInputFound{SanitizedKeys: []string{"bio"}, OriginalInput: input, SanitizedInput: input}

	for _, output := range []string{e.String(), e.LogValue().String()} {
		if strings.Contains(output, "hunter") || !strings.Contains(output, "[redacted]") || !strings.Contains(output, "<b>hi</b>") {
			t.Errorf("got %s", output)
		}
	}
	if input["password"] != "hunter2" {
		t.Error("the event's input changed")
	}
}
