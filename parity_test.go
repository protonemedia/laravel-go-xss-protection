package xssprotection_test

import (
	"encoding/json"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/eventtest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	xssprotection "github.com/protonemedia/laravel-go-xss-protection"
)

// phpCase is a request that scripts/record-php-middleware.php sent through the Laravel PHP
// middleware, with the status, the input the controller received, and the keys of the
// MaliciousInputFound event.
type phpCase struct {
	Name    string `json:"name"`
	Request struct {
		Body         any            `json:"body"`
		Form         bool           `json:"form"`
		Query        map[string]any `json:"query"`
		SkipHTMLKeys bool           `json:"skip_html_keys"`
		Options      struct {
			AllowBladeEchoes                 *bool   `json:"allow_blade_echoes"`
			CompletelyReplaceMaliciousInput  *bool   `json:"completely_replace_malicious_input"`
			TerminateRequestOnMaliciousInput *bool   `json:"terminate_request_on_malicious_input"`
			Replacement                      *string `json:"replacement"`
		} `json:"options"`
	} `json:"request"`
	Status        int      `json:"status"`
	Input         any      `json:"input"`
	SanitizedKeys []string `json:"sanitized_keys"`
}

// knownDifferences are the cases where the backends differ by design, with the docs page that
// says so. Each must still differ, so a difference that goes away is noticed too.
var knownDifferences = map[string]string{
	"password fields": "Laravel Rust and Laravel Go leave the top-level password fields alone (https://protone.media/open-source-docs/laravel-xss-protection/usage/skipping)",
}

// echoQuery is the query parameters the fixture sends.
type echoQuery struct {
	Search *string `json:"search"`
	Page   *string `json:"page"`
}

// echo returns the query string merged with the body, with the body winning, as PHP's
// $request->all(). A query parameter the middleware cleaned reads as nil. A JSON body whose top
// level is a list or a single value sits under the keys 0, 1 and so on, as r.JSON keys it.
func echo(r *web.Request) *web.Response {
	query, err := r.Query[echoQuery]()
	if err != nil {
		return web.Fail(err)
	}
	input := map[string]any{}
	values := map[string]*string{"search": query.Search, "page": query.Page}
	for key := range r.URL.Query() {
		if value := values[key]; value != nil {
			input[key] = *value
		} else {
			input[key] = nil
		}
	}
	var body map[string]any
	if err := r.BindInto(&body); err != nil {
		return web.Fail(err)
	}
	for key, value := range body {
		input[key] = value
	}
	var decoded any
	if r.JSONInto(&decoded) == nil {
		switch decoded := decoded.(type) {
		case map[string]any:
		case []any:
			for i, item := range decoded {
				input[strconv.Itoa(i)] = item
			}
		default:
			input["0"] = decoded
		}
	}

	return web.JSON(map[string]any{"input": input})
}

// formValues encodes a body as PHP's http_build_query sends it, with user[bio] for nested keys.
func formValues(body map[string]any) url.Values {
	values := url.Values{}
	var add func(name string, value any)
	add = func(name string, value any) {
		switch value := value.(type) {
		case map[string]any:
			for key, item := range value {
				add(name+"["+key+"]", item)
			}
		case string:
			values.Add(name, value)
		default:
			encoded, _ := json.Marshal(value)
			values.Add(name, string(encoded))
		}
	}
	for key, value := range body {
		add(key, value)
	}

	return values
}

func TestTheMiddlewareMatchesLaravelPHP(t *testing.T) {
	cases := readFixture[[]phpCase](t, "php_middleware.json")

	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			options := c.Request.Options
			middleware := xssprotection.CleanInput{}
			if c.Request.SkipHTMLKeys {
				middleware.SkipKeyWhen = func(key string, _ any, _ *web.Request) bool { return strings.HasSuffix(key, "_html") }
			}

			client := laraveltest.New(t, laravel.Options{
				Packages: []laravel.Package{xssprotection.New(func(cfg *xssprotection.Config) {
					cfg.TemplateTags = xssprotection.BladeTags()
					cfg.DispatchEventOnMaliciousInput = true
					if options.AllowBladeEchoes != nil {
						cfg.AllowTemplateTags = *options.AllowBladeEchoes
					}
					if options.CompletelyReplaceMaliciousInput != nil {
						cfg.CompletelyReplaceMaliciousInput = *options.CompletelyReplaceMaliciousInput
					}
					if options.TerminateRequestOnMaliciousInput != nil {
						cfg.TerminateRequestOnMaliciousInput = *options.TerminateRequestOnMaliciousInput
					}
					if options.Replacement != nil {
						cfg.Replacement = *options.Replacement
					}
				})},
				Routes: laravel.Routes{API: func(route *routing.Router, _ *config.Config) {
					route.Post("/echo", echo).Middleware(middleware)
				}},
			})
			dispatched := eventtest.New(client)

			path := "/api/echo"
			if len(c.Request.Query) > 0 {
				path += "?" + formValues(c.Request.Query).Encode()
			}
			var response *webtest.Response
			switch {
			case c.Request.Form:
				response = client.Post(path, formValues(c.Request.Body.(map[string]any)))
			case c.Request.Body == nil:
				// PHP sends an empty list as the body of a case without one.
				response = client.PostJSON(path, []any{})
			default:
				response = client.PostJSON(path, c.Request.Body)
			}

			// PHP's $request->all() holds a list's items under the keys 0, 1 and so on, and encodes
			// input with only those keys as a JSON list.
			if list, ok := c.Input.([]any); ok {
				keyed := map[string]any{}
				for i, item := range list {
					keyed[strconv.Itoa(i)] = item
				}
				c.Input = keyed
			}

			var input any
			if response.Status == 200 {
				var decoded struct {
					Input any `json:"input"`
				}
				if err := json.Unmarshal([]byte(response.Body), &decoded); err != nil {
					t.Fatal(err)
				}
				input = decoded.Input
			}
			var keys []string
			if events := dispatched.Dispatched[xssprotection.MaliciousInputFound](); len(events) > 0 {
				keys = events[len(events)-1].SanitizedKeys
			}
			// PHP names the keys in input order. Go's maps have no order, so the keys are sorted.
			want := slices.Sorted(slices.Values(c.SanitizedKeys))

			matches := response.Status == c.Status && reflect.DeepEqual(input, c.Input) && slices.Equal(keys, want)
			if _, known := knownDifferences[c.Name]; matches == known {
				t.Errorf("%s\n  PHP: %d %v %q\n  Go:  %d %v %q", map[bool]string{
					true:  "now matches PHP, remove it from knownDifferences",
					false: "differs from PHP",
				}[known], c.Status, c.Input, want, response.Status, input, keys)
			}
		})
	}
}
