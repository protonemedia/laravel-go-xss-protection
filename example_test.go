package xssprotection_test

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	xssprotection "github.com/protonemedia/laravel-go-xss-protection"
)

// The middleware turns a field that holds XSS into nil before the handler binds it.
func Example() {
	type account struct {
		Bio  *string `json:"bio"`
		Name string  `json:"name"`
	}

	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_KEY": crypt.GenerateKey(crypt.AES256CBC),
			"APP_URL": "http://example.com",
		}),
		Packages: []laravel.Package{xssprotection.New()},
		Routes: laravel.Routes{API: func(route *routing.Router, _ *config.Config) {
			route.Post("/account", func(r *web.Request) *web.Response {
				form, err := r.Bind[account]()
				if err != nil {
					return web.Fail(err)
				}

				return web.JSON(form)
			}).Middleware(xssprotection.CleanInput{})
		}},
	})
	if err != nil {
		panic(err)
	}
	defer app.Close()

	request := httptest.NewRequest("POST", "/api/account", strings.NewReader(`{"bio": "hey <script>alert('laravel')</script>", "name": "Tom & Jerry"}`))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	app.ServeHTTP(recorder, request)

	fmt.Println(strings.TrimSpace(recorder.Body.String()))
	// Output: {"bio":null,"name":"Tom & Jerry"}
}

func ExampleClean() {
	ctx := context.Background()

	fmt.Println(xssprotection.Clean(ctx, "Hello <script>alert('hi')</script>world"))
	fmt.Println(xssprotection.Clean(ctx, "Hi {{ .Name }}!"))
	fmt.Println(xssprotection.Clean(ctx, "Tom & Jerry"))
	// Output:
	// Hello world
	// Hi !
	// Tom & Jerry
}

func ExampleAntiXSS() {
	antiXSS := xssprotection.NewAntiXSS()

	fmt.Println(antiXSS.Clean("Hello <script>alert('hi')</script>world"))
	fmt.Println(antiXSS.Clean("Tom & Jerry say 5 > 3"))
	fmt.Println(antiXSS.IsXSS("<img src=x onerror=alert(1)>"))
	// Output:
	// Hello world
	// Tom & Jerry say 5 > 3
	// true
}

func ExampleAntiXSS_EvilAttributes() {
	antiXSS := xssprotection.NewAntiXSS().
		EvilAttributes("href").
		EvilTags("marquee").
		Replacement("*redacted*")

	fmt.Println(antiXSS.Clean(`<a href="/">x</a>`))
	// Output: <a *redacted*>x</a>
}

func ExampleTemplateTags() {
	tags := xssprotection.GoTags()

	fmt.Println(tags.Clean("Hi {{ .User.Name }}, {{ if .Admin }}welcome{{ end }}"))
	fmt.Println(tags.Clean("a { b } c"))
	fmt.Println(xssprotection.BladeTags().Clean("{!! $name !!}Hello"))
	// Output:
	// Hi , welcome
	// a { b } c
	// Hello
}

func ExampleNew() {
	_ = laravel.Options{
		Packages: []laravel.Package{
			xssprotection.New(func(cfg *xssprotection.Config) {
				cfg.CompletelyReplaceMaliciousInput = false
				cfg.EvilAttributes = []string{"href"}
			}),
		},
	}
}
