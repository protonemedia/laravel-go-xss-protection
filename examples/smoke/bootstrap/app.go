// Package bootstrap configures the smoke test application as the installation docs describe.
package bootstrap

import (
	"strings"

	xssprotection "github.com/protonemedia/laravel-go-xss-protection"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/web"

	"app/commands"
	"app/listeners"
	"app/routes"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			xssprotection.New(func(cfg *xssprotection.Config) {
				cfg.DispatchEventOnMaliciousInput = true
			}),
		},
		Routes: laravel.Routes{
			Web: routes.Web,
			API: routes.API,
		},
		Middleware: func(m *laravel.Middleware, cfg *config.Config) {
			m.Web.Append(cleanInput)
			m.API.Append(cleanInput)
		},
		Listeners: listeners.All,
		Commands:  commands.All,
	}
}

// cleanInput cleans every request, except in the admin area and in fields that hold HTML.
var cleanInput = xssprotection.CleanInput{
	SkipWhen: func(r *web.Request) bool {
		return r.Is("admin/*")
	},
	SkipKeyWhen: func(key string, value any, r *web.Request) bool {
		return strings.HasSuffix(key, "_html")
	},
}
