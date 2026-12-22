// Package routes registers the routes of the smoke test application.
package routes

import (
	xssprotection "github.com/protonemedia/laravel-go-xss-protection"
	"go.laravel.com/config"
	"go.laravel.com/routing"

	"app/handlers"
)

func Web(route *routing.Router, cfg *config.Config) {
	route.Post("/profile", handlers.UpdateProfile)
	route.Post("/comments", handlers.Echo)
	route.Post("/admin/pages", handlers.Echo)
	route.Get("/search", handlers.Search)

	// A route's own registration replaces the web group's, so it repeats the settings it keeps.
	route.Post("/snippets", handlers.Echo).Middleware(xssprotection.CleanInput{
		Except: []string{"code"},
	})
	route.Post("/feedback", handlers.Feedback).Middleware(xssprotection.CleanInput{
		Configure: func(cfg *xssprotection.Config) {
			cfg.AllowFileUploads = false
		},
	})
}

func API(route *routing.Router, cfg *config.Config) {
	route.Post("/orders", handlers.StoreOrder)
	route.Post("/orders/import", handlers.ImportOrders)

	strict := xssprotection.CleanInput{
		Configure: func(cfg *xssprotection.Config) {
			cfg.TerminateRequestOnMaliciousInput = true
		},
	}
	route.Post("/strict/orders", handlers.StoreOrder).Middleware(strict)
	route.Post("/strict/orders/import", handlers.ImportOrders).Middleware(strict)
}
