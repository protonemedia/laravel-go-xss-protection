// Package commands cleans input that doesn't come from a request.
package commands

import (
	"context"

	xssprotection "github.com/protonemedia/laravel-go-xss-protection"
	laravel "go.laravel.com"
	"go.laravel.com/console"
)

var All = []laravel.Command{
	&CleanContacts{},
}

// CleanContacts cleans the names it receives, as an import of contacts would.
type CleanContacts struct{}

func (*CleanContacts) Name() string        { return "contacts:clean" }
func (*CleanContacts) Description() string { return "Clean the names of contacts" }

func (*CleanContacts) Arguments() []laravel.Argument {
	return []laravel.Argument{{Name: "NAME", Description: "The names to clean", Required: true, Many: true}}
}

func (*CleanContacts) Run(ctx context.Context, c *console.Console) error {
	for _, name := range c.Args {
		c.Line(xssprotection.Clean(ctx, name))
	}

	return nil
}
