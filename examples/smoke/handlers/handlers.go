// Package handlers holds the handlers of the smoke test application, which return the input
// they received.
package handlers

import (
	"encoding/json"

	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"
)

// Echo returns the input that the handler reads.
func Echo(r *web.Request) *web.Response {
	var input map[string]any
	if err := r.BindInto(&input); err != nil {
		return web.Fail(err)
	}

	return web.JSON(input)
}

type Profile struct {
	Name string `json:"name"`
	Bio  string `json:"bio"`
}

func (f *Profile) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Name, rule.Required, rule.Max(255)),
		rule.Field(&f.Bio, rule.Max(1000)),
	)
}

// UpdateProfile validates a form, as a handler behind an HTML form does.
func UpdateProfile(r *web.Request) *web.Response {
	profile, err := r.Validate[Profile]()
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(profile)
}

type SearchQuery struct {
	Q string `json:"q"`
}

// Search returns the query it searches for.
func Search(r *web.Request) *web.Response {
	query, err := r.Query[SearchQuery]()
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(query)
}

type FeedbackForm struct {
	Message    string      `json:"message"`
	Screenshot *web.Upload `json:"screenshot"`
}

// Feedback takes a form that may hold a file.
func Feedback(r *web.Request) *web.Response {
	form, err := r.Bind[FeedbackForm]()
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"message": form.Message, "uploaded": form.Screenshot != nil})
}

type Order struct {
	Customer string         `json:"customer"`
	Note     *string        `json:"note"`
	NoteHTML *string        `json:"note_html"`
	Tags     []any          `json:"tags"`
	Address  map[string]any `json:"address"`
	Quantity int            `json:"quantity"`
	Gift     bool           `json:"gift"`
}

// StoreOrder returns the bound order next to the raw body, which isn't cleaned, as a handler that
// checks a webhook's signature reads it.
func StoreOrder(r *web.Request) *web.Response {
	order, err := r.Bind[Order]()
	if err != nil {
		return web.Fail(err)
	}
	var raw map[string]any
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"order": order, "raw": raw})
}

// ImportOrders decodes a JSON list of orders, as an import does.
func ImportOrders(r *web.Request) *web.Response {
	orders, err := r.JSON[[]Order]()
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"orders": orders})
}
