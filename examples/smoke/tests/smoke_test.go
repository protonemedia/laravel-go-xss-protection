package tests_test

import (
	"net/url"
	"slices"
	"testing"

	"go.laravel.com/laraveltest"
	"go.laravel.com/queuetest"
	"go.laravel.com/webtest"

	"app/listeners"
	"app/tests"
)

const script = "<script>alert('xss')</script>"

func TestBenignFormInputStaysAsSent(t *testing.T) {
	benign := "Zoë & Tom 😀 say 5 > 3, \"quotes\" and 'apostrophes'\nhttps://example.com/?a=1&b=2\ttab"

	tests.New(t).Post("/comments", url.Values{"comment": {benign}}).
		AssertOK().
		AssertJSONPath("comment", benign)
}

func TestAFormFieldWithXSSFailsValidationAsMissing(t *testing.T) {
	tests.New(t).Post("/profile", url.Values{"name": {"Taylor" + script}, "bio": {"Hi"}}).
		AssertInvalidMessage("name", "The name field is required.").
		AssertValid("bio")
}

func TestPasswordsAndHTMLFieldsStayAsSent(t *testing.T) {
	tests.New(t).Post("/comments", url.Values{
		"comment":   {script},
		"body_html": {"<p>Hi</p>" + script},
		"password":  {script},
	}).
		AssertOK().
		AssertJSONPath("comment", nil).
		AssertJSONPath("body_html", "<p>Hi</p>"+script).
		AssertJSONPath("password", script)
}

func TestTheAdminAreaIsSkipped(t *testing.T) {
	tests.New(t).Post("/admin/pages", url.Values{"content": {script}}).
		AssertOK().
		AssertJSONPath("content", script)
}

func TestTheQueryStringIsCleaned(t *testing.T) {
	client := tests.New(t)

	client.Get("/search?q="+url.QueryEscape(script)).AssertOK().AssertJSONPath("q", "")
	client.Get("/search?q="+url.QueryEscape("tom & jerry")).AssertOK().AssertJSONPath("q", "tom & jerry")
}

func TestARoutesOwnRegistrationReplacesTheGroups(t *testing.T) {
	tests.New(t).Post("/snippets", url.Values{"code": {script}, "body_html": {script}}).
		AssertOK().
		AssertJSONPath("code", script).
		AssertJSONPath("body_html", nil)
}

func TestARouteMayDisallowUploads(t *testing.T) {
	client := tests.New(t)

	client.Upload("/feedback", url.Values{"message": {"It broke"}}, webtest.File{Field: "screenshot", Name: "shot.png", Content: []byte("\x89PNG\r\n\x1a\n")}).
		AssertForbidden().
		AssertSee("File uploads are not allowed.")
	client.Post("/feedback", url.Values{"message": {"It broke"}}).
		AssertOK().
		AssertJSONPath("uploaded", false)
}

func TestNestedJSONIsCleanedAndReportedFromTheQueue(t *testing.T) {
	client := tests.New(t)
	jobs := queuetest.New(client)

	client.PostJSON("/api/orders", map[string]any{
		"customer": "Tom & Jerry",
		"note":     "<img src=x onerror=alert(1)>",
		"tags":     []any{"vip", script, 3},
		"address":  map[string]any{"line_1": "Main St <svg onload=alert(1)>", "city": "Zoë"},
		"quantity": 2,
		"gift":     true,
	}).
		AssertOK().
		AssertJSONPath("order.customer", "Tom & Jerry").
		AssertJSONPath("order.note", nil).
		AssertJSONPath("order.tags", []any{"vip", nil, float64(3)}).
		AssertJSONPath("order.address.line_1", nil).
		AssertJSONPath("order.address.city", "Zoë").
		AssertJSONPath("order.gift", true).
		AssertJSONPath("raw.note", "<img src=x onerror=alert(1)>")

	jobs.AssertPushed(func(job queuetest.Job[listeners.ReportAttack]) bool {
		return slices.Equal(job.Job.Keys, []string{"address.line_1", "note", "tags.1"}) && job.Job.Path == "/api/orders"
	})
}

func TestAJSONListIsCleanedAndReportedFromTheQueue(t *testing.T) {
	client := tests.New(t)
	jobs := queuetest.New(client)

	client.PostJSON("/api/orders/import", []any{
		map[string]any{"customer": "Tom & Jerry", "note_html": "<p>Gift</p>" + script},
		map[string]any{"customer": "Zoë", "note": "<img src=x onerror=alert(1)>"},
	}).
		AssertOK().
		AssertJSONPath("orders.0.customer", "Tom & Jerry").
		AssertJSONPath("orders.0.note_html", "<p>Gift</p>"+script).
		AssertJSONPath("orders.1.customer", "Zoë").
		AssertJSONPath("orders.1.note", nil)

	jobs.AssertPushed(func(job queuetest.Job[listeners.ReportAttack]) bool {
		return slices.Equal(job.Job.Keys, []string{"1.note"}) && job.Job.Path == "/api/orders/import"
	})
}

func TestAStrictRouteRejectsMaliciousInput(t *testing.T) {
	client := tests.New(t)

	client.PostJSON("/api/strict/orders", map[string]any{"customer": script}).AssertForbidden()
	client.PostJSON("/api/strict/orders", map[string]any{"customer": "Taylor"}).AssertOK()
	client.PostJSON("/api/strict/orders/import", []any{map[string]any{"customer": "Taylor"}, map[string]any{"customer": script}}).AssertForbidden()
	client.PostJSON("/api/strict/orders/import", []any{map[string]any{"customer": "Taylor"}}).AssertOK()
}

func TestCommandsCleanWithTheApplicationsSettings(t *testing.T) {
	client := tests.New(t, laraveltest.Env(map[string]string{"XSS_PROTECTION_REPLACEMENT": "[removed]"}))

	client.CommandArgs([]string{"contacts:clean", "Eve" + script, "Hi {{ .Name }}", "Tom & Jerry"}).
		AssertSuccessful().
		AssertOutputContains("Eve[removed]\nHi \nTom & Jerry\n")
}
