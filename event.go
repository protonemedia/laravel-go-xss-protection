package xssprotection

import (
	"fmt"
	"log/slog"
	"maps"
	"slices"
)

// passwordFields are the top-level keys the middleware leaves alone.
var passwordFields = []string{"password", "password_confirmation", "current_password"}

// MaliciousInputFound is dispatched by [CleanInput] when a request holds malicious input and
// DispatchEventOnMaliciousInput is on.
//
// The event carries the input before and after cleaning, and where the request came from. Its
// String and LogValue methods print the top-level password, password_confirmation and
// current_password values as [redacted], so logging the event keeps them out of your logs. The
// fields themselves hold the values unchanged.
type MaliciousInputFound struct {
	// SanitizedKeys are the dot-notation keys of the fields that were sanitized, such as comment
	// or address.line_1, including uploaded files when uploads aren't allowed, sorted.
	SanitizedKeys []string
	// OriginalInput is the input without files before the middleware cleans it, with body fields
	// taking precedence over query parameters.
	OriginalInput map[string]any
	// SanitizedInput is the input without files after the middleware cleans it, with the same
	// precedence.
	SanitizedInput map[string]any
	// Method is the request method, such as POST.
	Method string
	// Path is the request path, such as /comments.
	Path string
	// IP is the client's IP address.
	IP string
}

// String prints the event with its password fields redacted.
func (e MaliciousInputFound) String() string {
	return fmt.Sprintf("MaliciousInputFound{SanitizedKeys: %q, OriginalInput: %v, SanitizedInput: %v, Method: %s, Path: %s, IP: %s}",
		e.SanitizedKeys, redacted(e.OriginalInput), redacted(e.SanitizedInput), e.Method, e.Path, e.IP)
}

// LogValue logs the event with its password fields redacted.
func (e MaliciousInputFound) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Any("sanitized_keys", e.SanitizedKeys),
		slog.Any("original_input", redacted(e.OriginalInput)),
		slog.Any("sanitized_input", redacted(e.SanitizedInput)),
		slog.String("method", e.Method),
		slog.String("path", e.Path),
		slog.String("ip", e.IP),
	)
}

func redacted(input map[string]any) map[string]any {
	out := maps.Clone(input)
	for key := range out {
		if slices.Contains(passwordFields, key) {
			out[key] = "[redacted]"
		}
	}

	return out
}
