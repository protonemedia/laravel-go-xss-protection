// Package xssprotection is XSS Protection for Laravel Go: middleware that removes cross-site
// scripting from request input, with the cleaning rules of voku/anti-xss, as the Laravel PHP and
// Laravel Rust packages do.
//
// Install the package with [New] in the Packages of laravel.Options, so its settings come from
// the XSS_PROTECTION_* environment variables, then add [CleanInput] to the routes that handle
// forms, or to every request:
//
//	route.Post("/account", accounts.Store).Middleware(xssprotection.CleanInput{})
//
// [AntiXSS] is the cleaner, and [Clean] cleans any string as the middleware cleans a field.
// [TemplateTags] strips template tags such as {{ .Name }}, and [MaliciousInputFound] is the event
// the middleware may dispatch.
//
// Go's html/template and ordinary text interpolation in Vue and React escape values by default.
// Input cleaning can also protect data passed to template.HTML, v-html or
// dangerouslySetInnerHTML, or reused in emails and exports.
package xssprotection

import (
	"context"
	"slices"

	laravel "go.laravel.com"
)

// Config holds how [CleanInput] treats input, and the settings of its cleaner. [DefaultConfig]
// returns the defaults, and [New] reads the XSS_PROTECTION_* environment variables over them.
type Config struct {
	// AllowFileUploads allows uploads. When it's off, a request with an uploaded file whose key
	// isn't skipped is rejected with a 403. XSS_PROTECTION_ALLOW_FILE_UPLOADS sets it, and it's
	// on by default.
	AllowFileUploads bool
	// AllowTemplateTags leaves template tags such as {{ .Name }} in the input.
	// XSS_PROTECTION_ALLOW_TEMPLATE_TAGS sets it.
	AllowTemplateTags bool
	// CompletelyReplaceMaliciousInput turns a changed field into nil. With it off, the field holds
	// the cleaned string. XSS_PROTECTION_COMPLETELY_REPLACE_MALICIOUS_INPUT sets it, and it's on
	// by default.
	CompletelyReplaceMaliciousInput bool
	// TerminateRequestOnMaliciousInput rejects a request that holds XSS with a 403.
	// XSS_PROTECTION_TERMINATE_REQUEST_ON_MALICIOUS_INPUT sets it.
	TerminateRequestOnMaliciousInput bool
	// DispatchEventOnMaliciousInput dispatches [MaliciousInputFound] when a request holds XSS.
	// XSS_PROTECTION_DISPATCH_EVENT_ON_MALICIOUS_INPUT sets it.
	DispatchEventOnMaliciousInput bool
	// EvilAttributes are attributes the cleaner removes besides its own list, such as href.
	// XSS_PROTECTION_EVIL_ATTRIBUTES sets them, separated by commas.
	EvilAttributes []string
	// EvilTags are tags the cleaner neutralizes besides its own list, such as video.
	// XSS_PROTECTION_EVIL_TAGS sets them, separated by commas.
	EvilTags []string
	// Replacement is what the cleaner puts where it removes something. XSS_PROTECTION_REPLACEMENT
	// sets it, and it's empty by default.
	Replacement string
	// TemplateTags are the template tags to strip from input. The default is [GoTags].
	TemplateTags *TemplateTags
}

// DefaultConfig returns the default settings.
func DefaultConfig() Config {
	return Config{
		AllowFileUploads:                true,
		CompletelyReplaceMaliciousInput: true,
		TemplateTags:                    GoTags(),
	}
}

// AntiXSS returns the cleaner with the config's evil attributes, evil tags and replacement.
func (c Config) AntiXSS() *AntiXSS {
	return NewAntiXSS().EvilAttributes(c.EvilAttributes...).EvilTags(c.EvilTags...).Replacement(c.Replacement)
}

func (c Config) clone() Config {
	c.EvilAttributes = slices.Clone(c.EvilAttributes)
	c.EvilTags = slices.Clone(c.EvilTags)

	return c
}

// Package installs XSS Protection in an application. Create it with [New].
type Package struct {
	configure []func(cfg *Config)
}

// New returns the package, which applications list in the Packages of laravel.Options:
//
//	Packages: []laravel.Package{xssprotection.New()},
//
// Each configure function changes the settings after the package reads them from the
// environment.
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: configure}
}

// installed is the package's service: the application's settings and their cleaner.
type installed struct {
	config  Config
	antiXSS *AntiXSS
}

// Register reads the settings from the environment and applies the configure functions. It
// doesn't add the middleware: add [CleanInput] to the routes or the middleware that need it.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()

	cfg := DefaultConfig()
	cfg.AllowFileUploads = env.Bool("XSS_PROTECTION_ALLOW_FILE_UPLOADS", cfg.AllowFileUploads)
	cfg.AllowTemplateTags = env.Bool("XSS_PROTECTION_ALLOW_TEMPLATE_TAGS", cfg.AllowTemplateTags)
	cfg.CompletelyReplaceMaliciousInput = env.Bool("XSS_PROTECTION_COMPLETELY_REPLACE_MALICIOUS_INPUT", cfg.CompletelyReplaceMaliciousInput)
	cfg.TerminateRequestOnMaliciousInput = env.Bool("XSS_PROTECTION_TERMINATE_REQUEST_ON_MALICIOUS_INPUT", cfg.TerminateRequestOnMaliciousInput)
	cfg.DispatchEventOnMaliciousInput = env.Bool("XSS_PROTECTION_DISPATCH_EVENT_ON_MALICIOUS_INPUT", cfg.DispatchEventOnMaliciousInput)
	cfg.EvilAttributes = env.List("XSS_PROTECTION_EVIL_ATTRIBUTES")
	cfg.EvilTags = env.List("XSS_PROTECTION_EVIL_TAGS")
	cfg.Replacement = env.String("XSS_PROTECTION_REPLACEMENT", cfg.Replacement)

	for _, change := range p.configure {
		change(&cfg)
	}
	if cfg.TemplateTags == nil {
		cfg.TemplateTags = GoTags()
	}

	app.Services(&installed{config: cfg, antiXSS: cfg.AntiXSS()})

	return nil
}

// installedIn returns the package's service in ctx's application, or nil when ctx carries no
// application or the application doesn't install the package.
func installedIn(ctx context.Context) (service *installed) {
	defer func() {
		if recover() != nil {
			service = nil
		}
	}()

	return laravel.ServicesOf[*installed](ctx)
}

// Clean cleans a string as [CleanInput] cleans a field, such as a field of an import or a queued
// job.
//
// The string loses its XSS, its invisible control characters, and its template tags, unless the
// settings allow them. When ctx belongs to an application that installs the package, its
// settings apply. Otherwise, the defaults do. Benign text comes back unchanged, so a changed
// string held something the middleware would have cleaned.
func Clean(ctx context.Context, input string) string {
	if service := installedIn(ctx); service != nil {
		var tags *TemplateTags
		if !service.config.AllowTemplateTags {
			tags = service.config.TemplateTags
		}

		return cleanString(service.antiXSS, tags, input)
	}

	return cleanString(defaultAntiXSS, defaultTemplateTags, input)
}

var (
	defaultAntiXSS      = NewAntiXSS()
	defaultTemplateTags = GoTags()
)

// cleanString cleans one string as the middleware cleans a field: XSS first, then the control
// characters of a string without XSS, then the template tags, unless they're allowed.
func cleanString(antiXSS *AntiXSS, tags *TemplateTags, value string) string {
	output, found := antiXSS.inspect(value)
	if !found {
		output = removeControlCharacters(output)
	}
	if tags != nil {
		output = tags.Clean(output)
	}

	return output
}
