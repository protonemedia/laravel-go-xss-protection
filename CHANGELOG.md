# Changelog

All notable changes to `laravel-go-xss-protection` will be documented in this file.

## v0.1.0-beta.3 - 2026-12-27

The third beta of XSS Protection for Laravel Go. Releases before 1.0 may include breaking changes to its API.

- Support Laravel Go 0.6 and 0.7. The module still works with Laravel Go 0.4 and 0.5, so `go.mod` keeps requiring `go.laravel.com` v0.4.0 or higher.

## v0.1.0-beta.2 - 2026-12-22

The second beta of XSS Protection for Laravel Go. Releases before 1.0 may include breaking changes to its API.

- Require Laravel Go 0.4 or 0.5. Since 0.4, `r.JSON` and `r.JSONInto` run the request's input transforms, so they return cleaned input, like `r.Bind`, `r.Validate`, and `r.Query`. That includes a JSON body whose top level is a list or a single value, keyed `0`, `1`, and so on. The raw body, which `r.Body` reads, still stays as the client sent it.
- Look at a JSON body whose top level is a list or a single value when the middleware terminates the request, dispatches `MaliciousInputFound`, or runs `SkipKeyWhen`, as the Laravel PHP middleware does. The event holds its items under the keys `0`, `1`, and so on.
- Leave query parameters nested more than 64 brackets deep out of the event and `SkipKeyWhen`, as Laravel Go leaves them out of the request's input.

## v0.1.0-beta.1 - 2026-12-12

The first beta of XSS Protection for Laravel Go. Releases before 1.0 may include breaking changes to its API.

- Add the `CleanInput` middleware, which cleans query, form, JSON, and multipart input with the cleaning rules of voku/anti-xss 4.1.50, on a route or on every request.
- Add the `Except`, `SkipWhen`, and `SkipKeyWhen` fields to skip keys and requests. The top-level password fields are always left alone.
- Add `New` and `Package`, which read the `XSS_PROTECTION_*` environment variables, and `Config` and `DefaultConfig`, to replace malicious input with `nil` or the cleaned string, terminate the request with a `403`, dispatch the `MaliciousInputFound` event, or disallow file uploads.
- Add the `Configure` and `AntiXSS` fields to change the settings for one registration.
- Add the rule that a route's own `CleanInput` replaces the registration of its router or its `web` or `api` group, and a warning when it runs after a registration in the global middleware, which cleans the input first.
- Add `TemplateTags`, `NewTemplateTags`, `GoTags`, and `BladeTags` to strip template tags from input.
- Add `Clean`, which cleans any string as the middleware cleans a field, and `AntiXSS` and `NewAntiXSS`, to build a cleaner with settings of its own.
