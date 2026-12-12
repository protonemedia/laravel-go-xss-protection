# Changelog

All notable changes to `laravel-go-xss-protection` will be documented in this file.

## v0.1.0-beta.1 - 2026-12-12

The first beta of XSS Protection for Laravel Go. Releases before 1.0 may include breaking changes to its API.

- Add the `CleanInput` middleware, which cleans query, form, JSON, and multipart input with the cleaning rules of voku/anti-xss 4.1.50, on a route or on every request.
- Add the `Except`, `SkipWhen`, and `SkipKeyWhen` fields to skip keys and requests. The top-level password fields are always left alone.
- Add `New` and `Package`, which read the `XSS_PROTECTION_*` environment variables, and `Config` and `DefaultConfig`, to replace malicious input with `nil` or the cleaned string, terminate the request with a `403`, dispatch the `MaliciousInputFound` event, or disallow file uploads.
- Add the `Configure` and `AntiXSS` fields to change the settings for one registration.
- Add the rule that a route's own `CleanInput` replaces the registration of its router or its `web` or `api` group, and a warning when it runs after a registration in the global middleware, which cleans the input first.
- Add `TemplateTags`, `NewTemplateTags`, `GoTags`, and `BladeTags` to strip template tags from input.
- Add `Clean`, which cleans any string as the middleware cleans a field, and `AntiXSS` and `NewAntiXSS`, to build a cleaner with settings of its own.
