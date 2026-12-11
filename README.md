# XSS Protection for Laravel Go

> [!WARNING]
> XSS Protection for Laravel Go is in beta, like Laravel Go itself. Its API and behavior may change in any 0.x release, so pin an exact version and test your application before you upgrade.

XSS Protection for Laravel Go is middleware that protects your application against cross-site scripting (XSS). It sanitizes request input with the cleaning rules of voku/anti-xss, and it strips template tags such as `{{ .Name }}` from input as well.

The package supports Laravel PHP, Laravel Rust, and Laravel Go. This repository holds the Laravel Go module, `github.com/protonemedia/laravel-go-xss-protection`. The Laravel PHP package is [`protonemedia/laravel-xss-protection`](https://github.com/protonemedia/laravel-xss-protection), and the Laravel Rust crate is [`protonemedia/laravel-rust-xss-protection`](https://github.com/protonemedia/laravel-rust-xss-protection).

You may find the documentation at [https://protone.media/open-source-docs/laravel-xss-protection](https://protone.media/open-source-docs/laravel-xss-protection).

## Installation

The module is in beta, so the command names its version:

```bash
go get github.com/protonemedia/laravel-go-xss-protection@v0.1.0-beta.1
```

The package requires Go 1.27 or higher and Laravel Go 0.3. Its package is named `xssprotection`. Add `xssprotection.New()` to the `Packages` of your application's options, then add the `CleanInput` middleware to the routes that handle forms:

```go
route.Post("/account", accounts.Store).Middleware(xssprotection.CleanInput{})
```

The [middleware guide](https://protone.media/open-source-docs/laravel-xss-protection/usage/middleware) shows how to add the middleware to every request, in the `web` and `api` groups.

## Sponsor Us

[<img src="https://inertiaui.com/visit-card.jpg" />](https://inertiaui.com/inertia-table?utm_source=github&utm_campaign=laravel-xss-protection)

❤️ We proudly support the community by developing Laravel packages and giving them away for free. Please consider [sponsoring the maintenance and development](https://github.com/sponsors/pascalbaljet) when this package saves you time or you rely on it professionally, and check out our premium package: [Inertia Table](https://inertiaui.com/inertia-table?utm_source=github&utm_campaign=laravel-xss-protection). Keeping track of issues and pull requests takes time, but we're happy to help!

## Changelog

Please see [CHANGELOG](CHANGELOG.md) for more information on what has changed recently.

## Testing

The module's tests run from the repository root. The module in `examples/docs` compiles the Laravel Go examples in the docs, and the application in `examples/smoke` runs the middleware, the event, and the `Clean` function the way an application uses them:

```bash
go test -race ./...
go -C examples/docs test ./...
go -C examples/smoke test ./...
```

## Security

Please email code@protone.media about any security-related issues instead of using the issue tracker. Please do not email any questions, open an issue if you have a question.

## Credits

- [Pascal Baljet](https://github.com/pascalbaljet)
- [All Contributors](../../contributors)

## License

The MIT License (MIT). Please see the [License File](LICENSE.md) for more information. The cleaning rules come from voku/anti-xss (MIT), which is based on CodeIgniter's (MIT).
