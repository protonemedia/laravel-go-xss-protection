<?php

/**
 * Records what the Laravel PHP middleware does to a list of requests, for parity_test.go.
 *
 * Run it against a checkout of protonemedia/laravel-xss-protection with its Composer
 * dependencies installed:
 *
 *     php scripts/record-php-middleware.php /path/to/laravel-xss-protection > testdata/php_middleware.json
 *
 * Each case sends one request through XssCleanInput on a Testbench application and records the
 * status, the input the controller received, and the keys the MaliciousInputFound event names.
 * The cases avoid the documented differences between the frameworks, such as uploads and
 * strings with several different template tags. The cases before the list body match the
 * fixture of the Laravel Rust crate.
 */

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Orchestra\Testbench\Foundation\Application;
use ProtoneMedia\LaravelXssProtection\Events\MaliciousInputFound;
use ProtoneMedia\LaravelXssProtection\Middleware\XssCleanInput;
use ProtoneMedia\LaravelXssProtection\ServiceProvider;

$package = rtrim($argv[1] ?? '', '/');

if ($package === '' || ! is_file("{$package}/vendor/autoload.php")) {
    fwrite(STDERR, "Usage: php scripts/record-php-middleware.php /path/to/laravel-xss-protection\n");
    exit(1);
}

require "{$package}/vendor/autoload.php";

$script = "<script>alert('xss')</script>";

// Each case: a name, the body, its encoding, optional query parameters, and optional options.
$cases = [
    ['benign text', ['comment' => 'Tom & Jerry say 5 > 3 and a < b']],
    ['script tag', ['comment' => "Hello {$script}world"]],
    ['image with an event handler', ['comment' => '<img src=x onerror=alert(1)>']],
    ['javascript link', ['comment' => '<a href="javascript:alert(1)">click</a>']],
    ['url-encoded script', ['comment' => '%3Cscript%3Ealert(1)%3C/script%3E']],
    ['entity-encoded script', ['comment' => '&lt;script&gt;alert(1)&lt;/script&gt;']],
    ['safe markup', ['comment' => '<b>bold</b> and <i>italic</i>']],
    ['nested input', ['user' => ['name' => 'Taylor', 'bio' => $script], 'tags' => ['ok', '<img src=x onerror=alert(1)>']]],
    ['scalars', ['active' => true, 'count' => 3, 'missing' => null, 'name' => 'Taylor']],
    ['password fields', ['password' => $script, 'password_confirmation' => $script, 'current_password' => $script, 'name' => $script]],
    ['nested password', ['user' => ['password' => $script]]],
    ['control characters', ['a' => "Hello\u{0}World", 'b' => "tab\tkept", 'c' => "line\nbreak"]],
    ['blade echo', ['a' => '{{ $name }}', 'b' => 'Hi {!! $name !!}!', 'c' => '{{{ $name }}}', 'd' => '@{{ $name }}']],
    ['repeated identical echo', ['a' => '{{ $a }} and {{ $a }}']],
    ['control characters beside xss', ['a' => "Hello\u{0}{$script}world", 'b' => "%01{$script}x", 'c' => "zero\u{200B}width{$script}", 'd' => "&#1;{$script}x", 'e' => "del\u{7F}{$script}", 'f' => "tab\u{0B}{$script}", 'g' => "%2501{$script}"], 'options' => ['completely_replace_malicious_input' => false]],
    ['allowed blade echo', ['a' => 'Hi {{ $name }}!'], 'options' => ['allow_blade_echoes' => true]],
    ['partial replacement', ['comment' => "Hello {$script}world", 'tags' => ['<b onclick="x()">hi</b>']], 'options' => ['completely_replace_malicious_input' => false]],
    ['replacement string', ['comment' => '<a href="javascript:alert(1)">click</a>'], 'options' => ['completely_replace_malicious_input' => false, 'replacement' => '[removed]']],
    ['replacement with a control character', ['comment' => '<a href="javascript:alert(1)">click</a>'], 'options' => ['completely_replace_malicious_input' => false, 'replacement' => "\u{1}"]],
    ['skipped keys', ['intro_html' => $script, 'intro' => $script], 'skip_html_keys' => true],
    ['form encoding', ['comment' => "Hello {$script}world", 'user' => ['bio' => '<img src=x onerror=alert(1)>']], 'form' => true],
    ['query string', [], 'query' => ['search' => $script, 'page' => '2']],
    ['body wins over query', ['search' => 'body'], 'query' => ['search' => $script]],
    ['terminated request', ['comment' => $script], 'options' => ['terminate_request_on_malicious_input' => true]],
    ['benign terminated request', ['comment' => 'hello'], 'options' => ['terminate_request_on_malicious_input' => true]],
    ['list body', [['title' => 'ok', 'body' => $script], ['title' => '<img src=x onerror=alert(1)>', 'count' => 2]]],
    ['single value body', "Hello {$script}world"],
    ['skipped keys in a list body', [['intro_html' => $script, 'intro' => $script]], 'skip_html_keys' => true],
    ['terminated list body', [['comment' => $script]], 'options' => ['terminate_request_on_malicious_input' => true]],
];

$app = Application::create(options: ['extra' => ['providers' => [ServiceProvider::class]]]);

Route::post('/echo', fn (Request $request) => ['input' => $request->all()])->middleware(XssCleanInput::class);

$defaults = config('xss-protection');
$records = [];

foreach ($cases as $case) {
    [$name, $body] = $case;
    $options = $case['options'] ?? [];
    $query = $case['query'] ?? [];
    $form = $case['form'] ?? false;

    XssCleanInput::clearCallbacks();
    if ($case['skip_html_keys'] ?? false) {
        XssCleanInput::skipKeyWhen(fn (string $key) => str_ends_with($key, '_html'));
    }

    $middleware = collect($options)->only([
        'allow_blade_echoes', 'completely_replace_malicious_input', 'terminate_request_on_malicious_input',
    ])->all();

    config(['xss-protection' => $defaults]);
    config([
        'xss-protection.middleware' => array_merge($defaults['middleware'], $middleware, [
            'dispatch_event_on_malicious_input' => true,
        ]),
        'xss-protection.anti_xss.replacement' => $options['replacement'] ?? null,
    ]);
    $app->forgetInstance(XssCleanInput::class);
    $app->forgetInstance(voku\helper\AntiXSS::class);

    $sanitizedKeys = [];
    Event::listen(MaliciousInputFound::class, function (MaliciousInputFound $event) use (&$sanitizedKeys) {
        $sanitizedKeys = $event->sanitizedKeys;
    });

    $uri = '/echo'.($query === [] ? '' : '?'.http_build_query($query));
    $request = $form
        ? Request::create($uri, 'POST', $body, server: ['HTTP_ACCEPT' => 'application/json'])
        : Request::create($uri, 'POST', server: ['CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'application/json'], content: json_encode($body));

    $response = $app->make(Illuminate\Contracts\Http\Kernel::class)->handle($request);
    Event::forget(MaliciousInputFound::class);

    $records[] = [
        'name' => $name,
        'request' => array_filter([
            'body' => $body === [] ? null : $body,
            'form' => $form ?: null,
            'query' => $query === [] ? null : $query,
            'options' => $options === [] ? null : $options,
            'skip_html_keys' => ($case['skip_html_keys'] ?? false) ?: null,
        ], fn ($value) => $value !== null),
        'status' => $response->getStatusCode(),
        'input' => $response->getStatusCode() === 200 ? json_decode($response->getContent(), true)['input'] : null,
        'sanitized_keys' => $sanitizedKeys,
    ];
}

echo json_encode($records, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), "\n";
