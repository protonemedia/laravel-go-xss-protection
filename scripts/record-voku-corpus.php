<?php

/**
 * Records what voku/anti-xss returns for each case of a corpus, for antixss_test.go.
 *
 * Run it with an installed voku/anti-xss, such as a directory where you ran
 * `composer require voku/anti-xss:4.1.50`:
 *
 *     php scripts/record-voku-corpus.php /path/to/vendor/autoload.php testdata/voku_corpus.json > corpus.json
 *     php scripts/record-voku-corpus.php /path/to/vendor/autoload.php testdata/benign.json > benign.json
 *
 * Each case holds an input and, in the corpus, the options its test used: a replacement, evil
 * attributes and tags to add or remove, and whether to strip 4-byte characters. The script sets
 * php_output and xss_found from a new cleaner for every case, and keeps the other fields.
 */

$autoload = $argv[1] ?? '';
$fixture = $argv[2] ?? '';

if (! is_file($autoload) || ! is_file($fixture)) {
    fwrite(STDERR, "Usage: php scripts/record-voku-corpus.php /path/to/vendor/autoload.php fixture.json\n");
    exit(1);
}

require $autoload;

$cases = json_decode(file_get_contents($fixture), true, flags: JSON_THROW_ON_ERROR);

foreach ($cases as &$case) {
    $antiXss = new voku\helper\AntiXSS();

    if (($case['replacement'] ?? '') !== '') {
        $antiXss->setReplacement($case['replacement']);
    }
    if (($case['add_evil_attributes'] ?? []) !== []) {
        $antiXss->addEvilAttributes($case['add_evil_attributes']);
    }
    if (($case['remove_evil_attributes'] ?? []) !== []) {
        $antiXss->removeEvilAttributes($case['remove_evil_attributes']);
    }
    if (($case['add_evil_html_tags'] ?? []) !== []) {
        $antiXss->addEvilHtmlTags($case['add_evil_html_tags']);
    }
    if (($case['remove_evil_html_tags'] ?? []) !== []) {
        $antiXss->removeEvilHtmlTags($case['remove_evil_html_tags']);
    }
    if ($case['strip_4byte_chars'] ?? false) {
        $antiXss->setStripe4byteChars(true);
    }

    $case['php_output'] = $antiXss->xss_clean($case['input']);
    $case['xss_found'] = (bool) $antiXss->isXssFound();
}

echo json_encode($cases, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR), "\n";
