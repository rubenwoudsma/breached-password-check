<?php
/**
 * Release metadata validation for development and CI.
 *
 * Usage: php scripts/check-release.php [--tag=MAJOR.MINOR.PATCH]
 * Checks the plugin headers, version constant, readme requirements, stable tag,
 * external-services disclosure, first changelog entry, and optional Git tag.
 * Also included by package.php before it builds an installable ZIP.
 * This command-line development tool is excluded from the plugin package.
 *
 * @package BreachedPasswordCheck
 */

$root = dirname(__DIR__);
$plugin = file_get_contents($root . '/breached-password-check.php');
$readme = file_get_contents($root . '/readme.txt');
$errors = [];
$field = static function (string $text, string $name): string {
    preg_match('/^\s*(?:\*\s*)?' . preg_quote($name, '/') . ':\s*([^\r\n]+)$/mi', $text, $match);
    return trim($match[1] ?? '');
};
$version = $field($plugin, 'Version');
$plugin_name = $field($plugin, 'Plugin Name');
preg_match('/^===\s*(.+?)\s*===$/m', $readme, $title_match);
$readme_title = trim($title_match[1] ?? '');
if ($plugin_name === '' || ($readme_title !== $plugin_name && !str_starts_with($readme_title, $plugin_name . ' – ') && !str_starts_with($readme_title, $plugin_name . ' - '))) { $errors[] = 'readme.txt title must equal or start with the Plugin Name header.'; }
if (!preg_match('/^[0-9]+\.[0-9]+\.[0-9]+$/D', $version)) { $errors[] = 'Version must be numeric major.minor.patch.'; }
if ($field($readme, 'Stable tag') !== $version) { $errors[] = 'Stable tag and PHP version differ.'; }
foreach (['Requires at least', 'Requires PHP'] as $name) {
    if ($field($plugin, $name) === '' || $field($plugin, $name) !== $field($readme, $name)) { $errors[] = "$name differs between headers and readme."; }
}
if (!preg_match("/define\( 'BREACHED_PASSWORD_CHECK_VERSION', '" . preg_quote($version, '/') . "' \);/", $plugin)) { $errors[] = 'BREACHED_PASSWORD_CHECK_VERSION differs from the plugin header.'; }
if (!preg_match('/^== External services ==$/mi', $readme)) { $errors[] = 'readme.txt must document Have I Been Pwned under == External services ==.'; }
preg_match('/== Changelog ==\s*=\s*([^=]+?)\s*=/i', $readme, $changelog);
if (trim($changelog[1] ?? '') !== $version) { $errors[] = 'First changelog entry must match the release.'; }
$blocks = preg_split('/\R\s*\R/', trim($readme));
if (strlen($blocks[1] ?? '') > 150) { $errors[] = 'The short description is longer than 150 bytes.'; }
$pot = is_file($root . '/languages/breached-password-check.pot') ? (string) file_get_contents($root . '/languages/breached-password-check.pot') : '';
if (!str_contains($pot, '"Project-Id-Version: ' . $plugin_name . ' ' . $version . '\n"')) {
    $errors[] = 'POT Project-Id-Version must match plugin name and version.';
}
$pot_msgids = [];
if (preg_match_all('/^msgid\s+("(?:\\\\.|[^"\\\\])*"(?:\R"(?:\\\\.|[^"\\\\])*")*)/m', $pot, $pot_matches)) {
    foreach ($pot_matches[1] as $raw_msgid) {
        preg_match_all('/"((?:\\\\.|[^"\\\\])*)"/', $raw_msgid, $parts);
        $decoded = '';
        foreach ($parts[1] as $part) {
            $decoded .= strtr($part, ['\\"' => '"', '\\\\' => '\\', '\\n' => "\n", '\\t' => "\t"]);
        }
        if ($decoded !== '') { $pot_msgids[$decoded] = true; }
    }
}
foreach (['Plugin Name', 'Plugin URI', 'Description', 'Author', 'Author URI'] as $header_key) {
    $header_val = $field($plugin, $header_key);
    if ($header_val !== '' && !isset($pot_msgids[$header_val])) {
        $errors[] = "POT catalog is missing plugin header '$header_key'.";
    }
}
$i18n_fns = ['__', 'esc_html__', 'esc_html_e', 'esc_attr__', 'esc_attr_e', '_e'];
$php_sources = array_merge([$root . '/breached-password-check.php', $root . '/uninstall.php'], glob($root . '/includes/*.php') ?: []);
foreach ($php_sources as $php_file) {
    $tokens = token_get_all((string) file_get_contents($php_file));
    $count = count($tokens);
    for ($i = 0; $i < $count; ++$i) {
        if (!is_array($tokens[$i]) || !in_array($tokens[$i][0], [T_STRING, T_NAME_FULLY_QUALIFIED], true) || !in_array(ltrim($tokens[$i][1], '\\'), $i18n_fns, true)) {
            continue;
        }
        $prev = $i - 1;
        while ($prev >= 0 && is_array($tokens[$prev]) && in_array($tokens[$prev][0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) { --$prev; }
        if ($prev >= 0 && is_array($tokens[$prev]) && in_array($tokens[$prev][0], [T_FUNCTION, T_OBJECT_OPERATOR, T_DOUBLE_COLON], true)) {
            continue;
        }
        $j = $i + 1;
        while ($j < $count && is_array($tokens[$j]) && in_array($tokens[$j][0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) { ++$j; }
        if ($j >= $count || $tokens[$j] !== '(') { continue; }
        $depth = 1;
        $arg_index = 0;
        $string_args = [];
        for ($k = $j + 1; $k < $count && $depth > 0; ++$k) {
            $tok = $tokens[$k];
            if ($tok === '(') { ++$depth; continue; }
            if ($tok === ')') { --$depth; continue; }
            if ($depth === 1 && $tok === ',') { ++$arg_index; continue; }
            if ($depth === 1 && is_array($tok) && $tok[0] === T_CONSTANT_ENCAPSED_STRING && !isset($string_args[$arg_index])) {
                $raw = $tok[1];
                $quote = $raw[0];
                $inner = substr($raw, 1, -1);
                $string_args[$arg_index] = $quote === "'"
                    ? strtr($inner, ["\\'" => "'", '\\\\' => '\\'])
                    : stripcslashes($inner);
            }
        }
        if (($string_args[1] ?? '') === 'breached-password-check' && isset($string_args[0]) && !isset($pot_msgids[$string_args[0]])) {
            $rel = str_replace('\\', '/', substr($php_file, strlen($root) + 1));
            $errors[] = "Missing POT entry in $rel: " . $string_args[0];
        }
    }
}
foreach (array_slice($argv, 1) as $argument) {
    if (str_starts_with($argument, '--tag=') && substr($argument, 6) !== $version) { $errors[] = 'Git tag must equal the plugin version (without a v prefix).'; }
}
if ($errors) {
    fwrite(STDERR, implode(PHP_EOL, $errors) . PHP_EOL);
    exit(1);
}
echo "Release metadata OK: $version\n";
