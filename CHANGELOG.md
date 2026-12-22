# Changelog

## Unreleased

- Breaking: `private_fill` takes `fields`, a list of `{item, selector}`, so one call fills a whole login. It reads every value before typing any.
- Leave a header name in a config field such as `apiKeyHeader` readable. Masking it hid the word everywhere, and in a tool description made Pi reload that tool on every request, which broke prompt caching.
- Replace text the browser autofilled instead of adding to it.
- Start about 0.2 s faster with a dozen private values: each value's pattern now compiles only when the text might hold it.

## [0.1.0]

- Package credential masking and local placeholder restoration for Pi.
- Load extra credential sources and publish commands from `keyguard.json`.
- Fill named private identifiers and 1Password values through Ego Browser.
