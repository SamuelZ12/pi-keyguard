# Contributing

Issues and pull requests are welcome.

## Reporting a miss or a false mask

The most useful reports are a credential format Keyguard misses and harmless text it masks. Include:

- The kind of credential or text, such as "Stripe restricted key" or "Tailwind class name".
- A made-up example with the same shape. Never paste a real key, even a revoked one.
- The path it took: tool output, a file Pi read, your prompt, or a command Pi ran.

If a real key already reached a model or an issue, revoke it first.

If you found a way for a restored credential to leak, report it privately as described in [SECURITY.md](SECURITY.md) instead of opening an issue.

## Making a change

1. Fork the repo and create a branch.
2. Credential patterns live in `RULES` in `extensions/keyguard.ts`. Add a test in `extensions/keyguard.test.ts` with a fake value for each new pattern, and one for a harmless string it should leave alone.
3. Run `npm test`.
4. Try the change in Pi: from the directory that contains your checkout, run `pi -ne -e ./pi-keyguard`.
5. Add a line to `CHANGELOG.md` under an unreleased heading.

If you change the masking rules, you can rerun the comparison against other packages with the steps in [bakeoff/README.md](bakeoff/README.md). It needs Python 3.12 or later and internet access for npm setup, so it is optional for a pull request.

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/), for example `fix: mask Stripe restricted keys`.
