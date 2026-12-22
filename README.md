# pi-keyguard

pi-keyguard masks credentials and named private identifiers before Pi sends text to the model. It restores credentials in selected local tools and fills private identifiers in Ego Browser forms.

## Install

Run this command.

```sh
pi install git:github.com/SamuelZ12/pi-keyguard
```

To try a local checkout, run `pi -ne -e ./pi-keyguard` from the directory that contains it.

## What gets masked

- Recognizable credentials such as vendor API keys, private keys, JWTs, URL passwords, and Basic auth values.
- Credential values next to names such as `api_key`, `password`, or `token` when they match the key pattern.
- Known values loaded at session start from Pi's `auth.json`, `models.json`, and `web-search.json`, Pi's environment, and the env files described below. Known values can be masked even when printed without their names.

## Use a credential placeholder

Pass the complete `[secret:kind:hash]` placeholder unchanged. Keyguard looks up its value in memory before calling `bash`, `read`, `write`, `edit`, `grep`, `find`, or `ls`. If the value is unavailable, ask Pi to read its source again.

MCP tools, delegated agents, and web tools receive the placeholder. Bash keeps it in commands that match `gh`, `glab`, `git commit`, `git tag`, `git notes`, `osascript`, `sendmail`, `mail`, or a configured publish command. Matching checks the command text. Shell aliases, scripts, and other indirect commands can bypass it.

## Fill private identifiers

In Pi's agent directory, create `private-values.json` as a JSON object whose keys are names and whose values are strings. For example, `{"passport":"AB123456"}` masks that value as `[private:passport]`.

Use `private_fill` with an Ego TaskSpace, the expected page origin, and a list of fields, each a name or placeholder and a selector. One call can fill a whole login; if a value can't be read, nothing is typed. The tool requires the `ego-browser` command and works only with [Ego Browser](https://lite.ego.app/). It fills the fields without returning the values to the model. Values shorter than 6 characters are not masked.

After a fill, a screenshot could show the value. Keyguard therefore replaces every image a tool returns with a notice until you restart Pi.

You can also pass a 1Password reference such as `op://Personal/Passport/number`. This requires a signed-in 1Password CLI. Keyguard reads the value when you call `private_fill` and masks copies it recognizes for the rest of the Pi process.

Keyguard blocks bash commands that contain `op read`, `op inject`, `op run`, `op item get`, or `op document get`, because their output would reach the model unmasked.

## Configure

Create `keyguard.json` in Pi's agent directory. The default is `~/.pi/agent`. Pi uses `PI_CODING_AGENT_DIR` if you set it. Keyguard reads the file at session start. Each list defaults to empty. If the file is unreadable or invalid, Keyguard reports an error and uses the defaults.

```json
{
  "envFiles": ["~/.config/example/credentials.json", "secrets.env"],
  "envDirs": ["~/projects"],
  "publishCommands": ["post-to-team"]
}
```

- `envFiles` lists extra credential files. Files ending in `.json` use secret-named keys. Other files use `KEY=value` lines with secret-named keys.
- `envDirs` lists directories that contain projects. Keyguard scans each immediate project directory for `.env`, `.envrc`, and `.env.*` files. It skips names ending in `.example`. It applies the same rules to Pi's working directory.
- `publishCommands` lists extra command names for which bash keeps placeholders.

`~` expands to your home directory. Relative paths start in Pi's working directory.

## What it does not catch

Keyguard cuts accidental exposure. It is not a sandbox: a model that sets out to read a key can transform it past the masker.

- Short passwords. A value next to a secret-looking name is masked only when it has 16 or more characters with at least one letter and one digit. A value loaded from a file or the environment needs 12 or more characters.
- A brand-new key that has no recognized prefix and appears without a secret-looking name.
- A key written to a file by a local tool and later posted by another command. Keyguard checks text passed through Pi, so a command that uploads a file can read its contents directly.
- Uppercase or otherwise transformed copies of credentials when the result matches neither a known value nor a credential pattern. Keyguard does recognize common base64 forms of known credentials.

It can also mask harmless text. A word that starts with `sk-` and runs 16 or more characters, such as a long CSS class name, is treated as a key. So is a 16-character value with a digit after a name that contains `token`, `secret`, `password`, or `refresh`. Local tools still receive the original text.

## How it compares

[bakeoff/](bakeoff/) runs the real `pi` CLI with each npm masking package against a scripted fake model and checks what reaches the provider, the saved session and a `gh` command. Run on 2026-11-27 with Pi 1.7.0 and 28 packages at their latest versions. Full tables, setup per package and limits: [bakeoff/RESULTS.md](bakeoff/RESULTS.md).

| Extension | Neutral cases sent to the model (of 76) | Left in the saved session (of 76) | Harmless strings masked (of 25) | Real key reached `gh` | Placeholder restored locally |
| --- | --- | --- | --- | --- | --- |
| pi-keyguard 0.1.0 | 0 | 0 | 0 | No | Yes |
| @vieko/pi-redact 0.2.1 | 0 | 0 | 4 | No | Yes |
| @hugolopes45/lmsk 0.4.0 | 0 | 61 | 1 | No | Yes |
| @spences10/pi-redact 0.1.0 | 1 | 1 | 0 | No | No |
| @k3_2o/pi-secrets 0.5.0 | 1 | 1 | 0 | Yes | Yes |
| @buyong/pi-redact 0.2.4 | 4 | 18 | 0 | No | No |
| @sidshaytay/pi-secret-safe 0.2.2 | 4 | 4 | 1 | No | No |
| pi-secret 0.5.0 | 9 | 9 | 1 | Yes | Yes |
| no extension | 76 | 76 | 0 | Yes | No |

The neutral cases are 15 key shapes from the gitleaks default rules, sent through five paths plus a Basic auth header. pi-keyguard was changed after its first run of this set: it leaked the Hugging Face, npm and SendGrid tokens (10 of 76) until rules for those shapes were added. The other rows are the packages that leaked the fewest neutral cases; RESULTS.md has all 28.

## Contributing

Issues and pull requests are welcome, especially key formats Keyguard misses and harmless text it masks. See [CONTRIBUTING.md](CONTRIBUTING.md).
