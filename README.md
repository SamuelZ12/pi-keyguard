# pi-keyguard

pi-keyguard masks credentials and named private identifiers before Pi sends text to the model. It restores credentials in selected local tools and fills private identifiers in Ego Browser forms.

## Install

If you have access to the GitHub repository, run this command.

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

Use `private_fill` with the name or placeholder, an Ego TaskSpace, a field selector, and the expected page origin. The tool requires the `ego-browser` command and works only with [Ego Browser](https://lite.ego.app/). It fills the field without returning the value to the model.

You can also pass a 1Password reference such as `op://Personal/Passport/number`. This requires a signed-in 1Password CLI. Keyguard reads the value when you call `private_fill` and masks copies it recognizes for the rest of the Pi process.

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

- A brand-new key that has no recognized prefix and appears without a secret-looking name.
- A key written to a file by a local tool and later posted by another command. Keyguard checks text passed through Pi, so a command that uploads a file can read its contents directly.
- Uppercase or otherwise transformed copies of credentials when the result matches neither a known value nor a credential pattern. Keyguard does recognize common base64 forms of known credentials.

## How it compares

TODO: bake-off results
