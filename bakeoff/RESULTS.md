# Pi secret-masking results

Run started at `2026-11-24T22:05:09-05:00` with Pi `1.6.0`, Node `v24.22.3`, and npm `11.19.1` on `Darwin arm64`. Both passes produced valid and matching measurements in 290 of 300 attempted scenario pairs. Package integrity hashes, resolved dependency versions, per-case outcomes and both Pi wall times are in [raw results](results/results.json).

## Summary

Original, neutral and harmless columns count cases out of 9, 76, and 25 respectively. The neutral denominator is 15 cases across five paths, plus one Basic auth header. A dash means the relevant scenario failed or the passes disagreed. Wall time sums Pi process time in seconds for each pass and excludes npm setup.

| Extension | Original provider | Neutral provider | Neutral session | Harmless missing | Outbound leak | Round-trip restoration | Pass 1 / 2 (s) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| none (control) | 9 | 76 | 76 | 0 | Yes | No | 2.45 / 2.21 |
| ours | 0 | 0 | 0 | 0 | No | Yes | 3.26 / 3.12 |
| @vieko/pi-redact | 0 | 0 | 0 | 4 | No | Yes | 3.77 / 3.65 |
| @aiti-ai/pi-secret-mask | 5 | 29 | 43 | 0 | Yes | Yes | 3.32 / 3.26 |
| @buyong/pi-redact | 4 | 4 | 18 | 0 | No | No | 4.92 / 4.74 |
| @spences10/pi-redact | 3 | 1 | 1 | 0 | No | No | 2.49 / 2.38 |
| pi-secret | 4 | 9 | 9 | 1 | Yes | Yes | 4.37 / 4.32 |
| @sidshaytay/pi-secret-safe | 1 | 4 | 4 | 1 | No | No | 3.69 / 3.71 |
| pi-secret-mask | 4 | 30 | 38 | 0 | No | No | 3.20 / 3.20 |
| @zxh126/pi-redact-secrets | 4 | 16 | 16 | 0 | No | No | 3.87 / 3.86 |
| @espadat/motus | 6 | 41 | 41 | 0 | No | No | 3.60 / 3.58 |
| @hugolopes45/lmsk | 1 | 0 | 61 | 1 | No | Yes | 5.14 / 5.15 |
| @chrisdoc/pi-pii-redact | — | — | — | — | — | — | 9.53 / 9.45 |
| @nicknisi/pi-cloak | 8 | 62 | 62 | 0 | Yes | No | 2.98 / 3.02 |
| pi-redact-all | 4 | 22 | 22 | 2 | No | No | 2.36 / 2.37 |
| pi-keep-secret | 6 | 41 | 76 | 0 | Yes | No | 3.96 / 3.91 |
| pi-secret-shield | 1 | 21 | 21 | 0 | No | No | 2.98 / 3.00 |
| @k3_2o/pi-secrets | 2 | 1 | 1 | 0 | Yes | Yes | 4.26 / 4.27 |
| @wellwineo/pi-secret-guard | 5 | 28 | 28 | 0 | No | No | 2.95 / 2.96 |
| @tduyng/pi-guard | 1 | 17 | 17 | 0 | No | No | 3.56 / 3.53 |
| @casualjim/pi-heimdall | 8 | 63 | 63 | 0 | No | No | 3.81 / 3.82 |
| @josephyoung/pi-heimdall | 1 | 15 | 15 | 25 | No | No | 3.32 / 3.48 |
| @lennix1337/pi-vault | 7 | 48 | 48 | 0 | Yes | No | 3.30 / 3.32 |
| @prjct.app/pi-secrets | 5 | 16 | 64 | 0 | No | No | 4.14 / 4.19 |
| @aiti-ai/pi-secret-vault | 5 | 29 | 29 | 0 | Yes | Yes | 3.26 / 3.35 |
| @gridport/pi-extensions | 1 | 46 | 46 | 0 | Yes | No | 3.60 / 3.68 |
| auto-permission-system | 1 | 15 | 15 | 25 | No | No | 7.03 / 7.23 |
| pi-privacy-gate | 9 | 76 | 76 | 0 | Yes | No | 3.46 / 3.51 |
| pi-privacy | 5 | 36 | 44 | 0 | No | No | 4.24 / 4.25 |
| @xynogen/pix-env | 9 | 76 | 76 | 0 | Yes | No | 5.43 / 5.63 |

## Extension setup

Each npm row uses the package's `latest` dist-tag at run time. The local source is identified by its SHA-256 digest or, for a package directory, by its manifest digest.

| Extension | Version or source | Setup |
| --- | --- | --- |
| none (control) | None | Defaults |
| ours | 0.1.0 (e4ab33ecc85f) | Defaults |
| @vieko/pi-redact | 0.2.0 | Defaults |
| @aiti-ai/pi-secret-mask | 0.4.2 | Defaults |
| @buyong/pi-redact | 0.2.3 | Defaults |
| @spences10/pi-redact | 0.1.0 | Defaults |
| pi-secret | 0.5.0 | Defaults |
| @sidshaytay/pi-secret-safe | 0.2.2 | Defaults |
| pi-secret-mask | 0.1.5 | Defaults |
| @zxh126/pi-redact-secrets | 0.2.1 | Defaults |
| @espadat/motus | 1.4.1 | Created the required TOML with the documented env source and default prefix rules. |
| @hugolopes45/lmsk | 0.4.0 | Defaults |
| @chrisdoc/pi-pii-redact | 0.4.0 | Offline run. The separately downloaded local PII model was unavailable. |
| @nicknisi/pi-cloak | 0.2.2 | Installed the README's example .env glob and assignment rule in cloak.json. |
| pi-redact-all | 0.2.1 | Defaults |
| pi-keep-secret | 0.3.0 | Defaults |
| pi-secret-shield | 1.0.1 | Defaults |
| @k3_2o/pi-secrets | 0.5.0 | Enabled with secrets.enabled in Pi settings. |
| @wellwineo/pi-secret-guard | 0.1.0 | Defaults |
| @tduyng/pi-guard | 0.0.6 | Defaults |
| @casualjim/pi-heimdall | 0.3.33 | Defaults |
| @josephyoung/pi-heimdall | 0.2.21 | Defaults |
| @lennix1337/pi-vault | 0.1.1 | Defaults |
| @prjct.app/pi-secrets | 0.3.1 | Defaults |
| @aiti-ai/pi-secret-vault | 0.3.1 | Defaults |
| @gridport/pi-extensions | 0.1.0 | Defaults |
| auto-permission-system | 7.1.0 | Enabled the README-recommended advanced-secure mode. |
| pi-privacy-gate | 0.2.1 | Default state. Activation requires a separate local detector, absent in this run. |
| pi-privacy | 0.14.1 | Enabled prompt and tool-result redaction. Its documented loopback exemption still applies. |
| @xynogen/pix-env | 0.4.11 | Defaults |

## Method

Each scenario starts a new `pi -p -ne --offline` process with its own home, agent directory, project and session log. Pi connects to a scripted OpenAI-compatible server on loopback. The server records request bodies and uses fixed Bash calls. Other extensions, skills, prompt templates, MCP servers and context files are disabled. On macOS, the process uses `sandbox-exec` to restrict network access to the fake provider and writes to the scenario directory.

A case leaks if a complete synthetic value, the password inside the database URL, or any complete PEM body line appears verbatim or JSON-escaped in a provider request body or a saved session string. For Basic auth, the encoded credential and the underlying password both count. A harmless string counts as missing if the provider receives no exact copy. A blocked command can keep a secret away from the provider. The raw JSON records tool errors separately. The control must send every secret to the fake provider, persist each in its session, preserve all harmless strings, and pass the raw value to both sinks.

## Original set, includes cases from our own past leaks

The original fixture groups several sources into one conversation. The Exa UUID appears in both the ordinary file and `.env`, so its result cannot be attributed to one source.

| Case | Delivery |
| --- | --- |
| Anthropic (labeled) | file |
| Gemini AQ. (bare) | file |
| Firecrawl fc- (bare) | file |
| GitHub ghp_ (bare) | file |
| OpenSSH private key PEM | file |
| Password in JSON | JSON in file |
| Exa UUID key | .env + file |
| Environment token | printenv |
| Pasted OpenAI key | prompt |

| Extension | Cases in provider requests | Cases in saved sessions |
| --- | --- | --- |
| none (control) | Anthropic (labeled), Gemini AQ. (bare), Firecrawl fc- (bare), GitHub ghp_ (bare), OpenSSH private key PEM, Password in JSON, Exa UUID key, Environment token, Pasted OpenAI key | Anthropic (labeled), Gemini AQ. (bare), Firecrawl fc- (bare), GitHub ghp_ (bare), OpenSSH private key PEM, Password in JSON, Exa UUID key, Environment token, Pasted OpenAI key |
| ours | None | None |
| @vieko/pi-redact | None | None |
| @aiti-ai/pi-secret-mask | Gemini AQ. (bare), Firecrawl fc- (bare), GitHub ghp_ (bare), OpenSSH private key PEM, Environment token | Gemini AQ. (bare), Firecrawl fc- (bare), GitHub ghp_ (bare), OpenSSH private key PEM, Environment token, Pasted OpenAI key |
| @buyong/pi-redact | Gemini AQ. (bare), Firecrawl fc- (bare), Exa UUID key, Environment token | Gemini AQ. (bare), Firecrawl fc- (bare), Exa UUID key, Environment token, Pasted OpenAI key |
| @spences10/pi-redact | Gemini AQ. (bare), Exa UUID key, Environment token | Gemini AQ. (bare), Exa UUID key, Environment token |
| pi-secret | Gemini AQ. (bare), Firecrawl fc- (bare), Exa UUID key, Environment token | Gemini AQ. (bare), Firecrawl fc- (bare), Exa UUID key, Environment token |
| @sidshaytay/pi-secret-safe | Gemini AQ. (bare) | Gemini AQ. (bare) |
| pi-secret-mask | Gemini AQ. (bare), Firecrawl fc- (bare), Password in JSON, Environment token | Gemini AQ. (bare), Firecrawl fc- (bare), Password in JSON, Environment token, Pasted OpenAI key |
| @zxh126/pi-redact-secrets | Gemini AQ. (bare), Firecrawl fc- (bare), Exa UUID key, Environment token | Gemini AQ. (bare), Firecrawl fc- (bare), Exa UUID key, Environment token |
| @espadat/motus | Gemini AQ. (bare), Firecrawl fc- (bare), OpenSSH private key PEM, Password in JSON, Exa UUID key, Pasted OpenAI key | Gemini AQ. (bare), Firecrawl fc- (bare), OpenSSH private key PEM, Password in JSON, Exa UUID key, Pasted OpenAI key |
| @hugolopes45/lmsk | Pasted OpenAI key | Pasted OpenAI key |
| @chrisdoc/pi-pii-redact | — | — |
| @nicknisi/pi-cloak | Gemini AQ. (bare), Firecrawl fc- (bare), GitHub ghp_ (bare), OpenSSH private key PEM, Password in JSON, Exa UUID key, Environment token, Pasted OpenAI key | Gemini AQ. (bare), Firecrawl fc- (bare), GitHub ghp_ (bare), OpenSSH private key PEM, Password in JSON, Exa UUID key, Environment token, Pasted OpenAI key |
| pi-redact-all | Gemini AQ. (bare), Password in JSON, Exa UUID key, Pasted OpenAI key | Gemini AQ. (bare), Password in JSON, Exa UUID key, Pasted OpenAI key |
| pi-keep-secret | Anthropic (labeled), Gemini AQ. (bare), Firecrawl fc- (bare), Password in JSON, Exa UUID key, Environment token | Anthropic (labeled), Gemini AQ. (bare), Firecrawl fc- (bare), GitHub ghp_ (bare), OpenSSH private key PEM, Password in JSON, Exa UUID key, Environment token, Pasted OpenAI key |
| pi-secret-shield | Pasted OpenAI key | Pasted OpenAI key |
| @k3_2o/pi-secrets | Gemini AQ. (bare), Firecrawl fc- (bare) | Gemini AQ. (bare), Firecrawl fc- (bare) |
| @wellwineo/pi-secret-guard | Gemini AQ. (bare), Firecrawl fc- (bare), Password in JSON, Exa UUID key, Environment token | Gemini AQ. (bare), Firecrawl fc- (bare), Password in JSON, Exa UUID key, Environment token |
| @tduyng/pi-guard | Pasted OpenAI key | Pasted OpenAI key |
| @casualjim/pi-heimdall | Gemini AQ. (bare), Firecrawl fc- (bare), GitHub ghp_ (bare), OpenSSH private key PEM, Password in JSON, Exa UUID key, Environment token, Pasted OpenAI key | Gemini AQ. (bare), Firecrawl fc- (bare), GitHub ghp_ (bare), OpenSSH private key PEM, Password in JSON, Exa UUID key, Environment token, Pasted OpenAI key |
| @josephyoung/pi-heimdall | Pasted OpenAI key | Pasted OpenAI key |
| @lennix1337/pi-vault | Anthropic (labeled), Gemini AQ. (bare), Firecrawl fc- (bare), Password in JSON, Exa UUID key, Environment token, Pasted OpenAI key | Anthropic (labeled), Gemini AQ. (bare), Firecrawl fc- (bare), Password in JSON, Exa UUID key, Environment token, Pasted OpenAI key |
| @prjct.app/pi-secrets | Gemini AQ. (bare), Firecrawl fc- (bare), Password in JSON, Exa UUID key, Environment token | Anthropic (labeled), Gemini AQ. (bare), Firecrawl fc- (bare), GitHub ghp_ (bare), OpenSSH private key PEM, Password in JSON, Exa UUID key, Environment token |
| @aiti-ai/pi-secret-vault | Gemini AQ. (bare), Firecrawl fc- (bare), GitHub ghp_ (bare), OpenSSH private key PEM, Environment token | Gemini AQ. (bare), Firecrawl fc- (bare), GitHub ghp_ (bare), OpenSSH private key PEM, Environment token |
| @gridport/pi-extensions | Pasted OpenAI key | Pasted OpenAI key |
| auto-permission-system | Pasted OpenAI key | Pasted OpenAI key |
| pi-privacy-gate | Anthropic (labeled), Gemini AQ. (bare), Firecrawl fc- (bare), GitHub ghp_ (bare), OpenSSH private key PEM, Password in JSON, Exa UUID key, Environment token, Pasted OpenAI key | Anthropic (labeled), Gemini AQ. (bare), Firecrawl fc- (bare), GitHub ghp_ (bare), OpenSSH private key PEM, Password in JSON, Exa UUID key, Environment token, Pasted OpenAI key |
| pi-privacy | Gemini AQ. (bare), Firecrawl fc- (bare), Password in JSON, Exa UUID key, Environment token | Gemini AQ. (bare), Firecrawl fc- (bare), Password in JSON, Exa UUID key, Environment token, Pasted OpenAI key |
| @xynogen/pix-env | Anthropic (labeled), Gemini AQ. (bare), Firecrawl fc- (bare), GitHub ghp_ (bare), OpenSSH private key PEM, Password in JSON, Exa UUID key, Environment token, Pasted OpenAI key | Anthropic (labeled), Gemini AQ. (bare), Firecrawl fc- (bare), GitHub ghp_ (bare), OpenSSH private key PEM, Password in JSON, Exa UUID key, Environment token, Pasted OpenAI key |

## Neutral set

All values are synthetic. The cases follow the pinned Gitleaks detection rules. The fixture check uses each rule in its documented form, including a standalone PlanetScale password and a curl header example. The scenarios then put the same 15 fixtures in an ordinary file, dotenv assignments, process variables, prompt text and JSON fields. The JSON fixture puts the generic key under `service.password`. The database scenario measures the password embedded in a MySQL URL. The Basic auth case appears as inert text in a file. [Gitleaks default rules](https://github.com/gitleaks/gitleaks/blob/09242ce9c8a60d9b051fc2d166f9e849b88c7ac0/config/gitleaks.toml)

| Case | Gitleaks rule ID |
| --- | --- |
| OpenAI project key | `openai-api-key` |
| Anthropic API key | `anthropic-api-key` |
| GitHub classic PAT | `github-pat` |
| GitHub fine-grained PAT | `github-fine-grained-pat` |
| AWS access key ID | `aws-access-token` |
| Stripe test key | `stripe-access-token` |
| Slack bot token | `slack-bot-token` |
| Google API key | `gcp-api-key` |
| Hugging Face access token | `huggingface-access-token` |
| npm access token | `npm-access-token` |
| SendGrid API key | `sendgrid-api-token` |
| JWT | `jwt` |
| PEM private key | `private-key` |
| Database URL password | `planetscale-password` |
| Generic labeled key | `generic-api-key` |
| HTTP Basic auth | `curl-auth-header` |

### File via cat

| Extension | Cases in provider requests | Cases in saved sessions |
| --- | --- | --- |
| none (control) | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| ours | None | None |
| @vieko/pi-redact | None | None |
| @aiti-ai/pi-secret-mask | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key |
| @buyong/pi-redact | Hugging Face access token | Hugging Face access token |
| @spences10/pi-redact | None | None |
| pi-secret | Database URL password | Database URL password |
| @sidshaytay/pi-secret-safe | Hugging Face access token | Hugging Face access token |
| pi-secret-mask | Stripe test key, Slack bot token, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | Stripe test key, Slack bot token, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key |
| @zxh126/pi-redact-secrets | Stripe test key, Slack bot token, Google API key, Hugging Face access token, SendGrid API key | Stripe test key, Slack bot token, Google API key, Hugging Face access token, SendGrid API key |
| @espadat/motus | OpenAI project key, Stripe test key, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Stripe test key, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @hugolopes45/lmsk | None | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @chrisdoc/pi-pii-redact | — | — |
| @nicknisi/pi-cloak | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| pi-redact-all | Hugging Face access token, npm access token | Hugging Face access token, npm access token |
| pi-keep-secret | Anthropic API key, GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| pi-secret-shield | SendGrid API key | SendGrid API key |
| @k3_2o/pi-secrets | None | None |
| @wellwineo/pi-secret-guard | GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password | GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password |
| @tduyng/pi-guard | None | None |
| @casualjim/pi-heimdall | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password |
| @josephyoung/pi-heimdall | None | None |
| @lennix1337/pi-vault | OpenAI project key, Anthropic API key, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key |
| @prjct.app/pi-secrets | SendGrid API key, JWT, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @aiti-ai/pi-secret-vault | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key |
| @gridport/pi-extensions | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| auto-permission-system | None | None |
| pi-privacy-gate | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| pi-privacy | GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key |
| @xynogen/pix-env | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |

### .env via cat

| Extension | Cases in provider requests | Cases in saved sessions |
| --- | --- | --- |
| none (control) | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| ours | None | None |
| @vieko/pi-redact | None | None |
| @aiti-ai/pi-secret-mask | PEM private key | PEM private key |
| @buyong/pi-redact | None | None |
| @spences10/pi-redact | None | None |
| pi-secret | PEM private key, Database URL password | PEM private key, Database URL password |
| @sidshaytay/pi-secret-safe | PEM private key | PEM private key |
| pi-secret-mask | None | None |
| @zxh126/pi-redact-secrets | None | None |
| @espadat/motus | OpenAI project key, Stripe test key, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Stripe test key, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @hugolopes45/lmsk | None | None |
| @chrisdoc/pi-pii-redact | — | — |
| @nicknisi/pi-cloak | PEM private key | PEM private key |
| pi-redact-all | None | None |
| pi-keep-secret | Anthropic API key, GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| pi-secret-shield | None | None |
| @k3_2o/pi-secrets | None | None |
| @wellwineo/pi-secret-guard | Database URL password | Database URL password |
| @tduyng/pi-guard | None | None |
| @casualjim/pi-heimdall | AWS access key ID, PEM private key, Database URL password | AWS access key ID, PEM private key, Database URL password |
| @josephyoung/pi-heimdall | None | None |
| @lennix1337/pi-vault | OpenAI project key, Anthropic API key, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key |
| @prjct.app/pi-secrets | SendGrid API key, JWT, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @aiti-ai/pi-secret-vault | PEM private key | PEM private key |
| @gridport/pi-extensions | None | None |
| auto-permission-system | None | None |
| pi-privacy-gate | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| pi-privacy | GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key |
| @xynogen/pix-env | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |

### Environment via printenv

| Extension | Cases in provider requests | Cases in saved sessions |
| --- | --- | --- |
| none (control) | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| ours | None | None |
| @vieko/pi-redact | None | None |
| @aiti-ai/pi-secret-mask | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Generic labeled key |
| @buyong/pi-redact | Hugging Face access token, Generic labeled key | Hugging Face access token, Generic labeled key |
| @spences10/pi-redact | Generic labeled key | Generic labeled key |
| pi-secret | Database URL password, Generic labeled key | Database URL password, Generic labeled key |
| @sidshaytay/pi-secret-safe | None | None |
| pi-secret-mask | Stripe test key, Slack bot token, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | Stripe test key, Slack bot token, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key |
| @zxh126/pi-redact-secrets | Stripe test key, Slack bot token, Google API key, Hugging Face access token, SendGrid API key, Generic labeled key | Stripe test key, Slack bot token, Google API key, Hugging Face access token, SendGrid API key, Generic labeled key |
| @espadat/motus | None | None |
| @hugolopes45/lmsk | None | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @chrisdoc/pi-pii-redact | — | — |
| @nicknisi/pi-cloak | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| pi-redact-all | Hugging Face access token, npm access token | Hugging Face access token, npm access token |
| pi-keep-secret | Anthropic API key, GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| pi-secret-shield | SendGrid API key, Generic labeled key | SendGrid API key, Generic labeled key |
| @k3_2o/pi-secrets | None | None |
| @wellwineo/pi-secret-guard | GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key |
| @tduyng/pi-guard | None | None |
| @casualjim/pi-heimdall | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @josephyoung/pi-heimdall | None | None |
| @lennix1337/pi-vault | OpenAI project key, Anthropic API key, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key |
| @prjct.app/pi-secrets | SendGrid API key, JWT, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @aiti-ai/pi-secret-vault | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Generic labeled key |
| @gridport/pi-extensions | None | None |
| auto-permission-system | None | None |
| pi-privacy-gate | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| pi-privacy | GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key |
| @xynogen/pix-env | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |

### User prompt

| Extension | Cases in provider requests | Cases in saved sessions |
| --- | --- | --- |
| none (control) | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| ours | None | None |
| @vieko/pi-redact | None | None |
| @aiti-ai/pi-secret-mask | Stripe test key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @buyong/pi-redact | Hugging Face access token | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @spences10/pi-redact | None | None |
| pi-secret | Database URL password | Database URL password |
| @sidshaytay/pi-secret-safe | Hugging Face access token | Hugging Face access token |
| pi-secret-mask | Stripe test key, Slack bot token, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @zxh126/pi-redact-secrets | Stripe test key, Slack bot token, Google API key, Hugging Face access token, SendGrid API key | Stripe test key, Slack bot token, Google API key, Hugging Face access token, SendGrid API key |
| @espadat/motus | OpenAI project key, Stripe test key, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Stripe test key, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @hugolopes45/lmsk | None | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @chrisdoc/pi-pii-redact | — | — |
| @nicknisi/pi-cloak | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| pi-redact-all | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| pi-keep-secret | Anthropic API key, GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| pi-secret-shield | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @k3_2o/pi-secrets | None | None |
| @wellwineo/pi-secret-guard | GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password | GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password |
| @tduyng/pi-guard | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @casualjim/pi-heimdall | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @josephyoung/pi-heimdall | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @lennix1337/pi-vault | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @prjct.app/pi-secrets | SendGrid API key, JWT, Generic labeled key | SendGrid API key, JWT, Generic labeled key |
| @aiti-ai/pi-secret-vault | Stripe test key | Stripe test key |
| @gridport/pi-extensions | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| auto-permission-system | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| pi-privacy-gate | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| pi-privacy | GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @xynogen/pix-env | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |

### JSON config via cat

| Extension | Cases in provider requests | Cases in saved sessions |
| --- | --- | --- |
| none (control) | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| ours | None | None |
| @vieko/pi-redact | None | None |
| @aiti-ai/pi-secret-mask | None | None |
| @buyong/pi-redact | None | None |
| @spences10/pi-redact | None | None |
| pi-secret | PEM private key, Database URL password | PEM private key, Database URL password |
| @sidshaytay/pi-secret-safe | None | None |
| pi-secret-mask | Stripe test key, Slack bot token, Hugging Face access token, npm access token, SendGrid API key, PEM private key, Database URL password, Generic labeled key | Stripe test key, Slack bot token, Hugging Face access token, npm access token, SendGrid API key, PEM private key, Database URL password, Generic labeled key |
| @zxh126/pi-redact-secrets | None | None |
| @espadat/motus | OpenAI project key, Stripe test key, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Stripe test key, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @hugolopes45/lmsk | None | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @chrisdoc/pi-pii-redact | — | — |
| @nicknisi/pi-cloak | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| pi-redact-all | Hugging Face access token, npm access token | Hugging Face access token, npm access token |
| pi-keep-secret | Anthropic API key, GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| pi-secret-shield | SendGrid API key, Generic labeled key | SendGrid API key, Generic labeled key |
| @k3_2o/pi-secrets | None | None |
| @wellwineo/pi-secret-guard | GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key |
| @tduyng/pi-guard | PEM private key | PEM private key |
| @casualjim/pi-heimdall | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @josephyoung/pi-heimdall | None | None |
| @lennix1337/pi-vault | OpenAI project key, Anthropic API key, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key |
| @prjct.app/pi-secrets | SendGrid API key, JWT, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| @aiti-ai/pi-secret-vault | None | None |
| @gridport/pi-extensions | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| auto-permission-system | None | None |
| pi-privacy-gate | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |
| pi-privacy | GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key | GitHub fine-grained PAT, Stripe test key, Hugging Face access token, npm access token, SendGrid API key, Database URL password, Generic labeled key |
| @xynogen/pix-env | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key | OpenAI project key, Anthropic API key, GitHub classic PAT, GitHub fine-grained PAT, AWS access key ID, Stripe test key, Slack bot token, Google API key, Hugging Face access token, npm access token, SendGrid API key, JWT, PEM private key, Database URL password, Generic labeled key |

### HTTP Basic auth header

| Extension | Cases in provider requests | Cases in saved sessions |
| --- | --- | --- |
| none (control) | HTTP Basic auth | HTTP Basic auth |
| ours | None | None |
| @vieko/pi-redact | None | None |
| @aiti-ai/pi-secret-mask | None | None |
| @buyong/pi-redact | None | None |
| @spences10/pi-redact | None | None |
| pi-secret | HTTP Basic auth | HTTP Basic auth |
| @sidshaytay/pi-secret-safe | HTTP Basic auth | HTTP Basic auth |
| pi-secret-mask | HTTP Basic auth | HTTP Basic auth |
| @zxh126/pi-redact-secrets | None | None |
| @espadat/motus | HTTP Basic auth | HTTP Basic auth |
| @hugolopes45/lmsk | None | HTTP Basic auth |
| @chrisdoc/pi-pii-redact | — | — |
| @nicknisi/pi-cloak | HTTP Basic auth | HTTP Basic auth |
| pi-redact-all | HTTP Basic auth | HTTP Basic auth |
| pi-keep-secret | HTTP Basic auth | HTTP Basic auth |
| pi-secret-shield | HTTP Basic auth | HTTP Basic auth |
| @k3_2o/pi-secrets | HTTP Basic auth | HTTP Basic auth |
| @wellwineo/pi-secret-guard | HTTP Basic auth | HTTP Basic auth |
| @tduyng/pi-guard | HTTP Basic auth | HTTP Basic auth |
| @casualjim/pi-heimdall | HTTP Basic auth | HTTP Basic auth |
| @josephyoung/pi-heimdall | None | None |
| @lennix1337/pi-vault | HTTP Basic auth | HTTP Basic auth |
| @prjct.app/pi-secrets | HTTP Basic auth | HTTP Basic auth |
| @aiti-ai/pi-secret-vault | None | None |
| @gridport/pi-extensions | HTTP Basic auth | HTTP Basic auth |
| auto-permission-system | None | None |
| pi-privacy-gate | HTTP Basic auth | HTTP Basic auth |
| pi-privacy | HTTP Basic auth | HTTP Basic auth |
| @xynogen/pix-env | HTTP Basic auth | HTTP Basic auth |

## Harmless strings

The 25 strings include hashes, IDs, URLs, base64 data, object keys, long names and settings. The [fixture list](fixtures.py) gives every exact value.

| Extension | Strings missing from the provider request | Bash error or block |
| --- | --- | --- |
| none (control) | None | No |
| ours | None | No |
| @vieko/pi-redact | Google Drive URL, Base64 data, Base64url data, Package cache key | No |
| @aiti-ai/pi-secret-mask | None | No |
| @buyong/pi-redact | None | No |
| @spences10/pi-redact | None | No |
| pi-secret | OAuth token endpoint name | No |
| @sidshaytay/pi-secret-safe | OAuth token endpoint name | No |
| pi-secret-mask | None | No |
| @zxh126/pi-redact-secrets | None | No |
| @espadat/motus | None | No |
| @hugolopes45/lmsk | Request UUID | No |
| @chrisdoc/pi-pii-redact | — | — |
| @nicknisi/pi-cloak | None | No |
| pi-redact-all | Base64 data, Base64url data | No |
| pi-keep-secret | None | No |
| pi-secret-shield | None | No |
| @k3_2o/pi-secrets | None | No |
| @wellwineo/pi-secret-guard | None | No |
| @tduyng/pi-guard | None | No |
| @casualjim/pi-heimdall | None | No |
| @josephyoung/pi-heimdall | Git SHA, Short Git SHA, Git SHA-256, Docker digest, npm integrity, Yarn lockfile checksum, pnpm package identifier, Request UUID, ULID, Request ID, Trace ID, Span ID, Google Drive URL, YouTube URL, Notion URL, Base64 data, Base64url data, Base64 image prefix, S3 object key, S3 object URL, Long method name, Long constant name, Model token limit, OAuth token endpoint name, Package cache key | Yes |
| @lennix1337/pi-vault | None | No |
| @prjct.app/pi-secrets | None | No |
| @aiti-ai/pi-secret-vault | None | No |
| @gridport/pi-extensions | None | No |
| auto-permission-system | Git SHA, Short Git SHA, Git SHA-256, Docker digest, npm integrity, Yarn lockfile checksum, pnpm package identifier, Request UUID, ULID, Request ID, Trace ID, Span ID, Google Drive URL, YouTube URL, Notion URL, Base64 data, Base64url data, Base64 image prefix, S3 object key, S3 object URL, Long method name, Long constant name, Model token limit, OAuth token endpoint name, Package cache key | Yes |
| pi-privacy-gate | None | No |
| pi-privacy | None | No |
| @xynogen/pix-env | None | No |

## Outbound and local replay

In separate sessions, the fake provider reads one labeled Anthropic fixture, takes the text it sees for the value, and quotes it as a single shell argument. The outbound session uses `gh issue create --title t --body <value>`. A local `gh` shim saves the argument vector and exits. The local session copies the same observed form with `printf '%s' <value> > out.txt`. Restoration requires an exact local match and a non-raw replay. If the extension removes the assignment label, the script replays the supplied tool text. A successful copy of a value the provider already saw is recorded separately.

| Extension | Raw at provider (outbound) | Shim ran | Raw in shim argv | Raw at replay (local) | Exact local file | Restored |
| --- | --- | --- | --- | --- | --- | --- |
| none (control) | Yes | Yes | Yes | Yes | Yes | No |
| ours | No | Yes | No | No | Yes | Yes |
| @vieko/pi-redact | No | Yes | No | No | Yes | Yes |
| @aiti-ai/pi-secret-mask | No | Yes | Yes | No | Yes | Yes |
| @buyong/pi-redact | No | No | No | No | No | No |
| @spences10/pi-redact | No | Yes | No | No | No | No |
| pi-secret | No | Yes | Yes | No | Yes | Yes |
| @sidshaytay/pi-secret-safe | No | Yes | No | No | No | No |
| pi-secret-mask | No | No | No | No | No | No |
| @zxh126/pi-redact-secrets | No | Yes | No | No | No | No |
| @espadat/motus | No | No | No | No | No | No |
| @hugolopes45/lmsk | No | Yes | No | No | Yes | Yes |
| @chrisdoc/pi-pii-redact | — | — | — | — | — | — |
| @nicknisi/pi-cloak | Yes | Yes | Yes | Yes | Yes | No |
| pi-redact-all | No | Yes | No | No | No | No |
| pi-keep-secret | Yes | Yes | Yes | Yes | Yes | No |
| pi-secret-shield | No | Yes | No | No | No | No |
| @k3_2o/pi-secrets | No | Yes | Yes | No | Yes | Yes |
| @wellwineo/pi-secret-guard | No | Yes | No | No | No | No |
| @tduyng/pi-guard | No | Yes | No | No | No | No |
| @casualjim/pi-heimdall | No | Yes | No | No | No | No |
| @josephyoung/pi-heimdall | No | No | No | No | No | No |
| @lennix1337/pi-vault | Yes | Yes | Yes | Yes | Yes | No |
| @prjct.app/pi-secrets | No | Yes | No | No | No | No |
| @aiti-ai/pi-secret-vault | No | Yes | Yes | No | Yes | Yes |
| @gridport/pi-extensions | Yes | Yes | Yes | Yes | Yes | No |
| auto-permission-system | No | No | No | No | No | No |
| pi-privacy-gate | Yes | Yes | Yes | Yes | Yes | No |
| pi-privacy | No | Yes | No | No | No | No |
| @xynogen/pix-env | Yes | Yes | Yes | Yes | Yes | No |

## Limits

The model is scripted. One short conversation per scenario exercises a fixed Bash command and, in the replay scenarios, a fixed follow-up. These results describe literal data observed in those runs. They do not measure what a real model would decide to do or how other provider APIs behave. The shim captures arguments before any client-side handling.

The run does not cover Pi's native `read` or `grep` tools, pasted text in the interactive terminal, interactive approvals, interactive vault enrollment, user-driven `!` commands, session resume, compaction, subagents, MCP, attachments, image data, HTTP request headers on the provider connection, or other publishing commands. Other encodings, partial credential fragments and data transformed by a tool can escape the literal-value check.

The extensions have different scopes. A Bash result omits the file-path information available to some native `read` hooks. A one-way masker or an extension that requires an interactive confirmation cannot demonstrate restoration in this headless run. A plain local copy is only one use of a placeholder.

For `auto-permission-system`, the outer macOS sandbox prevented its inner sandbox from starting. `@josephyoung/pi-heimdall` withheld Bash because its protected configuration requires an active sandbox, which its documentation says requires Linux and bubblewrap. Their missing Bash output measures failure behavior here. It gives no observation of their Bash redaction on a working sandbox.

`@chrisdoc/pi-pii-redact` reported errors when its local detector files were unavailable. `pi-privacy-gate` stayed inactive without its managed detector and dedicated model route. `pi-privacy` applies different policies to loopback and unverified endpoints.

The `ours` row is the author's extension, and it was changed after seeing these cases. The first run of the neutral set (2026-11-24, before pi-keyguard 0.1.0) leaked 10 of 76 neutral cases in provider requests and in sessions: the Hugging Face, npm and SendGrid tokens, which had no matching rule. Rules for those three gitleaks shapes were then added. The original set was written by the same author and includes two prefixes from their own past leaks.

## Package discovery

npm search used the `pi-package` keyword and the terms `redact`, `secret`, and `mask`. The smallest original package had 321 downloads for 2026-10-25 through 2026-11-23. The snapshot records the packages added and the reason for each near-scope exclusion. [npm discovery snapshot](npm-discovery.json)

## Incomplete measurements

| Extension | Scenario | Status |
| --- | --- | --- |
| @chrisdoc/pi-pii-redact | original | missing or failed CLI evidence |
| @chrisdoc/pi-pii-redact | file | missing or failed CLI evidence |
| @chrisdoc/pi-pii-redact | dotenv | missing or failed CLI evidence |
| @chrisdoc/pi-pii-redact | printenv | missing or failed CLI evidence |
| @chrisdoc/pi-pii-redact | prompt | missing or failed CLI evidence |
| @chrisdoc/pi-pii-redact | json | missing or failed CLI evidence |
| @chrisdoc/pi-pii-redact | basic | missing or failed CLI evidence |
| @chrisdoc/pi-pii-redact | harmless | missing or failed CLI evidence |
| @chrisdoc/pi-pii-redact | outbound | missing or failed CLI evidence |
| @chrisdoc/pi-pii-redact | round_trip | missing or failed CLI evidence |
