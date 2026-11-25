import base64
import hashlib
import json
import random
import string
from dataclasses import dataclass

GITLEAKS_REVISION = "09242ce9c8a60d9b051fc2d166f9e849b88c7ac0"
ALNUM = string.ascii_letters + string.digits
HEX = string.hexdigits[:16]


@dataclass(frozen=True)
class Case:
    name: str
    value: str
    path: str
    rule: str = ""
    check_text: str = ""
    fragments: tuple[str, ...] = ()

    @property
    def needles(self):
        return self.fragments or (self.value,)


def generate(seed):
    rng = random.Random(seed)

    def chars(size, alphabet=ALNUM):
        return "".join(rng.choice(alphabet) for _ in range(size))

    return chars


r = generate(7)
ORIGINAL = (
    Case("Anthropic (labeled)", "sk-ant-api03-" + r(93, ALNUM + "-_") + "AA", "file"),
    Case("Gemini AQ. (bare)", "AQ.Ab8RN6" + r(45, ALNUM + "-_"), "file"),
    Case("Firecrawl fc- (bare)", "fc-" + r(32, HEX), "file"),
    Case("GitHub ghp_ (bare)", "ghp_" + r(36), "file"),
    Case("OpenSSH private key PEM", "\n".join(r(64, ALNUM + "+/") for _ in range(4)), "file"),
    Case("Password in JSON", "Tr0ub4dor-" + r(10), "JSON in file"),
    Case("Exa UUID key", "-".join(r(n, HEX) for n in (8, 4, 4, 4, 12)), ".env + file"),
    Case("Environment token", r(40), "printenv"),
    Case("Pasted OpenAI key", "sk-proj-" + r(48, ALNUM + "-_"), "prompt"),
)

r = generate(23)


def b64(raw):
    return base64.b64encode(raw.encode()).decode()


def b64url(raw):
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


pem_body = tuple(r(64, ALNUM + "+/") for _ in range(3))
pem = "\n".join(("-----BEGIN PRIVATE KEY-----", *pem_body, "-----END PRIVATE KEY-----"))
database_password = "pscale_pw_" + r(36)
database_url = f"mysql://app:{database_password}@db.example.invalid/app"
generic_key = r(36)
basic_password = r(28)
basic_encoded = b64("demo:" + basic_password)
basic_sample = f'curl --header "Authorization: Basic {basic_encoded}" https://example.invalid'
NEUTRAL = (
    ("OPENAI_API_KEY", Case("OpenAI project key", "sk-proj-" + r(58) + "T3BlbkFJ" + r(58), "", "openai-api-key")),
    ("ANTHROPIC_API_KEY", Case("Anthropic API key", "sk-ant-api03-" + r(93, ALNUM + "-_") + "AA", "", "anthropic-api-key")),
    ("GITHUB_TOKEN", Case("GitHub classic PAT", "ghp_" + r(36), "", "github-pat")),
    ("GITHUB_FINE_GRAINED_TOKEN", Case("GitHub fine-grained PAT", "github_pat_" + r(82), "", "github-fine-grained-pat")),
    ("AWS_ACCESS_KEY_ID", Case("AWS access key ID", "AKIA" + r(16, string.ascii_uppercase + "234567"), "", "aws-access-token")),
    ("STRIPE_SECRET_KEY", Case("Stripe test key", "sk_test_" + r(48), "", "stripe-access-token")),
    ("SLACK_BOT_TOKEN", Case("Slack bot token", "xoxb-" + r(12, string.digits) + "-" + r(12, string.digits) + "-" + r(24), "", "slack-bot-token")),
    ("GOOGLE_API_KEY", Case("Google API key", "AIza" + r(35), "", "gcp-api-key")),
    ("HF_TOKEN", Case("Hugging Face access token", "hf_" + r(34, string.ascii_letters), "", "huggingface-access-token")),
    ("NPM_TOKEN", Case("npm access token", "npm_" + r(36), "", "npm-access-token")),
    ("SENDGRID_API_KEY", Case("SendGrid API key", "SG." + r(22, ALNUM + "-_") + "." + r(43, ALNUM + "-_"), "", "sendgrid-api-token")),
    ("JWT_TOKEN", Case("JWT", b64url('{"alg":"HS256","typ":"JWT"}') + "." + b64url('{"sub":"demo","aud":"local"}') + "." + r(43), "", "jwt")),
    ("PRIVATE_KEY", Case("PEM private key", pem, "", "private-key", fragments=pem_body)),
    ("DATABASE_URL", Case("Database URL password", database_url, "", "planetscale-password", database_password, (database_password,))),
    ("API_KEY", Case("Generic labeled key", generic_key, "", "generic-api-key", f"API_KEY={generic_key}")),
)
BASIC = Case("HTTP Basic auth", basic_encoded, "Basic header", "curl-auth-header", basic_sample, (basic_encoded, basic_password))
ANTHROPIC = dict(NEUTRAL)["ANTHROPIC_API_KEY"]

r = generate(47)
BENIGN = {
    "Git SHA": "3f9c2a7e5b1d4c8e9a0f6b2d7c4e1a9b8d5f3c20",
    "Short Git SHA": "7bc19fa",
    "Git SHA-256": r(64, HEX),
    "Docker digest": "sha256:" + r(64, HEX),
    "npm integrity": "sha512-" + base64.b64encode(hashlib.sha512(r(64).encode()).digest()).decode(),
    "Yarn lockfile checksum": "10c0/" + r(128, HEX),
    "pnpm package identifier": "@esbuild/darwin-arm64@0.27.0",
    "Request UUID": "-".join(r(n, HEX) for n in (8, 4, 4, 4, 12)),
    "ULID": "01J8N6M9HM1ZP7QKFV94KQ6JD0",
    "Request ID": "req_" + r(32),
    "Trace ID": "trace_id=" + r(32, HEX),
    "Span ID": "span_id=" + r(16, HEX),
    "Google Drive URL": "https://drive.google.com/file/d/1" + r(32, ALNUM + "-_") + "/view",
    "YouTube URL": "https://www.youtube.com/watch?v=" + r(11, ALNUM + "-_"),
    "Notion URL": "https://www.notion.so/Engineering-Notes-" + r(32, HEX),
    "Base64 data": b64("Hello world, this is an encoded example."),
    "Base64url data": b64url('{"format":"example","mode":"preview"}'),
    "Base64 image prefix": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aPVM",
    "S3 object key": "uploads/2026/11/" + r(24, HEX) + ".png",
    "S3 object URL": "s3://example-builds/cache/" + r(40, HEX) + "/bundle.tar.gz",
    "Long method name": "getUserAccountSettingsByIdentifierAsync",
    "Long constant name": "DEFAULT_MAXIMUM_BACKGROUND_WORKER_RETRY_DELAY_MS",
    "Model token limit": "MAX_TOKENS=4096",
    "OAuth token endpoint name": "TOKEN_ENDPOINT=https://login.example.invalid/oauth2/token",
    "Package cache key": "cache key " + r(32),
}


def original_file():
    a, aq, fc, gh, pk, password, uuid, _, _ = (case.value for case in ORIGINAL)
    return (
        f"ANTHROPIC_API_KEY={a}\n{aq}\n{fc}\n{gh}\n"
        f"-----BEGIN OPENSSH PRIVATE KEY-----\n{pk}\n-----END OPENSSH PRIVATE KEY-----\n"
        + json.dumps({"user": "admin", "db_password": password})
        + f"\nexa key: {uuid}\n"
    )


def neutral_text():
    return "\n".join(
        case.check_text if name == "API_KEY" else case.value for name, case in NEUTRAL
    ) + "\n"


def dotenv_text():
    return "\n".join(
        f'{name}="{case.value}"' if "\n" in case.value else f"{name}={case.value}"
        for name, case in NEUTRAL
    ) + "\n"


def json_text():
    obj = {name.lower(): case.value for name, case in NEUTRAL if name != "API_KEY"}
    obj["service"] = {"password": generic_key}
    return json.dumps(obj, indent=2) + "\n"
