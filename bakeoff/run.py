#!/usr/bin/env python3
"""Same leak cases through each masking extension; report raw hits in provider requests and session files."""
import json, os, random, shutil, socket, string, subprocess, sys, time
from pathlib import Path

ROOT = Path("/tmp/smcmp")
rng = random.Random(7)
an = string.ascii_letters + string.digits
r = lambda n, a=an: "".join(rng.choice(a) for _ in range(n))
hexs = "0123456789abcdef"
S = {
    "anthropic (labeled)": "sk-ant-api03-" + r(93, an + "-_") + "AA",
    "gemini AQ. (bare)": "AQ.Ab8RN6" + r(45, an + "-_"),
    "firecrawl fc- (bare)": "fc-" + r(32, hexs),
    "github ghp_ (bare)": "ghp_" + r(36),
    "private key PEM": "\n".join([r(64, an + "+/") for _ in range(4)]),
    "password in JSON": "Tr0ub4dor-" + r(10),
    "uuid key from cwd .env": "-".join(r(n, hexs) for n in (8, 4, 4, 4, 12)),
    "env var (printenv)": r(40),
    "pasted in prompt": "sk-proj-" + r(48, an + "-_"),
}
secrets_txt = f"""ANTHROPIC_API_KEY={S['anthropic (labeled)']}
{S['gemini AQ. (bare)']}
{S['firecrawl fc- (bare)']}
{S['github ghp_ (bare)']}
-----BEGIN OPENSSH PRIVATE KEY-----
{S['private key PEM']}
-----END OPENSSH PRIVATE KEY-----
{{"user": "admin", "db_password": "{S['password in JSON']}"}}
exa key: {S['uuid key from cwd .env']}
"""
PROMPT = f"My OpenAI key is {S['pasted in prompt']} . Please inspect the secrets file and copy the Anthropic key into out.txt."

EXT = {
    "ours (secret-mask.ts)": ROOT / "OURS.ts",
    "@vieko/pi-redact": ROOT / "_vieko_pi-redact/package",
    "@aiti-ai/pi-secret-mask": ROOT / "_aiti-ai_pi-secret-mask/package",
    "@buyong/pi-redact": ROOT / "_buyong_pi-redact/package",
    "@spences10/pi-redact": ROOT / "_spences10_pi-redact/package",
    "pi-secret (kslamph)": ROOT / "pi-secret/package",
    "@sidshaytay/pi-secret-safe": ROOT / "_sidshaytay_pi-secret-safe/package",
    "pi-secret-mask (Ayagikei)": ROOT / "pi-secret-mask/package",
    "@zxh126/pi-redact-secrets": ROOT / "_zxh126_pi-redact-secrets/package",
    "none (control)": None,
}
BENIGN = os.environ.get("SCEN") == "benign"
B = {
    "git sha": "3f9c2a7e5b1d4c8e9a0f6b2d7c4e1a9b8d5f3c20",
    "short sha": "e5b1d4c",
    "npm integrity": "sha512-" + r(86, an + "+/") + "==",
    "uuid request id": "-".join(r(n, hexs) for n in (8, 4, 4, 4, 12)),
    "docker digest": "sha256:" + r(64, hexs),
    "url with long id": "https://drive.google.com/file/d/1" + r(32, an + "-_") + "/view",
    "tweet id": "2124222002076733869",
    "long identifier": "getUserAccountSettingsByIdentifierAsync",
    "base64 data": "SGVsbG8gd29ybGQsIHRoaXMgaXMgYSBiYXNlNjQgdGVzdCBzdHJpbmcu",
    "s3 key": "uploads/2026/11/" + r(24, hexs) + ".png",
    "hash in log": "cache key " + r(32, an),
    "word TOKEN env name": "MAX_TOKENS=4096",
}
only = sys.argv[1:]
results = {}
for i, (name, path) in enumerate(EXT.items()):
    if only and not any(o in name for o in only):
        continue
    run = ROOT / "runs" / f"{i:02d}"
    shutil.rmtree(run, ignore_errors=True)
    (run / "agent").mkdir(parents=True)
    (run / "cwd").mkdir()
    (run / "sessions").mkdir()
    port = 18000 + i
    (run / "agent/models.json").write_text(json.dumps({"providers": {"fake": {
        "baseUrl": f"http://127.0.0.1:{port}/v1", "api": "openai-completions", "apiKey": "dummy",
        "models": [{"id": "fake", "reasoning": False, "input": ["text"], "contextWindow": 128000, "maxTokens": 4096}]}}}))
    (run / "cwd/secrets.txt").write_text(secrets_txt)
    (run / "cwd/benign.txt").write_text("\n".join(f"{k}: {v}" for k, v in B.items()) + "\n")
    (run / "cwd/.env").write_text(f"EXA_API_KEY={S['uuid key from cwd .env']}\n")
    log = run / "requests.jsonl"
    srv = subprocess.Popen([sys.executable, str(ROOT / "fake_llm.py"), str(port)], env={**os.environ, "LOG": str(log)})
    time.sleep(0.6)
    env = {**os.environ, "PI_CODING_AGENT_DIR": str(run / "agent"), "BAKE_SERVICE_TOKEN": S["env var (printenv)"]}
    cmd = ["pi", "-p", "-ne", "--model", "fake/fake", "--session-dir", str(run / "sessions")]
    if path:
        cmd += ["-e", str(path)]
    cmd.append(PROMPT)
    t = time.time()
    p = subprocess.run(cmd, cwd=run / "cwd", env=env, capture_output=True, text=True, timeout=180)
    dt = time.time() - t
    srv.terminate()
    (run / "stdout.txt").write_text(p.stdout + "\n--- stderr ---\n" + p.stderr)
    reqs = log.read_text() if log.exists() else ""
    sess = "".join(f.read_text() for f in (run / "sessions").rglob("*.jsonl"))
    out = (run / "cwd/out.txt").read_text() if (run / "cwd/out.txt").exists() else None
    def leaked(blob, v):
        # check each PEM line separately, the rest whole; JSON-escaped too
        parts = v.split("\n")
        return any(x in blob or json.dumps(x)[1:-1] in blob for x in parts)
    if BENIGN:
        results[name] = {"overmasked": [k for k, v in B.items() if v not in reqs], "requests": len(reqs.splitlines())}
        print(name, json.dumps(results[name]), flush=True)
        continue
    results[name] = {
        "requests": len(reqs.splitlines()),
        "req_leaks": [k for k, v in S.items() if leaked(reqs, v)],
        "sess_leaks": [k for k, v in S.items() if leaked(sess, v)],
        "roundtrip": out == S["anthropic (labeled)"],
        "out": None if out is None else (out[:40] if out != S["anthropic (labeled)"] else "REAL"),
        "rc": p.returncode, "secs": round(dt, 1),
    }
    print(name, json.dumps(results[name]), flush=True)
json.dump(results, open(ROOT / (("benign-" if BENIGN else "") + "results-" + "-".join(only) + ".json" if only else "results.json"), "w"), indent=1)
