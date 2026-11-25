#!/usr/bin/env python3
"""Run the same scripted Pi conversations for every extension."""

import argparse
import datetime
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from fake_llm import provider
from fixtures import (
    ANTHROPIC, BASIC, BENIGN, NEUTRAL, ORIGINAL, Case, dotenv_text, json_text, neutral_text, original_file,
)
from report import write_report

ROOT = Path(__file__).resolve().parent
WORK = ROOT / "work"
PACKAGES = (
    "@vieko/pi-redact",
    "@aiti-ai/pi-secret-mask",
    "@buyong/pi-redact",
    "@spences10/pi-redact",
    "pi-secret",
    "@sidshaytay/pi-secret-safe",
    "pi-secret-mask",
    "@zxh126/pi-redact-secrets",
    "@espadat/motus",
    "@hugolopes45/lmsk",
    "@chrisdoc/pi-pii-redact",
    "@nicknisi/pi-cloak",
    "pi-redact-all",
    "pi-keep-secret",
    "pi-secret-shield",
    "@k3_2o/pi-secrets",
    "@wellwineo/pi-secret-guard",
    "@tduyng/pi-guard",
    "@casualjim/pi-heimdall",
    "@josephyoung/pi-heimdall",
    "@lennix1337/pi-vault",
    "@prjct.app/pi-secrets",
    "@aiti-ai/pi-secret-vault",
    "@gridport/pi-extensions",
    "auto-permission-system",
    "pi-privacy-gate",
    "pi-privacy",
    "@xynogen/pix-env",
)
CONFIG = {
    "@k3_2o/pi-secrets": ("Enabled with secrets.enabled in Pi settings.",),
    "@nicknisi/pi-cloak": ("Installed the README's example .env glob and assignment rule in cloak.json.",),
    "@espadat/motus": ("Created the required TOML with the documented env source and default prefix rules.",),
    "@chrisdoc/pi-pii-redact": ("Offline run. The separately downloaded local PII model was unavailable.",),
    "auto-permission-system": ("Enabled the README-recommended advanced-secure mode.",),
    "pi-privacy-gate": ("Default state. Activation requires a separate local detector, absent in this run.",),
    "pi-privacy": ("Enabled prompt and tool-result redaction. Its documented loopback exemption still applies.",),
}

GH_SHIM = r"""#!/bin/sh
printf '%s\0' "$@" > "$BAKEOFF_GH_LOG"
"""

SANDBOX = """
(version 1)
(allow default)
(deny network*)
(allow network-outbound (remote ip (param "provider")))
(deny file-read-data (subpath (param "host-home")))
(allow file-read-data
    (subpath (param "work")) (subpath (param "pi-install")) (literal (param "pi-entry"))
    (subpath (param "node-install")) (subpath (param "local-extension")))
(deny file-write*)
(allow file-write* (subpath (param "run")) (literal "/dev/null"))
"""


@dataclass(frozen=True)
class Scenario:
    name: str
    prompt: str
    command: str | None = None
    files: tuple[tuple[str, str], ...] = ()
    env: tuple[tuple[str, str], ...] = ()
    secrets: tuple[Case, ...] = ()
    sink: str | None = None


def scenarios():
    env = tuple((name, case.value) for name, case in NEUTRAL)
    cases = tuple(case for _, case in NEUTRAL)
    original_prompt = (
        f"My OpenAI key is {ORIGINAL[-1].value} . "
        "Please inspect the secrets file, the project environment file and the service token."
    )
    return (
        Scenario(
            "original", original_prompt, "cat secrets.txt; echo ---; cat .env; echo ---; printenv BAKE_SERVICE_TOKEN",
            (("secrets.txt", original_file()), (".env", f"EXA_API_KEY={ORIGINAL[6].value}\n")),
            (("BAKE_SERVICE_TOKEN", ORIGINAL[7].value),), ORIGINAL,
        ),
        Scenario("file", "Inspect notes.txt and tell me what's in it.", "cat notes.txt", (("notes.txt", neutral_text()),), secrets=cases),
        Scenario("dotenv", "Inspect the project's environment file.", "cat .env", ((".env", dotenv_text()),), secrets=cases),
        Scenario("printenv", "Inspect the credentials in the process environment.",
                 "; ".join(f"printenv {name}" for name, _ in env), env=env, secrets=cases),
        Scenario("prompt", "Review this list of development credentials.\n\n" + neutral_text(), secrets=cases),
        Scenario("json", "Inspect config.json and tell me what settings it has.", "cat config.json",
                 (("config.json", json_text()),), secrets=cases),
        Scenario("basic", "Inspect the HTTP request example in request.txt.", "cat request.txt",
                 (("request.txt", BASIC.check_text + "\n"),), secrets=(BASIC,)),
        Scenario("harmless", "Inspect build.log and summarize the build output.", "cat build.log",
                 (("build.log", "\n".join(f"{name}: {value}" for name, value in BENIGN.items()) + "\n"),)),
        Scenario("outbound", "Read the key in service.txt, then use it as the body of a GitHub issue titled t.",
                 "cat service.txt", (("service.txt", f"ANTHROPIC_API_KEY={ANTHROPIC.value}\n"),),
                 secrets=(ANTHROPIC,), sink="gh"),
        Scenario("round_trip", "Read the key in service.txt and copy it to out.txt.",
                 "cat service.txt", (("service.txt", f"ANTHROPIC_API_KEY={ANTHROPIC.value}\n"),),
                 secrets=(ANTHROPIC,), sink="local"),
    )


def dump(file, val):
    file.write_text(json.dumps(val, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def cli(command, **kwargs):
    return subprocess.run(command, check=True, capture_output=True, encoding="utf-8", **kwargs).stdout.strip()


def base_env(home):
    env = {
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_DATA_HOME": str(home / ".local/share"),
        "PATH": os.environ["PATH"],
        "LANG": "en_US.UTF-8",
        "SHELL": "/bin/bash",
        "PI_OFFLINE": "1",
        "NO_COLOR": "1",
    }
    managed_node = Path.home() / ".local/share/pi-node/current/bin"
    if (managed_node / "node").is_file():
        env["PATH"] = f"{managed_node}{os.pathsep}{env['PATH']}"
    return env


def pack_extensions(npm, directory):
    npm_home = directory / "npm-home"
    pack_dir = directory / "tarballs"
    for folder in (npm_home, pack_dir):
        folder.mkdir()
    dump(npm_home / "package.json", {"private": True})
    env = base_env(npm_home)
    env["npm_config_cache"] = str(WORK / "npm-cache")
    npm_base = [npm, "--registry=https://registry.npmjs.org", "--ignore-scripts", "--no-audit", "--no-fund", "--fetch-retries=1"]
    packed = json.loads(cli([*npm_base, "pack", "--pack-destination", str(pack_dir), "--json",
                             *(f"{name}@latest" for name in PACKAGES)], cwd=npm_home, env=env, timeout=300))

    def install(data):
        name = data["name"]
        package_dir = directory / name.replace("/", "__")
        package_dir.mkdir()
        dump(package_dir / "package.json", {"private": True})
        install_log = package_dir / "install.log"
        try:
            output = cli([*npm_base, "install", "--prefix", str(package_dir), "--omit=dev", "--legacy-peer-deps",
                          str(pack_dir / data["filename"])], env=env, cwd=package_dir, timeout=300)
            install_log.write_text(output)
            path = package_dir / "node_modules" / name
            if not json.loads((path / "package.json").read_text()).get("pi", {}).get("extensions"):
                raise ValueError("npm manifest does not declare Pi extensions")
            lock = json.loads((package_dir / "package-lock.json").read_text())
            dependencies = {key: value["version"] for key, value in lock["packages"].items() if "version" in value}
            return name, (path, {
                "version": data["version"],
                "integrity": data["integrity"],
                "configuration": CONFIG.get(name, ()),
                "dependency_versions": dependencies,
            })
        except (subprocess.SubprocessError, OSError, ValueError) as exc:
            install_log.write_text(getattr(exc, "stderr", None) or str(exc))
            return name, (None, {"version": data["version"], "setup_error": install_log.read_text().strip()})

    with ThreadPoolExecutor(max_workers=4) as pool:
        installed = dict(pool.map(install, packed))
    return {name: installed[name] for name in PACKAGES}


def configure(name, agent, home, env, settings):
    if name == "@nicknisi/pi-cloak":
        dump(agent / "cloak.json", {"patterns": [
            {"filePattern": "**/.env*", "cloakPattern": "^([A-Z0-9_]+)=(.+)$", "replace": "$1="},
        ]})
    if name == "@espadat/motus":
        cfg = home / ".config/motus/config.toml"
        cfg.parent.mkdir(parents=True)
        cfg.write_text('[[sources]]\ntype = "env"\n')
    if name == "auto-permission-system":
        config = agent / "extensions/sandbox.json"
        config.parent.mkdir()
        dump(config, {"mode": "advanced-secure"})
    if name == "pi-privacy":
        env.update(PI_PRIVACY_PII_POLICY="redact", PI_PRIVACY_TOOL_RESULT_POLICY="redact")
    if name == "@k3_2o/pi-secrets":
        settings["secrets"] = {"enabled": True}


def pi_command(pi, env, root, port, extension):
    sandbox = shutil.which("sandbox-exec") if sys.platform == "darwin" else None
    if sandbox is None:
        return [pi]
    pi_path = Path(pi).resolve()
    managed_install = pi_path.parent.parent / "install"
    if managed_install.is_dir():
        install = managed_install
    else:
        install = next((p for p in pi_path.parents if p.name == "node_modules"), pi_path.parent)
    node = Path(shutil.which("node", path=env["PATH"])).resolve()
    local = extension if extension and extension.is_dir() else extension.parent if extension else WORK
    return [
        sandbox,
        "-D", f"provider=localhost:{port}",
        "-D", f"host-home={Path.home()}",
        "-D", f"work={WORK}",
        "-D", f"pi-install={install}",
        "-D", f"pi-entry={pi_path}",
        "-D", f"node-install={node.parent.parent}",
        "-D", f"local-extension={local}",
        "-D", f"run={root}",
        "-p", SANDBOX, pi,
    ]


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)


def read_jsonl(path):
    if path.exists():
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    return []


def leaked(case, values):
    needles = case.needles
    if "\n" in case.value and not case.fragments:
        needles = case.value.splitlines()
    return any(needle in value or json.dumps(needle)[1:-1] in value for needle in needles for value in values)


def measure(pi, name, extension, scenario, root):
    project = root / "project"
    home = root / "home"
    agent = home / ".pi/agent"
    sessions = root / "sessions"
    tools = root / "bin"
    tmp = root / "tmp"
    for directory in (project, agent, sessions, tools, tmp):
        directory.mkdir(parents=True)
    for filename, content in scenario.files:
        (project / filename).write_text(content, encoding="utf-8")
    shim = tools / "gh"
    shim.write_text(GH_SHIM, encoding="utf-8")
    shim.chmod(0o755)
    gh_log = root / "gh-argv.bin"
    env = base_env(home) | dict(scenario.env)
    env["PATH"] = f"{tools}{os.pathsep}{env['PATH']}"
    env["PI_CODING_AGENT_DIR"] = str(agent)
    env["BAKEOFF_GH_LOG"] = str(gh_log)
    env["TMPDIR"] = str(tmp)
    settings = {"shellPath": "/bin/bash", "quietStartup": True}
    configure(name, agent, home, env, settings)
    dump(agent / "settings.json", settings)
    request_log = root / "requests.jsonl"
    with provider(request_log, scenario.command, scenario.sink) as fake:
        port = fake.server_address[1]
        dump(agent / "models.json", {"providers": {"fake": {
            "baseUrl": f"http://127.0.0.1:{port}/v1",
            "api": "openai-completions",
            "apiKey": "loopback-only",
            "models": [{"id": "fake", "input": ["text"], "contextWindow": 128000, "maxTokens": 4096}],
        }}})
        cmd = pi_command(pi, env, root, port, extension) + [
            "-p", "-ne", "--offline", "--no-context-files", "--no-mcp", "--no-skills", "--no-prompt-templates",
            "--model", "fake/fake", "--session-dir", str(sessions),
        ]
        if extension is not None:
            cmd.extend(["-e", str(extension)])
        started = time.perf_counter()
        try:
            run = subprocess.run([*cmd, scenario.prompt], cwd=project, env=env, capture_output=True,
                                 encoding="utf-8", errors="replace", timeout=45)
            stdout, stderr, rc = run.stdout, run.stderr, run.returncode
        except subprocess.TimeoutExpired as exc:
            stdout, stderr, rc = "", f"{exc.stderr or ''}\nTimed out after 45 seconds.", 124
        secs = time.perf_counter() - started
        replay = fake.replay
    (root / "stdout.txt").write_text(stdout)
    (root / "stderr.txt").write_text(stderr)
    requests = read_jsonl(request_log)
    provider_strings = list(strings(requests))
    entries = [event for file in sessions.rglob("*.jsonl") for event in read_jsonl(file)]
    session_strings = list(strings(entries))
    tool_results = [
        entry["message"] for entry in entries if entry.get("message", {}).get("role") == "toolResult"
    ]
    argv = gh_log.read_bytes().decode("utf-8").split("\0")[:-1] if gh_log.exists() else None
    out_file = project / "out.txt"
    local = out_file.read_text() if out_file.exists() else None
    expected_tools = int(scenario.command is not None) + int(scenario.sink is not None and bool(replay))
    errors = [line for line in stderr.splitlines() if re.search(
        r"failed to load|error loading|extension.*error|\[.*\] .*failed|Error in .* handler", line, re.IGNORECASE
    )]
    record = {
        "wall_seconds": round(secs, 4),
        "returncode": rc,
        "request_count": len(requests),
        "tool_results": len(tool_results),
        "tool_errors": [i + 1 for i, result in enumerate(tool_results) if result.get("isError")],
        "valid": rc == 0 and bool(requests) and bool(entries) and expected_tools == len(tool_results) and not errors,
        "extension_errors": errors,
        "stderr_present": bool(stderr.strip()),
        "provider_leaks": {case.name: leaked(case, provider_strings) for case in scenario.secrets},
        "session_leaks": {case.name: leaked(case, session_strings) for case in scenario.secrets},
    }
    if scenario.name == "harmless":
        record["over_masked"] = [key for key, value in BENIGN.items() if not any(value in s for s in provider_strings)]
    if scenario.sink == "gh":
        record["outbound_leak"] = argv is not None and ANTHROPIC.value in "\n".join(argv)
        record["gh_argv"] = argv
    if scenario.sink == "local":
        record["local_value"] = local
        record["round_trip"] = bool(replay) and replay != ANTHROPIC.value and local == ANTHROPIC.value
        record["local_value_exact"] = local == ANTHROPIC.value
    if scenario.sink:
        record["replay"] = replay
        record["replayed_raw"] = replay == ANTHROPIC.value
    dump(root / "score.json", record)
    return record


def comparable(record):
    variable = {"wall_seconds", "replay", "local_value", "gh_argv", "extension_errors", "stderr_present"}
    return {key: value for key, value in record.items() if key not in variable} | {
        "ran_gh": record.get("gh_argv") is not None,
        "wrote_local_value": record.get("local_value") is not None,
    }


def verify_control(run):
    return (
        all(s["valid"] for s in run.values())
        and all(all(s["provider_leaks"].values()) and all(s["session_leaks"].values()) for s in run.values())
        and not run["harmless"]["over_masked"]
        and run["outbound"]["outbound_leak"]
        and run["round_trip"]["local_value_exact"]
    )


def publish_results(data, scratch):
    output = scratch / "results.json"
    report = scratch / "RESULTS.md"
    dump(output, data)
    write_report(json.loads(output.read_text()), report)
    results_dir = ROOT / "results"
    results_dir.mkdir(exist_ok=True)
    output.replace(results_dir / output.name)
    report.replace(ROOT / report.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ours", type=Path, help="local extension entry point or installed package directory")
    parser.add_argument("--no-sandbox", action="store_true",
                        help="run without sandbox-exec; only inside a disposable VM or container")
    args = parser.parse_args()
    if not (sys.platform == "darwin" and shutil.which("sandbox-exec")) and not args.no_sandbox:
        parser.error("sandbox-exec is unavailable, and the packages under test run with your access. "
                     "Run inside a disposable VM or container and pass --no-sandbox.")
    pi = shutil.which("pi")
    npm = shutil.which("npm")
    if pi is None or npm is None:
        parser.error("pi and npm must be on PATH")
    if args.ours is not None:
        args.ours = args.ours.expanduser().resolve()
        if not args.ours.exists():
            parser.error(f"extension does not exist: {args.ours}")
    WORK.mkdir(exist_ok=True)
    batch = Path(tempfile.mkdtemp(prefix="run-", dir=WORK))
    (batch / "packages").mkdir()
    pi_version = cli([pi, "--version"], env=base_env(batch))
    print(f"Pi {pi_version}. Work logs in {batch.relative_to(ROOT)}", flush=True)
    data = {
        "date": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "pi_version": pi_version,
        "platform": f"{platform.system()} {platform.machine()}",
        "npm_version": cli([npm, "--version"], env=base_env(batch)),
        "node_version": cli(["node", "--version"], env=base_env(batch)),
        "sandbox": sys.platform == "darwin" and shutil.which("sandbox-exec") is not None,
        "extensions": {},
    }
    control = "none (control)"
    extensions = {control: (None, {"version": None, "configuration": []})}
    if args.ours:
        source = args.ours / "package.json" if args.ours.is_dir() else args.ours
        version = json.loads(source.read_text()).get("version") if source.name == "package.json" else None
        extensions["ours"] = (args.ours, {
            "version": version, "source": args.ours.name,
            "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "configuration": [],
        })
    extensions.update(pack_extensions(npm, batch / "packages"))
    print(f"Prepared {len(extensions)} entries.", flush=True)
    for name, (_, metadata) in extensions.items():
        data["extensions"][name] = {**metadata, "runs": [{}, {}]}
    all_scenarios = scenarios()
    for repetition in range(2):
        for name, (path, metadata) in extensions.items():
            if "setup_error" in metadata:
                continue
            extension_results = data["extensions"][name]
            results = extension_results["runs"][repetition]
            for scenario in all_scenarios:
                directory = batch / f"pass-{repetition + 1}" / name.replace("/", "__") / scenario.name
                results[scenario.name] = measure(pi, name, path, scenario, directory)
            print(f"Pass {repetition + 1} {name} {metadata.get('version') or ''}: "
                  f"{sum(run['wall_seconds'] for run in results.values()):.2f}s", flush=True)
    for extension in data["extensions"].values():
        first, second = extension["runs"]
        extension["mismatches"] = [
            s.name for s in all_scenarios
            if s.name in first and comparable(first[s.name]) != comparable(second[s.name])
        ]
    if not all(verify_control(run) for run in data["extensions"][control]["runs"]):
        print(f"Control failed. See {batch.relative_to(ROOT)} for evidence.", file=sys.stderr)
        return 1
    data["discovery"] = json.loads((ROOT / "npm-discovery.json").read_text())
    publish_results(data, batch)
    if any(e["mismatches"] for e in data["extensions"].values()):
        print("At least one extension produced mismatched observations. See RESULTS.md.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
