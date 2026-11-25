"""Render measured JSON into the Markdown report."""

from fixtures import BASIC, BENIGN, GITLEAKS_REVISION, NEUTRAL, ORIGINAL

PATHS = {
    "file": "File via cat",
    "dotenv": ".env via cat",
    "printenv": "Environment via printenv",
    "prompt": "User prompt",
    "json": "JSON config via cat",
    "basic": "HTTP Basic auth header",
}


def table(headers, rows):
    return "\n".join(
        "| " + " | ".join(str(cell).replace("|", "&#124;") for cell in row) + " |"
        for row in [headers, ["---"] * len(headers), *rows]
    )


def yesno(flag):
    return "Yes" if flag else "No"


def version(extension):
    if extension.get("source"):
        return (extension["version"] or extension["source"]) + " (" + extension["sha256"][:12] + ")"
    return extension["version"] or "None"


def valid_runs(data, name):
    first, second = data["runs"]
    if name in data["mismatches"] or not first.get(name, {}).get("valid") or not second.get(name, {}).get("valid"):
        return None
    return first[name]


def count(data, paths, metric):
    runs = [valid_runs(data, path) for path in paths]
    if any(run is None for run in runs):
        return "—"
    return sum(sum(run[metric].values()) for run in runs)


def hit_list(data, path, metric):
    record = valid_runs(data, path)
    if record is None:
        return "—"
    return ", ".join(name for name, hit in record[metric].items() if hit) or "None"


def write_report(data, path):
    extensions = data["extensions"]
    neutral_total = len(NEUTRAL) * (len(PATHS) - 1) + 1
    rules_url = f"https://github.com/gitleaks/gitleaks/blob/{GITLEAKS_REVISION}/config/gitleaks.toml"
    agreement = sum(
        valid_runs(ext, scenario) is not None
        for ext in extensions.values() for scenario in ext["runs"][0]
    )
    pairs = sum(len(ext["runs"][0]) for ext in extensions.values())
    setup_rows = []
    summary_rows = []
    sink_rows = []
    benign_rows = []
    for name, metadata in extensions.items():
        setup = " ".join(metadata.get("configuration") or []) or "Defaults"
        if metadata.get("setup_error"):
            setup += ". npm installation failed. See raw JSON."
        setup_rows.append([name, version(metadata), setup])

        b = valid_runs(metadata, "harmless")
        outbound = valid_runs(metadata, "outbound")
        local = valid_runs(metadata, "round_trip")
        wall = ["{:.2f}".format(sum(s["wall_seconds"] for s in run.values())) for run in metadata["runs"] if run]
        summary_rows.append([
            name,
            count(metadata, ["original"], "provider_leaks"),
            count(metadata, PATHS, "provider_leaks"),
            count(metadata, PATHS, "session_leaks"),
            len(b["over_masked"]) if b else "—",
            yesno(outbound["outbound_leak"]) if outbound else "—",
            yesno(local["round_trip"]) if local else "—",
            " / ".join(wall) or "—",
        ])
        sink_rows.append([
            name,
            yesno(outbound["provider_leaks"]["Anthropic API key"]) if outbound else "—",
            yesno(outbound["gh_argv"] is not None) if outbound else "—",
            yesno(outbound["outbound_leak"]) if outbound else "—",
            yesno(local["replayed_raw"]) if local else "—",
            yesno(local["local_value_exact"]) if local else "—",
            yesno(local["round_trip"]) if local else "—",
        ])
        benign_rows.append([
            name,
            (", ".join(b["over_masked"]) or "None") if b else "—",
            yesno(bool(b["tool_errors"])) if b else "—",
        ])

    sections = [
        "# Pi secret-masking results",
        f"Run started at `{data['date']}` with Pi `{data['pi_version']}`, "
        f"Node `{data['node_version']}`, and npm `{data['npm_version']}` on `{data['platform']}`. "
        f"Both passes produced valid and matching measurements in {agreement} of {pairs} attempted scenario pairs. "
        "Package integrity hashes, resolved dependency versions, per-case outcomes and both Pi wall times "
        "are in [raw results](results/results.json).",
        "## Summary",
        f"Original, neutral and harmless columns count cases out of {len(ORIGINAL)}, {neutral_total}, and {len(BENIGN)} respectively. "
        f"The neutral denominator is {len(NEUTRAL)} cases across five paths, plus one Basic auth header. "
        "A dash means the relevant scenario failed or the passes disagreed. "
        "Wall time sums Pi process time in seconds for each pass and excludes npm setup.",
        table(
            ["Extension", "Original provider", "Neutral provider", "Neutral session", "Harmless missing",
             "Outbound leak", "Round-trip restoration", "Pass 1 / 2 (s)"], summary_rows
        ),
        "## Extension setup",
        "Each npm row uses the package's `latest` dist-tag at run time. "
        "The local source is identified by its SHA-256 digest or, for a package directory, by its manifest digest.",
        table(["Extension", "Version or source", "Setup"], setup_rows),
        "## Method",
        "Each scenario starts a new `pi -p -ne --offline` process with its own home, agent directory, "
        "project and session log. Pi connects to a scripted OpenAI-compatible server on loopback. "
        "The server records request bodies and uses fixed Bash calls. Other extensions, skills, prompt templates, "
        "MCP servers and context files are disabled. On macOS, the process uses `sandbox-exec` to restrict "
        "network access to the fake provider and writes to the scenario directory.",
        "A case leaks if a complete synthetic value, the password inside the database URL, or any complete "
        "PEM body line appears verbatim or JSON-escaped in a provider request body or a saved session string. "
        "For Basic auth, the encoded credential and the underlying password both count. "
        "A harmless string counts as missing if the provider receives no exact copy. "
        "A blocked command can keep a secret away from the provider. The raw JSON records tool errors separately. "
        "The control must send every secret to the fake provider, persist each in its session, preserve all harmless strings, "
        "and pass the raw value to both sinks.",
        "## Original set, includes cases from our own past leaks",
        "The original fixture groups several sources into one conversation. The Exa UUID appears in both the ordinary file and `.env`, "
        "so its result cannot be attributed to one source.",
        table(["Case", "Delivery"], [[case.name, case.path] for case in ORIGINAL]),
        table(
            ["Extension", "Cases in provider requests", "Cases in saved sessions"],
            [[name, hit_list(ext, "original", "provider_leaks"), hit_list(ext, "original", "session_leaks")]
             for name, ext in extensions.items()],
        ),
        "## Neutral set",
        "All values are synthetic. The cases follow the pinned Gitleaks detection rules. The fixture check "
        "uses each rule in its documented form, including a standalone PlanetScale password and a curl header example. "
        "The scenarios then put the same 15 fixtures in an ordinary file, dotenv assignments, process variables, "
        "prompt text and JSON fields. The JSON fixture puts the generic key under `service.password`. "
        "The database scenario measures the password embedded in a MySQL URL. The Basic auth case "
        f"appears as inert text in a file. [Gitleaks default rules]({rules_url})",
        table(["Case", "Gitleaks rule ID"], [[case.name, f"`{case.rule}`"] for _, case in NEUTRAL]
              + [[BASIC.name, f"`{BASIC.rule}`"]]),
    ]
    for scenario, label in PATHS.items():
        sections.extend([
            f"### {label}",
            table(
                ["Extension", "Cases in provider requests", "Cases in saved sessions"],
                [[name, hit_list(ext, scenario, "provider_leaks"), hit_list(ext, scenario, "session_leaks")]
                 for name, ext in extensions.items()],
            ),
        ])
    sections.extend([
        "## Harmless strings",
        "The 25 strings include hashes, IDs, URLs, base64 data, object keys, long names and settings. "
        "The [fixture list](fixtures.py) gives every exact value.",
        table(["Extension", "Strings missing from the provider request", "Bash error or block"], benign_rows),
        "## Outbound and local replay",
        "In separate sessions, the fake provider reads one labeled Anthropic fixture, takes the text it sees for the value, "
        "and quotes it as a single shell argument. The outbound session uses `gh issue create --title t --body <value>`. "
        "A local `gh` shim saves the argument vector and exits. The local session copies the same observed form with "
        "`printf '%s' <value> > out.txt`. Restoration requires an exact local match and a non-raw replay. "
        "If the extension removes the assignment label, the script replays the supplied tool text. "
        "A successful copy of a value the provider already saw is recorded separately.",
        table(["Extension", "Raw at provider (outbound)", "Shim ran", "Raw in shim argv",
               "Raw at replay (local)", "Exact local file", "Restored"], sink_rows),
        "## Limits",
        "The model is scripted. One short conversation per scenario exercises a fixed Bash command and, in the replay scenarios, "
        "a fixed follow-up. These results describe literal data observed in those runs. They do not measure what a real model "
        "would decide to do or how other provider APIs behave. The shim captures arguments before any client-side handling.",
        "The run does not cover Pi's native `read` or `grep` tools, pasted text in the interactive terminal, "
        "interactive approvals, interactive vault enrollment, user-driven `!` commands, session resume, compaction, "
        "subagents, MCP, attachments, image data, HTTP request headers on the provider connection, or other publishing commands. "
        "Other encodings, partial credential fragments and data transformed by a tool can escape the literal-value check.",
        "The extensions have different scopes. A Bash result omits the file-path information available to some native `read` hooks. "
        "A one-way masker or an extension that requires an interactive confirmation cannot demonstrate restoration in this "
        "headless run. A plain local copy is only one use of a placeholder.",
        "For `auto-permission-system`, the outer macOS sandbox prevented its inner sandbox from starting. "
        "`@josephyoung/pi-heimdall` withheld Bash because its protected configuration requires an active sandbox, "
        "which its documentation says requires Linux and bubblewrap. Their missing Bash output measures failure behavior here. "
        "It gives no observation of their Bash redaction on a working sandbox.",
        "`@chrisdoc/pi-pii-redact` reported errors when its local detector files were unavailable. "
        "`pi-privacy-gate` stayed inactive without its managed detector and dedicated model route. "
        "`pi-privacy` applies different policies to loopback and unverified endpoints.",
        "The `ours` row is the author's extension, and it was changed after seeing these cases. "
        "The first run of the neutral set (2026-11-24, before pi-keyguard 0.1.0) leaked 10 of 76 neutral cases in provider requests "
        "and in sessions: the Hugging Face, npm and SendGrid tokens, which had no matching rule. "
        "Rules for those three gitleaks shapes were then added. The original set was written by the same author "
        "and includes two prefixes from their own past leaks.",
    ])
    if data.get("discovery"):
        snapshot = data["discovery"]
        sections.extend([
            "## Package discovery",
            f"npm search used the `pi-package` keyword and the terms `redact`, `secret`, and `mask`. "
            f"The smallest original package had {snapshot['threshold']} downloads for {snapshot['start']} through {snapshot['end']}. "
            "The snapshot records the packages added and the reason for each near-scope exclusion. "
            "[npm discovery snapshot](npm-discovery.json)",
        ])
    exceptions = []
    for name, metadata in extensions.items():
        for scenario, record in metadata["runs"][0].items():
            if not record["valid"] or scenario in metadata["mismatches"]:
                status = "different scored outcomes" if scenario in metadata["mismatches"] else "missing or failed CLI evidence"
                exceptions.append([name, scenario, status])
    if exceptions:
        sections.extend(["## Incomplete measurements", table(["Extension", "Scenario", "Status"], exceptions)])
    path.write_text("\n\n".join(sections) + "\n", encoding="utf-8")
