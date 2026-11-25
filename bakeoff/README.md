# Pi extension comparison

From this directory, run the comparison with Python 3.12 or later and `pi`, `node`, and `npm` on your PATH. Use Pi 1.6.0 to match the published run.

```sh
python3 -B run.py --ours ..
```

Replace the path with an extension entry file or an installed package directory to test another local build. Omit `--ours` to run the npm packages and control alone.

The command packs the npm packages at their latest versions, installs runtime dependencies into `work/`, and runs each scenario twice. It writes [results/results.json](results/results.json) and regenerates [RESULTS.md](RESULTS.md) from that file. The raw results record the exact package versions and the run date. A rerun can select newer package versions.

The Pi processes use fresh homes, no API credentials, and a scripted loopback provider. They cannot post an issue through the Bash command under test because a local `gh` shim intercepts it. The macOS run also uses `sandbox-exec` to limit filesystem and network access. On platforms without it, run inside a disposable VM or container and pass `--no-sandbox`. npm setup needs internet access.

The command prints the path to the captured requests, sessions, logs and shim arguments in the ignored `work/` folder. See [npm-discovery.json](npm-discovery.json) for the package search and download counts.
