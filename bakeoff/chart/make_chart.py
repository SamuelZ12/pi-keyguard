# /// script
# dependencies = ["matplotlib"]
# ///
"""Bar chart of neutral keys each package let through, from results/RESULTS.md's summary table."""
import re
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

here = Path(__file__).resolve().parent
# Setup limits from RESULTS.md, shown so a low score isn't read as the package's own fault.
NOTES = {
    "@vieko/pi-redact": " (masks 4/25 harmless)",
    "pi-privacy-gate": " *", "auto-permission-system": " *", "@josephyoung/pi-heimdall": " *",
}
rows = []
for line in (here.parent / "RESULTS.md").read_text().split("## Extension setup")[0].splitlines():
    cells = [c.strip() for c in line.strip("|").split("|")]
    if len(cells) < 4 or not re.fullmatch(r"\d+", cells[2]) or cells[0] == "none (control)":
        continue
    name = "pi-keyguard (mine)" if cells[0] == "ours" else cells[0] + NOTES.get(cells[0], "")
    rows.append((name, max(int(cells[2]), int(cells[3]))))
rows.sort(key=lambda r: (r[1], r[0]), reverse=True)
names, leaks = zip(*rows)
fig, ax = plt.subplots(figsize=(8, 9), dpi=200)
fig.patch.set_facecolor("#111111"); ax.set_facecolor("#111111")
colors = ["#4ade80" if n.startswith("pi-keyguard") else "#f87171" if v else "#a3a3a3" for n, v in rows]
ax.barh(names, leaks, color=colors)
for i, v in enumerate(leaks):
    ax.text(v + 0.8, i, str(v), va="center", color="#e5e5e5", fontsize=8)
ax.set_xlim(0, 80)
ax.set_xlabel("API keys leaked to the model or saved session (of 76)", color="#e5e5e5")
ax.set_title(f"{len(rows)} Pi secret-masking extensions, same 76 fake keys", color="#ffffff", loc="left", fontsize=12)
ax.tick_params(colors="#e5e5e5", labelsize=8)
for s in ax.spines.values(): s.set_visible(False)
fig.text(0.01, 0.01, "Keys: 15 gitleaks rule shapes x 5 delivery paths + Basic auth. Pi 1.6.0, 2026-11-24. "
         "Scripted model. pi-keyguard was fixed after its first run (10 leaks).\n"
         "* Could not run fully here (needs a Linux sandbox or a separate detector). @chrisdoc/pi-pii-redact failed to load. "
         "Method: github.com/SamuelZ12/pi-keyguard/tree/main/bakeoff", color="#a3a3a3", fontsize=6)
fig.tight_layout(rect=(0, 0.045, 1, 1))
fig.savefig(here / "leaks.png", facecolor=fig.get_facecolor())
