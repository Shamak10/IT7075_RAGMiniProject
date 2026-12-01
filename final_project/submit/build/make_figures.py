"""Figures for the report (run with the project venv): coverage before/after, both sides."""
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

root, out = Path(sys.argv[1]), Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
web = pd.read_csv(root / "results/coverage_before_after.csv")
svc = pd.read_csv(root / "results/coverage_before_after_service.csv")
rows = []
for side, df in (("Web", web), ("Service", svc)):
    for i, r in df.iterrows():
        state = ["Course KB", "Our v1", "Our v2 (final)"][i]
        rows.append((f"{side} · {state} ({r['entries']} entries)", r["grounded"], r["findings"], i))

fig, ax = plt.subplots(figsize=(7.2, 3.1), dpi=200)
ys = [0, 1, 2, 3.6, 4.6, 5.6]
blue = "#2f6fd1"
for y, (label, g, n, step) in zip(ys, rows):
    ax.barh(y, g / n * 100, color=blue, alpha=[0.3, 0.6, 1.0][step], height=0.72)
    ax.text(g / n * 100 + 1.2, y, f"{g}/{n}", va="center", fontsize=8.5)
ax.set_yticks(ys, [r[0] for r in rows], fontsize=8.5)
for t, (_, _, _, step) in zip(ax.get_yticklabels(), rows):
    t.set_fontweight("bold" if step == 2 else "normal")
ax.invert_yaxis()
ax.set_xlim(0, 112)
ax.set_xticks([0, 25, 50, 75, 100], ["0%", "25%", "50%", "75%", "100%"], fontsize=8)
ax.set_xlabel("findings grounded in the knowledge base (same scan for every KB state)", fontsize=8.5)
for s in ("top", "right"):
    ax.spines[s].set_visible(False)
ax.set_title("Our knowledge bases ground every finding the scanners report", fontsize=10.5,
             loc="left", fontweight="bold")
plt.tight_layout()
plt.savefig(out / "coverage.png")
print("wrote", out / "coverage.png")
