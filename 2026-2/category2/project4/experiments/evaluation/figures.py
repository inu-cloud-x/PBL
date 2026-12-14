"""Behavior map figure: 2-D MDS of activity feature vectors, (a) normal and (b) attack panels.

Usage: python -I experiments/evaluation/figures.py --results-dir DIR --conns DIR --train PATTERN ...
"""
import argparse
import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.lines import Line2D
from matplotlib.patches import Patch
from matplotlib.ticker import MaxNLocator

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))   # experiments/, for imports under python -I
from detector import behavior
from detector.connections import by_source, load_runs
from evaluation.evaluate import scenario_of

plt.rcParams.update({"font.size": 11, "axes.titlesize": 11, "legend.fontsize": 10, "figure.facecolor": "white",
                     "axes.facecolor": "white", "savefig.facecolor": "white"})
SAVE = {"dpi": 300, "bbox_inches": "tight", "pad_inches": 0.03}
COL = {"ink": "#0b0b0b", "ink2": "#52514e", "grid": "#e6e5e1", "range": "#efeee9",
       "train": "#b9b8b2", "normal": "#2a78d6", "busy": "#e8a317"}
# attack colour per family; slow 15 s variants are triangles
ATTACK_STYLE = {"Path violation": ("#eb6834", "o"), "Target sweep": ("#1baf7a", "o"),
                "Port scan": ("#e87ba4", "o"), "Attack-1": ("#e87ba4", "^"),
                "Attack-2": ("#008300", "o"), "Attack-2b": ("#008300", "^"),
                "Attack-3": ("#6250d6", "o"),
                "Attack-4": ("#e34948", "o"), "Attack-4b": ("#e34948", "^")}
BUSY = "Normal-3"                                               # 30 concurrent users
LEGEND = dict(loc="lower left", bbox_to_anchor=(0.0, 1.02), frameon=False, handlelength=1.0, handletextpad=0.4,
              columnspacing=1.2, borderaxespad=0.0)             # legends sit above each panel


def activities_of(runs, base, train=False):
    out = []
    for label, conns in runs.items():
        kind, role = ("Train normal", "train") if train else scenario_of(label)[::-1]
        for cs in by_source(conns).values():
            for act in behavior.make_activities(cs, base["gap_g"], base["params"]["max_n"]):
                _, score, vec = behavior.score(behavior.raw_features(act), base)
                out.append({"label": label, "kind": kind, "role": role, "vec": vec, "score": score,
                            "flagged": score > base["params"]["t"]})
    return out


def smacof(D, X, iters=600):
    """Metric MDS (SMACOF) to 2-D; returns positions and stress."""
    n = len(D)
    for _ in range(iters):
        Dx = np.sqrt(((X[:, None, :] - X[None, :, :]) ** 2).sum(-1))
        with np.errstate(divide="ignore", invalid="ignore"):
            B = np.where(Dx > 1e-9, -D / Dx, 0.0)
        B[np.diag_indices(n)] = 0.0
        B[np.diag_indices(n)] = -B.sum(axis=1)
        X = B @ X / n
    Dx = np.sqrt(((X[:, None, :] - X[None, :, :]) ** 2).sum(-1))
    stress = float(np.sqrt(((D - Dx) ** 2).sum() / (D ** 2).sum()))
    return X, stress


def layout(train, evals, base):
    """2-D position lookup for each distinct feature vector (PCA start, then SMACOF)."""
    keys = []
    for v in [a["vec"] for a in train + evals] + [ty["medoid_vector"] for ty in base["types"]]:
        k = tuple(round(x, 6) for x in v)
        if k not in keys:
            keys.append(k)
    U = np.array(keys)
    D = np.sqrt(((U[:, None, :] - U[None, :, :]) ** 2).sum(-1))
    c = U - U.mean(axis=0)
    _, _, vt = np.linalg.svd(c, full_matrices=False)
    X, stress = smacof(D, c @ vt[:2].T)
    pos = {k: X[i] for i, k in enumerate(keys)}
    return (lambda v: pos[tuple(round(x, 6) for x in v)]), stress


def plot_map(train, evals, base, path):
    where, stress = layout(train, evals, base)
    rng = np.random.default_rng(0)
    thr = base["types"][0]["dist_median"] + base["params"]["t"] * base["types"][0]["dist_mad"]
    jit = lambda n: rng.normal(0.0, thr * 0.16, (n, 2))       # spread activities that share one pattern
    meds = np.array([where(ty["medoid_vector"]) for ty in base["types"]])
    ev_n = [a for a in evals if a["role"] == "normal"]
    att = [a for a in evals if a["role"] == "attack"]

    fig, axes = plt.subplots(1, 2, figsize=(8.4, 4.6))
    extents = []
    for ax, title, group in ((axes[0], "(a) Normal", train + ev_n), (axes[1], "(b) Attack", att)):
        for side in ax.spines.values():                       # frame and light grid, no tick labels
            side.set_color(COL["ink2"])
            side.set_linewidth(0.8)
        ax.xaxis.set_major_locator(MaxNLocator(6))
        ax.yaxis.set_major_locator(MaxNLocator(6))
        ax.tick_params(labelbottom=False, labelleft=False, length=0)
        ax.grid(color=COL["grid"], linewidth=0.6)
        ax.set_axisbelow(True)
        ax.set_title(title, loc="left", pad=58)
        pts = np.vstack([np.array([where(a["vec"]) for a in group]), meds])
        extents.append((pts.min(axis=0) - 0.5, pts.max(axis=0) + 0.5))
        for ty, m in zip(base["types"], meds):
            r = ty["dist_median"] + base["params"]["t"] * ty["dist_mad"]
            ax.add_patch(plt.Circle(m, r, facecolor=COL["range"], edgecolor=COL["ink2"], linestyle="--",
                                    linewidth=0.8, zorder=1))
        ax.scatter(meds[:, 0], meds[:, 1], marker="*", s=130 if ax is axes[0] else 70, c=COL["ink"],
                   edgecolors="white", linewidths=0.6, zorder=6 if ax is axes[0] else 3)

    def draw(ax, acts, **kw):
        if acts:
            P = np.array([where(a["vec"]) for a in acts]) + jit(len(acts))
            kw.setdefault("zorder", 4)
            ax.scatter(P[:, 0], P[:, 1], **kw)

    draw(axes[0], train, s=10, c=COL["train"], alpha=0.7, linewidths=0)
    draw(axes[0], [a for a in ev_n if a["kind"] == BUSY], s=10, c=COL["busy"], alpha=0.45, linewidths=0)
    draw(axes[0], [a for a in ev_n if a["kind"] != BUSY], s=10, c=COL["normal"], alpha=0.55, linewidths=0,
         zorder=5)
    kinds = [k for k in ATTACK_STYLE if any(a["kind"] == k for a in att)]
    for k in sorted(kinds, key=lambda k: -sum(a["kind"] == k for a in att)):   # small groups drawn on top
        color, marker = ATTACK_STYLE[k]
        draw(axes[1], [a for a in att if a["kind"] == k], s=24 if marker == "^" else 20, c=color,
             marker=marker, alpha=0.85, edgecolors="white", linewidths=0.3, zorder=7)

    dot = lambda color, label, marker="o": Line2D([], [], marker=marker, ls="", color=color, label=label)
    axes[0].legend(handles=[dot(COL["train"], "Normal (train)"), dot(COL["normal"], "Normal (test, others)"),
                            dot(COL["busy"], "Normal (test, 30 users)"),
                            Line2D([], [], marker="*", ls="", color=COL["ink"], markersize=10, label="Normal type"),
                            Patch(facecolor=COL["range"], edgecolor=COL["ink2"], linestyle="--",
                                  label="Normal range")],
                   ncol=2, **LEGEND)
    axes[1].legend(handles=[dot(ATTACK_STYLE[k][0], k, ATTACK_STYLE[k][1]) for k in kinds], ncol=3, **LEGEND)
    fig.tight_layout(w_pad=0.6)
    # equal axis scale: widen the shorter range to the panel's aspect
    fig.canvas.draw()
    for ax, (lo, hi) in zip(axes, extents):
        bb = ax.get_window_extent()
        (cx, cy), (dx, dy) = (lo + hi) / 2, hi - lo
        if dx / dy > bb.width / bb.height:
            dy = dx * bb.height / bb.width
        else:
            dx = dy * bb.width / bb.height
        ax.set_xlim(cx - dx / 2, cx + dx / 2)
        ax.set_ylim(cy - dy / 2, cy + dy / 2)
    fig.savefig(path, **SAVE)
    plt.close(fig)
    return stress


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--conns", required=True)
    ap.add_argument("--train", nargs="+", required=True, help="glob patterns of the training labels")
    args = ap.parse_args()
    d = Path(args.results_dir)
    out = d / "figures"
    out.mkdir(parents=True, exist_ok=True)
    load = lambda p: json.loads(Path(p).read_text())
    base = load(d / "baseline.json")
    ours = load(d / "evaluation" / "detector.json")
    train = activities_of(load_runs(args.conns, args.train), base, train=True)
    evals = activities_of(load_runs(args.conns, [r["label"] for r in ours["runs"]]), base)
    stress = plot_map(train, evals, base, out / "behavior_map.png")
    print(f"# figures -> {out}/behavior_map.png: {len(train)} training and {len(evals)} evaluation activities, "
          f"2-D map stress {stress:.2f}")


if __name__ == "__main__":
    main()
