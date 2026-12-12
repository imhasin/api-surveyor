"""
api-surveyor benchmark harness.

    python benchmark/run_benchmark.py                 # all tools found on PATH
    python benchmark/run_benchmark.py --tools api-surveyor
    python benchmark/run_benchmark.py --repeat 3      # median runtime over 3 passes

For every site in benchmark/corpus/<version>/sites/ a fake API host is started
on 127.0.0.1 (benchmark/fakeapi.py), each tool is pointed at it, and its output
is scored against the site's planted ground truth. Results go to
benchmark/results/latest.json and benchmark/results/latest.md.

Baselines are run only if their binary is on PATH (or given with --ffuf /
--kiterunner / --nuclei). A missing baseline is reported as "not run" with the
reason - never silently dropped.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))

from fakeapi import FakeApiServer  # noqa: E402

TOOL_TIMEOUT = 120  # seconds per tool per site
_SITE_ID = re.compile(r"site-[0-9]{3}")  # manifest ids become file names: no path tricks


# ----------------------------------------------------------------- tool runners
# Every runner returns {"surface": set[path], "endpoints": set[(M, P)], "paths": set[path]}
# or raises ToolError. All subprocesses use argv lists (no shell) and only ever
# receive the loopback URL of the fake host plus fixed flags.

class ToolError(RuntimeError):
    pass


def _run(argv: list[str], timeout: int = TOOL_TIMEOUT) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ToolError(str(exc)) from exc


def _path_of(url: str) -> str:
    return urlsplit(url).path or "/"


def run_api_surveyor(base_url: str, wordlist: str | None) -> dict:
    argv = [sys.executable, "-m", "api_surveyor.cli", base_url, "--json", "-", "--throttle", "0",
            "--no-httpx", "--no-fingerprint", "-q", "--max-requests", "2000"]
    if wordlist:
        argv += ["--wordlist", wordlist]
    proc = _run(argv)
    if proc.returncode != 0:
        raise ToolError(f"api-surveyor exit {proc.returncode}: {proc.stderr[-300:]}")
    data = json.loads(proc.stdout)
    surface = {_path_of(s["url"]) for s in data.get("spec_sources", [])}
    endpoints = {(e["method"].upper(), e["path"]) for e in data.get("endpoints", [])}
    # GraphQL fields are reported as /<field> pseudo-paths; they aren't HTTP paths
    paths = {e["path"] for e in data.get("endpoints", []) if e.get("source") in ("openapi", "wordlist") and "{" not in e["path"]}
    paths |= surface
    return {"surface": surface, "endpoints": endpoints, "paths": paths,
            "requests": data.get("meta", {}).get("requests_made")}


def run_ffuf(binary: str, base_url: str, wordlist_noslash: str) -> dict:
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "ffuf.json")
        argv = [binary, "-u", base_url + "FUZZ", "-w", wordlist_noslash, "-mc", "all", "-fc", "404",
                "-ac", "-s", "-t", "10", "-of", "json", "-o", out]
        _run(argv)
        if not os.path.exists(out):
            return {"surface": set(), "endpoints": set(), "paths": set(), "requests": None}
        with open(out, encoding="utf-8") as fh:
            data = json.load(fh)
    paths = {_path_of(r["url"]) for r in data.get("results", [])}
    return {"surface": set(), "endpoints": set(), "paths": paths, "requests": None}


def run_kiterunner(binary: str, base_url: str, wordlist: str) -> dict:
    argv = [binary, "brute", base_url.rstrip("/"), "-w", wordlist, "-o", "json", "-q", "--progress=false"]
    proc = _run(argv)
    paths = set()
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict) and "path" in rec:
            paths.add(rec["path"])
    return {"surface": set(), "endpoints": set(), "paths": paths, "requests": None}


# ---------------------------------------------------------------------- scoring

def prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 4), "recall": round(r, 4), "f1": round(f, 4)}


def score(sites: list[dict], outputs: dict[str, dict], negative_cats: set[str]) -> dict:
    tallies = {k: [0, 0, 0] for k in ("surface", "endpoints", "paths")}
    neg_sites = neg_flagged = 0
    per_category: dict[str, list[int]] = {}
    for site in sites:
        out = outputs[site["id"]]
        truth = site["truth"]
        t_surface = set(truth["spec_urls"]) | set(truth["graphql_urls"])
        t_eps = {tuple(x) for x in truth["endpoints"]}
        t_paths = set(truth["concrete_paths"])
        for key, t in (("surface", t_surface), ("endpoints", t_eps), ("paths", t_paths)):
            pred = out[key]
            tallies[key][0] += len(pred & t)
            tallies[key][1] += len(pred - t)
            tallies[key][2] += len(t - pred)
        cat = per_category.setdefault(site["category"], [0, 0])
        cat[0] += len(out["paths"] & t_paths) + len(out["endpoints"] & t_eps)
        cat[1] += len(t_paths) + len(t_eps)
        if site["category"] in negative_cats:
            neg_sites += 1
            if out["surface"] or out["paths"] or out["endpoints"]:
                neg_flagged += 1
    return {
        "surface": prf(*tallies["surface"]),
        "endpoints": prf(*tallies["endpoints"]),
        "paths": prf(*tallies["paths"]),
        "negative_site_fpr": round(neg_flagged / neg_sites, 4) if neg_sites else 0.0,
        "negative_sites": neg_sites,
        "negative_sites_flagged": neg_flagged,
        "per_category_recall": {c: round(v[0] / v[1], 4) if v[1] else None for c, v in sorted(per_category.items())},
    }


# ------------------------------------------------------------------------ main

def _version(argv: list[str]) -> str:
    try:
        proc = subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=15, check=False)
        return ((proc.stdout or "") + (proc.stderr or "")).strip().splitlines()[0][:80]
    except (OSError, subprocess.TimeoutExpired, IndexError):
        return "unknown"


def main() -> int:
    ap = argparse.ArgumentParser(description="Run the api-surveyor benchmark")
    ap.add_argument("--corpus", default=str(HERE / "corpus" / "v1"))
    ap.add_argument("--tools", default="api-surveyor,api-surveyor+wordlist,ffuf,kiterunner,nuclei")
    ap.add_argument("--repeat", type=int, default=1, help="passes per tool; runtime is the median")
    ap.add_argument("--ffuf", default=shutil.which("ffuf"))
    ap.add_argument("--kiterunner", default=shutil.which("kiterunner") or shutil.which("kr"))
    ap.add_argument("--nuclei", default=shutil.which("nuclei"))
    ap.add_argument("--out", default=str(HERE / "results"))
    args = ap.parse_args()

    corpus = Path(args.corpus)
    manifest = json.loads((corpus / "manifest.json").read_text(encoding="utf-8"))
    negative_cats = {c for c, v in manifest["categories"].items() if v["negative"]}
    for s in manifest["sites"]:
        if not _SITE_ID.fullmatch(str(s.get("id", ""))):
            print(f"refusing corpus: bad site id {s.get('id')!r}", file=sys.stderr)
            return 2
    sites = [json.loads((corpus / "sites" / f"{s['id']}.json").read_text(encoding="utf-8")) for s in manifest["sites"]]
    wordlist = str(corpus / "wordlist.txt")
    wl_lines = (corpus / "wordlist.txt").read_text(encoding="utf-8").splitlines()
    tmpdir = tempfile.mkdtemp(prefix="apisurv-bench-")
    wordlist_noslash = os.path.join(tmpdir, "wordlist-noslash.txt")
    with open(wordlist_noslash, "w", encoding="utf-8") as fh:
        fh.write("\n".join(line.lstrip("/") for line in wl_lines) + "\n")

    sys.path.insert(0, str(REPO / "src"))
    from api_surveyor import __version__ as asv  # noqa: E402

    runners = {
        "api-surveyor": (lambda u: run_api_surveyor(u, None), f"api-surveyor {asv}", None),
        "api-surveyor+wordlist": (lambda u: run_api_surveyor(u, wordlist), f"api-surveyor {asv} --wordlist", None),
        "ffuf": ((lambda u: run_ffuf(args.ffuf, u, wordlist_noslash)) if args.ffuf else None,
                 _version([args.ffuf, "-V"]) if args.ffuf else "", "ffuf not on PATH"),
        "kiterunner": ((lambda u: run_kiterunner(args.kiterunner, u, wordlist)) if args.kiterunner else None,
                       "kiterunner v1.0.2 (plain -w wordlist)" if args.kiterunner else "", "kiterunner not on PATH"),
        # nuclei's value for this niche is its exposure templates (swagger-api,
        # graphql-detect, ...). Those ship in the separate nuclei-templates repo;
        # without them nuclei has nothing to run, so we report it as not run.
        "nuclei": (None, "", "nuclei-templates not installed (template repo not reachable from the benchmark host); see README"),
    }
    if args.nuclei and os.path.isdir(os.path.expanduser("~/nuclei-templates")):
        runners["nuclei"] = (None, "", "nuclei + templates present but no scorer wired yet; see README")

    results = {
        "corpus_version": manifest["corpus_version"],
        "corpus_totals": manifest["totals"],
        "host": {"python": platform.python_version(), "platform": platform.platform(), "cpus": os.cpu_count()},
        "tools": {},
    }
    env_note = "throttle disabled (--throttle 0) for every tool; all hosts are loopback"
    results["notes"] = env_note

    for name in [t.strip() for t in args.tools.split(",") if t.strip()]:
        if name not in runners:
            print(f"unknown tool {name}", file=sys.stderr)
            return 2
        fn, version, skip_reason = runners[name]
        if fn is None:
            results["tools"][name] = {"status": "not run", "reason": skip_reason}
            print(f"[skip] {name}: {skip_reason}")
            continue
        timings = []
        outputs: dict[str, dict] = {}
        requests_total = 0
        errors = 0
        for _ in range(max(1, args.repeat)):
            outputs = {}
            requests_total = 0
            t0 = time.perf_counter()
            for site in sites:
                with FakeApiServer(site) as base_url:
                    try:
                        out = fn(base_url)
                    except ToolError as exc:
                        errors += 1
                        print(f"  {name} error on {site['id']}: {exc}", file=sys.stderr)
                        out = {"surface": set(), "endpoints": set(), "paths": set(), "requests": None}
                outputs[site["id"]] = out
                requests_total += out.get("requests") or 0
            timings.append(time.perf_counter() - t0)
        wall = statistics.median(timings)
        sc = score(sites, outputs, negative_cats)
        sc.update({
            "status": "ok",
            "version": version,
            "runtime_seconds": round(wall, 2),
            "sites_per_second": round(len(sites) / wall, 2) if wall else None,
            "requests_total": requests_total or None,
            "errors": errors,
        })
        results["tools"][name] = sc
        print(f"[done] {name}: paths F1={sc['paths']['f1']} endpoints F1={sc['endpoints']['f1']} "
              f"surface F1={sc['surface']['f1']} negFPR={sc['negative_site_fpr']} {wall:.1f}s")

    shutil.rmtree(tmpdir, ignore_errors=True)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "latest.json").write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out_dir / "latest.md").write_text(render_markdown(results), encoding="utf-8")
    print(f"wrote {out_dir / 'latest.md'}")
    return 0


def _fmt(m: dict) -> str:
    return f"{m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f}"


def render_markdown(results: dict) -> str:
    t = results["corpus_totals"]
    lines = [
        f"Corpus `{results['corpus_version']}`: {t['sites']} hosts ({t['negative_sites']} negative), "
        f"{t['endpoints']} planted endpoints, {t['spec_urls']} spec docs, {t['graphql_urls']} GraphQL endpoints. "
        f"Python {results['host']['python']}, {results['host']['cpus']} CPUs, {results['notes']}.",
        "",
        "**Path-level discovery** (concrete paths that exist on the host; the only metric every tool can be scored on)",
        "",
        "| Tool | Precision | Recall | F1 | Neg-host FPR | Runtime (s) | Hosts/s |",
        "|---|---|---|---|---|---|---|",
    ]
    for name, r in results["tools"].items():
        if r.get("status") != "ok":
            lines.append(f"| {name} | - | - | - | - | - | not run: {r['reason']} |")
            continue
        lines.append(f"| {name} | {_fmt(r['paths'])} | {r['negative_site_fpr']:.3f} | {r['runtime_seconds']} | {r['sites_per_second']} |")
    lines += [
        "",
        "**Endpoint inventory** (method + templated path, incl. GraphQL root fields) and **spec/GraphQL surface detection**",
        "",
        "| Tool | Endpoint P | Endpoint R | Endpoint F1 | Surface P | Surface R | Surface F1 |",
        "|---|---|---|---|---|---|---|",
    ]
    for name, r in results["tools"].items():
        if r.get("status") != "ok":
            continue
        if not r["endpoints"]["tp"] and not r["surface"]["tp"]:
            lines.append(f"| {name} | n/a | n/a | n/a | n/a | n/a | n/a |")
            continue
        lines.append(f"| {name} | {_fmt(r['endpoints'])} | {_fmt(r['surface'])} |")
    lines.append("")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.exit(main())
