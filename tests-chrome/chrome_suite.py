"""Shared rtc and webrtc Chrome inventory, execution and evidence checks (Python 3.11+)."""
import argparse
from collections import Counter
from datetime import date
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import re
import signal
import subprocess
import sys
import time
import tomllib

PAIR = "ice::b08_b09_ice_tcp_native_pair"
GROUPS = "ABCDEF"
API = "chrome_integration"
EXAMPLES = "chrome_examples"
# The values of the --dtls argument of the examples, and the tlsVersion that Chrome then reports.
DTLS = {"dtls12": "FEFD", "dtls13": "FEFC", "both": "FEFC"}
# Every case with dtls12, and those marked `all_dtls` in the manifest with all three values.
PLANNED = "planned"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def compare(label, expected, actual):
    duplicates = [s for s, count in Counter(actual).items() if count > 1]
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    require(actual and not (duplicates or missing or extra),
            f"{label}: missing {missing}, unlisted {extra}, duplicates {duplicates}")


def output(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def source_hashes():
    """Group tracked CLI code, pages, docs and fixtures by example directory."""
    groups = {}
    for name in sorted(output("git", "ls-files", "-z", "--", "examples").split("\0")):
        if not name:
            continue
        path = Path(name)
        key = path.parts[1] if len(path.parts) > 2 else "_root"
        digest = groups.setdefault(key, hashlib.sha256())
        digest.update(name.encode() + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    return {key: val.hexdigest() for key, val in groups.items()}


def validate_sources(expected, current):
    diff = [k for k in sorted(expected.keys() | current.keys())
            if expected.get(k) != current.get(k)]
    require(not diff, f"Review example mappings for {diff}. See --sources and coverage.toml")


def validate_gaps(gaps):
    for key, gap in gaps.items():
        require(gap["reason"] and gap["expires"] >= date.today(), f"Expired/incomplete gap {key}")
        require(Path(gap["record"]).is_file(), f"No local tracking record for {key}")


def metadata():
    packages = json.loads(output("cargo", "metadata", "--format-version=1", "--no-deps"))["packages"]
    package, = (p for p in packages if Path(p["manifest_path"]).resolve() == Path.cwd() / "Cargo.toml")
    return package["name"], {
        t["name"]: (str(Path(t["src_path"]).relative_to(Path.cwd())), sorted(t.get("required-features", [])))
        for t in package["targets"] if "example" in t["kind"]
    }


def inventory(plan):
    package, targets = metadata()
    require(package == plan["package"], "Wrong package")
    require(len(targets) == plan["target_count"], "Review the target count")
    validate_sources(plan["sources"], source_hashes())
    validate_gaps(plan["gaps"])
    groups = plan["examples"]
    compare("Example targets", targets, [g["target"] for g in groups.values()])
    cases = {}
    for group, spec in groups.items():
        require(re.fullmatch("[A-F][0-9]{2}", group), f"Invalid group {group}")
        require((spec["source"], spec["features"]) == targets[spec["target"]],
                f"Cargo path or required features changed for {group}")
        require(any(c["test"].split("::")[-1].startswith(group.lower() + "_")
                    for c in spec["cases"]), f"No primary case for {group}")
        shared = {k: v for k, v in spec.items() if k != "cases"}
        for case in spec["cases"]:
            test = case["test"]
            row = {**shared, "proof": "browser", **case, "group": group, "suite": EXAMPLES, "lane": group[0]}
            require(all(row[k] for k in ("id", "role", "fixture", "evidence", "owner", "runtime")),
                    f"Incomplete mapping for {test}")
            require(row["id"].startswith(group + "/"), f"Wrong scenario group for {test}")
            require(row["proof"] in {"browser", "demo", "native", "negative"}, f"Invalid proof for {test}")
            require((row["proof"] == "native") == (test == PAIR), f"Unexpected native case {test}")
            require(("hevc" in row["capabilities"]) == (row.get("gap") == "hevc"),
                    f"HEVC exception must match the capability for {test}")
            variants = row.get("variants", [])
            require(len(set(variants)) == len(variants), f"Duplicate variant for {test}")
            if "gap" in row:
                require(row["gap"] in plan["gaps"], f"Unknown gap for {test}")
            if test in cases:
                require(test == PAIR and {cases[test]["group"], group} == {"B08", "B09"}
                        and "paired" not in cases[test], f"Duplicate case {test}")
                cases[test]["paired"] = row
            else:
                cases[test] = row
    require("paired" in cases.get(PAIR, {}), "Both ICE-TCP programs must map to the shared test")
    api = Path("tests-chrome/cases.txt").read_text().splitlines()
    compare("API cases", plan["api"], api)
    for test in api:
        require(test not in cases, f"Duplicate API case {test}")
        cases[test] = {**plan["api_defaults"], **plan["api"][test], "test": test,
                       "suite": API, "lane": "api", "target": package, "proof": "browser",
                       "source": "tests-chrome/" + test.split("::")[0] + ".rs"}
    ids = [r["id"] for r in cases.values()] + [cases[PAIR]["paired"]["id"]]
    compare("Scenario IDs", ids, ids)
    for row in cases.values():
        require(row["id"] and row["runtime"] and row["owner"], "Missing scenario metadata")
        require(Path(row["source"]).is_file(), f"Missing source {row['source']}")
    return cases


def discover(package, suite, cases):
    cmd = ["cargo", "test", "-p", package, "--test", suite, "--no-run", "--message-format=json-render-diagnostics"]
    artifacts = (json.loads(line) for line in output(*cmd).splitlines())
    binary, = (a["executable"] for a in artifacts if a.get("executable") and a["target"]["name"] == suite)
    found = [s.removesuffix(": test") for s in output(binary, "--ignored", "--list").splitlines()
             if s.endswith(": test")]
    expected = [name for name, row in cases.items() if row["suite"] == suite]
    compare(suite, expected, found)
    base = Path("tests-chrome/examples" if suite == EXAMPLES else "tests-chrome")
    for path in base.glob("*.rs"):
        if path.stem != "main" and re.search(r"(?m)^\s*(?:example_test!|#\[ignore)", path.read_text()):
            require(any(name.startswith(path.stem + "::") for name in found), f"Orphan module {path}")
    print(f"Verified {len(found)} {suite} cases", flush=True)
    return binary


def prebuild(package, selected):
    targets = {row["target"] for row in selected if row["suite"] == EXAMPLES}
    targets.update(row["paired"]["target"] for row in selected if "paired" in row)
    if targets:
        cmd = ["cargo", "build", "-p", package]
        for target in sorted(targets):
            cmd += ["--example", target]
        subprocess.run(cmd, check=True)
    if any("turn" in row["capabilities"] for row in selected):
        manifest = "rtc/Cargo.toml" if package == "webrtc" else "Cargo.toml"
        subprocess.run(["cargo", "build", "--manifest-path", manifest, "-p", "rtc-turn",
                        "--example", "turn_server_udp"], check=True)


def classify(row, log, code, dtls=None):
    """A successful process alone is insufficient, e.g. an empty libtest filter."""
    starts = re.findall(r"^test ([\w:]+) \.\.\. ", log, re.M)
    if code or starts != [row["test"]] or log.count("test result: ok. 1 passed;") != 1:
        return "failed", f"libtest exit {code}, starts {starts}"
    variants = re.findall(r"CHROME_VARIANT ([a-z-]+)", log)
    if Counter(variants) != Counter(row.get("variants", [])):
        return "failed", f"Variant mismatch: observed {variants}"
    limits = [line for line in log.splitlines() if "CHROME_UNSUPPORTED " in line]
    if row["proof"] != "native" and "CHROME_STARTED " not in log:
        return "failed", "Chrome launch evidence missing"
    versions = re.findall(r"CHROME_DTLS (\w+)", log)
    if dtls and row["proof"] == "browser" and not versions and not limits:
        return "failed", "DTLS version evidence missing"
    if dtls and any(v != DTLS[dtls] for v in versions):
        return "failed", f"DTLS versions {versions} with --dtls {dtls}"
    if limits:
        return "unsupported", " ".join(limits)
    return row["proof"], ""


def run_one(binary, row, seed, heavy, dtls=None):
    cmd = [binary, row["test"], "--ignored", "--exact", "--nocapture",
           "--test-threads=1", "--format=pretty", "--color=never"]
    env = dict(os.environ, CHROME_TEST_SEED=str(seed), CHROME_TEST_LOAD="extended" if heavy else "normal",
               CHROME_EXAMPLES_DTLS=dtls or "")
    with subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, errors="replace", start_new_session=True) as process:
        try:
            log, _ = process.communicate(timeout=360)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            log, _ = process.communicate()
            print(log, flush=True)
            return "failed", "case exceeded 360 seconds", []
    print(log, flush=True)
    status, reason = classify(row, log, process.returncode, dtls)
    return status, reason, re.findall(r"CHROME_VARIANT ([a-z-]+)", log)


def mandatory_failure(row, outcome, strict):
    return outcome != row["proof"] and not (
        outcome == "unsupported" and not strict and row.get("gap") == "hevc"
    )


def select(cases, args):
    if args.portable:
        rows = [r for r in cases.values() if not r["capabilities"]]
    elif args.api:
        rows = [r for r in cases.values() if r["suite"] == API]
    elif args.run:
        rows = [r for r in cases.values() if r["lane"] in args.run]
    elif args.capability:
        rows = [r for r in cases.values() if args.capability in r["capabilities"]]
    elif args.risk:
        rows = [r for r in cases.values() if r.get("risk")]
    else:
        aliases = {scenario: row for row in cases.values() for scenario in scenario_ids(row)}
        compare("Selected IDs", args.only, [key for key in aliases if key in args.only])
        rows = [aliases[key] for key in args.only]
        require(len({r["test"] for r in rows}) == len(args.only), "Duplicate selection")
    require(rows, "Empty scenario selection")
    return rows


def dtls_modes(row, modes):
    """The examples run once per value of --dtls. The API cases choose their versions themselves."""
    if row["suite"] != EXAMPLES:
        return [None]
    if modes == [PLANNED]:
        return list(DTLS) if row.get("all_dtls") else ["dtls12"]
    return modes


def label(result):
    return result["id"] + (f" with --dtls {result['dtls']}" if result["dtls"] else "")


def scenario_ids(row):
    return [row["id"]] + ([row["paired"]["id"]] if "paired" in row else [])


def revision(package):
    sha = output("git", "rev-parse", "HEAD")
    rtc = output("git", "-C", "rtc", "rev-parse", "HEAD") if package == "webrtc" else sha
    pin = output("git", "rev-parse", "HEAD:rtc") if package == "webrtc" else sha
    if os.getenv("GITHUB_ACTIONS"):
        require(rtc == pin, "Checked-out rtc does not match the recorded gitlink")
    return {"package": package, "sha": sha, "rtc_sha": rtc, "rtc_gitlink": pin}


def chrome_version():
    mac = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    binary = os.getenv("CHROME_BIN") or (mac if sys.platform == "darwin" else "google-chrome")
    return output(binary, "--version")


def save(path, report):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(report, indent=2) + "\n")
    tmp.replace(path)


def summarize(rows, gaps):
    counts = Counter(r["outcome"] for r in rows)
    targets = {t for r in rows if r["suite"] == EXAMPLES for t in r["targets"]}
    direct = {t for r in rows if r["suite"] == EXAMPLES and r["outcome"] == "browser" for t in r["targets"]}
    lines = [f"### Chrome evidence for {len(targets)} example targets",
             f"{len(direct)} targets with direct browser evidence. "
             f"{sum(r['suite'] == EXAMPLES for r in rows)} example runs, "
             f"{sum(r['suite'] == API for r in rows)} API runs",
             ", ".join(f"{k} {v}" for k, v in sorted(counts.items()))]
    lines.extend(f"- {label(r)} ({r['outcome']}) {r['reason']}" for r in rows if r["reason"])
    lines.extend(f"- {key} through {gap['expires']} — {gap['reason']}" for key, gap in gaps.items())
    text = "\n\n".join(lines)
    print(text)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as stream:
            print(text, file=stream)


def execute(args, plan, cases):
    selected = select(cases, args)
    strict = bool(args.capability or args.strict)
    extended = args.risk or args.extended
    url = os.getenv("GITHUB_SERVER_URL", "") + "/" + os.getenv("GITHUB_REPOSITORY", "")
    run = os.getenv("GITHUB_RUN_ID")
    report = dict(revision(plan["package"]), os=platform.platform(), browser="unavailable",
                  provider="ring", strict=strict, extended=extended, results=[],
                  artifacts=f"{url}/actions/runs/{run}#artifacts" if run else str(args.report.resolve()))
    rows = report["results"]
    for index in range(args.repeat):
        order = [(row, dtls) for row in selected for dtls in dtls_modes(row, args.dtls)]
        seed = args.seed + index
        if args.risk or args.repeat > 1:
            random.Random(seed).shuffle(order)
        for row, dtls in order:
            pair = [row["paired"]["target"]] if "paired" in row else []
            rows.append(dict(id=row["id"], scenarios=scenario_ids(row), suite=row["suite"], test=row["test"], lane=row["lane"],
                             targets=[row["target"], *pair], runtime=row["runtime"], seed=seed, dtls=dtls,
                             variants={v: "blocked" for v in row.get("variants", [])},
                             started=False, completed=False, seconds=0, outcome="blocked",
                             reason="Not started"))
    path = args.report
    save(path, report)
    try:
        report["browser"] = chrome_version()
        print(f"{report['package']} {report['sha']} rtc {report['rtc_sha']} "
              f"{report['browser']} on {report['os']}", flush=True)
        binaries = {s: discover(plan["package"], s, cases) for s in sorted({r["suite"] for r in rows})}
        prebuild(plan["package"], selected)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        for r in rows:
            r["reason"] = str(error)
        save(path, report)
        raise
    for result in rows:
        row = cases[result["test"]]
        print(f"Starting {label(result)} with seed {result['seed']}", flush=True)
        result.update(started=True, reason="Interrupted")
        save(path, report)
        start = time.monotonic()
        status, reason, observed = run_one(binaries[row["suite"]], row, result["seed"], extended, result["dtls"])
        for variant in result["variants"]:
            result["variants"][variant] = "passed" if observed.count(variant) == 1 else "failed"
        result.update(outcome=status, reason=reason, completed=True,
                      seconds=round(time.monotonic() - start, 3))
        save(path, report)
    summarize(rows, plan["gaps"])
    validate_results(cases, selected, rows, args.dtls, args.repeat, strict)


def validate_results(cases, selected, rows, modes, repeat=1, strict=False):
    expected = Counter({(r["id"], dtls): repeat for r in selected for dtls in dtls_modes(r, modes)})
    require(rows and Counter((r["id"], r["dtls"]) for r in rows) == expected, "Missing, duplicate or extra results")
    keys = [(r["id"], r["dtls"], r["seed"]) for r in rows]
    require(len(set(keys)) == len(keys), "Duplicate scenario, DTLS versions and seed")
    for result in rows:
        row = cases[result["test"]]
        require(row["id"] == result["id"] and result["suite"] == row["suite"]
                and result["lane"] == row["lane"], f"Wrong mapping for {result['id']}")
        targets = [row["target"]] + ([row["paired"]["target"]] if "paired" in row else [])
        require(result["scenarios"] == scenario_ids(row), "Missing paired scenario")
        require(result["targets"] == targets and result["runtime"] == row["runtime"], "Wrong target or runtime")
        require(result["variants"] == {v: "passed" for v in row.get("variants", [])},
                f"Incomplete variant evidence for {label(result)}")
        require(result["started"] and result["completed"], f"Incomplete {label(result)}")
        require(not mandatory_failure(row, result["outcome"], strict),
                f"{label(result)} {result['outcome']} {result['reason']}")


def aggregate(directory, plan, cases):
    expected = revision(plan["package"])
    combined = []
    for lane in ["api", *GROUPS]:
        path = directory / f"{lane}.json"
        report = json.loads(path.read_text())
        require(all(report[k] == v for k, v in expected.items()), f"Wrong revision for {lane}")
        require(report["browser"] and report["os"] and report["provider"] == "ring", "Missing environment")
        rows = report["results"]
        validate_results(cases, [r for r in cases.values() if r["lane"] == lane], rows, [PLANNED])
        combined.extend(rows)
    validate_results(cases, list(cases.values()), combined, [PLANNED])
    summarize(combined, plan["gaps"])


def main(root):
    os.chdir(root)
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--run", nargs="+", choices=list(GROUPS))
    mode.add_argument("--portable", action="store_true", help="omit cases requiring specialist capabilities")
    mode.add_argument("--api", action="store_true")
    mode.add_argument("--only", nargs="+", metavar="ID")
    mode.add_argument("--aggregate", type=Path)
    mode.add_argument("--risk", action="store_true")
    mode.add_argument("--capability", metavar="NAME")
    mode.add_argument("--sources", action="store_true")
    parser.add_argument("--seed", type=int, default=417)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--dtls", nargs="+", choices=[*DTLS, PLANNED], default=["dtls12"],
                        help="run every example case with each of these values of --dtls. planned: "
                             "dtls12, and all three for the cases that the manifest marks")
    parser.add_argument("--extended", action="store_true", help="use the scheduled load profile")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--report", type=Path, default=Path("target/chrome/report.json"))
    args = parser.parse_args()
    require(args.repeat >= 1, "Repeat count must be positive")
    require(len(set(args.dtls)) == len(args.dtls), "Duplicate DTLS versions")
    require(PLANNED not in args.dtls or len(args.dtls) == 1, "planned stands alone")
    if args.sources:
        for name, digest in source_hashes().items():
            print(f'"{name}" = "{digest}"')
        return
    plan = tomllib.loads(Path("tests-chrome/coverage.toml").read_text())
    cases = inventory(plan)
    print(f"Verified {plan['target_count']} targets and {len(cases)} mappings", flush=True)
    if args.aggregate:
        aggregate(args.aggregate, plan, cases)
    elif args.run or args.api or args.portable or args.only or args.risk or args.capability:
        execute(args, plan, cases)
    else:
        for suite in (API, EXAMPLES):
            discover(plan["package"], suite, cases)
