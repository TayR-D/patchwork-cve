#!/usr/bin/env python3
"""Print recent GitHub activity for this repository as JSON. Read-only.

  python3 check_updates.py                          last 24 hours
  python3 check_updates.py --since 2026-12-22T06:00:00Z
  python3 check_updates.py --slots 05:45,12:45 --tz Asia/Bangkok
      everything since the scheduled run before the current one
"""
import argparse
import datetime as dt
import json
import re
import subprocess
import sys
import urllib.parse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

UTC = dt.timezone.utc
MAX_PAGES = 10
BODY_CHARS = 1500
REPO_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")


def previous_slot(now, slots, tz):
    """Start of the slot before the one `now` falls in, so late runs miss nothing."""
    zone = ZoneInfo(tz)
    local = now.astimezone(zone)
    raw_slots = [s.strip() for s in slots.split(",") if s.strip()]
    if not raw_slots:
        raise ValueError("--slots must contain at least one HH:MM time")
    times = sorted({dt.time.fromisoformat(s) for s in raw_slots})
    starts = sorted(
        dt.datetime.combine(local.date() - dt.timedelta(days=d), t, zone)
        for d in range(3) for t in times)
    past = [s for s in starts if s <= local]
    if len(past) < 2:
        raise ValueError(f"could not resolve previous slot from {slots!r}")
    return past[-2].astimezone(UTC)


def _login(obj):
    return (obj.get("user") or {}).get("login") or "ghost"


def api(path):
    cp = subprocess.run(["gh", "api", path], capture_output=True, text=True, timeout=60)
    if cp.returncode != 0:
        raise RuntimeError(f"gh api {path} failed: {cp.stderr.strip()[:300]}")
    return json.loads(cp.stdout)


def pages(path):
    """Fetch every page; raise rather than silently report a partial list."""
    out, sep = [], "&" if "?" in path else "?"
    for page in range(1, MAX_PAGES + 1):
        batch = api(f"{path}{sep}per_page=100&page={page}")
        out += batch
        if len(batch) < 100:
            return out
    raise RuntimeError(f"more than {MAX_PAGES * 100} results for {path}; use a later --since")


def ci(repo, sha):
    runs = []
    for page in range(1, MAX_PAGES + 1):
        resp = api(
            f"repos/{repo}/commits/{urllib.parse.quote(sha, safe='')}/check-runs"
            f"?filter=latest&per_page=100&page={page}"
        )
        batch = resp.get("check_runs", []) or []
        runs.extend(batch)
        total = resp.get("total_count", len(runs))
        if len(batch) < 100 or len(runs) >= total:
            break
    else:
        raise RuntimeError(f"more than {MAX_PAGES * 100} check runs for {sha}")
    if not runs:
        return {"state": "none"}
    # Keep the latest check run per name so a passing re-run supersedes an earlier failure.
    latest = {}
    for r in runs:
        name = r.get("name") or ""
        prev = latest.get(name)
        if prev is None or (r.get("id") or 0) >= (prev.get("id") or 0):
            latest[name] = r
    current = list(latest.values())
    bad = [r["name"] for r in current if r.get("status") == "completed"
           and r.get("conclusion") not in ("success", "neutral", "skipped")]
    if bad:
        return {"state": "failing", "failed": sorted(set(bad))}
    pending = any(r.get("status") != "completed" for r in current)
    return {"state": "pending" if pending else "passing"}


def clip(text):
    return (text or "")[:BODY_CHARS]


def collect(repo, since):
    if not isinstance(repo, str) or REPO_RE.fullmatch(repo) is None:
        raise ValueError(f"invalid repository name: {repo!r}")
    iso = since.strftime("%Y-%m-%dT%H:%M:%SZ")
    q_iso = urllib.parse.quote(iso, safe="")
    new = lambda stamp: bool(stamp) and stamp >= iso
    branch = api(f"repos/{repo}")["default_branch"]
    q_branch = urllib.parse.quote(branch, safe="")
    head = api(f"repos/{repo}/commits/{q_branch}")["sha"]
    commits = pages(f"repos/{repo}/commits?sha={q_branch}&since={q_iso}")

    pulls = {p["number"]: p for p in pages(f"repos/{repo}/pulls?state=open")}
    issues = []
    # The issues feed includes PRs, so it also finds PRs closed or merged since then.
    for item in pages(f"repos/{repo}/issues?state=all&since={q_iso}"):
        if "pull_request" in item:
            pulls.setdefault(item["number"], None)
        else:
            issues.append({"number": item["number"], "title": item["title"],
                           "author": _login(item), "state": item["state"],
                           "new": new(item["created_at"]), "url": item["html_url"]})

    comments = [("comment", c) for c in pages(f"repos/{repo}/issues/comments?since={q_iso}")]
    comments += [("inline", c) for c in pages(f"repos/{repo}/pulls/comments?since={q_iso}")]
    talk = [{"kind": kind, "on": int((c.get("issue_url") or c["pull_request_url"]).rsplit("/", 1)[1]),
             "author": _login(c), "at": c["updated_at"],
             "body": clip(c.get("body")), "url": c["html_url"]} for kind, c in comments]

    out_pulls = []
    for number in sorted(pulls):
        p = api(f"repos/{repo}/pulls/{number}")
        for r in pages(f"repos/{repo}/pulls/{number}/reviews"):
            if new(r.get("submitted_at")):
                talk.append({"kind": f"review:{r['state']}", "on": number,
                             "author": _login(r), "at": r["submitted_at"],
                             "body": clip(r.get("body")), "url": r["html_url"]})
        pr_commits = pages(f"repos/{repo}/pulls/{number}/commits")
        is_open = p["state"] == "open"
        out_pulls.append({
            "number": number, "title": p["title"], "author": _login(p),
            "url": p["html_url"],
            "state": "merged" if p.get("merged_at") else p["state"], "draft": p.get("draft", False),
            "opened_since": new(p.get("created_at")), "closed_since": new(p.get("closed_at")),
            "updated_since": new(p.get("updated_at")),
            "commits_since": sum(
                new(((c.get("commit") or {}).get("committer") or {}).get("date"))
                for c in pr_commits
            ),
            "head_sha": p["head"]["sha"],
            "from_fork": (p["head"].get("repo") or {}).get("full_name") != (p["base"].get("repo") or {}).get("full_name"),
            "files": p.get("changed_files"), "additions": p.get("additions"), "deletions": p.get("deletions"),
            "mergeable": p.get("mergeable") if is_open else None,
            "ci": ci(repo, p["head"]["sha"]) if is_open else None,
            "body": clip(p.get("body")) if is_open else None,
        })

    return {
        "repo": repo, "since": iso, "checked_at": dt.datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "default_branch": {"name": branch, "head": head, "ci": ci(repo, head)},
        "commits": [{"sha": c["sha"][:7],
                     "author": ((c.get("commit") or {}).get("author") or {}).get("name") or "unknown",
                     "title": ((c.get("commit") or {}).get("message") or "").split("\n")[0]} for c in commits],
        "pulls": out_pulls, "issues": issues,
        "comments_and_reviews": sorted(talk, key=lambda t: t["at"]),
        "releases": [{"tag": r["tag_name"], "url": r["html_url"]}
                     for r in pages(f"repos/{repo}/releases") if new(r.get("published_at"))],
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default="TayR-D/patchwork-cve")
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--since", help="ISO time with offset, e.g. 2026-12-22T06:00:00Z")
    group.add_argument("--slots", help="two or more daily run times, e.g. 05:45,12:45")
    ap.add_argument("--tz", default="UTC")
    args = ap.parse_args(argv)
    if REPO_RE.fullmatch(args.repo) is None:
        ap.error(f"invalid --repo {args.repo!r}; expected owner/name")
    now = dt.datetime.now(UTC)
    if args.since:
        raw = args.since.strip()
        if raw.endswith(("Z", "z")):
            raw = raw[:-1] + "+00:00"
        try:
            since = dt.datetime.fromisoformat(raw)
        except ValueError as exc:
            ap.error(f"invalid --since timestamp: {exc}")
        if since.tzinfo is None:
            ap.error("--since needs a UTC offset or Z")
        since = since.astimezone(UTC)
    elif args.slots:
        try:
            since = previous_slot(now, args.slots, args.tz)
        except (ValueError, ZoneInfoNotFoundError) as exc:
            ap.error(f"invalid --slots/--tz: {exc}")
    else:
        since = now - dt.timedelta(hours=24)
    try:
        print(json.dumps(collect(args.repo, since), indent=1, ensure_ascii=False))
    except (RuntimeError, subprocess.TimeoutExpired, ValueError) as error:
        print(f"CHECK FAILED: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
