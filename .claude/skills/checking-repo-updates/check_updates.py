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
import subprocess
import sys
from zoneinfo import ZoneInfo

UTC = dt.timezone.utc
MAX_PAGES = 10
BODY_CHARS = 1500


def previous_slot(now, slots, tz):
    """Start of the slot before the one `now` falls in, so late runs miss nothing."""
    local = now.astimezone(ZoneInfo(tz))
    times = [dt.time.fromisoformat(s.strip()) for s in slots.split(",")]
    starts = sorted(
        dt.datetime.combine(local.date() - dt.timedelta(days=d), t, ZoneInfo(tz))
        for d in range(3) for t in times)
    return [s for s in starts if s <= local][-2].astimezone(UTC)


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
    runs = api(f"repos/{repo}/commits/{sha}/check-runs?per_page=100")["check_runs"]
    if not runs:
        return {"state": "none"}
    bad = [r["name"] for r in runs if r["status"] == "completed"
           and r["conclusion"] not in ("success", "neutral", "skipped")]
    if bad:
        return {"state": "failing", "failed": sorted(set(bad))}
    pending = any(r["status"] != "completed" for r in runs)
    return {"state": "pending" if pending else "passing"}


def clip(text):
    return (text or "")[:BODY_CHARS]


def collect(repo, since):
    iso = since.strftime("%Y-%m-%dT%H:%M:%SZ")
    new = lambda stamp: bool(stamp) and stamp >= iso
    branch = api(f"repos/{repo}")["default_branch"]
    head = api(f"repos/{repo}/commits/{branch}")["sha"]
    commits = pages(f"repos/{repo}/commits?sha={branch}&since={iso}")

    pulls = {p["number"]: p for p in pages(f"repos/{repo}/pulls?state=open")}
    issues = []
    # The issues feed includes PRs, so it also finds PRs closed or merged since then.
    for item in pages(f"repos/{repo}/issues?state=all&since={iso}"):
        if "pull_request" in item:
            pulls.setdefault(item["number"], None)
        else:
            issues.append({"number": item["number"], "title": item["title"],
                           "author": item["user"]["login"], "state": item["state"],
                           "new": new(item["created_at"]), "url": item["html_url"]})

    comments = [("comment", c) for c in pages(f"repos/{repo}/issues/comments?since={iso}")]
    comments += [("inline", c) for c in pages(f"repos/{repo}/pulls/comments?since={iso}")]
    talk = [{"kind": kind, "on": int((c.get("issue_url") or c["pull_request_url"]).rsplit("/", 1)[1]),
             "author": c["user"]["login"], "at": c["updated_at"],
             "body": clip(c["body"]), "url": c["html_url"]} for kind, c in comments]

    out_pulls = []
    for number in sorted(pulls):
        p = api(f"repos/{repo}/pulls/{number}")
        for r in pages(f"repos/{repo}/pulls/{number}/reviews"):
            if new(r.get("submitted_at")):
                talk.append({"kind": f"review:{r['state']}", "on": number,
                             "author": r["user"]["login"], "at": r["submitted_at"],
                             "body": clip(r["body"]), "url": r["html_url"]})
        pr_commits = pages(f"repos/{repo}/pulls/{number}/commits")
        is_open = p["state"] == "open"
        out_pulls.append({
            "number": number, "title": p["title"], "author": p["user"]["login"],
            "url": p["html_url"],
            "state": "merged" if p["merged_at"] else p["state"], "draft": p["draft"],
            "opened_since": new(p["created_at"]), "closed_since": new(p["closed_at"]),
            "updated_since": new(p["updated_at"]),
            "commits_since": sum(new(c["commit"]["committer"]["date"]) for c in pr_commits),
            "head_sha": p["head"]["sha"], "from_fork": (p["head"]["repo"] or {}).get("full_name") != p["base"]["repo"]["full_name"],
            "files": p["changed_files"], "additions": p["additions"], "deletions": p["deletions"],
            "mergeable": p["mergeable"] if is_open else None,
            "ci": ci(repo, p["head"]["sha"]) if is_open else None,
            "body": clip(p["body"]) if is_open else None,
        })

    return {
        "repo": repo, "since": iso, "checked_at": dt.datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "default_branch": {"name": branch, "head": head, "ci": ci(repo, head)},
        "commits": [{"sha": c["sha"][:7], "author": c["commit"]["author"]["name"],
                     "title": c["commit"]["message"].split("\n")[0]} for c in commits],
        "pulls": out_pulls, "issues": issues,
        "comments_and_reviews": sorted(talk, key=lambda t: t["at"]),
        "releases": [{"tag": r["tag_name"], "url": r["html_url"]}
                     for r in pages(f"repos/{repo}/releases") if new(r["published_at"])],
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default="TayR-D/patchwork-cve")
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--since", help="ISO time with offset, e.g. 2026-12-22T06:00:00Z")
    group.add_argument("--slots", help="two or more daily run times, e.g. 05:45,12:45")
    ap.add_argument("--tz", default="UTC")
    args = ap.parse_args()
    now = dt.datetime.now(UTC)
    if args.since:
        since = dt.datetime.fromisoformat(args.since.replace("Z", "+00:00"))
        if since.tzinfo is None:
            ap.error("--since needs a UTC offset or Z")
        since = since.astimezone(UTC)
    elif args.slots:
        since = previous_slot(now, args.slots, args.tz)
    else:
        since = now - dt.timedelta(hours=24)
    try:
        print(json.dumps(collect(args.repo, since), indent=1, ensure_ascii=False))
    except (RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"CHECK FAILED: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
