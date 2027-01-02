"""Fail closed unless an explicit release targets a reviewed version tag."""

import os
import subprocess
from pathlib import Path
from urllib.parse import urlencode

from artifacts import (
    REPO_URL,
    REPOSITORY,
    SHA_RE,
    WORKFLOW,
    WORKFLOWS,
    context,
    release_policy,
    require,
    strict_json,
)
from packaging.version import Version


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def api(path, **params):
    query = "?" + urlencode(params) if params else ""
    return strict_json(subprocess.check_output(["gh", "api", f"repos/{REPOSITORY}/{path}{query}"]))


def validate_context(ctx, env):
    version = Version(ctx["version"])
    require(not (version.is_devrelease or version.local), "not a publishable release version")
    ref = f"refs/tags/v{ctx['version']}"
    require(env.get("GITHUB_EVENT_NAME") == "workflow_dispatch", "manual dispatch required")
    require(
        env.get(release_policy(ctx)["enable_flag"]) == "true",
        "selected registry release is disabled",
    )
    require(env.get("PUBLISH_INTENT") == "true", "explicit publication intent required")
    require(ctx["source_ref"] == ref, "exact release version tag required")
    require(env.get("GITHUB_WORKFLOW_SHA") == ctx["source_sha"], "workflow revision mismatch")
    require(
        env.get("GITHUB_WORKFLOW_REF") == f"{REPOSITORY}/{WORKFLOW}@{ref}",
        "workflow ref mismatch",
    )


def validate_environment(environment, rules, name, *, allow_self_review=False):
    require(environment.get("name") == name, "wrong release environment")
    require(
        environment.get("deployment_branch_policy")
        == {"protected_branches": False, "custom_branch_policies": True},
        "require explicit release tag deployment policies",
    )
    require(environment.get("can_admins_bypass") is False, "administrative bypass is forbidden")
    reviews = [
        rule for rule in environment["protection_rules"] if rule["type"] == "required_reviewers"
    ]
    require(len(reviews) == 1, "require exactly one deployment reviewer rule")
    reviewers = reviews[0].get("reviewers")
    require(
        isinstance(reviewers, list)
        and bool(reviewers)
        and all(
            isinstance(entry, dict)
            and entry.get("type") in ("User", "Team")
            and isinstance(entry.get("reviewer"), dict)
            and type(entry["reviewer"].get("id")) is int
            and entry["reviewer"]["id"] > 0
            for entry in reviewers
        ),
        "require deployment reviewers",
    )
    prevent_self_review = reviews[0].get("prevent_self_review")
    require(
        prevent_self_review is True or (allow_self_review and prevent_self_review is False),
        "require explicit self-review policy; production requires independent reviewers",
    )
    require(
        len(rules) == 1 and rules[0].get("type") == "tag" and rules[0]["name"] == "v*",
        "only v* tags may use release environments",
    )


def validate_ci(response, source):
    runs = response["workflow_runs"]
    require(bool(runs), "required source workflow has no run")
    latest = max(runs, key=lambda run: run["run_number"])
    require(
        latest["head_sha"] == source
        and latest["head_branch"] == "main"
        and latest["event"] == "push"
        and latest["status"] == "completed"
        and latest["conclusion"] == "success",
        "required exact main-push workflow is not green",
    )


def validate_remote_tag(output, ref, source):
    refs = {}
    for line in output.splitlines():
        digest, name = line.split("\t")
        require(name in {ref, f"{ref}^{{}}"} and name not in refs, "unexpected remote tag")
        require(SHA_RE.fullmatch(digest), "invalid remote tag digest")
        refs[name] = digest
    require(ref in refs, "release tag no longer exists")
    require(refs.get(f"{ref}^{{}}", refs[ref]) == source, "remote release tag moved")


def validate_current_source(ctx):
    source, ref = ctx["source_sha"], ctx["source_ref"]
    require(SHA_RE.fullmatch(source) and git("rev-parse", "HEAD") == source, "source mismatch")
    require(git("remote", "get-url", "origin") in {REPO_URL, REPO_URL + ".git"}, "wrong origin")
    require(git("rev-parse", f"{ref}^{{commit}}") == source, "local release tag mismatch")
    validate_remote_tag(git("ls-remote", "--exit-code", "origin", ref, f"{ref}^{{}}"), ref, source)
    # This refresh is essential on the second check, which follows approvals
    # and possibly lengthy artifact tests. A stale local main ref is not enough.
    subprocess.run(
        ["git", "fetch", "--no-tags", "origin", "+refs/heads/main:refs/remotes/origin/main"],
        check=True,
    )
    subprocess.run(
        ["git", "merge-base", "--is-ancestor", source, "refs/remotes/origin/main"], check=True
    )


def validate_gate(ctx, env):
    validate_context(ctx, env)
    validate_current_source(ctx)
    policy = release_policy(ctx)
    # Existing remote environments are mandatory; do not rely on GitHub creating them.
    for name in (policy["build_environment"], policy["publisher_environment"]):
        environment = api(f"environments/{name}")
        response = api(f"environments/{name}/deployment-branch-policies", per_page=100)
        rules = response["branch_policies"]
        require(response["total_count"] == len(rules), "incomplete deployment policies")
        # Only the explicitly selected TestPyPI policy permits a maintainer to
        # approve their own dispatch. Both protected environments still require approval.
        validate_environment(
            environment, rules, name, allow_self_review=ctx["release_target"] == "testpypi"
        )
    for workflow in WORKFLOWS:
        response = api(
            f"actions/workflows/{workflow}/runs",
            branch="main",
            event="push",
            head_sha=ctx["source_sha"],
            per_page=100,
        )
        require(response["total_count"] == len(response["workflow_runs"]), "too many source runs")
        validate_ci(response, ctx["source_sha"])
        print(f"Required source gate passed: {workflow}")


def main():
    ctx = context()
    validate_gate(ctx, os.environ)
    policy = release_policy(ctx)
    if output := os.environ.get("GITHUB_OUTPUT"):
        with Path(output).open("a") as stream:
            stream.write(
                f"build-environment={policy['build_environment']}\n"
                f"publisher-environment={policy['publisher_environment']}\n"
            )


if __name__ == "__main__":
    main()
