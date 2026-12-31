#!/bin/sh
# After cloning: check out every MITRE matrix into its own folder under frameworks/
set -e
cd "$(git rev-parse --show-toplevel)"
git for-each-ref --format='%(refname:short)' refs/remotes/origin/framework refs/heads/framework | sed 's#^origin/##' | sort -u | while read -r b; do
  d="frameworks/${b#framework/}"
  [ -e "$d" ] || git worktree add -q "$d" "$b"
done
git worktree list
