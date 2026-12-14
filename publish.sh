#!/usr/bin/env bash
# Publish pcaptally 0.1.0 to github.com/davidpluharik-wq/pcaptally.
#
# Run this once, from your own terminal, where you are authenticated to GitHub
# with an account that can write to davidpluharik-wq:
#
#     cd ~/Desktop/GitHub-Factory/projects/pcaptally
#     ./publish.sh
#
# It is safe to run twice: each step checks whether it already happened. It
# never force-pushes and never touches any other repository.

set -euo pipefail

cd "$(dirname "$0")"

REPO="davidpluharik-wq/pcaptally"
DESCRIPTION="Summarize pcap and pcapng captures offline: conversations, TCP health, DNS failures."
TOPICS='{"names":["pcap","pcapng","wireshark","packet-capture","network-analysis","forensics","dns","cli"]}'
TAG="v0.1.0"

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()  { printf '  ok  %s\n' "$*"; }
skip() { printf '  --  %s\n' "$*"; }

say "Checking local repository"
if [ "$(git branch --show-current)" != "main" ] || [ -n "$(git status --porcelain)" ]; then
  echo "  Publish requires main with all changes committed." >&2
  exit 1
fi
EXPECTED_REMOTE="https://github.com/$REPO.git"
if [ "$(git remote get-url --push origin)" != "$EXPECTED_REMOTE" ]; then
  echo "  Expected origin push URL: $EXPECTED_REMOTE" >&2
  exit 1
fi
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  if [ "$(git rev-parse "$TAG^{commit}")" != "$(git rev-parse HEAD)" ]; then
    echo "  $TAG points to a different commit; review the release version before publishing." >&2
    exit 1
  fi
fi

say "Checking authentication"
LOGIN=$(gh api user --jq .login)
if [ "$LOGIN" != "davidpluharik-wq" ]; then
  echo "  Logged in as $LOGIN, expected davidpluharik-wq." >&2
  echo "  Run: gh auth login -h github.com" >&2
  exit 1
fi
ok "authenticated as $LOGIN"

say "Checking the repository exists"
if gh repo view "$REPO" >/dev/null 2>&1; then
  ok "repository exists"
else
  gh repo create "$REPO" --public --description "$DESCRIPTION"
  ok "created public repository $REPO"
fi

say "Pushing main"
git push -u origin main
ok "main pushed"

say "Setting repository metadata"
gh api -X PATCH "repos/$REPO" -f description="$DESCRIPTION" >/dev/null
ok "description set"
gh api -X PUT "repos/$REPO/topics" --input - <<<"$TOPICS" >/dev/null
ok "8 topics set"

say "Tagging $TAG"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  skip "tag $TAG already exists locally"
else
  git tag -a "$TAG" -m "pcaptally 0.1.0"
  ok "tagged $TAG"
fi
git push origin "$TAG"
ok "tag pushed"

say "Creating the release"
if gh release view "$TAG" -R "$REPO" >/dev/null 2>&1; then
  skip "release $TAG already exists"
else
  gh release create "$TAG" --verify-tag -R "$REPO" --title "pcaptally 0.1.0" --notes-file - <<'NOTES'
First release. Read a packet capture with the standard library and answer the four
questions people actually ask about one: who talked, how much, was TCP healthy, did DNS
work.

### Why not tshark

Wireshark is the right tool for dissecting packets, and a bad dependency for a CI image, a
minimal container or a jump host where you may read a capture but not install it. The
questions above are coarse; they should take one command and one pass over the file.
pcaptally reads pcap and pcapng directly (`struct` only, no libpcap) and reports them.

```
$ pcaptally examples/demo.pcap
protocols
proto  frames    bytes
tcp        11  5.3 KiB
udp         7    527 B
icmp        2    116 B

tcp health
  segments              11
  connections            2
  data segments          4
  retransmissions        1   25.0% of data segments
  out of order           0
  resets                 1   9.1% of segments

dns health
  queries                4
  responses              3
  errors                 2   66.7% of responses
    SERVFAIL            1
    NXDOMAIN            1
  unanswered             1   25.0% of queries
```

### Conventions worth knowing

- Bytes are on-wire frame lengths from the capture header, the figure Wireshark shows in
  its conversation view; a frame cut by the snap length still counts its original length.
- Every percentage prints next to its denominator, so a rate cannot be read without
  knowing what it is a rate of.
- Frames that fail to decode are counted and named under "decode problems", never dropped
  silently.
- A simple packet block has no timestamp, so those frames sit at epoch zero rather than
  being given an invented time.

### Verified against Wireshark, not against itself

`scripts/compare_tshark.py` generates a corpus in which each capture contains a named
situation — exact retransmission, partial overlap, out-of-order fill, `NXDOMAIN`,
`SERVFAIL`, `REFUSED`, an unanswered query, IPv6, VLAN tags, a truncated frame — and
compares both tools on the same bytes:

```
804 comparisons, 0 mismatched
```

Field by field: frame length, IP version and addresses, ports, TCP flags, sequence number,
payload length, the exact set of frames Wireshark marks as retransmissions, every DNS
id/name/response/rcode tuple, and per-conversation frame and byte totals. The corpus is
read as pcap, as pcapng written by this project, and as pcapng written by `editcap`.

The retransmission definition in 0.1.0 is Wireshark's, adopted because the first version of
this tool disagreed with it on two frames and Wireshark's rule is the one analysts already
see in their traces: a segment ending at or below the highest sequence end already seen in
its direction is a retransmission, one starting below that mark and extending past it is
out of order.

### Install

```console
git clone https://github.com/davidpluharik-wq/pcaptally.git
cd pcaptally
python -m pip install .
pcaptally examples/demo.pcap
```

Python 3.9+. No third-party runtime dependencies. 97 tests, MIT licensed.
NOTES
  ok "release published"
fi

say "Done"
printf '  repo     https://github.com/%s\n' "$REPO"
printf '  release  https://github.com/%s/releases/tag/%s\n' "$REPO" "$TAG"
printf '  actions  https://github.com/%s/actions\n' "$REPO"
cat <<'NEXT'

Next: wait for CI to finish on Python 3.9, 3.11, 3.13 and 3.14, and for the
differential job against tshark. Once it is green, add this line under the first
heading in README.md and commit:

  [![CI](https://github.com/davidpluharik-wq/pcaptally/actions/workflows/ci.yml/badge.svg)](https://github.com/davidpluharik-wq/pcaptally/actions/workflows/ci.yml)

Only add the badge if the run passed; a red badge is worse than no badge.
NEXT
