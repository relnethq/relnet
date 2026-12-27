#!/usr/bin/env bash
# Sign and publish the draft release that .github/workflows/release.yml left
# on GitHub. Run it on the machine that has the signing key:
#
#   scripts/publish-release.sh -k KEYFILE vX.Y.Z
#
# It downloads the draft, checks that the workflow of this repository built
# it from that tag (attestation), builds the tag again here and compares (the
# build is reproducible: the runner is not trusted), signs manifest.json,
# checks the signature with the keys the release carries, uploads it and,
# after asking, publishes. Nothing is published if any step fails.
# The build runs npm's code: keep the key on a disk that is not connected
# until the script asks for it.
# Env: REPO (default relnethq/relnet), GH_TOKEN (gh's own login otherwise).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
REPO=${REPO:-relnethq/relnet}

die() { echo "publish-release: $*" >&2; exit 1; }
step() { echo "==> $*" >&2; }
usage() { echo "usage: $0 -k KEYFILE vX.Y.Z" >&2; exit 2; }

key=''
while getopts k:h opt; do
	case $opt in
	k) key=$OPTARG ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))
[ $# -eq 1 ] && [ -n "$key" ] || usage
version=$1
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "$version is not vX.Y.Z"

tmp=$(mktemp -d)
cleanup() {
	git -C "$ROOT" worktree remove --force "$tmp/src" 2>/dev/null || true
	rm -rf "$tmp"
}
trap cleanup EXIT

step "the draft of $version in $REPO"
[ "$(gh release view "$version" -R "$REPO" --json isDraft --jq .isDraft)" = true ] || die "$version is not a draft: already published?"
[ -n "$(gh release view "$version" -R "$REPO" --json body --jq .body | tr -d '[:space:]')" ] || die "the draft has no notes: write what changes (gh release edit $version -R $REPO --notes-file FILE); relnet.dev/changelog shows them"
gh release download "$version" -R "$REPO" -D "$tmp/draft"
rm -f "$tmp/draft/manifest.json.sig" # of an earlier try: made again below

step "the same commit here and on GitHub"
commit=$(git -C "$ROOT" rev-parse --verify --quiet "refs/tags/$version^{commit}") || die "no tag $version here: git fetch --tags"
remote=$(gh api "repos/$REPO/commits/$version" --jq .sha)
[ "$commit" = "$remote" ] || die "tag $version is $commit here and $remote on GitHub"

step "built by release.yml from that commit"
for f in "$tmp"/draft/*; do
	gh attestation verify "$f" -R "$REPO" --signer-workflow "$REPO/.github/workflows/release.yml" \
		--source-ref "refs/tags/$version" --source-digest "$commit" >/dev/null || die "$(basename "$f"): no valid attestation"
done

step "building it again here"
git -C "$ROOT" worktree add --quiet --detach "$tmp/src" "$commit"
"$tmp/src/scripts/build-release.sh" -o "$tmp/local" "$version" 2>"$tmp/build.log" || { cat "$tmp/build.log" >&2; die "the build failed"; }
"$tmp/src/scripts/release-assets.sh" "$tmp/local" "$version"
for f in install.sh latest; do
	diff "$tmp/local/$f" "$tmp/draft/$f" >&2 || die "GitHub's $f is not the one this tag builds: NOT signing"
done
diff "$tmp/local/SHA256SUMS" "$tmp/draft/SHA256SUMS" >&2 || die "GitHub's binaries are not the ones this tag builds: NOT signing"

step "signing"
if [ ! -r "$key" ]; then
	printf 'Connect the disk with %s and press Enter ' "$key" >&2
	read -r _
fi
[ -r "$key" ] || die "cannot read the key file $key"
# sign also compares every downloaded binary with the manifest it signs.
(cd "$tmp/src" && go build -o "$tmp/relnet" ./cmd/relnet)
"$tmp/relnet" release sign -key "$key" "$tmp/draft"
"$tmp/relnet" release verify "$tmp/draft" || die "agents would refuse this release: the key is not in internal/buildinfo/releasekey.go"
gh release upload "$version" -R "$REPO" --clobber "$tmp/draft/manifest.json.sig"

printf 'Publish %s in %s? It cannot be changed afterwards. [y/N] ' "$version" "$REPO" >&2
read -r answer
[ "$answer" = y ] || die "left as a draft, signed; run this again to publish it"
gh release edit "$version" -R "$REPO" --draft=false --latest
