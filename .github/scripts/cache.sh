#!/usr/bin/env bash
# The binary cache's part of a release, with a token of GitHub that the cache
# takes from release.yml on `main` alone:
#   cache.sh check              fails unless the cache lets this run write
#   cache.sh upload SYSTEM PATH uploads the store path as a candidate
#   cache.sh pin SYSTEM PATH    makes it the newest release
# What no pin names goes away some time after its upload. A candidate has a pin
# of its own, so that one that does not boot takes no release's place.
# `epitaph-os-SYSTEM` is the newest release, and three more pins hold those
# before it.
set -euo pipefail

: "${NIKS3_BIN:?}" "${NIKS3_SERVER_URL:?}" "${NIKS3_AUTH_TOKEN_SCRIPT:?the cache gave no way to get a token}"
auth=(--server-url "$NIKS3_SERVER_URL" --auth-token-script "$NIKS3_AUTH_TOKEN_SCRIPT")

# Each request asks GitHub for a token first. All of them may be repeated: an
# upload leaves out what the cache has, and a pin gets the same path again.
retry() {
  local attempt
  for attempt in 1 2 3; do
    if "$@"; then
      return 0
    fi
    [ "$attempt" = 3 ] || sleep $((attempt * 15))
  done
  echo "failed three times: $*" >&2
  return 1
}

pins() {
  retry "$NIKS3_BIN" pins list "${auth[@]}" --json
}

case ${1:-} in
  check)
    pins > /dev/null
    ;;
  upload)
    retry "$NIKS3_BIN" push "${auth[@]}" --pin "epitaph-os-$2.candidate" "$3"
    # Anybody can fetch it now.
    retry nix path-info --refresh --store "$NIKS3_SERVER_URL" "$3"
    ;;
  pin)
    newest=epitaph-os-$2
    # The release that is the newest so far takes a free place, or that of the
    # oldest one. A run that is repeated finds it in one already.
    before=$(pins | jq --raw-output --arg newest "$newest" --arg path "$3" '
      (. // []) as $pins
      | [range(1; 4) | "\($newest).revision-\(.)"] as $places
      | [$pins[] | select(.name | IN($places[]))] as $kept
      | $pins[]
      | select(.name == $newest and .store_path != $path)
      | .store_path as $last
      | select(all($kept[]; .store_path != $last))
      | (($places - [$kept[].name])[0] // ($kept | min_by(.updated_at).name)) + " " + $last')
    if [ -n "$before" ]; then
      retry "$NIKS3_BIN" pins create "${auth[@]}" "${before%% *}" "${before#* }"
    fi
    retry "$NIKS3_BIN" pins create "${auth[@]}" "$newest" "$3"
    ;;
  *)
    echo "usage: cache.sh check | upload SYSTEM PATH | pin SYSTEM PATH" >&2
    exit 64
    ;;
esac
