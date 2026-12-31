#!/bin/bash
# Download the public rules and lists this project uses, in the exact versions our numbers come from.
#   tools/fetch_rules.sh ../rules            (about 500 MB on disk, 1 to 15 minutes)
#   LATEST=1 tools/fetch_rules.sh ../rules   (today's versions instead. Your numbers will differ a little)
# The list of rule collections comes from Michael Haag's setup guide: https://github.com/MHaggis/Security-Detections-MCP#getting-detection-content
# Everything is downloaded straight from its makers. Nothing in these folders is run while downloading. Each one keeps its own license, see THIRD_PARTY.md.
set -e
D=${1:?give a folder, for example ../rules}; mkdir -p "$D"; cd "$D"
get() {   # name, address, commit, folders to keep
  local n=$1 url=$2 sha=$3; shift 3
  [ -e "$n" ] && { echo "$n is already here"; return; }
  echo "== $n"
  git init -q "$n.part"; git -C "$n.part" remote add origin "$url"; git -C "$n.part" config remote.origin.promisor true; git -C "$n.part" config remote.origin.partialclonefilter blob:none
  git -C "$n.part" sparse-checkout set --no-cone "$@"
  git -C "$n.part" fetch -q --depth 1 --filter=blob:none origin "$([ -n "$LATEST" ] && echo HEAD || echo "$sha")"
  git -C "$n.part" checkout -q FETCH_HEAD; mv "$n.part" "$n"
}
get sigma            https://github.com/SigmaHQ/sigma                    7421f5e4ffa9edc630c54fcd7dd34c57203ac1c8 '/rules*/' '/LICENSE*'
get detection-rules  https://github.com/elastic/detection-rules          ac02ecf0d4129ee9aacb4d547982ae06c8d5435a '/rules/' '/rules_building_block/' '/LICENSE*'
get security_content https://github.com/splunk/security_content          f6a6e4210c8d88053c8a3d9c0fcadb25db1213ba '/detections/' '/stories/' '/LICENSE*'
get kql-bertjanp     https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules 82f52292bebe08384a7d7d0fc811a25a45aa306f '/*'
get kql-jkerai1      https://github.com/jkerai1/KQL-Queries              e3893fbb2e6fe44b92cbd7e9aff4dd4c9a07b7d0 '/*'
get sublime-rules    https://github.com/sublime-security/sublime-rules   b4ce28960baffc12e33682bdcdf456fe2b576243 '/detection-rules/' '/LICENSE*'
get delivr-detections https://github.com/delivr-to/detections            f85e1d0c477cbf4689d1cfe4a80049c465673b23 '/sublime-rules/' '/README*' '/LICENSE*'
get cql-hub          https://github.com/ByteRay-Labs/Query-Hub           b28f6add2cbd022950a7594abe124dc6ea6587a0 '/queries/' '/LICENSE*'
get lolrmm           https://github.com/magicsword-io/LOLRMM             080b33950dfcbb52fcbcc107d3db60cd392326f0 '/yaml/' '/LICENSE*'
get atomic-red-team  https://github.com/redcanaryco/atomic-red-team      a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6 '/atomics/' '/LICENSE*'
get attack-stix-data https://github.com/mitre-attack/attack-stix-data    1a83e72713353005cd271abcf6a7ff18dae2e80f '/enterprise-attack/enterprise-attack.json' '/LICENSE*'
du -sh ./*
