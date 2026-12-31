#!/bin/bash
# Download the public recordings used here (about 6 GB). Everything is treated as data; nothing in it is run.
#   tools/fetch_recordings.sh /path/to/recordings
set -e
D=${1:?give a folder}; H=$(cd "$(dirname "$0")" && pwd); mkdir -p "$D/zenodo"
[ -d "$D/OTRF_Security-Datasets" ] || git clone --depth 1 https://github.com/OTRF/Security-Datasets "$D/OTRF_Security-Datasets"
cd "$D/zenodo"
python3 -I "$H/fetch_zenodo.py" 18861762 cam-lds '^scenario_' --trim              # CAM-LDS, CC BY 4.0
python3 -I "$H/fetch_zenodo.py" 19810174 attackmate-eval 'zip$' --trim            # AttackMate evaluation, CC BY 4.0
python3 -I "$H/fetch_zenodo.py" 8263181 8263181                                   # AIT Alert Data Set, CC BY 4.0
python3 -I "$H/fetch_zenodo.py" 24059589 tracee-art-caldera                       # Tracee-ATT&CK, CC BY 4.0
python3 -I "$H/fetch_zenodo.py" 17256954 casinolimit '^(syslogs|syslogs_labels).zip$'   # CasinoLimit, CC BY 4.0
