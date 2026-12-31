#!/bin/bash
# Is this computer ready for the lab? Changes nothing.
ok=0; bad=0
t() { if eval "$2" >/dev/null 2>&1; then echo "  ok       $1"; ok=$((ok+1)); else echo "  MISSING  $1   ->  $3"; bad=$((bad+1)); fi; }
echo "For everything:"
t "Python 3.11 or newer"            'python3 -c "import sys; assert sys.version_info >= (3, 11)"'  "install a newer Python"
t "the Python packages"             'python3 -c "import yaml, sigma, eql, sigma.backends.sqlite, sigma.pipelines.sysmon, sigma.pipelines.windows"' "pip install -r requirements.txt"
t "git"                             'command -v git'                       "sudo apt install git"
echo "To run the sealed lab (Linux only):"
t "Linux"                           '[ "$(uname)" = Linux ]'               "use a virtual machine or WSL 2"
t "Docker answers"                  'sudo -n docker info || docker info'   "sudo apt install docker.io, then: sudo systemctl start docker"
t "strace"                          'command -v strace'                    "sudo apt install strace"
t "debootstrap"                     'command -v debootstrap || sudo -n which debootstrap || [ -x /usr/sbin/debootstrap ]' "sudo apt install debootstrap"
t "the lab image"                   'sudo -n docker image inspect lab-base:1 || docker image inspect lab-base:1' "sudo lab/build_image.sh (step 4)"
echo "To ask Michael Haag's server:"
t "Node.js 20 or newer"             'node -e "process.exit(+process.versions.node.split(\".\")[0] >= 20 ? 0 : 1)"' "https://nodejs.org"
echo; echo "$ok ready, $bad missing. You only need the parts you want to use."
