#!/bin/bash
# Example program: installs a Debian package. Most of what changes here is
# done by dpkg and apt, not by this script, which is the point of tracing it.
#   sudo logfudge trace -o tree.json -w /usr/bin -w /usr/share/doc \
#        -w /var/lib/dpkg -w /var/log -- bash examples/install_package.sh
set -e
apt-get remove -y -qq tree >/dev/null 2>&1 || true
apt-get install -y -qq tree
tree --version
