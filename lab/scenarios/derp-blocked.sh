#!/usr/bin/env bash
# derp-blocked (plan 2 DW-4.1): node a behind a NAT that drops all its
# UDP (TCP works) and lan1 on the internet; they reach each other only
# through the DERP relay. The checks are derp-hard.sh's.
set -euo pipefail
DERP_TOPO=blocked
# shellcheck source=lab/scenarios/derp-hard.sh
. "$LAB_DIR/scenarios/derp-hard.sh"
