#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
mvn -f client/pom.xml -Dmaven.repo.local="$ROOT/tools/m2" package dependency:copy-dependencies -DoutputDirectory=target/dependency > results/client-build.log 2>&1
