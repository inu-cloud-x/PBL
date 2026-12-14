#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
export JAVA_HOME=$(find "$ROOT/tools" -maxdepth 1 -type d -name 'jdk-17*' | sort | head -1)
export PATH="$JAVA_HOME/bin:$ROOT/tools/apache-maven-3.9.9/bin:$ROOT/tools/fabric/bin:/usr/local/go/bin:$PATH"
export CG_CONTEXT=kubernetes-admin@kubernetes
export CG_NETWORK_NS=channelguard-fabric
export CG_CLIENT_NS=channelguard-client
export CG_CONTROL_NS=channelguard-system
export FABRIC_CFG_PATH="$ROOT/tools/fabric/config"
cd "$ROOT"
