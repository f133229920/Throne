#!/bin/bash
set -e

rm -rf $DEST
mkdir -p $DEST

#### copy exe ####
cp $GITHUB_WORKSPACE/build/ThroneMQ.exe $DEST
cp $GITHUB_WORKSPACE/build/ThroneMQ.pdb $DEST || true

source "$(dirname "$0")/extract_core_artifact.sh"
