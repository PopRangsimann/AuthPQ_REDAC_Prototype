#!/bin/sh
# M1: run params/estimate.py with a pinned lattice-estimator inside the SageMath image.
# Usage: sh params/run_estimator.sh   (from the repository root; needs Docker and git)
set -eu
rm -f params/pqch_params.json   # never leave a stale result in place
ESTIMATOR_COMMIT=67e4e7d7f658b572128c22698a0fb6226e1e8358   # malb/lattice-estimator, 2026-11-27
SAGE_IMAGE=sagemath/sagemath:latest
WORK=$(mktemp -d)
git clone -q https://github.com/malb/lattice-estimator.git "$WORK/lattice-estimator"
git -C "$WORK/lattice-estimator" checkout -q "$ESTIMATOR_COMMIT"
docker run --rm --platform linux/amd64 \
  -e ESTIMATOR_COMMIT="$ESTIMATOR_COMMIT" \
  -v "$WORK/lattice-estimator:/estimator:ro" \
  -v "$(pwd)/params:/params" \
  "$SAGE_IMAGE" sage /params/estimate.py /params/pqch_params.json 2>&1 | tee params/estimate.log
rm -rf "$WORK"
# The pipeline's status is tee's, so check the output file itself.
test -s params/pqch_params.json || { echo "run_estimator: no parameter file written" >&2; exit 1; }
docker image inspect "$SAGE_IMAGE" --format 'sage image: {{.Id}}' >> params/estimate.log
