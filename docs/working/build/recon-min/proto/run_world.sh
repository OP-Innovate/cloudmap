#!/bin/sh
# Fake credentials only; HOME is a temp dir so ~/.aws is never read.
set -e
B=/tmp/claude-1000/-mnt-c-Users-miace-Desktop-personalProjects-cloudmap/366df38c-3f7a-42e1-bfb8-df6a21bac69c/scratchpad
cd "$B/build/recon-min/proto"
env -i PATH=/usr/bin:/bin HOME="$PWD/out/home" \
  AWS_ACCESS_KEY_ID=testing AWS_SECRET_ACCESS_KEY=testing AWS_SESSION_TOKEN=testing \
  AWS_DEFAULT_REGION=us-east-1 AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null \
  MOTO_ACCOUNT_ID=111100001111 \
  "$B/motoenv/bin/python" -W ignore world/build_world.py out/world.json
