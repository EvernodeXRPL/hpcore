#!/bin/bash
# Builds the Ubuntu 24.04 HotPocket docker images.
set -euo pipefail

hpcoredir=$(realpath ../..)
img="${IMG:-evernode/hotpocket}"
nodever="${NODE_VERSION:-v20.4.0}"
basefile="Dockerfile.ubt.24.04"
njsfile="Dockerfile.ubt.24.04-njs"

# Prepare build context
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cp "$hpcoredir/build/hpcore" "$hpcoredir/test/bin/"{hpfs,hpws,libblake3.so} "$hpcoredir/evernode-license.pdf" "$tmp/"
strip "$tmp/hpcore"

# Remove the revision component from hp version to make up the image version.
hpversion=$("$tmp/hpcore" version | head -n 1)
imgversion=$(echo "${hpversion% }")

# Ubuntu 24.04 base image
docker build -t "$img:$imgversion-ubt.24.04" -t "$img:latest-ubt.24.04" -f "./$basefile" "$tmp/"
rm -rf "$tmp"/*

# NodeJs image
# Download and place the nodejs binary in the build context.
curl -fsSL -o "$tmp/nodejs.tar.xz" "https://nodejs.org/dist/${nodever}/node-${nodever}-linux-x64.tar.xz"
tar -xvJf "$tmp/nodejs.tar.xz" --strip-components=2 -C "$tmp/" "node-${nodever}-linux-x64/bin/node"
rm -f "$tmp/nodejs.tar.xz"
cp "./$njsfile" "$tmp/"
sed -i "s|evernode/hotpocket:%ver%|${img}:${imgversion}|g" "$tmp/$njsfile"
docker build -t "$img:$imgversion-ubt.24.04-njs.20" -t "$img:latest-ubt.24.04-njs.20" -f "$tmp/$njsfile" "$tmp"
