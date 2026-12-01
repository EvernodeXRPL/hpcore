#!/bin/bash
# Builds the Ubuntu 24.04 HotPocket docker images (base, Node.js 20 LTS, and Node.js 24 LTS).
set -euo pipefail

hpcoredir=$(realpath ../..)
img="${IMG:-evernode/hotpocket}"
node20ver="${NODE20_VERSION:-v20.20.2}"
node24ver="${NODE24_VERSION:-v24.23.0}"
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

# Helper to build a Node.js image variant on top of the Ubuntu 24.04 base image.
build_njs_image() {
    local major="$1"
    local nver="$2"
    rm -rf "$tmp"/*
    curl -fsSL -o "$tmp/nodejs.tar.xz" "https://nodejs.org/dist/${nver}/node-${nver}-linux-x64.tar.xz"
    tar -xvJf "$tmp/nodejs.tar.xz" --strip-components=2 -C "$tmp/" "node-${nver}-linux-x64/bin/node"
    rm -f "$tmp/nodejs.tar.xz"
    cp "./$njsfile" "$tmp/"
    sed -i "s|evernode/hotpocket:%ver%|${img}:${imgversion}|g" "$tmp/$njsfile"
    docker build \
        -t "$img:$imgversion-ubt.24.04-njs.${major}" \
        -t "$img:latest-ubt.24.04-njs.${major}" \
        -f "$tmp/$njsfile" "$tmp"
}

# Node.js 20 LTS & Node.js 24 LTS images
build_njs_image 20 "$node20ver"
build_njs_image 24 "$node24ver"
