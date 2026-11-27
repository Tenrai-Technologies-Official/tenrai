#!/usr/bin/env bash
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1
. h-manifest.conf

[[ -f $CUSTOM_CONFIG_FILENAME ]] || { echo "missing $CUSTOM_CONFIG_FILENAME, run h-config.sh"; exit 1; }
mkdir -p "$(dirname "$CUSTOM_LOG_BASENAME")"
export LD_LIBRARY_PATH="$PWD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

read -r -a extra < "$CUSTOM_ARGS_FILENAME"
./tenrai-miner --config "$CUSTOM_CONFIG_FILENAME" --api-bind "127.0.0.1:$CUSTOM_API_PORT" \
    --no-color --report-interval 30 "${extra[@]}" 2>&1 | tee --append "$CUSTOM_LOG_BASENAME.log"
