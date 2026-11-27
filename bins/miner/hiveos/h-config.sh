#!/usr/bin/env bash
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1
. h-manifest.conf

template=${CUSTOM_TEMPLATE:-}
address=${template%%.*}
worker=${WORKER_NAME:-rig}
[[ $template == *.* ]] && worker=${template#*.}
worker=$(printf '%s' "$worker" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-32)
worker=${worker:-rig}
read -r -a urls <<< "${CUSTOM_URL:-}"

if [[ ${urls[0]:-} == http* ]]; then
    jq -n --arg node "${urls[0]}" --arg address "$address" \
        '{"node": $node, "mining-address": $address}' > "$CUSTOM_CONFIG_FILENAME"
else
    jq -n --arg address "$address" --arg worker "$worker" --arg password "${CUSTOM_PASS:-}" \
        '{"mining-address": $address, "worker": $worker, "password": $password, "stratum": $ARGS.positional}' \
        --args "${urls[@]}" > "$CUSTOM_CONFIG_FILENAME"
fi
printf '%s\n' "${CUSTOM_USER_CONFIG:-}" > "$CUSTOM_ARGS_FILENAME"
