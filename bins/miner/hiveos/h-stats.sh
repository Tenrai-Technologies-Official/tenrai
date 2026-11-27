#!/usr/bin/env bash
. "$(dirname "${BASH_SOURCE[0]}")/h-manifest.conf"

summary=$(curl -s --max-time 3 "http://127.0.0.1:$CUSTOM_API_PORT/v1/stats")
if [[ -z $summary ]] || ! jq -e . > /dev/null 2>&1 <<< "$summary"; then
    khs=0
    stats=null
else
    khs=$(jq -r '.hashrate_1m / 1000' <<< "$summary")
    stats=$(jq -c '
        [.devices[] | select(.pci_bus != null)] as $gpus
        | {
            hs: [$gpus[].hashrate_1m],
            hs_units: "hs",
            temp: [$gpus[] | .temperature // 0],
            fan: [$gpus[] | .fan // 0],
            bus_numbers: [$gpus[].pci_bus],
            uptime: .uptime_seconds,
            ar: [.accepted, .rejected, .hardware_errors, ([$gpus[].hardware_errors | tostring] | join(";"))],
            algo: .algorithm,
            ver: .version
        }' <<< "$summary")
fi
