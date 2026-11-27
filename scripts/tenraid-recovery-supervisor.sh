#!/bin/sh
RECOVERY_EXIT_CODE=75
RECOVERY_DELAY_SECONDS=3

log() {
    printf '%s tenraid recovery supervisor: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >&2
}

if [ "$#" -lt 2 ]; then
    printf '%s\n' "Usage: $0 <tenraid> run [tenraid options]" >&2
    exit 64
fi

tenraid=$1
shift

for argument in "$@"; do
    case $argument in
        --reset-db|--reset-db=*)
            printf '%s\n' \
                'Refusing to supervise --reset-db. Reset the database as a separate one-shot command, then start tenraid without --reset-db.' >&2
            exit 64
            ;;
    esac
done

while :; do
    log "starting $tenraid"
    "$tenraid" "$@"
    exit_code=$?

    if [ "$exit_code" -ne "$RECOVERY_EXIT_CODE" ]; then
        log "tenraid exited with code $exit_code; not restarting"
        exit "$exit_code"
    fi

    log "received verified recovery exit $RECOVERY_EXIT_CODE; restarting in $RECOVERY_DELAY_SECONDS seconds"
    sleep "$RECOVERY_DELAY_SECONDS"
done
