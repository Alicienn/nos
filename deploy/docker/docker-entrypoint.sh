#!/bin/sh
set -eu

if [ "$#" -eq 0 ]; then
    exec nos-server serve --config /etc/nos/config.yaml --data /var/lib/nos
fi

case "$1" in
    nos-server)
        exec "$@"
        ;;
    -*|serve|help|device|devices|transaction|rollback|history|service|user|packages|python|cluster|file|update|audit)
        exec nos-server "$@"
        ;;
    *)
        exec "$@"
        ;;
esac
