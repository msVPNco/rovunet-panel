#!/bin/bash
set -eu
export LC_ALL=C

case "${SSH_ORIGINAL_COMMAND-}" in
    'exit 93') printf '%s\n' rovunet-github-ssh-ok; exit 0 ;;
    rovunet-panel-check) ;;
    *) exit 64 ;;
esac

printf 'arch=%s\n' "$(/usr/bin/uname -m)"
panel=/usr/local/bin/rovunet
if [[ -x "$panel" ]]; then
    digest=$(/usr/bin/sha256sum -- "$panel")
    printf 'panel_sha256=%s\n' "${digest%% *}"
    pattern='^rovunet v[0-9][A-Za-z0-9.+-]*( \([0-9a-f]{7,40}\))?$'
    if version=$("$panel" --version 2>&1) && [[ $version =~ $pattern ]]; then
        printf 'panel_version=%s\n' "$version"
    else
        printf 'panel_version=unavailable\n'
    fi
else
    printf 'panel_sha256=unavailable\npanel_version=unavailable\n'
fi

if units=$(/usr/bin/systemctl list-units --all --type=service --plain --no-legend --no-pager 'rovunet-*.service' 'slipgate-*.service' 2>/dev/null); then
    printf '%s\n' "$units" | /usr/bin/awk 'NF && ($1 ~ /^(rovunet|slipgate)-.*\.service$/) { total++; active+=($3=="active"); failed+=($3=="failed") } END { printf "services_total=%d\nservices_active=%d\nservices_failed=%d\n",total,active,failed }'
else
    printf 'services_total=unavailable\nservices_active=unavailable\nservices_failed=unavailable\n'
fi
