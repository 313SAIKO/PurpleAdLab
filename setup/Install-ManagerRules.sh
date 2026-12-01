#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd /var/ossec
test -f etc/ossec.conf
dst=etc/rules/purple_ad.xml
bak=$(mktemp)
had_rule=0
if [ -f "$dst" ]; then cp -p "$dst" "$bak"; had_rule=1; fi
rollback() {
  if [ "$had_rule" = 1 ]; then cp -p "$bak" "$dst"; else rm -f "$dst"; fi
}
trap 'rm -f "$bak"' EXIT
install -m 0640 -o root -g wazuh "$root/detection/purple_ad.xml" "$dst"
if ! bin/wazuh-analysisd -t; then rollback; exit 1; fi
if ! systemctl restart wazuh-manager; then rollback; systemctl restart wazuh-manager; exit 1; fi
systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat
