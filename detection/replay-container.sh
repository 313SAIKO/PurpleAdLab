#!/usr/bin/env bash
# Runs only inside the disposable replay container.
set -eu
test -f /.dockerenv
cd /var/ossec
cp -a data_tmp/exclusion/var/ossec/etc/. etc/
chown -R wazuh:wazuh etc/lists
cp /lab/detection/purple_ad.xml etc/rules/purple_ad.xml
sed -i 's|<logall_json>no</logall_json>|<logall_json>yes</logall_json>|' etc/ossec.conf
grep -q '<logall_json>yes</logall_json>' etc/ossec.conf
bin/wazuh-db >&2
bin/wazuh-analysisd -t >&2
bin/wazuh-analysisd >&2
framework/python/bin/python3 /lab/detection/replay_engine.py "${1:-all}" || {
    tail -n 30 logs/ossec.log >&2
    exit 1
}
