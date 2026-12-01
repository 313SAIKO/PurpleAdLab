#!/usr/bin/env bash
set -euo pipefail
role=${1:?use WAZUH or ATTACKER}
nic=${2:?supply the internal NIC from ip -br link}
[[ $(id -u) = 0 && -d /sys/class/net/"$nic" && "$nic" != lo ]]
[[ $(find /sys/class/net -mindepth 1 -maxdepth 1 ! -name lo | wc -l) = 1 ]] || { echo 'Expected one guest NIC'; exit 1; }
[[ -z $(ip route show default) && -z $(ip -6 route show default) ]] || { echo 'Unexpected default route'; exit 1; }
case "$role" in
  WAZUH)
    systemctl is-active --quiet systemd-networkd
    mkdir -p /etc/systemd/network
    cat > /etc/systemd/network/01-purple-ad.network <<EOF
[Match]
Name=$nic
[Network]
Address=192.0.2.30/24
DNS=192.0.2.10
DHCP=no
IPv6AcceptRA=no
EOF
    networkctl reload
    networkctl reconfigure "$nic"
    ;;
  ATTACKER)
    if ! nmcli connection show PurpleAD >/dev/null 2>&1; then
      nmcli connection add type ethernet ifname "$nic" con-name PurpleAD
    fi
    nmcli connection modify PurpleAD ipv4.method manual ipv4.addresses 192.0.2.50/24 ipv4.gateway "" ipv4.dns 192.0.2.10 ipv4.never-default yes ipv6.method disabled connection.autoconnect-priority 100
    nmcli connection up PurpleAD
    ;;
  *) echo 'Unknown role'; exit 1 ;;
esac
hostnamectl set-hostname "$(echo "$role" | tr '[:upper:]' '[:lower:]')"
timedatectl set-timezone UTC
ip -br address show dev "$nic"
ip route
