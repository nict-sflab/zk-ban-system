#!/bin/bash
set -e

IF="enp0s20f0u4i1"
IFB="ifb_usb"

DELAY="12ms"

sudo modprobe ifb
sudo modprobe sch_netem

sudo ip link add name "$IFB" type ifb
sudo ip link set "$IFB" up

cleanup() {
    sudo tc qdisc del dev "$IF" root 2>/dev/null || true
    sudo tc qdisc del dev "$IF" ingress 2>/dev/null || true
    sudo ip link delete "$IFB" 2>/dev/null || true
}
trap cleanup EXIT

# Upload: 13.99 Mbps
sudo tc qdisc replace dev "$IF" root handle 1: \
    htb default 10

sudo tc class replace dev "$IF" parent 1: classid 1:10 \
    htb rate 13.99mbit ceil 13.99mbit burst 256kb

sudo tc qdisc replace dev "$IF" parent 1:10 handle 10: \
    netem delay "$DELAY"

# Download: 110.41 Mbps
sudo tc qdisc replace dev "$IFB" root handle 2: \
    htb default 10

sudo tc class replace dev "$IFB" parent 2: classid 2:10 \
    htb rate 110.41mbit ceil 110.41mbit burst 256kb

sudo tc qdisc replace dev "$IFB" parent 2:10 handle 20: \
    netem delay "$DELAY"

sudo tc qdisc add dev "$IF" handle ffff: ingress

sudo tc filter add dev "$IF" parent ffff: \
    protocol all matchall \
    action mirred egress redirect dev "$IFB"

echo "Network shaping enabled"
echo "Download: 110.41 Mbps"
echo "Upload:   13.99 Mbps"
echo "Added RTT: approximately 24 ms"

read -r -p "Press Enter to reset..."