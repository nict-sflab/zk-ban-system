#!/bin/bash
set -e

IF="lo"
PORT="8080"

DELAY="12ms"
UPLOAD="13.99mbit"
DOWNLOAD="110.41mbit"

sudo modprobe sch_netem

# 1:1 通常通信
# 1:2 Android -> PC
# 1:3 PC -> Android
sudo tc qdisc add dev "$IF" root handle 1: \
    prio bands 3 \
    priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0

cleanup() {
    sudo tc qdisc del dev "$IF" root 2>/dev/null || true
}
trap cleanup EXIT

# Upload: Android -> PC
sudo tc qdisc add dev "$IF" parent 1:2 handle 20: \
    netem delay "$DELAY" rate "$UPLOAD"

# Download: PC -> Android
sudo tc qdisc add dev "$IF" parent 1:3 handle 30: \
    netem delay "$DELAY" rate "$DOWNLOAD"

# IPv4 / IPv6
PRIO=10

for PROTO in ip ipv6; do
    sudo tc filter add dev "$IF" parent 1: \
        protocol "$PROTO" prio "$PRIO" \
        flower ip_proto tcp dst_port "$PORT" \
        flowid 1:2

    PRIO=$((PRIO + 1))

    sudo tc filter add dev "$IF" parent 1: \
        protocol "$PROTO" prio "$PRIO" \
        flower ip_proto tcp src_port "$PORT" \
        flowid 1:3

    PRIO=$((PRIO + 1))
done

echo "Network shaping enabled"
echo "Download: 110.41 Mbps"
echo "Upload:   13.99 Mbps"
echo "Added RTT: approximately 24 ms"

read -r -p "Press Enter to reset..."