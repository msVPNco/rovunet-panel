FROM ubuntu:24.04
RUN apt-get update -o Acquire::Languages=none && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    python3 openssl ca-certificates curl openssh-client openssh-server iproute2 iptables passwd openvpn \
    iputils-ping nftables systemd util-linux procps && rm -rf /var/lib/apt/lists/*
