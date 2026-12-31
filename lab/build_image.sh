#!/bin/sh
# Build the lab computer image. Needs root, debootstrap and docker.
set -e
OUT="${1:-./rootfs}"
debootstrap --variant=minbase --components=main,universe --include=bash,coreutils,procps,openssh-server,openssh-client,sudo,cron,curl,wget,rsync,zip,gzip,tar,netcat-openbsd,iproute2,net-tools,python3,gcc,libc6-dev,at,gnupg,openssl,xz-utils,passwd,logrotate,git,sqlite3,make,lsof,iputils-ping,file,vim-tiny,libcap2-bin,sshpass,binutils \
  noble "$OUT" http://archive.ubuntu.com/ubuntu
tar -C "$OUT" -c . | docker import - lab-base:1
# --internal and an isolated gateway: no way out, and no way to the host
docker network create --internal --subnet 10.77.0.0/24 -o com.docker.network.bridge.gateway_mode_ipv4=isolated labnet
