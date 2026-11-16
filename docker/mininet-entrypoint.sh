#!/usr/bin/env bash
# Arranca Open vSwitch y deja el contenedor vivo; los comandos se lanzan con
# `docker compose exec mininet pgucc ...`. Al recibir SIGTERM (compose down)
# limpia Mininet y para OVS.
set -e
service openvswitch-switch start
parar() {
  mn -c >/dev/null 2>&1 || true
  service openvswitch-switch stop
  exit 0
}
trap parar TERM INT
if [ $# -gt 0 ]; then
  "$@"
  parar
fi
sleep infinity &
wait $!
