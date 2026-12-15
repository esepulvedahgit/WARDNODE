#!/usr/bin/env bash
# WardNode — libera los puertos que necesita el stack (80, 443 y 5000).
#
# El proxy WAF escucha en 80/443 y la consola en 5000. Si otro servicio del host
# (nginx, apache2, caddy…) u otro contenedor Docker ya ocupa uno de esos puertos,
# el contenedor de WardNode no puede arrancar.
#
# Para cada puerto ocupado por algo ajeno a WardNode:
#   - contenedor Docker  → docker stop + restart=no (no vuelve tras un reinicio)
#   - servicio systemd   → systemctl stop + disable
#   - otro proceso       → no se toca: se informa y se sale con error
# Los contenedores wardnode-* (incluido el proxy en network_mode host) se ignoran.
#
# Uso:
#   sudo bash scripts/free-ports.sh            # pide confirmación antes de detener
#   sudo bash scripts/free-ports.sh --yes      # sin confirmación (o WARDNODE_FREE_PORTS=yes)
#   bash scripts/free-ports.sh --check         # solo informa; sale con 1 si hay conflictos
#
# Puertos a revisar: WARDNODE_PORTS="80 443 5000" (por defecto).
set -euo pipefail

PORTS="${WARDNODE_PORTS:-80 443 5000}"
MODE="stop"
ASSUME_YES="${WARDNODE_FREE_PORTS:-no}"

for arg in "$@"; do
  case "$arg" in
    --check) MODE="check" ;;
    --yes|-y) ASSUME_YES="yes" ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    *) echo "Argumento desconocido: $arg" >&2; exit 2 ;;
  esac
done

is_wardnode_container() { [[ "$1" == wardnode-* || "$1" == wardnode_* ]]; }

# Contenedores (no WardNode) que publican el puerto con -p / ports:.
containers_on_port() {
  command -v docker >/dev/null 2>&1 || return 0
  docker ps --filter "publish=$1" --format '{{.Names}}' 2>/dev/null | while read -r name; do
    [[ -n "$name" ]] && ! is_wardnode_container "$name" && echo "$name"
  done
}

# PIDs que escuchan en el puerto (TCP, IPv4 e IPv6).
pids_on_port() {
  ss -ltnpH "sport = :$1" 2>/dev/null | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u
}

# Dueño de un PID: "container:<nombre>", "unit:<servicio>" o "pid:<pid>:<comando>".
owner_of_pid() {
  local pid="$1" unit comm cid name
  unit="$(ps -o unit= -p "$pid" 2>/dev/null | tr -d ' ')"
  comm="$(ps -o comm= -p "$pid" 2>/dev/null | tr -d ' ')"
  # Id del contenedor: de la unidad systemd (driver systemd) o, si no, del
  # cgroup del proceso (driver cgroupfs).
  cid=""
  if [[ "$unit" =~ ^docker-([0-9a-f]{12,})\.scope$ ]]; then
    cid="${BASH_REMATCH[1]}"
  elif [[ -r "/proc/$pid/cgroup" ]]; then
    cid="$(grep -oE '[0-9a-f]{64}' "/proc/$pid/cgroup" 2>/dev/null | head -1 || true)"
  fi
  if [[ "$comm" == "docker-proxy" ]]; then
    echo "docker-proxy"   # puerto publicado: lo resuelve containers_on_port
  elif [[ -n "$cid" ]]; then
    name="$(docker inspect --format '{{.Name}}' "$cid" 2>/dev/null | sed 's|^/||')"
    echo "container:${name:-$cid}"   # contenedor con network_mode host
  elif [[ -n "$unit" && "$unit" == *.service ]]; then
    echo "unit:$unit"
  else
    echo "pid:$pid:${comm:-?}"
  fi
}

declare -A STOP_CONTAINERS=() STOP_UNITS=()
UNKNOWN=()

# Añade el puerto a la lista de un contenedor/servicio sin repetirlo
# (nginx tiene varios workers escuchando en el mismo puerto).
add_container() { [[ " ${STOP_CONTAINERS[$1]:-} " == *" $2 "* ]] || STOP_CONTAINERS["$1"]+="$2 "; }
add_unit()      { [[ " ${STOP_UNITS[$1]:-} " == *" $2 "* ]]      || STOP_UNITS["$1"]+="$2 "; }

for port in $PORTS; do
  while read -r c; do
    [[ -n "$c" ]] && add_container "$c" "$port"
  done < <(containers_on_port "$port")

  while read -r pid; do
    [[ -z "$pid" ]] && continue
    owner="$(owner_of_pid "$pid")"
    case "$owner" in
      docker-proxy) ;;
      container:*)
        name="${owner#container:}"
        is_wardnode_container "$name" || add_container "$name" "$port"
        ;;
      unit:docker.service|unit:containerd.service) ;;
      unit:*) add_unit "${owner#unit:}" "$port" ;;
      *) UNKNOWN+=("puerto $port → ${owner#pid:}") ;;
    esac
  done < <(pids_on_port "$port")
done

if [[ ${#STOP_CONTAINERS[@]} -eq 0 && ${#STOP_UNITS[@]} -eq 0 && ${#UNKNOWN[@]} -eq 0 ]]; then
  echo "    OK — puertos libres o en uso por WardNode: ${PORTS}"
  exit 0
fi

echo "    Puertos ocupados por servicios ajenos a WardNode:"
for c in "${!STOP_CONTAINERS[@]}"; do
  echo "      - contenedor ${c} (puertos: ${STOP_CONTAINERS[$c]% })"
done
for u in "${!STOP_UNITS[@]}"; do
  echo "      - servicio ${u} (puertos: ${STOP_UNITS[$u]% })"
done
for x in "${UNKNOWN[@]}"; do
  echo "      - proceso sin servicio: ${x}"
done

if [[ "$MODE" == "check" ]]; then
  echo "    Libéralos antes de desplegar: sudo bash scripts/free-ports.sh" >&2
  exit 1
fi

if [[ ${#UNKNOWN[@]} -gt 0 ]]; then
  echo "    ERROR: hay procesos que no pertenecen a un servicio ni a un contenedor." >&2
  echo "           Deténlos a mano (lsof -i :PUERTO) y vuelve a ejecutar el despliegue." >&2
  exit 1
fi

if [[ $EUID -ne 0 ]]; then
  echo "    ERROR: hace falta root para detener servicios y contenedores." >&2
  exit 1
fi

if [[ "${ASSUME_YES,,}" != "yes" ]]; then
  if [[ ! -t 0 ]] && ! exec < /dev/tty 2>/dev/null; then
    echo "    ERROR: no hay terminal para confirmar. Usa --yes o WARDNODE_FREE_PORTS=yes." >&2
    exit 1
  fi
  echo ""
  echo "    Se detendrán y deshabilitarán. Lo que sirvan dejará de estar disponible."
  read -rp "    → ¿Continuar? [s/N]: " answer
  if ! [[ "${answer,,}" =~ ^(s|si|sí|y|yes)$ ]]; then
    echo "    Cancelado. WardNode no puede arrancar con esos puertos ocupados." >&2
    exit 1
  fi
fi

for c in "${!STOP_CONTAINERS[@]}"; do
  docker update --restart=no "$c" >/dev/null 2>&1 || true
  docker stop "$c" >/dev/null
  echo "    Detenido el contenedor ${c} (restart=no)."
done
for u in "${!STOP_UNITS[@]}"; do
  systemctl stop "$u"
  systemctl disable "$u" >/dev/null 2>&1 || true
  echo "    Detenido y deshabilitado ${u}. Para restaurarlo: systemctl enable --now ${u}"
done

# Comprobación final: ningún puerto debe seguir ocupado por algo ajeno.
sleep 1
exec bash "$0" --check
