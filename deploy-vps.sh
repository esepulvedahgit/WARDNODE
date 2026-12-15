#!/usr/bin/env bash
# WardNode — despliegue en el VPS (uso manual o CD).
#
#   [1/3] Carga las imágenes propias desde los tarballs (si están presentes).
#          En pipelines CD/registry sin tarballs, este paso se omite limpiamente.
#   [2/3] Precarga las imágenes de terceros (OBS + CrowdSec).
#   [3/3] Comprueba que 80/443/5000 no los ocupe nada ajeno a WardNode (si es
#          así, se detiene sin tocar nada: libéralos con scripts/free-ports.sh)
#          y levanta el stack COMPLETO de una vez: console, proxy, db, redis,
#          docker-proxy, alloy, loki, prometheus, nginx-exporter, grafana,
#          crowdsec y crowdsec-bouncer. Ningún contenedor se levanta desde el
#          panel; lo único que se activa desde la consola es WardNode WF (agente
#          UFW del host, que no es un contenedor).
#          Después reconcilia la bouncer key de CrowdSec (idempotente).
#
# Idempotente — re-ejecutarlo no re-descarga capas ya presentes ni reinicia
# contenedores que no hayan cambiado.
#
# Variables de entorno (override para CD / entornos no estándar):
#   COMPOSE_FILE  ruta al docker-compose de producción  (default: docker-compose.vps.yml)
#   ENV_FILE      ruta al archivo de variables de entorno (default: .env.prod)
#
# Uso:
#   bash deploy-vps.sh
#   COMPOSE_FILE=docker-compose.custom.yml ENV_FILE=.env.staging bash deploy-vps.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.vps.yml}"
ENV_FILE="${ENV_FILE:-.env.prod}"

# Tarballs de imágenes propias generados por scripts/build-prod.sh.
TARBALLS=(
  wardnode-console.tar.gz
  wardnode-proxy.tar.gz
  wardnode-crowdsec-bouncer.tar.gz
)

# Servicios de terceros a descargar, por nombre de servicio (no por tag de imagen).
# Usando nombres de servicio, el comando es estable aunque se actualicen las versiones
# en docker-compose.vps.yml. crowdsec-bouncer se excluye: es imagen propia (tarball).
THIRD_PARTY_SERVICES=(
  alloy
  loki
  grafana
  prometheus
  nginx-exporter
  crowdsec
)

# Archivo de log SSH que CrowdSec monta solo-lectura. Si no existe en el host
# (Debian 12+ sin rsyslog), Docker crearía un DIRECTORIO con ese nombre.
SSH_AUTH_LOG=/var/log/auth.log

# Función wrapper: siempre pasa --env-file y -f para que la interpolación
# de variables del compose (p.ej. GRAFANA_ADMIN_PASSWORD) funcione desde el host.
dc() { docker compose --env-file "$ENV_FILE" -f "$COMPOSE_FILE" "$@"; }

# ── Validaciones previas ───────────────────────────────────────────────────────
if [ ! -f "$COMPOSE_FILE" ]; then
  echo "ERROR: no se encontró el archivo compose '$COMPOSE_FILE' en $SCRIPT_DIR" >&2
  echo "       Asegúrate de ejecutar el script desde el directorio del proyecto." >&2
  exit 1
fi

if [ ! -f "$ENV_FILE" ]; then
  echo "ERROR: no se encontró '$ENV_FILE'" >&2
  echo "       Copia .env.prod.example a .env.prod y edita los valores." >&2
  exit 1
fi

# Bouncer key de CrowdSec: CrowdSec arranca con el stack, así que la key debe
# existir antes del `up`. Si falta (instalación nueva o actualización desde la
# versión que la generaba desde el panel), se genera aquí y se guarda en el env file.
_bouncer_key=$(grep -E "^WARDNODE_DDOS_BOUNCER_KEY=" "$ENV_FILE" 2>/dev/null | cut -d= -f2- | tr -d '"'"'"' ' || true)
if [ -z "$_bouncer_key" ]; then
  _bouncer_key=$(openssl rand -hex 32)
  if grep -qE "^WARDNODE_DDOS_BOUNCER_KEY=" "$ENV_FILE"; then
    sed -i "s|^WARDNODE_DDOS_BOUNCER_KEY=.*|WARDNODE_DDOS_BOUNCER_KEY=${_bouncer_key}|" "$ENV_FILE"
  else
    printf '\nWARDNODE_DDOS_BOUNCER_KEY=%s\n' "$_bouncer_key" >> "$ENV_FILE"
  fi
  echo "==> Generada WARDNODE_DDOS_BOUNCER_KEY en $ENV_FILE (bouncer CrowdSec)."
fi
unset _bouncer_key

# Verificar que las variables obligatorias están definidas y no vacías en el env file.
# Esto evita arrancar el stack con secretos en blanco o valores de ejemplo.
_check_env_var() {
  local var="$1"
  local val
  val=$(grep -E "^${var}=" "$ENV_FILE" 2>/dev/null | cut -d= -f2- | tr -d '"'"'"' ')
  if [ -z "$val" ] || grep -qiE "^(CAMBIAR|change-me|placeholder|YOUR_|TU_|<|>)" <<< "$val"; then
    echo "ERROR: '$var' no está definida o sigue con valor de ejemplo en '$ENV_FILE'." >&2
    echo "       Edita el archivo antes de desplegar." >&2
    return 1
  fi
}

required_vars=(
  SECRET_KEY
  WARDNODE_SECRET_KEY
  DATABASE_URL
  POSTGRES_PASSWORD
  GRAFANA_ADMIN_PASSWORD
  GRAFANA_DB_USER
  GRAFANA_DB_PASSWORD
  WARDNODE_DDOS_BOUNCER_KEY
)

echo "==> Verificando variables obligatorias en $ENV_FILE..."
all_ok=true
for var in "${required_vars[@]}"; do
  if ! _check_env_var "$var"; then
    all_ok=false
  fi
done
if [ "$all_ok" != "true" ]; then
  exit 1
fi
echo "    OK — todas las variables obligatorias están definidas."

# Symlink .env → .env.prod para que cualquier `docker compose` manual en el VPS
# funcione sin --env-file. (.env está en .gitignore — no se commitea.)
if [ "$ENV_FILE" = ".env.prod" ] && [ ! -L ".env" ]; then
  ln -sf .env.prod .env
  echo "    Creado .env → .env.prod (alias para comandos manuales de docker compose)."
fi

# ── [1/3] Cargar imágenes propias ─────────────────────────────────────────────
echo "==> [1/3] Cargando imágenes propias desde tarballs (si están presentes)..."
loaded=0
for tb in "${TARBALLS[@]}"; do
  if [ -f "$tb" ]; then
    echo "    docker load -i $tb"
    docker load -i "$tb"
    loaded=$((loaded + 1))
  fi
done
if [ "$loaded" -eq 0 ]; then
  echo "    (no se encontraron tarballs; se asumen imágenes ya presentes o vía registry/CD)"
fi

# ── [2/3] Precargar imágenes de terceros ──────────────────────────────────────
echo ""
echo "==> [2/3] Descargando imágenes de terceros (OBS + CrowdSec)..."
dc pull "${THIRD_PARTY_SERVICES[@]}"

# ── [3/3] Levantar el stack completo ──────────────────────────────────────────
echo ""
if [ ! -e "$SSH_AUTH_LOG" ]; then
  # Evita que Docker cree un directorio en su lugar al montar el bind de CrowdSec.
  install -m 640 -o root -g adm /dev/null "$SSH_AUTH_LOG" 2>/dev/null \
    || install -m 640 /dev/null "$SSH_AUTH_LOG"
  echo "    Creado $SSH_AUTH_LOG vacío (CrowdSec también lee SSH desde journald)."
fi

echo "==> [3/3] Comprobando los puertos 80, 443 y 5000..."
if ! bash "$SCRIPT_DIR/scripts/free-ports.sh" --check; then
  echo "ERROR: el proxy WAF (80/443) y la consola (5000) no podrían arrancar." >&2
  echo "       Libera los puertos con: sudo bash scripts/free-ports.sh" >&2
  exit 1
fi

echo "==> [3/3] Levantando el stack completo (incluye Grafana y CrowdSec)..."
dc up -d

# ── Reconciliar la bouncer key en CrowdSec ────────────────────────────────────
# docker_start.sh solo registra el bouncer 'wardnode' si NO existe; si ya existía
# con otra key (instalación previa), el bouncer quedaría en bucle de 403.
# delete + add con la key actual es idempotente. La key se lee del entorno del
# propio contenedor (BOUNCER_KEY_wardnode), nunca pasa por la línea de comandos
# del host.
echo ""
echo "==> Reconciliando la bouncer key de CrowdSec..."
cs_ok=false
for _ in $(seq 1 30); do
  if docker exec wardnode-crowdsec cscli lapi status >/dev/null 2>&1; then
    cs_ok=true
    break
  fi
  sleep 3
done
if [ "$cs_ok" = "true" ]; then
  docker exec wardnode-crowdsec cscli bouncers delete wardnode >/dev/null 2>&1 || true
  if docker exec wardnode-crowdsec sh -c 'exec cscli bouncers add wardnode --key "$BOUNCER_KEY_wardnode"' >/dev/null; then
    dc restart crowdsec-bouncer >/dev/null
    echo "    OK — bouncer 'wardnode' registrado y reiniciado."
  else
    echo "    AVISO: no se pudo registrar el bouncer. Revisa: docker logs wardnode-crowdsec" >&2
  fi
else
  echo "    AVISO: el LAPI de CrowdSec no respondió en 90 s. Revisa: docker logs wardnode-crowdsec" >&2
  echo "           Vuelve a ejecutar este script cuando CrowdSec esté sano." >&2
fi

echo ""
echo "=========================================================================="
echo "Listo."
echo "  Consola: http://<ip-del-vps>:5000   ·   Proxy WAF: puertos 80/443"
echo "  Instalación nueva → /auth/setup para crear el administrador inicial"
echo "  (solo disponible mientras no exista ningún usuario)."
echo "  Sin acceso de admin → docker compose -f $COMPOSE_FILE exec console flask create-admin"
echo ""
echo "  Todos los contenedores están corriendo: OBS (Alloy, Loki, Prometheus,"
echo "  Grafana) y CrowdSec (daemon + bouncer) arrancan con el stack y se"
echo "  reinician solos (restart: unless-stopped)."
echo "  El console ejecuta automáticamente 'flask grafana-provision-ro' en cada"
echo "  arranque — crea el rol PostgreSQL de solo-lectura para Grafana."
echo "  Desde el panel solo queda por activar WardNode WF (agente UFW del host)."
echo "=========================================================================="
