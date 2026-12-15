#!/usr/bin/env bash
# WardNode — Deploy de un click para VPS Ubuntu/Debian
#
# Uso rápido (sin clonar el repo):
#   curl -fsSL https://raw.githubusercontent.com/esepulvedahgit/WARDNODE/main/quick-deploy.sh | sudo bash
#
# Uso local (si ya tienes el repo):
#   sudo bash quick-deploy.sh
#
# Sin prompts (automatización): WARDNODE_DOMAIN, WARDNODE_IP y
# WARDNODE_FREE_PORTS=yes (autoriza a detener lo que ocupe 80/443/5000).
#
# Qué hace este script:
#   1. Instala Docker + Compose v2 si no están presentes.
#   2. Clona el repositorio en /opt/wardnode (o actualiza si ya existe).
#   3. Libera los puertos 80, 443 y 5000: detiene y deshabilita cualquier
#      servicio (nginx, apache2…) o contenedor ajeno a WardNode que los use.
#   4. Pide el dominio y detecta la IP pública de la VPS.
#   5. Genera automáticamente todos los secretos seguros en .env.prod.
#   6. Construye las imágenes Docker propias (console, proxy, crowdsec-bouncer).
#   7. Levanta el stack de producción con deploy-vps.sh.
#
# Puertos: el proxy WAF escucha en 80/443 (sitios protegidos y, una vez
# configurado su dominio, el panel) y la consola en 5000 (primer acceso).
#
# Contenedores que quedan activos (todos arrancan con el despliegue):
#   console · docker-proxy · proxy (WAF) · db (PostgreSQL) · redis
#   alloy · loki · prometheus · nginx-exporter · grafana
#   crowdsec · crowdsec-bouncer
#
# Lo único que se activa desde el panel /modules/:
#   WardNode WF (agente UFW del host, instalado vía SSH desde la UI)

set -euo pipefail

# ── Colores ───────────────────────────────────────────────────────────────────
BOLD="\033[1m"
RED="\033[0;31m"
GREEN="\033[0;32m"
YELLOW="\033[0;33m"
CYAN="\033[0;36m"
RESET="\033[0m"

info()   { echo -e "${CYAN}[INFO]${RESET}  $*"; }
ok()     { echo -e "${GREEN}[ OK ]${RESET}  $*"; }
warn()   { echo -e "${YELLOW}[WARN]${RESET}  $*"; }
err()    { echo -e "${RED}[ERROR]${RESET} $*" >&2; }
step()   { echo -e "\n${BOLD}${CYAN}━━━  $*  ━━━${RESET}"; }
hr()     { echo -e "${CYAN}──────────────────────────────────────────────────────────${RESET}"; }

# ── Constantes ────────────────────────────────────────────────────────────────
REPO_URL="https://github.com/esepulvedahgit/WARDNODE.git"
BRANCH="main"
CLONE_DIR="/opt/wardnode"
ENV_FILE=".env.prod"
SELF_URL="https://raw.githubusercontent.com/esepulvedahgit/WARDNODE/main/quick-deploy.sh"

# ── 0. Verificar root ─────────────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
  if command -v sudo &>/dev/null && [[ -f "$0" ]]; then
    echo "  → Elevando privilegios con sudo..."
    exec sudo -E bash "$0" "$@"
  fi
  err "Este script debe ejecutarse como root."
  err ""
  err "  Opciones:"
  err "    sudo bash quick-deploy.sh"
  err "    curl -fsSL <url> | sudo bash"
  exit 1
fi

# ── Auto-bootstrap: `curl | bash` conecta el pipe como stdin del script,
# lo que deja sin terminal a los `read` interactivos del paso 3.
# Si detectamos esa situación y /dev/tty está disponible, nos re-descargamos
# a disco y re-ejecutamos con la terminal real como stdin.
# Centinela WARDNODE_BOOTSTRAPPED evita el bucle; en la 2.ª pasada stdin ya
# es la tty, así que la condición `-t 0` es verdadera y el bloque no aplica.
if [[ ! -t 0 && -z "${WARDNODE_BOOTSTRAPPED:-}" && -r /dev/tty ]]; then
  _self="$(mktemp /tmp/wardnode-deploy.XXXXXX.sh)"
  if curl -fsSL "$SELF_URL" -o "$_self" 2>/dev/null && [[ -s "$_self" ]]; then
    export WARDNODE_BOOTSTRAPPED=1
    exec bash "$_self" "$@" < /dev/tty
  fi
  rm -f "$_self"
fi

# ── Banner ────────────────────────────────────────────────────────────────────
clear 2>/dev/null || true
echo ""
echo -e "${BOLD}${GREEN}╔══════════════════════════════════════════════════════════════╗${RESET}"
echo -e "${BOLD}${GREEN}║           WardNode — Deploy de un click                      ║${RESET}"
echo -e "${BOLD}${GREEN}║   Nginx + ModSecurity + OWASP CRS  ·  Consola Flask          ║${RESET}"
echo -e "${BOLD}${GREEN}╚══════════════════════════════════════════════════════════════╝${RESET}"
echo ""
info "Este script configurará WardNode en esta VPS."
info "Tiempo estimado: 5–15 minutos (según velocidad de red)."
echo ""

# ── 1. Verificar / instalar Docker ────────────────────────────────────────────
step "1/7 · Verificando Docker"

ensure_docker() {
  local docker_ok=true
  local compose_ok=true

  command -v docker &>/dev/null       || docker_ok=false
  docker compose version &>/dev/null  || compose_ok=false

  if $docker_ok && $compose_ok; then
    ok "Docker $(docker --version | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1) con Compose v2 detectado."
    return 0
  fi

  if ! $docker_ok; then
    warn "Docker no encontrado. Instalando automáticamente..."
    echo ""
    if ! curl -fsSL https://get.docker.com | sh; then
      err ""
      err "La instalación automática de Docker falló."
      err "Instálalo manualmente y vuelve a ejecutar este script:"
      err ""
      err "  Guía oficial: https://docs.docker.com/engine/install/"
      exit 1
    fi
    systemctl enable --now docker 2>/dev/null || true
    echo ""
  fi

  # Verificar Compose v2 después de instalar Docker
  if ! docker compose version &>/dev/null; then
    err "Docker Compose v2 no disponible tras la instalación."
    err "Verifica: docker compose version"
    err "Guía: https://docs.docker.com/compose/install/"
    exit 1
  fi

  ok "Docker instalado: $(docker --version)"
  ok "Compose:          $(docker compose version --short 2>/dev/null || docker compose version)"
}

ensure_docker

# ── 2. Clonar / actualizar repositorio ───────────────────────────────────────
step "2/7 · Preparando código fuente"

PROJECT_DIR=""

# Detectar si el script ya corre dentro de un checkout del repo
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo ".")"
if [[ -f "${SCRIPT_DIR}/docker-compose.vps.yml" && -f "${SCRIPT_DIR}/.env.prod.example" ]]; then
  PROJECT_DIR="$SCRIPT_DIR"
  ok "Repositorio detectado en ${PROJECT_DIR} — usando directorio local."
elif [[ -d "${CLONE_DIR}/.git" ]]; then
  info "Repositorio existente en ${CLONE_DIR} — actualizando..."
  if git -C "$CLONE_DIR" pull --ff-only origin "$BRANCH" 2>/dev/null; then
    ok "Código actualizado."
  else
    warn "git pull no pudo avanzar (posibles cambios locales). Continuando con la versión actual."
  fi
  PROJECT_DIR="$CLONE_DIR"
else
  info "Clonando repositorio en ${CLONE_DIR}..."
  mkdir -p "$(dirname "$CLONE_DIR")"
  git clone --branch "$BRANCH" --depth 1 "$REPO_URL" "$CLONE_DIR"
  PROJECT_DIR="$CLONE_DIR"
  ok "Repositorio clonado en ${PROJECT_DIR}."
fi

cd "$PROJECT_DIR"

# ── 3. Liberar los puertos del stack ──────────────────────────────────────────
# El proxy WAF (network_mode host) necesita 80/443 y la consola 5000. Si otro
# servicio los ocupa, el contenedor no arranca. Se hace antes de construir las
# imágenes para no descubrir el conflicto tras varios minutos de build.
step "3/7 · Liberando los puertos 80, 443 y 5000"
if ! bash "${PROJECT_DIR}/scripts/free-ports.sh"; then
  err "WardNode necesita los puertos 80, 443 y 5000 libres."
  err "Revisa qué los usa (sudo ss -ltnp) y vuelve a ejecutar el script."
  exit 1
fi

# ── 4. Datos interactivos del operador ────────────────────────────────────────
step "4/7 · Configurando entorno"

# Detectar IP pública
detect_public_ip() {
  local ip=""
  for svc in "https://api.ipify.org" "https://ifconfig.me" "https://icanhazip.com"; do
    ip="$(curl -fsSL --max-time 5 "$svc" 2>/dev/null | tr -d '[:space:]')" || continue
    if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      echo "$ip"
      return 0
    fi
  done
  # Fallback: primera IP no-loopback del sistema
  hostname -I 2>/dev/null | awk '{print $1}' || echo "127.0.0.1"
}

# Modo no-interactivo: si las variables ya vienen del entorno, saltar prompts.
# Uso: WARDNODE_DOMAIN=panel.ejemplo.com WARDNODE_IP=1.2.3.4 bash quick-deploy.sh
DOMAIN="${WARDNODE_DOMAIN:-}"
PUBLIC_IP="${WARDNODE_IP:-}"

# En redeploy, extraer dominio e IP del .env.prod existente para no preguntar.
if [[ -f "$ENV_FILE" ]]; then
  if [[ -z "$DOMAIN" ]]; then
    _existing_url="$(grep -E '^PUBLIC_BASE_URL=' "$ENV_FILE" 2>/dev/null | cut -d= -f2- | tr -d '"'"'"' ')"
    if [[ "$_existing_url" =~ ^https?://([^/:]+) ]]; then
      DOMAIN="${BASH_REMATCH[1]}"
      info "Dominio detectado de ${ENV_FILE}: ${BOLD}${DOMAIN}${RESET}"
    fi
  fi
  if [[ -z "$PUBLIC_IP" ]]; then
    _existing_trusted="$(grep -E '^TRUSTED_HOSTS=' "$ENV_FILE" 2>/dev/null | cut -d= -f2- | tr -d '"'"'"' ')"
    _candidate="$(echo "$_existing_trusted" | tr ',' '\n' | grep -Eo '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -1)"
    if [[ -n "$_candidate" ]]; then
      PUBLIC_IP="$_candidate"
      info "IP detectada de ${ENV_FILE}: ${BOLD}${PUBLIC_IP}${RESET}"
    fi
  fi
fi

# Si stdin viene de una tubería (curl | bash), reconectar al terminal real
# para que los prompts interactivos funcionen.
if [[ -z "$DOMAIN" || -z "$PUBLIC_IP" ]]; then
  if ! [[ -t 0 ]]; then
    if ! exec < /dev/tty 2>/dev/null; then
      err ""
      err "stdin no es un terminal y /dev/tty no está disponible."
      err "Pasa el dominio y la IP como variables de entorno:"
      err ""
      err "  WARDNODE_DOMAIN=panel.ejemplo.com WARDNODE_IP=1.2.3.4 \\"
      err "    curl -fsSL https://raw.githubusercontent.com/esepulvedahgit/WARDNODE/main/quick-deploy.sh | sudo -E bash"
      err ""
      err "O descarga el script y ejecútalo directamente:"
      err "  curl -fsSL https://raw.githubusercontent.com/esepulvedahgit/WARDNODE/main/quick-deploy.sh -o /tmp/wardnode-deploy.sh"
      err "  sudo bash /tmp/wardnode-deploy.sh"
      exit 1
    fi
  fi
fi

# ── Pedir dominio (si no viene en variable de entorno) ────────────────────
if [[ -z "$DOMAIN" ]]; then
  echo ""
  info "Escribe el dominio que apuntará a esta VPS (ej: panel.miempresa.com)."
  info "Si aún no tienes DNS configurado puedes usar un valor provisional; lo"
  info "puedes cambiar editando TRUSTED_HOSTS y PUBLIC_BASE_URL en .env.prod."
  echo ""

  while true; do
    read -rp "  → Dominio: " DOMAIN
    DOMAIN="${DOMAIN// /}"
    if [[ "$DOMAIN" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$ ]]; then
      break
    fi
    warn "  Dominio inválido. Formato esperado: sub.dominio.com"
  done
else
  if ! [[ "$DOMAIN" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$ ]]; then
    err "WARDNODE_DOMAIN='${DOMAIN}' no tiene formato válido (ej: panel.ejemplo.com)."
    exit 1
  fi
  info "Dominio (variable de entorno): ${DOMAIN}"
fi

# ── Detectar / confirmar IP pública ──────────────────────────────────────
if [[ -z "$PUBLIC_IP" ]]; then
  echo ""
  info "Detectando IP pública de esta VPS..."
  DETECTED_IP="$(detect_public_ip)"
  echo ""
  echo -e "  IP detectada: ${BOLD}${DETECTED_IP}${RESET}"
  read -rp "  → ¿Es correcta? [Enter para confirmar / escribe otra IP]: " USER_IP
  PUBLIC_IP="${USER_IP:-$DETECTED_IP}"
  PUBLIC_IP="${PUBLIC_IP// /}"
else
  DETECTED_IP="$PUBLIC_IP"
  info "IP (variable de entorno): ${PUBLIC_IP}"
fi

if ! [[ "$PUBLIC_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  warn "Formato de IP no estándar: '${PUBLIC_IP}'. Continuando de todas formas."
fi

echo ""
ok "Dominio : ${BOLD}${DOMAIN}${RESET}"
ok "IP VPS  : ${BOLD}${PUBLIC_IP}${RESET}"

# ── 5. Generar .env.prod ──────────────────────────────────────────────────────
step "5/7 · Generando variables de entorno seguras"

# ── Generadores de secretos ────────────────────────────────────────────────
rand_hex() {
  # $1 = número de bytes → produce $((2*$1)) chars hex
  openssl rand -hex "$1"
}

gen_fernet() {
  # Clave Fernet = 32 bytes aleatorios en base64-urlsafe con padding (44 chars)
  if command -v python3 &>/dev/null; then
    python3 -c "
try:
    from cryptography.fernet import Fernet
    print(Fernet.generate_key().decode())
except ImportError:
    import os, base64
    print(base64.urlsafe_b64encode(os.urandom(32)).decode())
" 2>/dev/null && return 0
  fi
  # Fallback sin Python: openssl base64 → convertir a URL-safe
  # 32 bytes → 44 chars base64 (incluye == de padding al final)
  openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n'
}

# Reemplaza (o añade) una variable en .env.prod.
# Usa | como delimitador de sed → seguro para valores con / : @ . - _ =
set_env() {
  local key="$1"
  local val="$2"
  if grep -q "^${key}=" .env.prod 2>/dev/null; then
    sed -i "s|^${key}=.*|${key}=${val}|" .env.prod
  else
    echo "${key}=${val}" >> .env.prod
  fi
}

# ── ¿Ya existe .env.prod? ─────────────────────────────────────────────────
ENV_EXISTED=false
if [[ -f "$ENV_FILE" ]]; then
  echo ""
  warn "El archivo ${ENV_FILE} ya existe."
  read -rp "  → ¿Regenerar todos los secretos? Los existentes se perderán. [s/N]: " REGEN
  if [[ "${REGEN,,}" =~ ^(s|si|y|yes)$ ]]; then
    ENV_EXISTED=false
  else
    ENV_EXISTED=true
    # Solo actualizar las variables que dependen del dominio/IP ingresados ahora
    info "Conservando secretos existentes. Actualizando dominio e IP..."
    set_env "PUBLIC_BASE_URL"      "https://${DOMAIN}"
    set_env "TRUSTED_HOSTS"        "${DOMAIN},${PUBLIC_IP},${PUBLIC_IP}:5000"
    ok "Variables de dominio actualizadas en ${ENV_FILE}."
  fi
fi

# ── Generar desde cero ────────────────────────────────────────────────────
if [[ "$ENV_EXISTED" == "false" ]]; then
  echo ""
  info "Generando secretos seguros..."

  SK="$(rand_hex 32)"
  WNK="$(gen_fernet)"
  PG_PASS="$(rand_hex 24)"
  REDIS_PASS="$(rand_hex 24)"
  GRAFANA_ADMIN_PASS="$(rand_hex 16)"
  GRAFANA_DB_PASS="$(rand_hex 16)"
  BOUNCER_KEY="$(rand_hex 32)"

  cp .env.prod.example "$ENV_FILE"

  set_env "SECRET_KEY"              "$SK"
  set_env "WARDNODE_SECRET_KEY"     "$WNK"
  set_env "POSTGRES_PASSWORD"       "$PG_PASS"
  set_env "DATABASE_URL"            "postgresql+psycopg://app:${PG_PASS}@127.0.0.1:5432/app"
  set_env "REDIS_PASSWORD"          "$REDIS_PASS"
  set_env "GRAFANA_ADMIN_PASSWORD"  "$GRAFANA_ADMIN_PASS"
  set_env "GRAFANA_DB_PASSWORD"     "$GRAFANA_DB_PASS"
  set_env "WARDNODE_DDOS_BOUNCER_KEY" "$BOUNCER_KEY"
  set_env "PUBLIC_BASE_URL"         "https://${DOMAIN}"
  set_env "TRUSTED_HOSTS"           "${DOMAIN},${PUBLIC_IP},${PUBLIC_IP}:5000"
  # Desactivar cookie segura inicialmente: el acceso es por HTTP (IP:5000)
  # hasta que el dominio tenga TLS. Ver PASO 4 al final del deploy.
  set_env "SESSION_COOKIE_SECURE"   "false"

  chmod 600 "$ENV_FILE"
  ok "Secretos generados y guardados en ${ENV_FILE} (modo 600)."

  # Mostrar credenciales críticas para que el operador las guarde
  echo ""
  hr
  echo -e "${BOLD}${YELLOW}  ⚠  COPIA ESTOS VALORES EN UN LUGAR SEGURO ANTES DE CONTINUAR${RESET}"
  echo -e "${YELLOW}  No se vuelven a mostrar. Si los pierdes tendrás que regenerarlos.${RESET}"
  hr
  echo -e "${BOLD}  WARDNODE_SECRET_KEY  =  ${WNK}${RESET}"
  echo -e "${BOLD}  POSTGRES_PASSWORD    =  ${PG_PASS}${RESET}"
  echo -e "${BOLD}  REDIS_PASSWORD       =  ${REDIS_PASS}${RESET}"
  echo -e "${BOLD}  GRAFANA_ADMIN_PASS   =  ${GRAFANA_ADMIN_PASS}${RESET}"
  hr
  echo ""
  echo -e "${YELLOW}  WARDNODE_SECRET_KEY cifra todos los secretos en BD (SMTP, MaxMind,${RESET}"
  echo -e "${YELLOW}  claves LLM, TOTP). Los backups nunca la incluyen. Sin ella, los${RESET}"
  echo -e "${YELLOW}  secretos cifrados son IRRECUPERABLES. Guárdala fuera del servidor.${RESET}"
  echo ""
  read -rp "  → Presiona Enter cuando hayas guardado estas credenciales..." _

fi

# ── 6. Construir imágenes Docker propias ──────────────────────────────────────
step "6/7 · Construyendo imágenes Docker"
echo ""
info "Delegando en scripts/build-prod.sh: construye las 3 imágenes con --pull"
info "y exporta tarballs a dist/. El proxy compila ngx_http_geoip2_module — ~5 min."
echo ""

bash "${PROJECT_DIR}/scripts/build-prod.sh"

ok "Imágenes construidas correctamente."

# ── 7. Desplegar stack de producción ─────────────────────────────────────────
step "7/7 · Desplegando stack de producción"
echo ""
info "Descargando imágenes de terceros (Grafana, Loki, CrowdSec...)."
info "Luego levantando el stack completo..."
echo ""

bash "${PROJECT_DIR}/deploy-vps.sh"

# ── ¿La base de datos ya tiene usuarios? ─────────────────────────────────────
# /auth/setup solo se abre con la base de datos vacía. En un redeploy no tiene
# sentido mandar al operador allí. La tabla la crea la consola al arrancar
# (flask db-setup), así que se espera un poco a que exista.
_env_get() { grep -E "^$1=" "$ENV_FILE" 2>/dev/null | cut -d= -f2- | tr -d '"'"'"' '; }
USER_COUNT=""
for _ in $(seq 1 20); do
  USER_COUNT="$(docker exec wardnode-db psql -U "$(_env_get POSTGRES_USER)" -d "$(_env_get POSTGRES_DB)" \
    -tAc 'SELECT count(*) FROM "user"' 2>/dev/null | tr -d '[:space:]')" || true
  [[ "$USER_COUNT" =~ ^[0-9]+$ ]] && break
  USER_COUNT=""
  sleep 3
done

# ── Mensaje final ─────────────────────────────────────────────────────────────
echo ""
echo ""
echo -e "${BOLD}${GREEN}╔══════════════════════════════════════════════════════════════════╗${RESET}"
echo -e "${BOLD}${GREEN}║                 ✅  WardNode desplegado                           ║${RESET}"
echo -e "${BOLD}${GREEN}╚══════════════════════════════════════════════════════════════════╝${RESET}"
echo ""
echo -e "${BOLD}Contenedores activos:${RESET}"
echo "  console · docker-proxy · proxy (WAF) · db (PostgreSQL) · redis"
echo "  alloy · loki · prometheus · nginx-exporter · grafana (OBS)"
echo "  crowdsec · crowdsec-bouncer (CrowdSec)"
echo ""
echo -e "${BOLD}Módulo activable desde el panel:${RESET}"
echo "  WardNode WF (UFW) → instalar desde /modules/ vía SSH con llave del admin"
echo ""
hr
echo ""
if [[ -n "$USER_COUNT" && "$USER_COUNT" != "0" ]]; then
  echo -e "${BOLD}${GREEN}PASO 1 — Entrar al panel${RESET}"
  echo ""
  echo "  La base de datos ya tiene ${USER_COUNT} usuario(s): el asistente de setup"
  echo "  está cerrado. Entra con tu cuenta en:"
  echo -e "  ${CYAN}http://${PUBLIC_IP}:5000/auth/login${RESET}"
  echo ""
  echo "  ¿Sin acceso de administrador? Crea uno desde el servidor:"
  echo -e "  ${CYAN}cd ${PROJECT_DIR} && docker compose -f docker-compose.vps.yml exec console flask create-admin${RESET}"
else
  echo -e "${BOLD}${GREEN}PASO 1 — Crear el primer administrador${RESET}"
  echo ""
  echo -e "  Abre en tu navegador:"
  echo -e "  ${CYAN}http://${PUBLIC_IP}:5000/auth/setup${RESET}"
  echo ""
  echo "  El asistente solo está disponible mientras no exista ningún usuario."
fi
echo ""
echo -e "${BOLD}${GREEN}PASO 2 — Apuntar el DNS${RESET}"
echo ""
echo "  En tu proveedor DNS crea un registro A:"
echo -e "  ${BOLD}${DOMAIN}${RESET}  →  ${BOLD}${PUBLIC_IP}${RESET}"
echo ""
echo -e "${BOLD}${GREEN}PASO 3 — Configurar TLS${RESET}"
echo ""
echo "  En Ajustes → Acceso al panel, registra ${DOMAIN} como sitio de la consola."
echo "  El proxy WAF (puertos 80/443) lo servirá y podrás emitir el certificado"
echo "  Let's Encrypt desde el detalle del sitio. Después, el panel se usa por"
echo -e "  ${CYAN}https://${DOMAIN}${RESET} y el puerto 5000 se puede cerrar desde WardNode WF."
echo ""
echo -e "${BOLD}${YELLOW}PASO 4 — Activar cookie segura (una vez el dominio cargue por HTTPS)${RESET}"
echo ""
echo -e "  Edita ${BOLD}${PROJECT_DIR}/.env.prod${RESET} y cambia:"
echo -e "    SESSION_COOKIE_SECURE=${RED}false${RESET}  →  SESSION_COOKIE_SECURE=${GREEN}true${RESET}"
echo ""
echo "  Luego reinicia la consola:"
echo -e "  ${CYAN}docker compose -f docker-compose.vps.yml restart console${RESET}"
echo ""
hr
echo ""
echo -e "${BOLD}Archivos importantes:${RESET}"
echo "  ${PROJECT_DIR}/.env.prod      ← secretos y configuración (chmod 600)"
echo "  ${PROJECT_DIR}/deploy-vps.sh  ← volver a desplegar tras actualizaciones"
echo ""
echo -e "${YELLOW}⚠  WARDNODE_SECRET_KEY debe guardarse fuera del servidor.${RESET}"
echo "   Sin ella los secretos cifrados en BD son irrecuperables."
echo "   Los backups NUNCA la incluyen."
echo ""
