# Changelog

Todos los cambios notables del proyecto WardNode se documentan en este archivo.
Formato basado en [Keep a Changelog](https://keepachangelog.com/es/1.0.0/).

---

## [Sin publicar]

---

## [1.1.0] — 2026-12-14

### Añadido
- **CI de seguridad** — `.github/workflows/security.yml` corre en los PR hacia `main` y bloquea el merge si fallan Ruff, Bandit, pip-audit, pytest, Gitleaks, ShellCheck, Trivy (repo) o Trivy (imágenes console/proxy/bouncer). Job agregador «Puerta de seguridad» para la regla de rama. Dependabot semanal para pip, Docker y actions.

### Seguridad
- `.env.example` ya no trae una `WARDNODE_SECRET_KEY` fija: estaba publicada en el repo. Quien la haya copiado a un entorno real debe generar otra y volver a guardar los secretos cifrados.
- La imagen de la consola ya no incluye Docker CLI ni Compose: solo hacían falta para el antiguo botón «Activar», y arrastraban 87 CVEs HIGH/CRITICAL. Las tres imágenes aplican `apt-get upgrade` al construirse. En el proxy, `nginx` queda retenido (`apt-mark hold`) para que el módulo `geoip2` siga cargando.
- Instalación del agente WF por SSH: la ruta temporal se pasa entrecomillada (`shlex.quote`). Descarga de GeoIP: exige `https://` en la URL de redirección de MaxMind.
- Excepciones de los escáneres documentadas y justificadas en un solo lugar: `.trivyignore.yaml`, `.gitleaksignore` y comentarios `# nosec` (bandit).

### Cambiado
- **Despliegue unificado** — Grafana (OBS) y CrowdSec (daemon + bouncer) ya no usan perfiles de compose: `deploy-vps.sh` levanta el stack completo con `docker compose up -d` y todos los contenedores tienen `restart: unless-stopped`.
- **Bouncer key de CrowdSec** — pasa a `.env.prod` (`WARDNODE_DDOS_BOUNCER_KEY`); `quick-deploy.sh`/`deploy-vps.sh` la generan si falta y `deploy-vps.sh` la reconcilia en el LAPI (corrige instalaciones previas cuya key generaba el panel).
- **Panel de módulos** — OBS y CrowdSec se muestran como servicios del sistema (siempre habilitados por `flask db-setup`); solo WardNode WF (y SOC, que no levanta contenedores) se activa desde el panel.
- **OBS sin proxy** — si se entra a la consola sin pasar por el proxy (p. ej. `IP:5000`), la pantalla de OBS y la vista ampliada muestran un aviso con el dominio del panel en vez de un iframe roto.
- **`deploy-vps.sh`** — crea `/var/log/auth.log` si no existe, para que Docker no monte un directorio en su lugar (lo lee CrowdSec).
- **Calidad de código** — configuración de Ruff y Bandit en `pyproject.toml`; se eliminan imports y variables sin usar y un warning de ShellCheck en `host-agent/install.sh`.

### Corregido
- **OBS en desarrollo** — `/obs/` y su `auth_request` ya no usan `127.0.0.1` fijo: salen de `WARDNODE_GRAFANA_URL` y `WN_CONSOLE_URL` (en el VPS no cambia nada; en dev apuntan a `wardnode-grafana:3000` y `console:5000`). Antes, en dev, la consola esperaba a Grafana indefinidamente.
- **Alloy en desarrollo** — monta `docker.sock` (como en el VPS) para descubrir el contenedor proxy y leer los logs de ModSecurity.
- **Validación de «Config extra de Nginx»** — `nginx -t` fallaba con cualquier config válida si no corría como root (intentaba abrir `/run/nginx.pid` y crear `/var/lib/nginx/*`). Ahora el pid, el log de errores y las rutas temporales van al directorio de prueba, y el error muestra la línea `[emerg]` con la causa real.
- **Tests herméticos** — backups y archivos de log usan un directorio temporal en vez de `/app/data`; la suite pasa sin root, como en GitHub Actions.
- **Dependencias de desarrollo** — se agrega `pyyaml`, que usaban los tests de dashboards de OBS sin estar declarado.

### Eliminado
- Rutas `POST /modules/obs/activate`, `/modules/ddos/activate` y `/modules/ddos/deactivate`; la consola ya no ejecuta `docker compose`. El botón «Reiniciar servicios» de OBS usa `POST /modules/obs/restart`, que solo arranca contenedores existentes.

---

## [1.0.0] — 2026-05-19

### Añadido
- **Consola de gestión Flask** — panel de administración para el stack Nginx + ModSecurity + OWASP CRS
- **Proxy WAF** — imagen Docker personalizada `owasp/modsecurity-crs:nginx` con módulo `ngx_http_geoip2_module`
- **Gestión de sitios** — creación, edición y eliminación de sitios protegidos con upstream configurable
- **Reglas OWASP CRS** — activación/desactivación por categoría con acordeón colapsable (agrupado por familia, badge enabled/total)
- **Reglas ModSecurity personalizadas** — editor con validación: solo SecRule/SecAction, IDs 1.000.000–1.999.999, sin `include`/`exec:`/`lua:`/`ctl:ruleEngine=Off`
- **Headers de seguridad** — gestión por sitio con validación de nombre y valor
- **Políticas de tráfico** — rate limiting y connection limiting por sitio, con alerta en UI cuando se usa `X-Forwarded-For` como clave
- **TLS y Let's Encrypt** — aprovisionamiento automático de certificados vía certbot container
- **GeoIP y blocklist de países** — bloqueo a nivel nginx con base de datos MaxMind GeoLite2
- **Bot Protection** — challenge matemático server-side con token HMAC-SHA256; cookie `HttpOnly + Secure`; verificación vía endpoint Flask proxiado desde nginx
- **Config extra Nginx** — snippets server/location por sitio con validación y dry-run `nginx -t`
- **Módulo WardNode WF** — gestión de UFW sin SSH desde la consola mediante socket Unix + agente host; hardening SSH integrado en el flujo de generación de clave
- **Módulo WardNode CS** — instalación inicial junto al agente WF y gestión de CrowdSec por el mismo socket Unix (estado, decisiones, ban/unban, start/stop)
- **Módulo WardNode OBS** — stack de observabilidad: Grafana Alloy → Loki + Prometheus → Grafana; configs distribuidas mediante volúmenes nombrados desde la imagen de consola
- **Syslog (Fluent-bit)** — reenvío de logs nginx/modsecurity a servidor syslog externo; validación de host con allowlist regex + bloqueo loopback/link-local
- **Módulo Auditoría** — panel admin-only con KPIs, gráfico timeline 7d, donut por severidad, top actores, tabla paginada y exportación CSV; `AuditLog` model con savepoint para aislamiento de transacciones
- **RBAC** — roles `admin`, `operator`, `reader`; decorador `@roles_required`
- **CSRF global** — Flask-WTF con inyección automática de token via HTMX/Alpine.js
- **Rate limiting** — Flask-Limiter en rutas de login, setup, password reset y endpoints sensibles
- **Dashboard** — KPIs 24h, gráfico de ataques por hora, top categorías, mapa coroplético de origen geográfico (jsvectormap)
- **Docker Compose VPS** — stack de producción sin código fuente; healthchecks; volúmenes nombrados para configs OBS

### Seguridad
- Bot challenge: respuesta correcta nunca expuesta en JS; verificación HMAC server-side; cookie `HttpOnly + Secure + SameSite=Lax`; validación de `returnTo` contra open redirect
- `int()` en comprehensions de form IDs protegido con `try/except ValueError` (3 rutas)
- Campo `syslog_host` validado con regex allowlist antes de interpolarse en config Fluent-bit
- `datetime.utcnow()` reemplazado por `datetime.now(timezone.utc).replace(tzinfo=None)`
- Endpoint `syslog-test`: validación de formato de host + resolución DNS con bloqueo de loopback y link-local
- `forwarded_for` como clave de rate limiting: advertencia en UI con Alpine.js

---

*WardNode — gestión WAF para equipos que operan su propio stack de seguridad.*
