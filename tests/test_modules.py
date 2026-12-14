import subprocess
import sys
from types import SimpleNamespace

from app.models import AppConfig, ROLE_OPERATOR, ROLE_READER


def test_obs_fullscreen_renders_minimal_embedded_view(client, login_as):
    login_as()
    AppConfig.set("module_obs_enabled", "1")

    response = client.get("/modules/obs/fullscreen")

    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "Grafana fullscreen" in body
    # El iframe se inyecta dinámicamente vía JS después del probe HTTP;
    # verificamos que el scaffolding de readiness esté presente en lugar del tag estático.
    assert "obs/grafana-ready" in body
    assert "Iniciando Grafana" in body
    assert "sidebar" not in body


def test_obs_auth_anon_is_rejected(client):
    AppConfig.set("module_obs_enabled", "1")
    response = client.get("/modules/obs/auth")
    assert response.status_code == 401


def test_obs_auth_operator_gets_viewer_role(client, login_as):
    AppConfig.set("module_obs_enabled", "1")
    op = login_as(ROLE_OPERATOR)
    response = client.get("/modules/obs/auth")
    assert response.status_code == 204
    assert response.headers.get("X-WEBAUTH-USER") == f"wn-{op.id}"
    assert response.headers.get("X-WEBAUTH-ROLE") == "Viewer"


def test_obs_auth_reader_gets_viewer_role(client, login_as):
    AppConfig.set("module_obs_enabled", "1")
    rd = login_as(ROLE_READER)
    response = client.get("/modules/obs/auth")
    assert response.status_code == 204
    assert response.headers.get("X-WEBAUTH-USER") == f"wn-{rd.id}"
    assert response.headers.get("X-WEBAUTH-ROLE") == "Viewer"


def test_obs_auth_admin_gets_editor_role(client, login_as):
    AppConfig.set("module_obs_enabled", "1")
    adm = login_as(email="admin-obs@example.com")
    response = client.get("/modules/obs/auth")
    assert response.status_code == 204
    assert response.headers.get("X-WEBAUTH-USER") == f"wn-{adm.id}"
    assert response.headers.get("X-WEBAUTH-ROLE") == "Editor"


def test_obs_auth_is_exempt_from_rate_limit(app, client, login_as):
    app.config["RATELIMIT_ENABLED"] = True
    app.config["RATELIMIT_DEFAULT"] = "1 per hour"
    login_as(email="admin-obs-ratelimit@example.com")
    AppConfig.set("module_obs_enabled", "1")

    responses = [client.get("/modules/obs/auth") for _ in range(3)]

    assert [response.status_code for response in responses] == [204, 204, 204]


def test_status_is_exempt_from_rate_limit(app, client):
    app.config["RATELIMIT_ENABLED"] = True
    app.config["RATELIMIT_DEFAULT"] = "1 per hour"

    responses = [client.get("/status") for _ in range(3)]

    assert [response.status_code for response in responses] == [200, 200, 200]


def test_obs_status_all_running(client, login_as, monkeypatch):
    from app.models import AppConfig

    login_as()
    AppConfig.set("module_obs_enabled", "1")

    class FakeContainers:
        def get(self, name):
            return SimpleNamespace(status="running")

    fake_docker = SimpleNamespace(
        from_env=lambda: SimpleNamespace(containers=FakeContainers()),
        errors=SimpleNamespace(NotFound=Exception),
    )
    monkeypatch.setitem(sys.modules, "docker", fake_docker)
    monkeypatch.setattr("app.modules.routes._inject_obs_nginx_conf", lambda c: True)
    monkeypatch.setattr("app.proxy.services.render_nginx_configs", lambda: [])
    monkeypatch.setattr("app.proxy.geoip_blocklist.reload_nginx", lambda: (True, ""))

    response = client.post("/modules/obs/status")

    assert response.status_code == 200
    data = response.get_json()
    assert data["ok"] is True
    assert data["loki"] is True
    assert data["grafana"] is True
    assert data["alloy"] is True
    assert data["prometheus"] is True


def test_obs_grafana_ready_true(client, login_as, monkeypatch):
    """obs_grafana_ready devuelve ready=True cuando el probe HTTP tiene éxito."""
    login_as()
    AppConfig.set("module_obs_enabled", "1")
    monkeypatch.setattr("app.modules.routes._grafana_http_ready", lambda timeout=2.0: True)

    response = client.post("/modules/obs/grafana-ready")

    assert response.status_code == 200
    data = response.get_json()
    assert data["ready"] is True


def test_obs_grafana_ready_false(client, login_as, monkeypatch):
    """obs_grafana_ready devuelve ready=False cuando Grafana aún no responde HTTP."""
    login_as()
    AppConfig.set("module_obs_enabled", "1")
    monkeypatch.setattr("app.modules.routes._grafana_http_ready", lambda timeout=2.0: False)

    response = client.post("/modules/obs/grafana-ready")

    assert response.status_code == 200
    data = response.get_json()
    assert data["ready"] is False


def test_obs_grafana_ready_requires_module(client, login_as):
    """obs_grafana_ready devuelve 403 si el módulo OBS no está habilitado."""
    login_as()
    AppConfig.set("module_obs_enabled", "0")

    response = client.post("/modules/obs/grafana-ready")

    assert response.status_code == 403
    data = response.get_json()
    assert data["ready"] is False



# ── Tests de gate de dependencia (WF requerido) ───────────────────────────────

def test_soc_toggle_blocked_without_wf(client, login_as):
    """toggle de SOC debe no activar el módulo si WF no está activo."""
    login_as()
    AppConfig.set("module_wf_enabled", "0")

    response = client.post("/modules/soc/toggle")

    assert response.status_code == 302  # redirige con flash
    assert AppConfig.get("module_soc_enabled") != "1"


def test_modules_index_locked_cards_without_wf(client, login_as):
    """Sin WF solo SOC aparece bloqueada: OBS y CrowdSec son servicios del sistema."""
    login_as()
    AppConfig.set("module_wf_enabled", "0")

    response = client.get("/modules/")

    assert response.status_code == 200
    body = response.get_data(as_text=True)
    # Solo SOC depende de WF (OBS y CrowdSec arrancan con el despliegue)
    assert body.count("Requiere WardNode WF activo") == 1
    # El botón Activar debe estar deshabilitado en las tarjetas bloqueadas
    assert "cursor:not-allowed" in body


# ── Tests del gate de UFW real (firewall activo en el host) ───────────────────

def test_soc_toggle_blocked_when_ufw_not_operational(client, login_as, monkeypatch):
    """toggle de SOC rechaza si WF está habilitado pero UFW no está activo en el host."""
    login_as()
    AppConfig.set("module_wf_enabled", "1")
    monkeypatch.setattr("app.modules.socket_client.ufw_is_operational", lambda **kw: False)

    response = client.post("/modules/soc/toggle")

    assert response.status_code == 302  # redirige con flash de advertencia
    assert AppConfig.get("module_soc_enabled") != "1"


def test_ufw_is_operational_fail_closed_on_unreachable_agent(monkeypatch):
    """ufw_is_operational devuelve False si el agente WF no responde (fail-closed)."""
    from app.modules.socket_client import ufw_is_operational
    monkeypatch.setattr(
        "app.modules.socket_client.send_command",
        lambda action, **kw: {"ok": False, "error": "socket no encontrado"},
    )
    assert ufw_is_operational() is False


def test_ufw_is_operational_false_when_inactive(monkeypatch):
    """ufw_is_operational devuelve False si UFW está inactive aunque el agente responde."""
    from app.modules.socket_client import ufw_is_operational

    def fake_send(action, **kw):
        if action == "status":
            return {"ok": True, "output": "Status: inactive\n"}
        return {"ok": True, "output": "Status: inactive\nDefault: deny (incoming), allow (outgoing)"}

    monkeypatch.setattr("app.modules.socket_client.send_command", fake_send)
    assert ufw_is_operational() is False


def test_ufw_is_operational_true_when_active_and_initialized(monkeypatch):
    """ufw_is_operational devuelve True cuando UFW está activo e inicializado."""
    from app.modules.socket_client import ufw_is_operational

    def fake_send(action, **kw):
        if action == "status":
            return {"ok": True, "output": "Status: active\n"}
        return {
            "ok": True,
            "output": "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n",
        }

    monkeypatch.setattr("app.modules.socket_client.send_command", fake_send)
    assert ufw_is_operational() is True


def test_wf_status_returns_active_and_initialized_fields(client, login_as, monkeypatch):
    """wf_status devuelve los campos 'active' e 'initialized' además de 'output'."""
    login_as()
    AppConfig.set("module_wf_enabled", "1")

    def fake_send(action, **kw):
        if action == "status":
            return {"ok": True, "output": "Status: active\n1  ALLOW IN  22/tcp"}
        return {
            "ok": True,
            "output": "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n",
        }

    monkeypatch.setattr("app.modules.socket_client.send_command", fake_send)

    response = client.post("/modules/wf/status")

    assert response.status_code == 200
    data = response.get_json()
    assert data["ok"] is True
    assert data["initialized"] is True
    assert data["active"] is True
    assert "output" in data
    assert "defaults_output" in data


# ── Docs OBS / DDoS / Sys ───────────────────────────────────────────────────

def test_obs_docs_renders(client, login_as):
    login_as()
    r = client.get("/modules/obs/docs")
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert "Índice" in body
    for anchor in ("vision-general", "coleccion", "dashboards", "invariante", "referencia"):
        assert f'id="{anchor}"' in body
        assert f'href="#{anchor}"' in body


def test_obs_docs_accessible_reader(client, login_as):
    login_as(role=ROLE_READER)
    assert client.get("/modules/obs/docs").status_code == 200


def test_ddos_docs_renders(client, login_as):
    login_as()
    r = client.get("/modules/ddos/docs")
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert "Índice" in body
    for anchor in ("vision-general", "arquitectura", "requisito-wf", "ban-unban", "referencia"):
        assert f'id="{anchor}"' in body
        assert f'href="#{anchor}"' in body


def test_ddos_docs_accessible_operator(client, login_as):
    login_as(role=ROLE_OPERATOR)
    r = client.get("/modules/ddos/docs")
    assert r.status_code == 200


def test_ddos_index_operator_not_forbidden(client, login_as):
    login_as(role=ROLE_OPERATOR)
    r = client.get("/modules/ddos/")
    assert r.status_code != 403  # rol pasa; el módulo puede redirigir si no está activo


def test_sys_docs_renders(client, login_as):
    login_as()
    r = client.get("/modules/sys/docs")
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert "Índice" in body
    for anchor in ("vision-general", "contenedores", "reinicio", "referencia"):
        assert f'id="{anchor}"' in body
        assert f'href="#{anchor}"' in body


def test_sys_docs_denied_operator(client, login_as):
    login_as(role=ROLE_OPERATOR)
    r = client.get("/modules/sys/docs")
    assert r.status_code in (302, 403)


def test_ddos_docs_denied_reader(client, login_as):
    login_as(role=ROLE_READER)
    r = client.get("/modules/ddos/docs")
    assert r.status_code in (302, 403)


def test_sys_docs_denied_reader(client, login_as):
    login_as(role=ROLE_READER)
    r = client.get("/modules/sys/docs")
    assert r.status_code in (302, 403)


# ── Servicios de sistema (OBS / CrowdSec arrancan con el despliegue) ──────────

def test_obs_and_ddos_cannot_be_toggled_from_panel(client, login_as):
    """OBS y CrowdSec no se activan/desactivan desde el panel."""
    login_as()
    for mid, key in (("obs", "module_obs_enabled"), ("ddos", "module_ddos_enabled")):
        AppConfig.set(key, "1")
        r = client.post(f"/modules/{mid}/toggle")
        assert r.status_code == 302
        assert AppConfig.get(key) == "1"  # no se desactivó

        AppConfig.set(key, "0")
        r = client.post(f"/modules/{mid}/toggle")
        assert r.status_code == 302
        assert AppConfig.get(key) == "0"  # tampoco se activa por toggle


def test_activation_routes_removed(client, login_as):
    """Las rutas que levantaban contenedores desde el panel ya no existen."""
    login_as()
    for path in ("/modules/obs/activate", "/modules/ddos/activate", "/modules/ddos/deactivate"):
        assert client.post(path).status_code in (404, 405)


def test_ensure_system_modules_enabled_is_idempotent(app):
    from app.modules.routes import ensure_system_modules_enabled

    with app.app_context():
        AppConfig.set("module_obs_enabled", "0")
        AppConfig.set("module_ddos_enabled", None)
        AppConfig.set("module_soc_enabled", "0")
        AppConfig.set("module_wf_enabled", "0")

        assert sorted(ensure_system_modules_enabled()) == ["ddos", "obs"]
        assert AppConfig.get("module_obs_enabled") == "1"
        assert AppConfig.get("module_ddos_enabled") == "1"
        # WF y SOC no se tocan: siguen siendo opt-in
        assert AppConfig.get("module_wf_enabled") == "0"
        assert AppConfig.get("module_soc_enabled") == "0"

        assert ensure_system_modules_enabled() == []


def test_modules_index_shows_only_wf_activation(client, login_as):
    """OBS y CrowdSec se muestran como servicios del sistema, sin botón Activar."""
    login_as()
    AppConfig.set("module_obs_enabled", "1")
    AppConfig.set("module_ddos_enabled", "1")
    AppConfig.set("module_wf_enabled", "0")

    body = client.get("/modules/").get_data(as_text=True)

    assert body.count("servicio del sistema") == 2
    assert "/modules/obs/toggle" not in body
    assert "/modules/ddos/toggle" not in body
    assert "/modules/wf/toggle" in body
    assert "obs/activate" not in body and "ddos/activate" not in body


def _fake_docker_with(containers):
    class NotFound(Exception):
        pass

    class FakeContainers:
        def get(self, name):
            if name not in containers:
                raise NotFound(name)
            return containers[name]

    return SimpleNamespace(
        from_env=lambda: SimpleNamespace(containers=FakeContainers()),
        errors=SimpleNamespace(NotFound=NotFound),
    )


def test_obs_restart_starts_stopped_containers_without_compose(client, login_as, monkeypatch):
    login_as()
    AppConfig.set("module_obs_enabled", "1")

    from app.modules.routes import _OBS_CONTAINERS

    started = []

    class FakeContainer:
        def __init__(self, name, status):
            self.name, self.status = name, status

        def start(self):
            started.append(self.name)
            self.status = "running"

    containers = {n: FakeContainer(n, "running") for n in _OBS_CONTAINERS}
    containers["wardnode-grafana"].status = "exited"

    def no_subprocess(*a, **kw):
        raise AssertionError("obs_restart no debe ejecutar docker compose")

    monkeypatch.setitem(sys.modules, "docker", _fake_docker_with(containers))
    monkeypatch.setattr(subprocess, "run", no_subprocess)
    monkeypatch.setattr("app.modules.routes._grafana_http_ready", lambda timeout=2.0: True)
    monkeypatch.setattr("app.modules.routes._inject_obs_nginx_conf", lambda client: True)
    monkeypatch.setattr("app.proxy.services.render_nginx_configs", lambda: [])
    monkeypatch.setattr("app.proxy.geoip_blocklist.reload_nginx", lambda: (True, ""))

    r = client.post("/modules/obs/restart")

    assert r.status_code == 200
    assert r.json == {"ok": True}
    assert started == ["wardnode-grafana"]


def test_obs_restart_reports_missing_container(client, login_as, monkeypatch):
    login_as()
    AppConfig.set("module_obs_enabled", "1")
    monkeypatch.setitem(sys.modules, "docker", _fake_docker_with({}))

    r = client.post("/modules/obs/restart")

    assert r.status_code == 500
    data = r.get_json()
    assert data["ok"] is False
    assert data["step"] == "containers"
    assert "deploy-vps.sh" in data["error"]


def test_obs_restart_handles_docker_unavailable(client, login_as, monkeypatch):
    login_as()
    AppConfig.set("module_obs_enabled", "1")

    def fail_from_env():
        raise Exception("Docker daemon not available")

    monkeypatch.setitem(sys.modules, "docker",
                        SimpleNamespace(from_env=fail_from_env, errors=SimpleNamespace(NotFound=Exception)))

    r = client.post("/modules/obs/restart")

    assert r.status_code == 500
    assert r.get_json()["step"] == "docker"


def test_obs_restart_denied_operator(client, login_as):
    login_as(role=ROLE_OPERATOR)
    r = client.post("/modules/obs/restart")
    assert r.status_code in (302, 403)


def test_obs_index_direct_access_shows_notice_instead_of_iframe(client, login_as):
    """Entrando directo al puerto de la consola (sin proxy) /obs/ no existe: aviso, no iframe."""
    login_as()
    AppConfig.set("module_obs_enabled", "1")

    body = client.get("/modules/obs/").get_data(as_text=True)

    assert "Grafana solo se muestra al entrar por el dominio del panel" in body
    assert 'src="/obs/"' not in body


def test_obs_index_via_proxy_embeds_grafana(client, login_as):
    login_as()
    AppConfig.set("module_obs_enabled", "1")

    body = client.get("/modules/obs/", headers={"X-Real-IP": "203.0.113.7"}).get_data(as_text=True)

    assert 'src="/obs/"' in body
    assert "Grafana solo se muestra al entrar por el dominio del panel" not in body
