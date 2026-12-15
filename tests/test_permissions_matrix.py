"""Matriz de permisos por rol: comprueba cada endpoint de app.url_map con
admin, operator, reader y anónimo.

Ejecuta la autorización real (login_required, roles_required, limiter) y
sustituye solo el cuerpo de cada vista por un stub, así que no toca Docker,
el agente WF ni Nginx.

Modelo de permisos:
  - admin:    acceso total.
  - operator: todo, salvo crear y eliminar usuarios.
  - reader:   solo lectura en todos los servicios y módulos.

Para añadir una ruta nueva, decláralo en EXPECTED (o deja que la regla por
método la cubra: GET → lectura, POST → escritura). Si una ruta se desvía del
modelo a propósito, añádela a EXCEPTIONS con su motivo. Las desviaciones
pendientes de corregir están en KNOWN_DEVIATIONS: al corregir una, el test
falla hasta que se quite de la lista. Una entrada de una ruta que no está
registrada se ignora (p. ej. rutas de una rama que aún no se ha integrado).
"""
import types

from flask import Response, g

from app.extensions import db
from app.models import ROLE_ADMIN, ROLE_OPERATOR, ROLE_READER, User

ANON = "anon"
ALL = frozenset({ROLE_ADMIN, ROLE_OPERATOR, ROLE_READER, ANON})
READ = frozenset({ROLE_ADMIN, ROLE_OPERATOR, ROLE_READER})
WRITE = frozenset({ROLE_ADMIN, ROLE_OPERATOR})
ADMIN = frozenset({ROLE_ADMIN})

STUB_BODY = "PERMISSION-MATRIX-STUB"
PASSWORD = "ChangeMe12345!"

# Endpoints sin autenticación por diseño.
PUBLIC = {
    "main.index", "main.status", "main.status_partial",
    "auth.setup_admin", "auth.create_initial_admin",
    "auth.login", "auth.login_post", "auth.logout",
    "auth.forgot_password", "auth.forgot_password_post",
    "auth.reset_password", "auth.reset_password_post",
    "auth.mfa_challenge", "auth.mfa_verify",
    "modules.obs_auth",       # auth_request de Nginx: decide 401/403 en el cuerpo
    "proxy.bot_verify",       # desafío anti-bot para visitantes del proxy
}

# Desviaciones intencionadas del modelo (fuente de verdad del producto).
EXCEPTIONS = {
    ("POST", "auth.create_user_post"): ADMIN,
    ("POST", "auth.delete_user_post"): ADMIN,
    # Gestión de usuarios: reader no la ve (a confirmar).
    ("GET", "auth.users"): WRITE,
    # Volcados completos: no se exponen a reader.
    ("GET", "backup.download"): WRITE,
    ("GET", "proxy.archive_download"): WRITE,
    # POST que solo consultan estado: son lecturas.
    ("POST", "modules.wf_status"): READ,
    ("POST", "modules.wf_ipv6_status"): READ,
    ("POST", "modules.wf_docker_ports"): READ,
    ("POST", "modules.wf_console_port_status"): READ,
    ("POST", "modules.ddos_decisions"): READ,
    ("POST", "modules.obs_status"): READ,
    ("POST", "modules.obs_grafana_ready"): READ,
    # Perfil propio: cualquier usuario autenticado.
    ("POST", "auth.mfa_setup_start"): READ,
    ("POST", "auth.mfa_enable"): READ,
    ("POST", "auth.mfa_disable"): READ,
}

_OP_DENIED_WRITE = {  # P3: operator recibe 403 y el modelo se lo permite
    "modules.toggle", "modules.wf_install", "modules.wf_generate_key",
    "modules.wf_console_port_close", "modules.wf_console_port_open",
    "modules.obs_restart", "modules.sys_restart", "modules.ddos_safe_ips_update",
    "backup.config_save", "backup.run_now", "backup.delete", "backup.restore",
    "proxy.delete_site", "proxy.logs_config_save", "proxy.rawlog_prune_now",
    "proxy.settings_save", "proxy.settings_save_smtp", "proxy.settings_smtp_test",
    "proxy.settings_save_syslog", "proxy.settings_syslog_test",
    "proxy.settings_reset_secrets", "proxy.settings_clear_waf_events",
    "proxy.save_console_site", "proxy.geoip_download",
    "proxy.dismiss_setup_prompt", "proxy.waf_reset_offer_accept",
    "proxy.waf_reset_offer_dismiss",
    "soc.config_save", "soc.daily_report_test", "soc.ml_train", "soc.mitre_sync",
}
_ADMIN_ONLY_READ = {  # P3 + P4: GET solo de admin
    "audit.index", "audit.docs", "audit.export_csv",
    "backup.index", "backup.docs",
    "modules.index", "modules.sys_index", "modules.sys_docs", "modules.sys_status",
    "proxy.settings", "proxy.settings_docs", "soc.config",
}
_READER_DENIED = {  # P4: reader sin lectura
    ("GET", "modules.wf_index"), ("GET", "modules.wf_docs"),
    ("GET", "modules.ddos_index"), ("GET", "modules.ddos_docs"),
    ("GET", "modules.ddos_status"), ("GET", "proxy.logs_list"),
    ("POST", "modules.wf_status"), ("POST", "modules.wf_ipv6_status"),
    ("POST", "modules.wf_docker_ports"), ("POST", "modules.wf_console_port_status"),
    ("POST", "modules.ddos_decisions"),
}

# Comportamiento actual que no cumple el modelo: {(método, endpoint): roles reales}.
KNOWN_DEVIATIONS = {
    **{("POST", ep): ADMIN for ep in _OP_DENIED_WRITE},
    **{("GET", ep): ADMIN for ep in _ADMIN_ONLY_READ},
    **{key: WRITE for key in _READER_DENIED},
    ("GET", "auth.users"): ADMIN,               # P1
    ("GET", "backup.download"): ADMIN,          # P3
    ("GET", "proxy.archive_download"): ADMIN,   # P3
}


def expected_roles(method: str, endpoint: str) -> frozenset:
    if endpoint in PUBLIC:
        return ALL
    if (method, endpoint) in EXCEPTIONS:
        return EXCEPTIONS[(method, endpoint)]
    return READ if method == "GET" else WRITE


def _stub(*_args, **_kwargs):
    return Response(STUB_BODY, 200)


def _stub_view_body(fn, name, patched, seen):
    """Sustituye en los closures de los decoradores la función original de la
    vista por el stub. Registra (celda, original) en `patched` para restaurarla."""
    if id(fn) in seen:
        return
    seen.add(id(fn))
    for cell in getattr(fn, "__closure__", None) or ():
        try:
            content = cell.cell_contents
        except ValueError:
            continue
        if not isinstance(content, types.FunctionType):
            continue
        if content.__code__.co_name == name and "/app/" in content.__code__.co_filename:
            patched.append((cell, content))
            cell.cell_contents = _stub
        else:
            _stub_view_body(content, name, patched, seen)


def _build_url(rule) -> str:
    values = {}
    for arg in rule.arguments:
        converter = type(rule._converters[arg]).__name__
        values[arg] = 1 if "Integer" in converter else ("wf" if arg == "name" else "x")
    return rule.build(values)[1]


def _real_matrix(app):
    for role in (ROLE_ADMIN, ROLE_OPERATOR, ROLE_READER):
        user = User(email=f"{role}@matrix.test", name=role, role=role)
        user.set_password(PASSWORD)
        db.session.add(user)
    db.session.commit()

    clients = {ANON: app.test_client()}
    for role in (ROLE_ADMIN, ROLE_OPERATOR, ROLE_READER):
        client = app.test_client()
        g.pop("_login_user", None)
        resp = client.post("/auth/login",
                           data={"email": f"{role}@matrix.test", "password": PASSWORD})
        assert resp.status_code == 302 and "/proxy" in resp.location, role
        clients[role] = client

    patched, original_views = [], dict(app.view_functions)
    try:
        for endpoint, fn in list(app.view_functions.items()):
            if endpoint == "static":
                continue
            if fn.__code__.co_name == fn.__name__:   # vista sin decoradores
                app.view_functions[endpoint] = _stub
            else:
                before = len(patched)
                _stub_view_body(fn, fn.__name__, patched, set())
                assert len(patched) > before, f"no se pudo aislar la vista {endpoint}"

        matrix = {}
        for rule in app.url_map.iter_rules():
            if rule.endpoint == "static":
                continue
            url = _build_url(rule)
            for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
                allowed = set()
                for who, client in clients.items():
                    # El app context del fixture comparte `g` entre peticiones:
                    # sin esto, Flask-Login reutilizaría el usuario anterior.
                    g.pop("_login_user", None)
                    resp = client.open(url, method=method)
                    if resp.status_code == 200 and resp.get_data(as_text=True) == STUB_BODY:
                        allowed.add(who)
                    else:
                        assert resp.status_code in (302, 401, 403), (
                            f"{method} {rule.rule} como {who}: {resp.status_code} inesperado"
                        )
                matrix[(method, rule.endpoint)] = frozenset(allowed)
        return matrix
    finally:
        for cell, original in patched:
            cell.cell_contents = original
        app.view_functions.update(original_views)


def _fmt(roles) -> str:
    return ",".join(sorted(roles)) or "nadie"


def test_permissions_matrix_matches_model(app):
    matrix = _real_matrix(app)

    deviations = {
        key: real for key, real in matrix.items()
        if real != expected_roles(*key)
    }

    new = {k: v for k, v in deviations.items() if KNOWN_DEVIATIONS.get(k) != v}
    # Solo cuentan las entradas de rutas registradas: las demás pueden ser de
    # trabajo aún no integrado (el test debe pasar con y sin esas rutas).
    fixed = {k for k in KNOWN_DEVIATIONS if k in matrix and k not in deviations}

    problems = [
        f"DESVIACIÓN NUEVA {m} {ep}: real={_fmt(real)} esperado={_fmt(expected_roles(m, ep))}"
        for (m, ep), real in sorted(new.items())
    ] + [
        f"YA CUMPLE EL MODELO, quítalo de KNOWN_DEVIATIONS: {m} {ep}"
        for (m, ep) in sorted(fixed)
    ]
    assert not problems, "\n".join(problems)


def test_reader_never_mutates(app):
    """Invariante dura: ningún POST protegido es accesible para reader,
    salvo los declarados explícitamente como lectura."""
    matrix = _real_matrix(app)
    leaks = sorted(
        ep for (method, ep), real in matrix.items()
        if method != "GET" and ep not in PUBLIC
        and ROLE_READER in real and ROLE_READER not in expected_roles(method, ep)
    )
    assert not leaks, f"reader puede ejecutar: {leaks}"


def test_only_admin_manages_user_lifecycle(app):
    matrix = _real_matrix(app)
    assert matrix[("POST", "auth.create_user_post")] == ADMIN
    assert matrix[("POST", "auth.delete_user_post")] == ADMIN
