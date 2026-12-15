import pytest
from app.auth.password_policy import is_valid_password, password_errors
from app.auth.services import create_password_reset_token
from app.models import ROLE_ADMIN, ROLE_OPERATOR, ROLE_READER, PasswordResetToken, User


def test_initial_admin_setup_is_available_before_admin(client):
    response = client.get("/auth/setup")

    assert response.status_code == 200
    assert "Crear admin inicial" in response.get_data(as_text=True)


def test_create_initial_admin_and_login(client):
    response = client.post(
        "/auth/setup",
        data={
            "name": "Admin",
            "email": "admin@example.com",
            "password": "ChangeMe12345!",
            "password_confirm": "ChangeMe12345!",
        },
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert "Iniciar sesi" in response.get_data(as_text=True)

    response = client.post(
        "/auth/login",
        data={"email": "admin@example.com", "password": "ChangeMe12345!"},
        follow_redirects=True,
    )

    assert "Overview" in response.get_data(as_text=True)


def test_setup_closes_after_admin_exists(client, user_factory):
    user_factory(role=ROLE_ADMIN)

    response = client.get("/auth/setup")

    assert response.status_code == 302
    assert "/auth/login" in response.headers["Location"]


def _setup_attempt(client, email="evil@example.com"):
    return client.post(
        "/auth/setup",
        data={
            "name": "Evil",
            "email": email,
            "password": "Evil-Passw0rd!",
            "password_confirm": "Evil-Passw0rd!",
        },
    )


def test_setup_stays_closed_when_no_active_admin(app, client, user_factory):
    """P2: con el único admin desactivado, /auth/setup no debe reabrirse."""
    from app.extensions import db

    admin = user_factory(role=ROLE_ADMIN)
    user_factory(email="reader@example.com", role=ROLE_READER)
    admin.is_active = False
    db.session.commit()

    assert "/auth/login" in client.get("/auth/setup").headers["Location"]
    response = _setup_attempt(client)

    assert response.status_code == 302
    assert "/auth/login" in response.headers["Location"]
    assert User.query.filter_by(email="evil@example.com").first() is None
    assert User.query.filter_by(role=ROLE_ADMIN).count() == 1


def test_setup_closed_when_only_non_admin_users_exist(client, user_factory):
    user_factory(email="operator@example.com", role=ROLE_OPERATOR)

    response = _setup_attempt(client)

    assert "/auth/login" in response.headers["Location"]
    assert User.query.filter_by(email="evil@example.com").first() is None


def test_login_works_for_others_when_no_active_admin(app, client, user_factory):
    """Sin admin activo, los demás usuarios siguen pudiendo entrar
    (antes el login redirigía a /auth/setup)."""
    from app.extensions import db

    admin = user_factory(role=ROLE_ADMIN)
    user_factory(email="operator@example.com", role=ROLE_OPERATOR)
    admin.is_active = False
    db.session.commit()

    assert client.get("/auth/login").status_code == 200
    response = client.post(
        "/auth/login",
        data={"email": "operator@example.com", "password": "ChangeMe12345!"},
    )
    assert "/proxy/" in response.headers["Location"]


def test_setup_is_audited(app, client):
    from app.models import AuditLog

    client.post(
        "/auth/setup",
        data={
            "name": "Admin",
            "email": " Admin@Example.com ",
            "password": "ChangeMe12345!",
            "password_confirm": "ChangeMe12345!",
        },
    )
    _setup_attempt(client)

    entries = AuditLog.query.filter_by(action="auth.setup_admin").order_by(AuditLog.id).all()
    assert [(e.resource_name, e.status, e.severity) for e in entries] == [
        ("admin@example.com", "success", "critical"),
        ("evil@example.com", "failure", "warning"),
    ]


def test_cli_create_admin_recovers_access(app, user_factory):
    from app.extensions import db
    from app.models import AuditLog

    admin = user_factory(role=ROLE_ADMIN)
    admin.is_active = False
    db.session.commit()

    runner = app.test_cli_runner()
    result = runner.invoke(args=[
        "create-admin", "--email", "Rescue@Example.com", "--name", "Rescue",
        "--password", "Rescue-Passw0rd!",
    ])

    assert result.exit_code == 0, result.output
    rescue = User.query.filter_by(email="rescue@example.com").one()
    assert rescue.role == ROLE_ADMIN and rescue.is_active
    assert AuditLog.query.filter_by(action="auth.cli_create_admin").count() == 1


@pytest.mark.parametrize("email,password,error", [
    ("admin@example.com", "Rescue-Passw0rd!", "Ya existe"),
    ("new@example.com", "corta", "no cumple"),
])
def test_cli_create_admin_rejects_invalid_input(app, user_factory, email, password, error):
    user_factory(role=ROLE_ADMIN)

    result = app.test_cli_runner().invoke(args=[
        "create-admin", "--email", email, "--name", "X", "--password", password,
    ])

    assert result.exit_code != 0
    assert error in result.output
    assert User.query.count() == 1


def test_admin_can_create_users(client, login_as):
    login_as(ROLE_ADMIN)

    response = client.post(
        "/auth/users",
        data={
            "name": "Operator",
            "email": "operator@example.com",
            "role": ROLE_OPERATOR,
            "password": "ChangeMe12345!",
            "password_confirm": "ChangeMe12345!",
        },
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert User.query.filter_by(email="operator@example.com").first() is not None


def test_operator_cannot_create_users(client, login_as):
    login_as(ROLE_OPERATOR)

    response = client.post(
        "/auth/users",
        data={
            "name": "Reader",
            "email": "reader@example.com",
            "role": ROLE_READER,
            "password": "ChangeMe12345!",
            "password_confirm": "ChangeMe12345!",
        },
    )

    assert response.status_code == 403


def test_reader_can_view_but_cannot_mutate_proxy(client, login_as):
    login_as(ROLE_READER)

    response = client.get("/proxy/")
    assert response.status_code == 200

    response = client.post(
        "/proxy/sites",
        data={
            "name": "Demo",
            "domain": "demo.local",
            "upstream_url": "http://demo:8080",
        },
    )
    assert response.status_code == 403


# ── Borrado de usuarios ───────────────────────────────────────────────────────

def test_admin_can_delete_operator(client, login_as, user_factory):
    """Admin puede eliminar un operador; el usuario desaparece de la BD."""
    login_as(ROLE_ADMIN)
    operator = user_factory(email="op@example.com", role=ROLE_OPERATOR)
    op_id = operator.id

    response = client.post(
        f"/auth/users/{op_id}/delete",
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert User.query.filter_by(email="op@example.com").first() is None


def test_admin_cannot_delete_admin(client, login_as, user_factory):
    """Admin no puede eliminar otra cuenta de administrador."""
    login_as(ROLE_ADMIN)
    other_admin = user_factory(email="admin2@example.com", role=ROLE_ADMIN)
    other_id = other_admin.id

    response = client.post(
        f"/auth/users/{other_id}/delete",
        follow_redirects=True,
    )

    assert response.status_code == 200
    # El usuario admin debe seguir existiendo
    assert User.query.filter_by(email="admin2@example.com").first() is not None


def test_operator_cannot_delete_user(client, login_as, user_factory):
    """Operador no tiene acceso a la ruta de borrado (403)."""
    login_as(ROLE_OPERATOR)
    target = user_factory(email="reader@example.com", role=ROLE_READER)

    response = client.post(f"/auth/users/{target.id}/delete")

    assert response.status_code == 403


def test_delete_user_cascades_reset_tokens(app, client, login_as, user_factory):
    """Borrar un usuario elimina en cascada sus PasswordResetToken."""
    login_as(ROLE_ADMIN)
    operator = user_factory(email="op2@example.com", role=ROLE_OPERATOR)
    op_id = operator.id

    with app.app_context():
        op = User.query.get(op_id)
        token_obj, _ = create_password_reset_token(user=op, lifetime_minutes=30)
        token_id = token_obj.id

    client.post(f"/auth/users/{op_id}/delete", follow_redirects=True)

    with app.app_context():
        assert PasswordResetToken.query.get(token_id) is None


def test_password_reset_is_unavailable_before_admin(client):
    response = client.get("/auth/forgot-password")

    assert response.status_code == 302
    assert "/auth/setup" in response.headers["Location"]


def test_password_reset_flow_after_admin_exists(client, user_factory):
    user_factory(email="admin@example.com", role=ROLE_ADMIN, password="OldPassword123!")

    response = client.post(
        "/auth/forgot-password",
        data={"email": "admin@example.com"},
        follow_redirects=True,
    )
    body = response.get_data(as_text=True)

    assert "Enlace de recuperaci" in body
    token_start = body.split("/auth/reset-password/")[1].split('"')[0]
    token = token_start.replace("amp;", "")

    response = client.post(
        f"/auth/reset-password/{token}",
        data={
            "password": "NewPassword123!",
            "password_confirm": "NewPassword123!",
        },
        follow_redirects=True,
    )
    assert "Iniciar sesi" in response.get_data(as_text=True)

    response = client.post(
        "/auth/login",
        data={"email": "admin@example.com", "password": "NewPassword123!"},
        follow_redirects=True,
    )
    assert "Overview" in response.get_data(as_text=True)


# ── Política de contraseñas ───────────────────────────────────────────────────

class TestPasswordPolicy:
    """Tests unitarios de password_policy.py — sin contexto Flask."""

    VALID = "Secure@Pass9!"   # 12 chars, mayús, minús, dígito, símbolo

    def test_valid_password_accepted(self):
        assert is_valid_password(self.VALID) is True
        assert password_errors(self.VALID) == []

    def test_too_short_rejected(self):
        # 11 chars, tiene todo lo demás
        short = "Secure@Pa9!"
        errors = password_errors(short)
        assert any("12" in e for e in errors)

    def test_no_uppercase_rejected(self):
        pw = "secure@pass9!"
        errors = password_errors(pw)
        assert any("mayúscula" in e.lower() for e in errors)

    def test_no_lowercase_rejected(self):
        pw = "SECURE@PASS9!"
        errors = password_errors(pw)
        assert any("minúscula" in e.lower() for e in errors)

    def test_no_digit_rejected(self):
        pw = "Secure@PassAB!"
        errors = password_errors(pw)
        assert any("número" in e.lower() for e in errors)

    def test_no_symbol_rejected(self):
        pw = "SecurePass9ABC"
        errors = password_errors(pw)
        assert any("símbolo" in e.lower() for e in errors)

    @pytest.mark.parametrize("pw,missing_count", [
        ("short",          4),   # falta longitud, mayús, dígito, símbolo (tiene minús)
        ("onlylowercase1", 2),   # falta mayús + símbolo
    ])
    def test_multiple_failures(self, pw, missing_count):
        assert len(password_errors(pw)) == missing_count


class TestPasswordPolicyRoutes:
    """Tests de integración: las rutas rechazan contraseñas débiles."""

    # Contraseña que NO cumple la política (sin símbolo, sin mayúscula)
    WEAK = "weaktooweakk1"

    def test_create_user_rejects_weak_password(self, client, login_as):
        login_as(ROLE_ADMIN)

        response = client.post(
            "/auth/users",
            data={
                "name": "Victim",
                "email": "victim@example.com",
                "role": ROLE_READER,
                "password": self.WEAK,
                "password_confirm": self.WEAK,
            },
            follow_redirects=True,
        )

        assert response.status_code == 200
        # El usuario NO debe haberse creado
        assert User.query.filter_by(email="victim@example.com").first() is None
        # El flash de error debe mencionar la política
        assert "no cumple" in response.get_data(as_text=True).lower()

    def test_reset_password_rejects_weak_password(self, client, user_factory):
        user_factory(email="reset@example.com", role=ROLE_ADMIN, password="OldPassword123!")

        # Solicitar reset y obtener token
        response = client.post(
            "/auth/forgot-password",
            data={"email": "reset@example.com"},
            follow_redirects=True,
        )
        body = response.get_data(as_text=True)
        token_start = body.split("/auth/reset-password/")[1].split('"')[0]
        token = token_start.replace("amp;", "")

        # Intentar fijar contraseña débil
        response = client.post(
            f"/auth/reset-password/{token}",
            data={"password": self.WEAK, "password_confirm": self.WEAK},
            follow_redirects=True,
        )

        # Debe rebotar a la pantalla de reset con mensaje de error
        assert "no cumple" in response.get_data(as_text=True).lower()
        # La contraseña del usuario no debe haber cambiado
        from app.models import User as U
        u = U.query.filter_by(email="reset@example.com").first()
        assert u.check_password("OldPassword123!")

    def test_create_user_accepts_strong_password(self, client, login_as):
        login_as(ROLE_ADMIN)

        response = client.post(
            "/auth/users",
            data={
                "name": "Strong User",
                "email": "strong@example.com",
                "role": ROLE_READER,
                "password": "Secure@Pass9!",
                "password_confirm": "Secure@Pass9!",
            },
            follow_redirects=True,
        )

        assert response.status_code == 200
        assert User.query.filter_by(email="strong@example.com").first() is not None


# ── Rate limit del login ──────────────────────────────────────────────────────

def test_login_ratelimit_default_is_10_per_hour(app):
    """LOGIN_RATELIMIT debe ser '10 per hour' por defecto (sin var de entorno)."""
    assert app.config["LOGIN_RATELIMIT"] == "10 per hour"


def test_login_rate_limit_returns_429_when_exceeded():
    """El POST /login devuelve 429 real al superar LOGIN_RATELIMIT.

    TestConfig desactiva el limiter (RATELIMIT_ENABLED=False) y flask-limiter
    no registra el hook before_request cuando está deshabilitado en init_app.
    Por eso se crea una app separada con RATELIMIT_ENABLED=True para que el
    bloqueo se dispare de verdad.
    """
    from app import create_app
    from app.config import TestConfig
    from app.extensions import db
    from app.models import User, ROLE_ADMIN, AppConfig

    class RLConfig(TestConfig):
        RATELIMIT_ENABLED = True
        RATELIMIT_STORAGE_URI = "memory://"
        LOGIN_RATELIMIT = "3 per hour"

    rl_app = create_app(RLConfig)
    with rl_app.app_context():
        db.create_all()
        AppConfig.set("console_site_id", "9999")
        u = User(email="admin@example.com", name="admin", role=ROLE_ADMIN)
        u.set_password("ChangeMe12345!")
        db.session.add(u)
        db.session.commit()

        c = rl_app.test_client()
        codes = [
            c.post("/auth/login",
                   data={"email": "x@x.com", "password": "bad"}).status_code
            for _ in range(4)
        ]
        db.drop_all()

    assert codes[:3] == [302, 302, 302]
    assert codes[3] == 429


# ── Docs Auth ────────────────────────────────────────────────────────────────

def test_auth_docs_renders(client, login_as):
    login_as()
    r = client.get("/auth/docs")
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert "Índice" in body
    for anchor in ("vision-general", "roles", "mfa", "reset", "referencia"):
        assert f'id="{anchor}"' in body
        assert f'href="#{anchor}"' in body


def test_auth_docs_accessible_operator(client, login_as):
    login_as(role=ROLE_OPERATOR)
    assert client.get("/auth/docs").status_code == 200


def test_auth_docs_accessible_reader(client, login_as):
    login_as(role=ROLE_READER)
    assert client.get("/auth/docs").status_code == 200


def test_auth_docs_button_on_profile(client, login_as):
    login_as()
    body = client.get("/auth/profile").get_data(as_text=True)
    assert "/auth/docs" in body
