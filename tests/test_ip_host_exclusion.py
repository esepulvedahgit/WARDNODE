"""Excepción por defecto de la regla CRS 920350 en sitios publicados por IP.

La regla «Host header is a numeric IP address» marca cada petición de un sitio
cuyo nombre es una IP. WardNode la excluye por defecto en esos sitios, como una
excepción WAF normal que el operador ve en el detalle del sitio y puede
desactivar o eliminar sin que vuelva a aparecer.
"""
import pytest

from app.extensions import db
from app.models import Site, WafRuleExclusion
from app.proxy.services import (
    IP_HOST_RULE_ID,
    ensure_ip_host_exclusion,
    is_ip_host,
    render_nginx_configs,
)


def _site(domain):
    site = Site(name="t", domain=domain, upstream_url="http://backend:8080", waf_enabled=True)
    db.session.add(site)
    db.session.commit()
    return site


def _exclusion(site):
    return WafRuleExclusion.query.filter_by(site_id=site.id, rule_id=IP_HOST_RULE_ID).first()


def _conf(tmp_path, site):
    return next(tmp_path.glob(f"site-{site.id}-*.conf")).read_text(encoding="utf-8")


@pytest.mark.parametrize("value,expected", [
    ("192.168.1.2", True),
    ("10.0.0.1", True),
    ("2001:db8::1", True),
    ("[2001:db8::1]", True),
    ("panel.example.com", False),
    ("192.168.1.2.nip.io", False),
    ("", False),
    (None, False),
])
def test_is_ip_host(value, expected):
    assert is_ip_host(value) is expected


def test_ip_site_gets_exclusion_on_render(app, tmp_path):
    app.config["PROXY_CONFIG_DIR"] = str(tmp_path)
    with app.app_context():
        site = _site("192.168.1.2")
        render_nginx_configs()

        ex = _exclusion(site)
        assert ex is not None and ex.enabled
        assert "Automática" in ex.comment
        assert f"SecRuleRemoveById {IP_HOST_RULE_ID}" in _conf(tmp_path, site)


def test_domain_site_gets_no_exclusion(app, tmp_path):
    app.config["PROXY_CONFIG_DIR"] = str(tmp_path)
    with app.app_context():
        site = _site("panel.example.com")
        render_nginx_configs()

        assert _exclusion(site) is None
        assert f"SecRuleRemoveById {IP_HOST_RULE_ID}" not in _conf(tmp_path, site)


def test_disabled_exclusion_stays_disabled(app, tmp_path):
    """Si el operador la desactiva, la regla vuelve a aplicarse y sigue así."""
    app.config["PROXY_CONFIG_DIR"] = str(tmp_path)
    with app.app_context():
        site = _site("192.168.1.2")
        render_nginx_configs()
        _exclusion(site).enabled = False
        db.session.commit()

        render_nginx_configs()

        assert _exclusion(site).enabled is False
        assert f"SecRuleRemoveById {IP_HOST_RULE_ID}" not in _conf(tmp_path, site)


def test_removed_exclusion_is_not_recreated(app, tmp_path):
    app.config["PROXY_CONFIG_DIR"] = str(tmp_path)
    with app.app_context():
        site = _site("192.168.1.2")
        render_nginx_configs()
        db.session.delete(_exclusion(site))
        db.session.commit()

        render_nginx_configs()

        assert _exclusion(site) is None
        assert f"SecRuleRemoveById {IP_HOST_RULE_ID}" not in _conf(tmp_path, site)


def test_existing_920350_exclusion_is_left_alone(app):
    with app.app_context():
        site = _site("192.168.1.2")
        db.session.add(WafRuleExclusion(site=site, rule_id=IP_HOST_RULE_ID,
                                        comment="mía", enabled=False))
        db.session.commit()

        assert ensure_ip_host_exclusion(site) is False
        ex = _exclusion(site)
        assert (ex.comment, ex.enabled) == ("mía", False)


def test_moving_site_to_another_ip_proposes_it_again(app):
    with app.app_context():
        site = _site("192.168.1.2")
        assert ensure_ip_host_exclusion(site) is True
        db.session.delete(_exclusion(site))
        db.session.commit()

        site.domain = "10.0.0.5"
        db.session.commit()

        assert ensure_ip_host_exclusion(site) is True
        assert _exclusion(site) is not None


def test_operator_can_remove_it_from_the_console(app, tmp_path, client, login_as):
    """El botón de quitar del detalle del sitio la elimina y no reaparece."""
    app.config["PROXY_CONFIG_DIR"] = str(tmp_path)
    with app.app_context():
        site = _site("192.168.1.2")
        render_nginx_configs()
        site_id, ex_id = site.id, _exclusion(site).id

    login_as()
    page = client.get(f"/proxy/sites/{site_id}")
    assert page.status_code == 200
    assert str(IP_HOST_RULE_ID).encode() in page.data

    resp = client.post(f"/proxy/sites/{site_id}/rule-exclusions/{ex_id}/remove")
    assert resp.status_code == 302

    with app.app_context():
        assert WafRuleExclusion.query.filter_by(site_id=site_id,
                                                rule_id=IP_HOST_RULE_ID).first() is None
        render_nginx_configs()
        assert WafRuleExclusion.query.filter_by(site_id=site_id,
                                                rule_id=IP_HOST_RULE_ID).first() is None


def test_remove_button_is_not_a_nested_form(app, tmp_path, client, login_as):
    """HTML no admite formularios anidados: el botón de quitar usa formaction."""
    import re

    app.config["PROXY_CONFIG_DIR"] = str(tmp_path)
    with app.app_context():
        site = _site("192.168.1.2")
        render_nginx_configs()
        site_id, ex_id = site.id, _exclusion(site).id

    login_as()
    html = client.get(f"/proxy/sites/{site_id}").get_data(as_text=True)
    start = html.index("rule-exclusions")
    block = html[html.rindex("<form", 0, start):html.index("</form>", start)]
    assert block.count("<form") == 1
    assert re.search(
        rf'formaction="/proxy/sites/{site_id}/rule-exclusions/{ex_id}/remove"', block
    )
