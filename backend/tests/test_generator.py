"""Tests for the synthetic alert generator (§5, §10.3)."""
import pytest

from app.generator.synthetic import AlertCategory, generate_batch, generate_one


def test_generate_one_default_produces_valid_shape():
    alert = generate_one()
    assert "@timestamp" in alert
    assert "event" in alert
    assert "sentinel" in alert
    assert "category" in alert["sentinel"]


@pytest.mark.parametrize("category", list(AlertCategory))
def test_generate_one_per_category(category):
    alert = generate_one(category)
    assert alert["sentinel"]["category"] == category.value
    assert "@timestamp" in alert
    assert "message" in alert


def test_generate_batch_size():
    batch = generate_batch(15)
    assert len(batch) == 15


def test_generate_batch_fixed_category():
    batch = generate_batch(10, AlertCategory.MALWARE_EDR)
    assert all(a["sentinel"]["category"] == AlertCategory.MALWARE_EDR.value for a in batch)


def test_generate_batch_mixed_categories_produces_variety():
    """With enough samples, a random mix should hit more than one
    category (this could theoretically flake, but with 60 samples across
    6 categories the odds of all-same-category are astronomically low)."""
    batch = generate_batch(60)
    categories_seen = {a["sentinel"]["category"] for a in batch}
    assert len(categories_seen) > 1


def test_bruteforce_alert_has_expected_entities():
    from app.generator.synthetic import generate_bruteforce_alert

    alert = generate_bruteforce_alert()
    assert "ip" in alert["source"]
    assert "name" in alert["user"]
    assert alert["sentinel"]["failed_attempt_count"] >= 8


def test_malware_alert_has_command_line_and_hash():
    from app.generator.synthetic import generate_malware_edr_alert

    alert = generate_malware_edr_alert()
    assert "command_line" in alert["process"]
    assert len(alert["file"]["hash"]["sha256"]) == 64


def test_phishing_alert_has_email_fields():
    from app.generator.synthetic import generate_phishing_reported_alert

    alert = generate_phishing_reported_alert()
    assert "from" in alert["email"]
    assert "subject" in alert["email"]
    assert "body" in alert["email"]
    assert "content" in alert["email"]["body"]


def test_synthetic_ips_never_target_real_infrastructure():
    """All generated 'external' IPs must come from RFC 5737 documentation
    ranges (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24) — never real,
    routable addresses (§5: never target real infrastructure)."""
    doc_prefixes = ("203.0.113.", "198.51.100.", "192.0.2.")
    batch = generate_batch(30)
    for alert in batch:
        for section in ("source", "destination", "threat"):
            ip = None
            if section in alert and isinstance(alert[section], dict):
                ip = alert[section].get("ip") or (alert[section].get("indicator") or {}).get("ip")
            if ip and not ip.startswith(("10.", "172.", "192.168.")):
                assert ip.startswith(doc_prefixes), f"Non-documentation external IP found: {ip}"
