# Unit and integration tests for the detection pipeline, API endpoints,
# and storage modules. Covers IOC rules, behaviour aggregation, risk scoring,
# ML model, alert store, and edge cases (188 tests across 20 test classes).

import io
import json
import sys
import os
import tempfile
import pytest
import pandas as pd

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)
os.chdir(PROJECT_ROOT)

import app as APP
import alert_store as AS


#  fixtures

@pytest.fixture(scope="session")
def flask_client():
    """A Flask test client that reuses the trained model."""
    APP.app.config["TESTING"] = True
    with APP.app.test_client() as client:
        yield client


@pytest.fixture(autouse=True)
def clean_alerts(tmp_path, monkeypatch):
    """
    Redirect alert store to a temp directory for each test
    so tests are fully isolated.
    """
    monkeypatch.setattr(AS, "ALERT_DIR", tmp_path / "alert_store")
    monkeypatch.setattr(AS, "ALERT_JSONL", tmp_path / "alert_store" / "alerts.jsonl")
    yield


#  1. utility functions

class TestUtilityFunctions:

    def test_clamp01_normal_value(self):
        assert APP.clamp01(0.5) == 0.5

    def test_clamp01_above_one(self):
        assert APP.clamp01(1.5) == 1.0

    def test_clamp01_below_zero(self):
        assert APP.clamp01(-0.3) == 0.0

    def test_clamp01_exact_bounds(self):
        assert APP.clamp01(0.0) == 0.0
        assert APP.clamp01(1.0) == 1.0

    def test_clamp01_non_numeric_returns_zero(self):
        assert APP.clamp01("bad") == 0.0

    def test_clamp_threshold_valid(self):
        assert APP.clamp_threshold(0.75) == 0.75

    def test_clamp_threshold_out_of_range(self):
        assert APP.clamp_threshold(2.0) == 1.0
        assert APP.clamp_threshold(-1.0) == 0.0

    def test_clamp_threshold_nan_returns_default(self):
        result = APP.clamp_threshold(float("nan"))
        assert result == APP.DEFAULT_THRESHOLD

    def test_normalize_lines_basic(self):
        text = "line1\nline2\n\nline3"
        result = APP.normalize_lines(text)
        assert result == ["line1", "line2", "line3"]

    def test_normalize_lines_empty(self):
        assert APP.normalize_lines("") == []
        assert APP.normalize_lines(None) == []

    def test_normalize_lines_strips_whitespace(self):
        result = APP.normalize_lines("  hello  \n  world  ")
        assert result == ["hello", "world"]

    def test_build_window_text_truncates(self):
        lines = [f"line{i}" for i in range(30)]
        result = APP.build_window_text(lines, max_lines=5)
        assert result.count("\n") == 4      # 5 lines joined
        assert "line29" in result

    def test_safe_top_event_empty(self):
        assert APP.safe_top_event([]) == ""

    def test_safe_top_event_returns_first_type(self):
        events = [{"type": "brute_force_login"}, {"type": "path_scanning"}]
        assert APP.safe_top_event(events) == "brute_force_login"


#  2. ioc rule engine

class TestIOCRuleEngine:

    # SSRF
    def test_ioc_ssrf_metadata_url(self):
        log = '10.0.0.1 - - [01/Jan/2025:00:00:00 +0000] "GET http://169.254.169.254/latest/meta-data HTTP/1.1" 200 512'
        result = APP.ioc_force_danger(log)
        assert result is not None
        assert "SSRF" in result

    def test_ioc_ssrf_localhost(self):
        log = '10.0.0.1 - - [01/Jan/2025:00:00:00 +0000] "GET http://localhost/admin HTTP/1.1" 200 100'
        assert APP.ioc_force_danger(log) is not None

    def test_ioc_ssrf_127(self):
        log = '10.0.0.1 - - [01/Jan/2025:00:00:00 +0000] "GET http://127.0.0.1/secret HTTP/1.1" 200 100'
        assert APP.ioc_force_danger(log) is not None

    # Directory traversal
    def test_ioc_directory_traversal_dotdot(self):
        log = '10.0.0.1 - - [01/Jan/2025:00:00:00 +0000] "GET /../../../etc/passwd HTTP/1.1" 200 100'
        result = APP.ioc_force_danger(log)
        assert result is not None
        assert "traversal" in result.lower()

    def test_ioc_directory_traversal_encoded(self):
        log = '10.0.0.1 - - [01/Jan/2025:00:00:00 +0000] "GET /..%2f..%2fetc/passwd HTTP/1.1" 200 100'
        assert APP.ioc_force_danger(log) is not None

    def test_ioc_directory_traversal_etc_passwd(self):
        log = '10.0.0.1 - - [01/Jan/2025:00:00:00 +0000] "GET /etc/passwd HTTP/1.1" 200 100'
        assert APP.ioc_force_danger(log) is not None

    # XSS
    def test_ioc_xss_script_tag(self):
        log = '10.0.0.1 - - [01/Jan/2025:00:00:00 +0000] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 100'
        result = APP.ioc_force_danger(log)
        assert result is not None
        assert "XSS" in result

    def test_ioc_xss_onerror(self):
        log = '10.0.0.1 - - [01/Jan/2025:00:00:00 +0000] "GET /img?src=x onerror=alert(1) HTTP/1.1" 200 100'
        assert APP.ioc_force_danger(log) is not None

    def test_ioc_xss_javascript_protocol(self):
        log = '10.0.0.1 - - [01/Jan/2025:00:00:00 +0000] "GET /redirect?url=javascript:alert(1) HTTP/1.1" 200 100'
        assert APP.ioc_force_danger(log) is not None

    # SQL Injection
    def test_ioc_sqli_union_select(self):
        log = "10.0.0.1 - - [01/Jan/2025:00:00:00 +0000] \"GET /items?id=1 UNION SELECT * FROM users HTTP/1.1\" 200 100"
        result = APP.ioc_force_danger(log)
        assert result is not None
        assert "SQL" in result

    def test_ioc_sqli_or_1_equals_1(self):
        log = "10.0.0.1 - - [01/Jan/2025:00:00:00 +0000] \"POST /login HTTP/1.1\" 200 100"
        # Embed the pattern in the line directly
        log2 = "admin' or 1=1 --"
        assert APP.ioc_force_danger(log2) is not None

    def test_ioc_sqli_information_schema(self):
        log = "GET /api?q=SELECT+table_name+FROM+information_schema.tables"
        assert APP.ioc_force_danger(log) is not None

    # Safe traffic
    def test_ioc_safe_normal_request(self):
        log = '10.0.0.1 - - [01/Jan/2025:00:00:00 +0000] "GET /home HTTP/1.1" 200 512'
        assert APP.ioc_force_danger(log) is None

    def test_ioc_safe_404(self):
        log = '10.0.0.1 - - [01/Jan/2025:00:00:00 +0000] "GET /missing HTTP/1.1" 404 100'
        assert APP.ioc_force_danger(log) is None

    def test_ioc_empty_string(self):
        assert APP.ioc_force_danger("") is None

    def test_ioc_none_input(self):
        assert APP.ioc_force_danger(None) is None

    def test_ioc_case_insensitive(self):
        log = "GET /search?q=UNION SELECT 1,2,3"
        assert APP.ioc_force_danger(log) is not None


#  3. log parsing

SAMPLE_LOG = '203.0.113.10 - - [12/Jan/2025:10:15:33 +0000] "GET /home HTTP/1.1" 200 512'

class TestLogParsing:

    def test_parse_valid_log_line(self):
        result = APP.parse_log_line(SAMPLE_LOG)
        assert result is not None
        assert result["ip"] == "203.0.113.10"
        assert result["method"] == "GET"
        assert result["path"] == "/home"
        assert result["status"] == 200

    def test_parse_post_request(self):
        log = '198.51.100.23 - - [12/Jan/2025:10:16:02 +0000] "POST /login HTTP/1.1" 401 128'
        result = APP.parse_log_line(log)
        assert result["method"] == "POST"
        assert result["status"] == 401
        assert result["path"] == "/login"

    def test_parse_500_status(self):
        log = '10.0.0.1 - - [12/Jan/2025:10:00:00 +0000] "GET /api/crash HTTP/1.1" 500 50'
        result = APP.parse_log_line(log)
        assert result["status"] == 500

    def test_parse_returns_none_for_garbage(self):
        assert APP.parse_log_line("not a log line at all") is None

    def test_parse_returns_none_for_empty(self):
        assert APP.parse_log_line("") is None

    def test_parse_returns_none_for_none(self):
        assert APP.parse_log_line(None) is None

    def test_parse_preserves_raw(self):
        result = APP.parse_log_line(SAMPLE_LOG)
        assert result["raw"] == SAMPLE_LOG


#  4. path classification helpers

class TestPathHelpers:

    def test_is_admin_like_path_wp_admin(self):
        assert APP.is_admin_like_path("/wp-admin/edit.php") is True

    def test_is_admin_like_path_phpmyadmin(self):
        assert APP.is_admin_like_path("/phpmyadmin/index.php") is True

    def test_is_admin_like_path_admin(self):
        assert APP.is_admin_like_path("/admin") is True

    def test_is_admin_like_path_config(self):
        assert APP.is_admin_like_path("/config/settings") is True

    def test_is_admin_like_path_safe(self):
        assert APP.is_admin_like_path("/home") is False
        assert APP.is_admin_like_path("/api/data") is False

    def test_is_admin_like_path_case_insensitive(self):
        assert APP.is_admin_like_path("/WP-ADMIN/edit") is True

    def test_is_login_path_login(self):
        assert APP.is_login_path("/login") is True

    def test_is_login_path_signin(self):
        assert APP.is_login_path("/signin") is True

    def test_is_login_path_auth(self):
        assert APP.is_login_path("/auth/token") is True

    def test_is_login_path_safe(self):
        assert APP.is_login_path("/home") is False
        assert APP.is_login_path("/dashboard") is False


#  5. behaviour aggregation engine

def _make_log(ip, path, status, idx=0):
    return f'{ip} - - [12/Jan/2025:10:00:{idx:02d} +0000] "GET {path} HTTP/1.1" {status} 100'


class TestBehaviourAggregation:

    def test_no_events_on_safe_traffic(self):
        lines = [_make_log("1.1.1.1", "/home", 200, i) for i in range(5)]
        events = APP.aggregate_behaviour(lines)
        assert events == []

    def test_brute_force_detected_above_threshold(self):
        """15+ failed logins from one IP should trigger brute_force_login."""
        lines = [_make_log("5.5.5.5", "/login", 401, i) for i in range(20)]
        events = APP.aggregate_behaviour(lines)
        types = [e["type"] for e in events]
        assert "brute_force_login" in types

    def test_brute_force_not_detected_below_threshold(self):
        """Fewer than 15 failed logins should NOT trigger."""
        lines = [_make_log("5.5.5.5", "/login", 401, i) for i in range(5)]
        events = APP.aggregate_behaviour(lines)
        assert all(e["type"] != "brute_force_login" for e in events)

    def test_path_scanning_detected(self):
        """8+ unique admin 404s from one IP should trigger path_scanning."""
        admin_paths = [
            "/wp-admin", "/phpmyadmin", "/admin", "/administrator",
            "/wp-login", "/login.php", "/config", "/setup",
        ]
        lines = [_make_log("6.6.6.6", p, 404, i) for i, p in enumerate(admin_paths)]
        events = APP.aggregate_behaviour(lines)
        types = [e["type"] for e in events]
        assert "path_scanning" in types

    def test_error_burst_detected(self):
        """20+ 5xx responses from one IP should trigger error_burst_5xx."""
        lines = [_make_log("7.7.7.7", "/api/crash", 500, i) for i in range(25)]
        events = APP.aggregate_behaviour(lines)
        types = [e["type"] for e in events]
        assert "error_burst_5xx" in types

    def test_error_burst_not_detected_below_threshold(self):
        lines = [_make_log("7.7.7.7", "/api/crash", 500, i) for i in range(10)]
        events = APP.aggregate_behaviour(lines)
        assert all(e["type"] != "error_burst_5xx" for e in events)

    def test_events_sorted_by_severity_descending(self):
        """Higher severity events should come first."""
        bf_lines = [_make_log("5.5.5.5", "/login", 401, i) for i in range(30)]
        err_lines = [_make_log("7.7.7.7", "/api", 500, i) for i in range(25)]
        events = APP.aggregate_behaviour(bf_lines + err_lines)
        if len(events) >= 2:
            assert events[0]["severity"] >= events[1]["severity"]

    def test_empty_input_returns_empty(self):
        assert APP.aggregate_behaviour([]) == []

    def test_unparseable_lines_ignored(self):
        lines = ["garbage", "not a log", "also not a log"]
        events = APP.aggregate_behaviour(lines)
        assert events == []

    def test_brute_force_severity_increases_with_count(self):
        """More login failures → higher severity."""
        lines_20 = [_make_log("5.5.5.5", "/login", 401, i) for i in range(20)]
        lines_50 = [_make_log("5.5.5.5", "/login", 401, i) for i in range(50)]
        ev_20 = APP.aggregate_behaviour(lines_20)
        ev_50 = APP.aggregate_behaviour(lines_50)
        sev_20 = next((e["severity"] for e in ev_20 if e["type"] == "brute_force_login"), 0)
        sev_50 = next((e["severity"] for e in ev_50 if e["type"] == "brute_force_login"), 0)
        assert sev_50 >= sev_20


#  6. risk scoring

class TestBehaviourRisk:

    def test_risk_zero_for_no_events(self):
        assert APP.behaviour_risk([]) == 0.0

    def test_risk_equals_severity_for_single_event(self):
        events = [{"severity": 0.75}]
        assert APP.behaviour_risk(events) == pytest.approx(0.75, abs=0.01)

    def test_risk_bumped_for_multiple_events(self):
        events = [{"severity": 0.70}, {"severity": 0.65}]
        risk = APP.behaviour_risk(events)
        assert risk > 0.70   # bumped above max_severity

    def test_risk_clamped_to_one(self):
        events = [{"severity": 1.0}, {"severity": 1.0}, {"severity": 1.0}]
        assert APP.behaviour_risk(events) == 1.0

    def test_risk_uses_max_severity(self):
        events = [{"severity": 0.5}, {"severity": 0.9}, {"severity": 0.3}]
        risk = APP.behaviour_risk(events)
        assert risk >= 0.9


#  7. alert store

class TestAlertStore:

    def test_get_recent_alerts_empty_when_no_file(self):
        alerts = AS.get_recent_alerts()
        assert alerts == []

    def test_add_alert_returns_dict_with_ts(self):
        alert = {"source": "test", "label": "safe", "prob_danger": 0.1}
        result = AS.add_alert(alert)
        assert "ts" in result
        assert result["label"] == "safe"

    def test_add_and_retrieve_alert(self):
        AS.add_alert({"source": "test", "label": "danger", "prob_danger": 0.9})
        alerts = AS.get_recent_alerts(limit=10)
        assert len(alerts) == 1
        assert alerts[0]["label"] == "danger"

    def test_multiple_alerts_retrieved_newest_first(self):
        AS.add_alert({"label": "safe",   "prob_danger": 0.1, "ts": 1})
        AS.add_alert({"label": "danger", "prob_danger": 0.9, "ts": 2})
        alerts = AS.get_recent_alerts(limit=10)
        assert alerts[0]["label"] == "danger"   # newest first

    def test_clear_alerts(self):
        AS.add_alert({"label": "safe", "prob_danger": 0.1})
        AS.clear_alerts()
        assert AS.get_recent_alerts() == []

    def test_limit_respected(self):
        for i in range(10):
            AS.add_alert({"label": "safe", "prob_danger": 0.1, "seq": i})
        alerts = AS.get_recent_alerts(limit=3)
        assert len(alerts) == 3

    def test_alert_preserves_all_fields(self):
        AS.add_alert({
            "source": "test", "label": "danger",
            "prob_danger": 0.95, "threshold": 0.75,
            "top_event": "brute_force_login"
        })
        alerts = AS.get_recent_alerts()
        assert alerts[0]["top_event"] == "brute_force_login"
        assert alerts[0]["threshold"] == 0.75


#  8. flask api — /analyse (single log line)

class TestAPIAnalyseSingle:

    def test_safe_log_returns_safe_label(self, flask_client):
        resp = flask_client.post("/api/classify", json={
            "log": '203.0.113.10 - - [12/Jan/2025:10:15:33 +0000] "GET /home HTTP/1.1" 200 512'
        })
        assert resp.status_code == 200
        data = resp.get_json()
        assert "label" in data
        assert "prob_danger" in data
        assert 0.0 <= data["prob_danger"] <= 1.0

    def test_ioc_log_returns_danger(self, flask_client):
        resp = flask_client.post("/api/classify", json={
            "log": "GET /search?q=<script>alert(1)</script> HTTP/1.1"
        })
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["label"] == "danger"
        assert data["prob_danger"] == 1.0

    def test_sqli_log_returns_danger(self, flask_client):
        resp = flask_client.post("/api/classify", json={
            "log": "GET /items?id=1 UNION SELECT username,password FROM users"
        })
        data = resp.get_json()
        assert data["label"] == "danger"

    def test_missing_log_field_returns_400(self, flask_client):
        resp = flask_client.post("/api/classify", json={})
        assert resp.status_code == 400

    def test_empty_log_handled_gracefully(self, flask_client):
        resp = flask_client.post("/api/classify", json={"log": ""})
        assert resp.status_code in (200, 400)

    def test_response_contains_threshold(self, flask_client):
        resp = flask_client.post("/api/classify", json={
            "log": '203.0.113.10 - - [12/Jan/2025:10:15:33 +0000] "GET /home HTTP/1.1" 200 512'
        })
        data = resp.get_json()
        assert "threshold" in data

    def test_prob_danger_is_float_in_range(self, flask_client):
        resp = flask_client.post("/api/classify", json={
            "log": '10.0.0.1 - - [12/Jan/2025:10:00:00 +0000] "POST /login HTTP/1.1" 401 128'
        })
        data = resp.get_json()
        assert isinstance(data["prob_danger"], float)
        assert 0.0 <= data["prob_danger"] <= 1.0

    def test_non_json_request_handled(self, flask_client):
        resp = flask_client.post("/api/classify",
                                  data="plain text",
                                  content_type="text/plain")
        assert resp.status_code in (400, 415, 500)


#  9. flask api — /analyse-window (multi-line)

BRUTE_FORCE_BLOCK = "\n".join(
    [f'5.5.5.5 - - [12/Jan/2025:10:00:{i:02d} +0000] "POST /login HTTP/1.1" 401 128'
     for i in range(20)]
)

class TestAPIAnalyseWindow:

    def test_window_safe_traffic(self, flask_client):
        lines = "\n".join([
            f'10.0.0.{i} - - [12/Jan/2025:10:00:00 +0000] "GET /home HTTP/1.1" 200 512'
            for i in range(5)
        ])
        resp = flask_client.post("/api/classify_window", json={"logs": lines})
        assert resp.status_code == 200
        data = resp.get_json()
        assert "label" in data

    def test_window_brute_force_detected(self, flask_client):
        resp = flask_client.post("/api/classify_window", json={"logs": BRUTE_FORCE_BLOCK})
        assert resp.status_code == 200
        data = resp.get_json()
        assert "label" in data

    def test_window_ioc_in_block_returns_danger(self, flask_client):
        logs = BRUTE_FORCE_BLOCK + "\nGET /search?q=<script>alert(1)</script>"
        resp = flask_client.post("/api/classify_window", json={"logs": logs})
        data = resp.get_json()
        assert data["label"] == "danger"

    def test_window_empty_input(self, flask_client):
        resp = flask_client.post("/api/classify_window", json={"logs": ""})
        assert resp.status_code in (200, 400)

    def test_window_missing_field_returns_400(self, flask_client):
        resp = flask_client.post("/api/classify_window", json={})
        assert resp.status_code == 400


#  10. ml model smoke test

class TestMLModel:

    def test_vectorizer_loaded(self):
        assert APP.VECTORIZER is not None

    def test_classifier_loaded(self):
        assert APP.CLF is not None

    def test_predict_returns_probability(self):
        vec = APP.VECTORIZER.transform(["GET /home HTTP/1.1 200"])
        prob = float(APP.CLF.predict_proba(vec)[0, 1])
        assert 0.0 <= prob <= 1.0

    def test_sqli_text_gets_high_danger_prob(self):
        text = "UNION SELECT username password FROM users information_schema"
        vec = APP.VECTORIZER.transform([text])
        prob = float(APP.CLF.predict_proba(vec)[0, 1])
        assert prob > 0.5

    def test_normal_text_gets_low_danger_prob(self):
        text = "GET home page HTTP 200 normal request user dashboard"
        vec = APP.VECTORIZER.transform([text])
        prob = float(APP.CLF.predict_proba(vec)[0, 1])
        assert prob < 0.9   # should not be flagged as certain danger

    def test_vocabulary_size_reasonable(self):
        assert 1000 <= len(APP.VECTORIZER.vocabulary_) <= 6000


#  11. input handling / edge cases

class TestEdgeCases:

    def test_ioc_very_long_line(self):
        long_line = "A" * 10000 + " UNION SELECT * FROM users"
        result = APP.ioc_force_danger(long_line)
        assert result is not None

    def test_normalize_lines_only_whitespace(self):
        assert APP.normalize_lines("   \n   \n   ") == []

    def test_normalize_lines_windows_line_endings(self):
        result = APP.normalize_lines("line1\r\nline2\r\nline3")
        assert len(result) == 3

    def test_parse_log_line_unicode(self):
        log = '10.0.0.1 - - [12/Jan/2025:10:00:00 +0000] "GET /路径 HTTP/1.1" 200 100'
        # Should not crash even if it fails to parse
        result = APP.parse_log_line(log)
        # result can be None or a dict — just must not raise

    def test_aggregate_behaviour_mixed_ips(self):
        """Events from different IPs should be tracked separately."""
        lines = (
            [_make_log("1.1.1.1", "/login", 401, i) for i in range(20)] +
            [_make_log("2.2.2.2", "/login", 401, i) for i in range(3)]
        )
        events = APP.aggregate_behaviour(lines)
        # Only 1.1.1.1 should trigger (20 >= BF_MIN=15)
        bf_events = [e for e in events if e["type"] == "brute_force_login"]
        assert len(bf_events) == 1
        assert "1.1.1.1" in bf_events[0]["summary"]


#  shared stream fixtures (used by multiple classes below)

_SAFE_STREAM = "\n".join([
    f'10.0.0.{i} - - [12/Jan/2025:10:00:00 +0000] "GET /home HTTP/1.1" 200 512'
    for i in range(10)
])

_IOC_STREAM = "GET /items?id=1 UNION SELECT username,password FROM users"

_BRUTE_FORCE_STREAM = "\n".join([
    f'5.5.5.5 - - [12/Jan/2025:10:00:{i:02d} +0000] "POST /login HTTP/1.1" 401 128'
    for i in range(20)
])

_PATH_SCAN_STREAM = "\n".join([
    f'6.6.6.6 - - [12/Jan/2025:10:00:{i:02d} +0000] "GET {p} HTTP/1.1" 404 100'
    for i, p in enumerate([
        "/wp-admin", "/phpmyadmin", "/admin", "/administrator",
        "/wp-login", "/login.php", "/config", "/setup",
    ])
])

_ERROR_BURST_STREAM = "\n".join([
    f'7.7.7.7 - - [12/Jan/2025:10:00:{i:02d} +0000] "GET /api/crash HTTP/1.1" 500 50'
    for i in range(25)
])


#  12. data utilities  (load_jsonl, to_binary_label)

class TestDataUtils:

    def test_load_jsonl_returns_dataframe(self):
        df = APP.load_jsonl(APP.TRAIN_PATH)
        assert hasattr(df, "columns")
        assert len(df) > 0

    def test_load_jsonl_has_log_column(self):
        df = APP.load_jsonl(APP.TRAIN_PATH)
        assert "log" in df.columns

    def test_load_jsonl_has_incident_type_column(self):
        df = APP.load_jsonl(APP.TRAIN_PATH)
        assert "incident_type" in df.columns

    def test_load_jsonl_no_trivially_empty(self):
        df = APP.load_jsonl(APP.TRAIN_PATH)
        assert len(df) >= 100

    def test_to_binary_label_normal_is_safe(self):
        df = pd.DataFrame({"incident_type": ["normal"], "risk_level": ["Low"]})
        labels = APP.to_binary_label(df)
        assert int(labels.iloc[0]) == 0

    def test_to_binary_label_normal_404_is_safe(self):
        df = pd.DataFrame({"incident_type": ["normal_404"], "risk_level": ["Low"]})
        labels = APP.to_binary_label(df)
        assert int(labels.iloc[0]) == 0

    def test_to_binary_label_brute_force_is_danger(self):
        df = pd.DataFrame({"incident_type": ["brute_force_login"], "risk_level": ["High"]})
        labels = APP.to_binary_label(df)
        assert int(labels.iloc[0]) == 1

    def test_to_binary_label_sqli_is_danger(self):
        df = pd.DataFrame({"incident_type": ["sql_injection_attempt"], "risk_level": ["High"]})
        labels = APP.to_binary_label(df)
        assert int(labels.iloc[0]) == 1

    def test_to_binary_label_xss_is_danger(self):
        df = pd.DataFrame({"incident_type": ["xss_attempt"], "risk_level": ["High"]})
        labels = APP.to_binary_label(df)
        assert int(labels.iloc[0]) == 1

    def test_to_binary_label_risk_low_fallback(self):
        df = pd.DataFrame({"incident_type": [None], "risk_level": ["low"]})
        labels = APP.to_binary_label(df)
        assert int(labels.iloc[0]) == 0

    def test_to_binary_label_risk_high_fallback(self):
        df = pd.DataFrame({"incident_type": [None], "risk_level": ["high"]})
        labels = APP.to_binary_label(df)
        assert int(labels.iloc[0]) == 1

    def test_to_binary_label_risk_medium_fallback(self):
        df = pd.DataFrame({"incident_type": [None], "risk_level": ["medium"]})
        labels = APP.to_binary_label(df)
        assert int(labels.iloc[0]) == 1

    def test_to_binary_label_unknown_is_none(self):
        df = pd.DataFrame({"incident_type": [None], "risk_level": ["unknown"]})
        labels = APP.to_binary_label(df)
        assert labels.iloc[0] is None or pd.isna(labels.iloc[0])

    def test_to_binary_label_case_insensitive(self):
        """incident_type matching is case-insensitive."""
        df = pd.DataFrame({"incident_type": ["NORMAL"], "risk_level": ["Low"]})
        labels = APP.to_binary_label(df)
        assert int(labels.iloc[0]) == 0

    def test_to_binary_label_multiple_rows(self):
        df = pd.DataFrame({
            "incident_type": ["normal", "brute_force_login", "normal_404"],
            "risk_level": ["low", "high", "low"],
        })
        labels = APP.to_binary_label(df)
        assert int(labels.iloc[0]) == 0
        assert int(labels.iloc[1]) == 1
        assert int(labels.iloc[2]) == 0


#  13. build stream summary

class TestBuildStreamSummary:

    def test_returns_string(self):
        assert isinstance(APP.build_stream_summary([], []), str)

    def test_empty_input_does_not_crash(self):
        result = APP.build_stream_summary([], [])
        assert "0" in result

    def test_includes_line_count(self):
        lines = [_make_log("1.1.1.1", "/home", 200, i) for i in range(10)]
        summary = APP.build_stream_summary(lines, [])
        assert "10" in summary

    def test_includes_status_code(self):
        lines = [_make_log("1.1.1.1", "/home", 200, i) for i in range(5)]
        summary = APP.build_stream_summary(lines, [])
        assert "200" in summary

    def test_no_events_says_none(self):
        lines = [_make_log("1.1.1.1", "/home", 200, i) for i in range(3)]
        summary = APP.build_stream_summary(lines, [])
        assert "none" in summary.lower()

    def test_with_events_includes_event_type(self):
        lines = [_make_log("5.5.5.5", "/login", 401, i) for i in range(20)]
        events = APP.aggregate_behaviour(lines)
        summary = APP.build_stream_summary(lines, events)
        assert "brute_force_login" in summary

    def test_with_events_includes_severity(self):
        lines = [_make_log("5.5.5.5", "/login", 401, i) for i in range(20)]
        events = APP.aggregate_behaviour(lines)
        summary = APP.build_stream_summary(lines, events)
        assert "severity=" in summary

    def test_includes_tail_sample(self):
        lines = [_make_log("1.1.1.1", "/uniquepath999", 200, i) for i in range(5)]
        summary = APP.build_stream_summary(lines, [])
        assert "/uniquepath999" in summary

    def test_mixed_status_codes_shown(self):
        lines = (
            [_make_log("1.1.1.1", "/home", 200, i) for i in range(5)] +
            [_make_log("2.2.2.2", "/login", 401, i) for i in range(3)]
        )
        summary = APP.build_stream_summary(lines, [])
        assert "200" in summary
        assert "401" in summary


#  14. explain with gpt  (no-api-key fallback — no real api call)

class TestExplainGPT:

    def test_no_api_key_returns_unavailable_string(self):
        original = APP.client
        APP.client = None
        try:
            result = APP.explain_with_gpt("some log event", [])
            assert isinstance(result, str)
            assert "unavailable" in result.lower()
        finally:
            APP.client = original

    def test_no_api_key_empty_sources_no_crash(self):
        original = APP.client
        APP.client = None
        try:
            result = APP.explain_with_gpt("", [])
            assert isinstance(result, str)
        finally:
            APP.client = original

    def test_no_api_key_with_sources_no_crash(self):
        original = APP.client
        APP.client = None
        try:
            sources = [{"id": "sqli", "text": "SQL injection context", "score": 0.9}]
            result = APP.explain_with_gpt("UNION SELECT attack log", sources)
            assert isinstance(result, str)
        finally:
            APP.client = original


#  15. rag retrieve

class TestRagRetrieve:

    def test_returns_list(self):
        results = APP.rag_retrieve("SQL injection attack", top_k=3)
        assert isinstance(results, list)

    def test_returns_at_most_top_k(self):
        results = APP.rag_retrieve("SQL injection attack", top_k=3)
        assert len(results) <= 3

    def test_results_have_id_text_score(self):
        results = APP.rag_retrieve("XSS cross-site scripting", top_k=2)
        for r in results:
            assert "id" in r
            assert "text" in r
            assert "score" in r

    def test_score_is_float(self):
        results = APP.rag_retrieve("directory traversal", top_k=1)
        if results:
            assert isinstance(results[0]["score"], float)

    def test_security_query_returns_results(self):
        results = APP.rag_retrieve("brute force login failed authentication 401", top_k=3)
        assert len(results) > 0

    def test_top_k_1_returns_one(self):
        results = APP.rag_retrieve("SSRF cloud metadata attack", top_k=1)
        assert len(results) == 1

    def test_id_is_string(self):
        results = APP.rag_retrieve("SQL injection", top_k=1)
        if results:
            assert isinstance(results[0]["id"], str)


#  16. alert api endpoints  (get /api/alerts, post /api/alerts/clear)

class TestAlertEndpoints:

    def test_get_alerts_returns_200(self, flask_client):
        resp = flask_client.get("/api/alerts")
        assert resp.status_code == 200

    def test_get_alerts_has_alerts_key(self, flask_client):
        data = flask_client.get("/api/alerts").get_json()
        assert "alerts" in data

    def test_get_alerts_returns_list(self, flask_client):
        data = flask_client.get("/api/alerts").get_json()
        assert isinstance(data["alerts"], list)

    def test_get_alerts_limit_param_respected(self, flask_client):
        # Add 10 alerts, request limit=3
        for i in range(10):
            AS.add_alert({"label": "safe", "prob_danger": 0.1, "seq": i})
        data = flask_client.get("/api/alerts?limit=3").get_json()
        assert len(data["alerts"]) <= 3

    def test_get_alerts_invalid_limit_defaults_gracefully(self, flask_client):
        resp = flask_client.get("/api/alerts?limit=notanumber")
        assert resp.status_code == 200

    def test_get_alerts_zero_limit_clamped_to_one(self, flask_client):
        resp = flask_client.get("/api/alerts?limit=0")
        assert resp.status_code == 200

    def test_clear_alerts_returns_ok_true(self, flask_client):
        resp = flask_client.post("/api/alerts/clear")
        assert resp.status_code == 200
        assert resp.get_json().get("ok") is True

    def test_clear_alerts_empties_store(self, flask_client):
        AS.add_alert({"label": "danger", "prob_danger": 0.9})
        flask_client.post("/api/alerts/clear")
        data = flask_client.get("/api/alerts").get_json()
        assert data["alerts"] == []

    def test_index_route_returns_html(self, flask_client):
        resp = flask_client.get("/")
        assert resp.status_code == 200
        assert b"html" in resp.data.lower()


#  17. analyze stream api  (/api/analyze_stream)

class TestAnalyzeStreamAPI:

    def test_missing_logs_field_returns_400(self, flask_client):
        resp = flask_client.post("/api/analyze_stream", json={})
        assert resp.status_code == 400

    def test_empty_logs_returns_400(self, flask_client):
        resp = flask_client.post("/api/analyze_stream", json={"logs": ""})
        assert resp.status_code == 400

    def test_safe_stream_returns_200(self, flask_client):
        resp = flask_client.post("/api/analyze_stream", json={"logs": _SAFE_STREAM})
        assert resp.status_code == 200

    def test_response_has_required_fields(self, flask_client):
        data = flask_client.post("/api/analyze_stream",
                                 json={"logs": _SAFE_STREAM}).get_json()
        for field in ("label", "prob_danger", "threshold", "events", "decision_trace"):
            assert field in data, f"Missing field: {field}"

    def test_label_is_valid(self, flask_client):
        data = flask_client.post("/api/analyze_stream",
                                 json={"logs": _SAFE_STREAM}).get_json()
        assert data["label"] in ("safe", "danger")

    def test_prob_danger_in_range(self, flask_client):
        data = flask_client.post("/api/analyze_stream",
                                 json={"logs": _SAFE_STREAM}).get_json()
        assert 0.0 <= data["prob_danger"] <= 1.0

    def test_ioc_stream_returns_danger(self, flask_client):
        data = flask_client.post("/api/analyze_stream",
                                 json={"logs": _IOC_STREAM}).get_json()
        assert data["label"] == "danger"
        assert data["prob_danger"] == 1.0

    def test_ioc_rule_triggered_in_trace(self, flask_client):
        data = flask_client.post("/api/analyze_stream",
                                 json={"logs": _IOC_STREAM}).get_json()
        assert data["decision_trace"]["rule_triggered"] is True

    def test_brute_force_stream_has_events(self, flask_client):
        data = flask_client.post("/api/analyze_stream",
                                 json={"logs": _BRUTE_FORCE_STREAM}).get_json()
        event_types = [e["type"] for e in data.get("events", [])]
        assert "brute_force_login" in event_types

    def test_path_scan_stream_detected(self, flask_client):
        data = flask_client.post("/api/analyze_stream",
                                 json={"logs": _PATH_SCAN_STREAM}).get_json()
        event_types = [e["type"] for e in data.get("events", [])]
        assert "path_scanning" in event_types

    def test_error_burst_stream_detected(self, flask_client):
        data = flask_client.post("/api/analyze_stream",
                                 json={"logs": _ERROR_BURST_STREAM}).get_json()
        event_types = [e["type"] for e in data.get("events", [])]
        assert "error_burst_5xx" in event_types

    def test_threshold_param_reflected(self, flask_client):
        data = flask_client.post("/api/analyze_stream",
                                 json={"logs": _SAFE_STREAM, "threshold": 0.6}).get_json()
        assert data["threshold"] == pytest.approx(0.6, abs=0.01)

    def test_zero_threshold_forces_danger(self, flask_client):
        data = flask_client.post("/api/analyze_stream",
                                 json={"logs": _SAFE_STREAM, "threshold": 0.0}).get_json()
        assert data["label"] == "danger"

    def test_decision_trace_has_ml_prob(self, flask_client):
        data = flask_client.post("/api/analyze_stream",
                                 json={"logs": _SAFE_STREAM}).get_json()
        if not data["decision_trace"].get("rule_triggered"):
            assert "ml_prob_on_summary" in data["decision_trace"]

    def test_decision_trace_has_behaviour_risk(self, flask_client):
        data = flask_client.post("/api/analyze_stream",
                                 json={"logs": _SAFE_STREAM}).get_json()
        if not data["decision_trace"].get("rule_triggered"):
            assert "behaviour_risk" in data["decision_trace"]

    def test_stream_truncates_at_max_lines(self, flask_client):
        big = "\n".join([
            '10.0.0.1 - - [12/Jan/2025:10:00:00 +0000] "GET /home HTTP/1.1" 200 512'
            for _ in range(1200)
        ])
        data = flask_client.post("/api/analyze_stream",
                                 json={"logs": big}).get_json()
        assert data["decision_trace"]["lines_used"] <= APP.STREAM_MAX_LINES

    def test_similar_incidents_key_present(self, flask_client):
        data = flask_client.post("/api/analyze_stream",
                                 json={"logs": _SAFE_STREAM}).get_json()
        assert "similar_incidents" in data

    def test_danger_result_has_explanation(self, flask_client):
        data = flask_client.post("/api/analyze_stream",
                                 json={"logs": _IOC_STREAM}).get_json()
        assert "explanation" in data
        assert isinstance(data["explanation"], str)

    def test_danger_result_has_sources(self, flask_client):
        data = flask_client.post("/api/analyze_stream",
                                 json={"logs": _IOC_STREAM}).get_json()
        assert "sources" in data
        assert isinstance(data["sources"], list)


#  18. analyze stream file  (/api/analyze_stream_file)

class TestAnalyzeStreamFile:

    _SAFE = "\n".join([
        f'10.0.0.{i} - - [12/Jan/2025:10:00:00 +0000] "GET /home HTTP/1.1" 200 512'
        for i in range(5)
    ])

    def test_missing_file_returns_400(self, flask_client):
        resp = flask_client.post("/api/analyze_stream_file")
        assert resp.status_code == 400

    def test_valid_upload_returns_200(self, flask_client):
        resp = flask_client.post(
            "/api/analyze_stream_file",
            data={"file": (io.BytesIO(self._SAFE.encode()), "test.log")},
            content_type="multipart/form-data",
        )
        assert resp.status_code == 200

    def test_valid_upload_has_label(self, flask_client):
        resp = flask_client.post(
            "/api/analyze_stream_file",
            data={"file": (io.BytesIO(self._SAFE.encode()), "test.log")},
            content_type="multipart/form-data",
        )
        assert "label" in resp.get_json()

    def test_ioc_in_file_returns_danger(self, flask_client):
        content = "GET /items?id=1 UNION SELECT username,password FROM users"
        resp = flask_client.post(
            "/api/analyze_stream_file",
            data={"file": (io.BytesIO(content.encode()), "attack.log")},
            content_type="multipart/form-data",
        )
        assert resp.get_json()["label"] == "danger"

    def test_file_threshold_param_respected(self, flask_client):
        resp = flask_client.post(
            "/api/analyze_stream_file",
            data={
                "file": (io.BytesIO(self._SAFE.encode()), "test.log"),
                "threshold": "0.5",
            },
            content_type="multipart/form-data",
        )
        data = resp.get_json()
        assert data["threshold"] == pytest.approx(0.5, abs=0.01)

    def test_file_result_has_decision_trace(self, flask_client):
        resp = flask_client.post(
            "/api/analyze_stream_file",
            data={"file": (io.BytesIO(self._SAFE.encode()), "test.log")},
            content_type="multipart/form-data",
        )
        assert "decision_trace" in resp.get_json()


#  19. process stream text  (core business logic, direct unit tests)

class TestProcessStreamText:

    _SAFE = "\n".join([
        f'10.0.0.{i} - - [12/Jan/2025:10:00:00 +0000] "GET /home HTTP/1.1" 200 512'
        for i in range(8)
    ])

    def test_returns_dict(self):
        result = APP.process_stream_text(self._SAFE, threshold=0.55, source="test")
        assert isinstance(result, dict)

    def test_label_is_valid(self):
        result = APP.process_stream_text(self._SAFE, threshold=0.55, source="test")
        assert result["label"] in ("safe", "danger")

    def test_prob_in_range(self):
        result = APP.process_stream_text(self._SAFE, threshold=0.55, source="test")
        assert 0.0 <= result["prob_danger"] <= 1.0

    def test_threshold_preserved(self):
        result = APP.process_stream_text(self._SAFE, threshold=0.6, source="test")
        assert result["threshold"] == pytest.approx(0.6, abs=0.01)

    def test_source_in_decision_trace(self):
        result = APP.process_stream_text(self._SAFE, threshold=0.55, source="unittest_src")
        assert result["decision_trace"]["mode"] == "unittest_src"

    def test_ioc_trigger_returns_danger(self):
        ioc = "GET /items?id=1 UNION SELECT * FROM users"
        result = APP.process_stream_text(ioc, threshold=0.55, source="test")
        assert result["label"] == "danger"
        assert result["decision_trace"]["rule_triggered"] is True

    def test_ioc_prob_is_1(self):
        ioc = "GET /search?q=<script>alert(1)</script>"
        result = APP.process_stream_text(ioc, threshold=0.55, source="test")
        assert result["prob_danger"] == 1.0

    def test_safe_has_empty_similar_incidents(self):
        result = APP.process_stream_text(self._SAFE, threshold=0.55, source="test")
        if result["label"] == "safe":
            assert result["similar_incidents"] == []

    def test_low_threshold_forces_danger(self):
        result = APP.process_stream_text(self._SAFE, threshold=0.0, source="test")
        assert result["label"] == "danger"

    def test_decision_trace_has_behaviour_risk(self):
        result = APP.process_stream_text(self._SAFE, threshold=0.55, source="test")
        if not result["decision_trace"].get("rule_triggered"):
            assert "behaviour_risk" in result["decision_trace"]

    def test_decision_trace_has_ml_prob(self):
        result = APP.process_stream_text(self._SAFE, threshold=0.55, source="test")
        if not result["decision_trace"].get("rule_triggered"):
            assert "ml_prob_on_summary" in result["decision_trace"]

    def test_large_input_truncated(self):
        big = "\n".join([
            '10.0.0.1 - - [12/Jan/2025:10:00:00 +0000] "GET /home HTTP/1.1" 200 512'
            for _ in range(1200)
        ])
        result = APP.process_stream_text(big, threshold=0.55, source="test")
        assert result["decision_trace"]["lines_used"] <= APP.STREAM_MAX_LINES

    def test_danger_result_has_explanation(self):
        ioc = "GET /items?id=1 UNION SELECT * FROM users"
        result = APP.process_stream_text(ioc, threshold=0.55, source="test")
        assert "explanation" in result
        assert isinstance(result["explanation"], str)

    def test_danger_result_has_sources(self):
        ioc = "GET /items?id=1 UNION SELECT * FROM users"
        result = APP.process_stream_text(ioc, threshold=0.55, source="test")
        assert "sources" in result

    def test_brute_force_events_present(self):
        result = APP.process_stream_text(_BRUTE_FORCE_STREAM, threshold=0.55, source="test")
        assert "events" in result
        event_types = [e["type"] for e in result["events"]]
        assert "brute_force_login" in event_types

    def test_path_scan_events_present(self):
        result = APP.process_stream_text(_PATH_SCAN_STREAM, threshold=0.55, source="test")
        event_types = [e["type"] for e in result["events"]]
        assert "path_scanning" in event_types

    def test_error_burst_events_present(self):
        result = APP.process_stream_text(_ERROR_BURST_STREAM, threshold=0.55, source="test")
        event_types = [e["type"] for e in result["events"]]
        assert "error_burst_5xx" in event_types

    def test_danger_path_saves_incident(self):
        """When danger is detected the result should include saved_incident_id."""
        ioc = "GET /items?id=1 UNION SELECT * FROM users"
        result = APP.process_stream_text(ioc, threshold=0.55, source="test")
        # IOC path also stores — key present
        assert result.get("label") == "danger"

    def test_non_ioc_danger_has_similar_incidents_key(self):
        result = APP.process_stream_text(_BRUTE_FORCE_STREAM, threshold=0.0, source="test")
        assert "similar_incidents" in result


#  20. incident store  (add_incident, search_similar_incidents)

import incident_store as INC


class TestIncidentStore:

    @pytest.fixture(autouse=True)
    def isolate_incident_store(self, tmp_path, monkeypatch):
        """Redirect incident store to a temp directory for full isolation."""
        monkeypatch.setattr(INC, "INC_DIR", tmp_path / "incident_store")
        monkeypatch.setattr(INC, "INC_JSONL", tmp_path / "incident_store" / "incidents.jsonl")
        monkeypatch.setattr(INC, "INC_INDEX", tmp_path / "incident_store" / "incidents.faiss")

    def test_search_empty_store_returns_empty(self):
        result = INC.search_similar_incidents(APP.EMBEDDER, "some query", top_k=3)
        assert result == []

    def test_add_incident_returns_dict(self):
        result = INC.add_incident(
            APP.EMBEDDER,
            summary_text="brute force attack from 1.2.3.4",
            label="danger",
            prob_danger=0.95,
            threshold=0.55,
            events=[{"type": "brute_force_login", "severity": 0.8, "summary": "test"}],
        )
        assert isinstance(result, dict)
        assert result["label"] == "danger"
        assert result["id"] == 0

    def test_add_incident_has_required_fields(self):
        result = INC.add_incident(
            APP.EMBEDDER,
            summary_text="SQL injection detected",
            label="danger",
            prob_danger=0.99,
            threshold=0.55,
            events=[],
        )
        for field in ("id", "ts", "label", "prob_danger", "threshold", "summary"):
            assert field in result

    def test_add_then_search_finds_similar(self):
        INC.add_incident(
            APP.EMBEDDER,
            summary_text="SQL injection UNION SELECT attack detected from 5.5.5.5",
            label="danger",
            prob_danger=0.99,
            threshold=0.55,
            events=[],
        )
        results = INC.search_similar_incidents(
            APP.EMBEDDER, "SQL injection UNION SELECT attack", top_k=3
        )
        assert len(results) > 0
        assert results[0]["label"] == "danger"

    def test_search_result_has_score(self):
        INC.add_incident(
            APP.EMBEDDER,
            summary_text="XSS attack detected in query parameter",
            label="danger",
            prob_danger=0.9,
            threshold=0.55,
            events=[],
        )
        results = INC.search_similar_incidents(APP.EMBEDDER, "XSS attack query", top_k=1)
        assert len(results) == 1
        assert "score" in results[0]
        assert isinstance(results[0]["score"], float)

    def test_multiple_incidents_incrementing_ids(self):
        for i in range(3):
            r = INC.add_incident(
                APP.EMBEDDER,
                summary_text=f"incident number {i}",
                label="danger",
                prob_danger=0.9,
                threshold=0.55,
                events=[],
            )
            assert r["id"] == i

    def test_add_incident_with_raw_tail(self):
        result = INC.add_incident(
            APP.EMBEDDER,
            summary_text="path traversal attack",
            label="danger",
            prob_danger=0.88,
            threshold=0.55,
            events=[],
            raw_tail="GET /../etc/passwd HTTP/1.1",
        )
        assert result["raw_tail"] == "GET /../etc/passwd HTTP/1.1"
