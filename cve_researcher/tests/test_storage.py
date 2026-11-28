from cve_researcher.storage import get_report, list_reports, save_report


def test_save_and_read_report(tmp_path, monkeypatch):
    monkeypatch.setenv("CVE_DB_PATH", str(tmp_path / "cve.sqlite3"))
    report = {"scan_type": "external", "target": "10.0.0.1/32", "findings": []}
    report_id = save_report("external", "10.0.0.1/32", report)
    stored = get_report(report_id)
    assert stored is not None
    assert stored["report"] == report
    assert list_reports(asset="10.0.0.1/32")[0]["id"] == report_id
