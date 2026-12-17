from sentinelle.detectors import Alert
from sentinelle.report import render_report


def test_report_lists_alerts():
    alerts = [Alert("port_scan", "10.0.0.66", "10.0.0.2", "40 ports sondés")]
    html = render_report("capture.pcap", alerts)
    assert "1 alerte(s)" in html
    assert "10.0.0.66" in html
