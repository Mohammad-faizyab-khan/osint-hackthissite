"""Synthetic fixtures only. These are not observations about any real website."""
from osint_platform import TOOLS, summarize, utc_now


def demo_result(student_name="", student_id=""):
    stamp = utc_now()
    # TEST-NET address and invented organization deliberately distinguish demo data.
    ip = "192.0.2.10"
    responses = {
        "SecurityTrails": {"current_dns": {"a": {"first_seen": "2020-01-01", "values": [{"ip": ip}]},
                                           "ns": {"values": [{"hostname": "ns.demo.invalid"}]}}},
        "Shodan": {"ip_str": ip, "country_code": "ZZ", "asn": "AS0", "org": "Synthetic Demo Network",
                   "hostnames": ["example.com"], "ports": [80, 443], "last_update": "2020-01-01T00:00:00Z"},
        "VirusTotal": {"data": {"attributes": {"last_dns_records": [{"type": "A", "value": ip}],
                                                "last_analysis_stats": {"malicious": 0, "suspicious": 0,
                                                                        "harmless": 10, "undetected": 2}}}},
        "IPinfo": {"ip": ip, "country_code": "ZZ", "asn": "AS0", "as_name": "Synthetic Demo Network"},
        "AbuseIPDB": {"data": {"ipAddress": ip, "countryCode": "ZZ", "isp": "Synthetic Demo Network",
                                "hostnames": ["example.com"], "abuseConfidenceScore": 0, "totalReports": 0}},
    }
    rows = []
    for tool, response in responses.items():
        rows.append({"tool": tool, "query": "example.com" if tool in ("SecurityTrails", "VirusTotal") else ip,
                     "status": "DEMO", "detail": "Synthetic fixture, not a live API result", "queried_at": stamp,
                     "elapsed_ms": None, "http_status": None, "endpoint": TOOLS[tool][1],
                     "fields": summarize(tool, response), "response": response})
    return {"schema_version": 1, "target": "example.com", "mode": "demo", "collected_at": stamp,
            "student_name": student_name, "student_id": student_id, "selected_ips": [ip],
            "available_ip_count": 1, "max_ips": 1,
            "dns": [{"type": "A", "status": "DEMO", "detail": "Synthetic record", "source": "Synthetic fixture",
                     "records": [{"name": "example.com.", "type": "A", "ttl": 300, "value": ip}]}],
            "results": rows, "successful_tools": 0, "api_requirement_met": False}
