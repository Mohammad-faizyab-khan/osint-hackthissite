#!/usr/bin/env python3
"""OSINT Task 1: five authenticated APIs, DNS evidence and Excel comparison.

Python 3.10+, standard library only. No scanning endpoints are called.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import html
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from xml.sax.saxutils import escape, quoteattr

TOOLS = {
    "SecurityTrails": ("SECURITYTRAILS_API_KEY", "https://docs.securitytrails.com/docs/overview"),
    "Shodan": ("SHODAN_API_KEY", "https://developer.shodan.io/api"),
    "VirusTotal": ("VIRUSTOTAL_API_KEY", "https://docs.virustotal.com/reference/domain-info"),
    "IPinfo": ("IPINFO_TOKEN", "https://ipinfo.io/developers"),
    "AbuseIPDB": ("ABUSEIPDB_API_KEY", "https://docs.abuseipdb.com/"),
}
DNS_TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "NS": 2, "TXT": 16, "SOA": 6}
NA = "Not provided"


def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def normalize_domain(target):
    target = target.strip()
    parsed = urllib.parse.urlsplit(target if "://" in target else "//" + target)
    if parsed.scheme and parsed.scheme not in ("http", "https"):
        raise ValueError("Use a domain name or an HTTP/HTTPS URL.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials in a target URL are not supported.")
    domain = (parsed.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError("Enter a website domain rather than an IP address.")
    labels = domain.split(".")
    if len(domain) > 253 or len(labels) < 2 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
    ):
        raise ValueError("Invalid public domain name.")
    if domain.endswith((".local", ".localhost", ".internal")):
        raise ValueError("Use a public website domain.")
    return domain


def load_keys(path):
    """Read a simple KEY=value file as data. Never execute its contents."""
    file_values = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                raise ValueError("Each non-comment .env line must have KEY=value.")
            key, value = line.split("=", 1)
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            file_values[key.strip()] = value
    keys = {}
    for name, (env_name, _) in TOOLS.items():
        value = os.environ.get(env_name, file_values.get(env_name, "")).strip()
        if value.lower().startswith(("your_", "paste_", "replace_", "<")):
            value = ""
        keys[name] = value
    return keys


def redact(obj, secrets):
    """Remove configured credentials and credential fields from saved evidence."""
    if isinstance(obj, dict):
        return {k: "[REDACTED]" if k.lower() in
                ("key", "apikey", "api_key", "token", "authorization", "x-apikey")
                else redact(v, secrets) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v, secrets) for v in obj]
    if isinstance(obj, str):
        for secret in sorted((s for s in secrets if s), key=len, reverse=True):
            obj = obj.replace(secret, "[REDACTED]")
            obj = obj.replace(urllib.parse.quote(secret, safe=""), "[REDACTED]")
        obj = re.sub(r"(?i)([?&](?:key|token|apikey|api_key)=)[^&\s\"<>]+", r"\1[REDACTED]", obj)
    return obj


class APIError(Exception):
    def __init__(self, status, detail, http_status=None):
        super().__init__(detail)
        self.status, self.detail, self.http_status = status, detail, http_status


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Keep credentials on the intended host. Endpoints are fixed HTTPS URLs.
        return None


def get_json(url, headers=None, params=None, timeout=15, retries=1):
    if params:
        url += "?" + urllib.parse.urlencode(params)
    request = urllib.request.Request(url, headers={"User-Agent": "OSINT-Class-Task-1/1.0",
                                                  "Accept": "application/json", **(headers or {})})
    opener = urllib.request.build_opener(NoRedirect())
    for attempt in range(retries + 1):
        try:
            with opener.open(request, timeout=timeout) as response:
                payload = response.read(5_000_001)
            if len(payload) > 5_000_000:
                raise APIError("INVALID_RESPONSE", "Response exceeds the 5 MB limit.")
            try:
                result = json.loads(payload)
            except (ValueError, UnicodeError):
                raise APIError("INVALID_RESPONSE", "Provider did not return valid JSON.") from None
            if not isinstance(result, dict):
                raise APIError("INVALID_RESPONSE", "Expected a JSON object.")
            return result
        except urllib.error.HTTPError as exc:
            if exc.code in (500, 502, 503, 504) and attempt < retries:
                time.sleep(1)
                continue
            status, detail = {
                401: ("AUTH_ERROR", "API key was rejected."),
                403: ("ACCESS_DENIED", "Account, plan or endpoint permission denied."),
                404: ("NOT_FOUND", "Provider has no resource for this query, or endpoint is unavailable."),
                429: ("RATE_LIMITED", "Provider quota reached. Wait before running again."),
            }.get(exc.code, ("HTTP_ERROR", "Provider returned an HTTP error."))
            # Do not echo HTTPError, URL, headers or error bodies: they can contain keys.
            raise APIError(status, detail, exc.code) from None
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError):
            if attempt < retries:
                time.sleep(1)
                continue
            raise APIError("NETWORK_ERROR", "Connection failed or timed out.") from None


def dns_baseline(domain, timeout):
    """Google DNS is a supplemental unkeyed baseline, not one of the five tools."""
    def query(item):
        kind, number = item
        source = "https://dns.google/resolve?" + urllib.parse.urlencode(
            {"name": domain, "type": kind, "edns_client_subnet": "0.0.0.0/0"})
        try:
            data = get_json("https://dns.google/resolve", params={"name": domain, "type": kind,
                            "edns_client_subnet": "0.0.0.0/0"}, timeout=timeout)
            code = data.get("Status")
            if code != 0:
                return {"type": kind, "status": "NXDOMAIN" if code == 3 else "DNS_ERROR",
                        "detail": f"DNS response code {code}", "source": source, "records": [], "response": data}
            answers = [{"name": r.get("name"), "type": kind, "ttl": r.get("TTL"), "value": r.get("data")}
                       for r in data.get("Answer", []) if r.get("type") == number]
            return {"type": kind, "status": "OK" if answers else "NO_RECORDS", "detail": "",
                    "source": source, "records": answers, "response": data}
        except APIError as exc:
            return {"type": kind, "status": exc.status, "detail": exc.detail,
                    "source": source, "records": []}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(query, DNS_TYPES.items()))


def select_ips(dns, max_ips):
    addresses = set()
    for item in dns:
        if item["type"] not in ("A", "AAAA"):
            continue
        for record in item["records"]:
            try:
                address = ipaddress.ip_address(record["value"])
                if address.is_global:
                    addresses.add(address)
            except (ValueError, TypeError):
                continue
    all_ips = sorted(addresses, key=lambda ip: (ip.version, int(ip)))
    return [str(ip) for ip in all_ips[:max_ips]], len(all_ips)


def join_values(values):
    return "; ".join(sorted({str(v) for v in values if v is not None})) or NA


def summarize(tool, data):
    """Normalize comparable fields while keeping provider-specific scores separate."""
    fields = {"ip": NA, "dns": NA, "country": NA, "asn": NA, "organization": NA,
              "ports": NA, "reputation": NA, "observed": NA}
    if tool == "SecurityTrails":
        current = data.get("current_dns", {})
        if not isinstance(current, dict):
            raise ValueError("Invalid current_dns object")
        ips, records, observed = [], [], []
        for kind, group in current.items():
            if not isinstance(group, dict):
                continue
            for value in group.get("values", []):
                val = next((value[k] for k in ("ip", "ipv6", "hostname", "value", "email") if value.get(k) is not None), None)
                if val is not None:
                    records.append(f"{kind.upper()} {val}")
                    if kind.lower() in ("a", "aaaa"):
                        ips.append(val)
            if group.get("first_seen"):
                observed.append(f"{kind.upper()} first seen {group['first_seen']}")
        fields.update(ip=join_values(ips), dns=join_values(records), observed=join_values(observed))
    elif tool == "Shodan":
        fields.update(ip=data.get("ip_str", NA), country=data.get("country_code", NA),
                      asn=data.get("asn", NA), organization=data.get("org", NA),
                      dns=join_values(data.get("hostnames", [])), ports=join_values(data.get("ports", [])),
                      observed=data.get("last_update", NA))
    elif tool == "VirusTotal":
        attrs = data["data"]["attributes"]
        records = attrs.get("last_dns_records", [])
        fields.update(ip=join_values(r.get("value") for r in records if r.get("type") in ("A", "AAAA")),
                      dns=join_values(f"{r.get('type')} {r.get('value')}" for r in records))
        stats = attrs.get("last_analysis_stats", {})
        fields["reputation"] = join_values(f"{key}={stats[key]}" for key in
                                           ("malicious", "suspicious", "harmless", "undetected") if key in stats)
        if attrs.get("last_analysis_date") is not None:
            fields["observed"] = dt.datetime.fromtimestamp(attrs["last_analysis_date"], dt.timezone.utc).isoformat()
    elif tool == "IPinfo":
        fields.update(ip=data.get("ip", NA), country=data.get("country_code", NA),
                      asn=data.get("asn", NA), organization=data.get("as_name", NA))
    elif tool == "AbuseIPDB":
        attrs = data["data"]
        fields.update(ip=attrs.get("ipAddress", NA), country=attrs.get("countryCode", NA),
                      organization=attrs.get("isp", NA), dns=join_values(attrs.get("hostnames", [])),
                      observed=attrs.get("lastReportedAt") or NA)
        parts = []
        if "abuseConfidenceScore" in attrs:
            parts.append(f"abuse confidence={attrs['abuseConfidenceScore']}/100")
        if "totalReports" in attrs:
            parts.append(f"reports in last 90 days={attrs['totalReports']}")
        fields["reputation"] = "; ".join(parts) or NA
    return fields


def api_request(tool, domain, ip, key, timeout):
    domain_path = urllib.parse.quote(domain, safe="")
    ip_path = urllib.parse.quote(ip or "", safe="")
    if tool == "SecurityTrails":
        endpoint = f"https://api.securitytrails.com/v1/domain/{domain_path}"
        headers, params = {"APIKEY": key}, None
    elif tool == "Shodan":
        endpoint = f"https://api.shodan.io/shodan/host/{ip_path}"
        headers, params = {}, {"key": key, "minify": "true"}
    elif tool == "VirusTotal":
        endpoint = f"https://www.virustotal.com/api/v3/domains/{domain_path}"
        headers, params = {"x-apikey": key}, None
    elif tool == "IPinfo":
        endpoint = f"https://api.ipinfo.io/lite/{ip_path}"
        headers, params = {"Authorization": f"Bearer {key}"}, None
    else:
        endpoint = "https://api.abuseipdb.com/api/v2/check"
        headers, params = {"Key": key}, {"ipAddress": ip, "maxAgeInDays": 90}
    return get_json(endpoint, headers, params, timeout), endpoint


def collect_tool(tool, domain, ip, key, timeout):
    row = {"tool": tool, "query": domain if tool in ("SecurityTrails", "VirusTotal") else ip or "No public IP",
           "status": "MISSING_KEY", "detail": f"Set {TOOLS[tool][0]} in .env.", "queried_at": utc_now(),
           "elapsed_ms": None, "http_status": None, "endpoint": "", "fields": {k: NA for k in
           ("ip", "dns", "country", "asn", "organization", "ports", "reputation", "observed")}}
    if not key:
        return row
    if tool not in ("SecurityTrails", "VirusTotal") and not ip:
        row.update(status="NO_PUBLIC_IP", detail="DNS lookup produced no public IP to enrich.")
        return row
    start = time.perf_counter()
    try:
        data, endpoint = api_request(tool, domain, ip, key, timeout)
        if data.get("error") or data.get("errors"):
            raise APIError("PROVIDER_ERROR", "Provider returned an error inside its JSON response.")
        fields = summarize(tool, data)
        if tool == "SecurityTrails" and "current_dns" not in data:
            raise ValueError("Missing DNS data")
        if tool in ("Shodan", "IPinfo", "AbuseIPDB") and fields["ip"] == NA:
            raise ValueError("Missing target IP")
        row.update(status="OK", detail="", fields=fields, response=data, endpoint=endpoint, http_status=200)
    except APIError as exc:
        row.update(status=exc.status, detail=exc.detail, http_status=exc.http_status)
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError, OSError):
        row.update(status="INVALID_RESPONSE", detail="Provider JSON did not match the expected schema.")
    row["elapsed_ms"] = round((time.perf_counter() - start) * 1000)
    return row


def comparison_rows(result):
    rows = [["Metric", *TOOLS]]
    lookups = [("Query", "query"), ("Status", "status"), ("Details", "detail")]
    fields = [("IP addresses", "ip"), ("DNS or hostnames", "dns"), ("Country code", "country"),
              ("ASN", "asn"), ("Organization or ISP", "organization"), ("Observed open ports", "ports"),
              ("Provider reputation", "reputation"), ("Provider observation time", "observed")]
    grouped = {tool: [r for r in result["results"] if r["tool"] == tool] for tool in TOOLS}
    for label, key in lookups + fields + [("Request time in ms", "elapsed_ms")]:
        cells = []
        for tool in TOOLS:
            items = grouped[tool]
            values = [r[key] if key in r else r["fields"][key] for r in items]
            if len(values) == 1:
                cells.append(values[0] if values[0] is not None else NA)
            else:
                cells.append("\n".join(f"{r['query']}: {v if v is not None else NA}" for r, v in zip(items, values)))
        rows.append([label, *cells])
    return rows


def workbook_data(result):
    mode = "DEMO — synthetic responses, not live findings" if result["mode"] == "demo" else "LIVE — actual statuses and DNS observations"
    comparison = [["OSINT Task 1 IP and DNS comparison"], ["Target", result["target"]],
                  ["Mode", mode], ["Collected at UTC", result["collected_at"]],
                  ["Successful tools", result["successful_tools"], "of 5"],
                  ["API requirement", "Complete" if result["api_requirement_met"] else "Incomplete — five successful live tools required"],
                  [], *comparison_rows(result)]
    evidence = [["Source", "Query or record", "Value or detail", "TTL seconds", "Status", "Source URL", "Collected at UTC"]]
    for query in result["dns"]:
        if query["records"]:
            for record in query["records"]:
                evidence.append(["Google DNS baseline", query["type"], record["value"], record["ttl"],
                                 query["status"], query["source"], result["collected_at"]])
        else:
            evidence.append(["Google DNS baseline", query["type"], query["detail"] or "No records returned", None,
                             query["status"], query["source"], result["collected_at"]])
    for row in result["results"]:
        evidence.append([row["tool"], row["query"], row["detail"] or "See normalized comparison and results.json",
                         None, row["status"], row["endpoint"] or TOOLS[row["tool"]][1], row["queried_at"]])
    evidence += [["Scope", "IP enrichment", f"Selected {len(result['selected_ips'])} of {result['available_ip_count']} public IPs", None, "", "", ""],
                 ["Definition", "Not provided", "Field is absent from this response or endpoint. It does not mean zero or safe.", None, "", "", ""],
                 ["Definition", "Country and ASN", "IP geolocation describes network infrastructure, not the website owner.", None, "", "", ""]]
    for tool, (_, url) in TOOLS.items():
        evidence.append([tool, "API documentation", "IPinfo data attribution: IPinfo.io" if tool == "IPinfo" else "Official provider documentation", None, "", url, ""])
    return {"Comparison": comparison, "Evidence": evidence}


def col_name(index):
    name = ""
    while index:
        index, remainder = divmod(index - 1, 26)
        name = chr(65 + remainder) + name
    return name


def excel_text(value):
    # Inline string cells cannot execute Excel formulas, including =, +, - and @.
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(value))
    return escape(text[:32760])


def export_xlsx(result, path, sheets=None):
    """Write a genuine Office Open XML workbook with no third-party libraries."""
    sheets = workbook_data(result) if sheets is None else sheets
    namespace = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    styles = f'''<?xml version="1.0" encoding="UTF-8"?><styleSheet xmlns="{namespace}">
    <numFmts count="1"><numFmt numFmtId="164" formatCode="yyyy-mm-dd hh:mm:ss"/></numFmts>
    <fonts count="3"><font><sz val="11"/><name val="Arial"/></font><font><b/><color rgb="FFFFFFFF"/><sz val="11"/><name val="Arial"/></font><font><b/><sz val="15"/><name val="Arial"/></font></fonts>
    <fills count="4"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF203864"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FFF0F4F9"/></patternFill></fill></fills>
    <borders count="1"><border/></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
    <cellXfs count="5"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="center" horizontal="center" wrapText="1"/></xf><xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="0" fillId="3" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf><xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyAlignment="1"><alignment vertical="center" horizontal="left"/></xf></cellXfs>
    <cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>'''
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as book:
        overrides = "".join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' for i in range(1, len(sheets)+1))
        book.writestr("[Content_Types].xml", f'''<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>{overrides}</Types>''')
        book.writestr("_rels/.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        names = "".join(f'<sheet name={quoteattr(name)} sheetId="{i}" r:id="rId{i}"/>' for i, name in enumerate(sheets, 1))
        book.writestr("xl/workbook.xml", f'<workbook xmlns="{namespace}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>{names}</sheets></workbook>')
        rels = "".join(f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i}.xml"/>' for i in range(1,len(sheets)+1))
        book.writestr("xl/_rels/workbook.xml.rels", f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{rels}<Relationship Id="rId99" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>')
        book.writestr("xl/styles.xml", styles)
        for sheet_number, (name, rows) in enumerate(sheets.items(), 1):
            width = max(map(len, rows))
            content = []
            for number, values in enumerate(rows, 1):
                header = number == (8 if name == "Comparison" else 1)
                style = 1 if header else 2 if name == "Comparison" and number == 1 else 3 if number % 2 == 0 else 0
                cells = []
                for col, value in enumerate(values, 1):
                    if value is None:
                        continue
                    ref = f"{col_name(col)}{number}"
                    is_date = (name == "Comparison" and number == 4 and col == 2) or (name == "Evidence" and col == 7 and number > 1 and value)
                    if is_date:
                        stamp = dt.datetime.fromisoformat(value).astimezone(dt.timezone.utc)
                        serial = (stamp - dt.datetime(1899, 12, 30, tzinfo=dt.timezone.utc)).total_seconds() / 86400
                        cells.append(f'<c r="{ref}" s="4"><v>{serial}</v></c>')
                    elif isinstance(value, (int, float)) and not isinstance(value, bool):
                        cells.append(f'<c r="{ref}" s="{style}"><v>{value}</v></c>')
                    else:
                        cells.append(f'<c r="{ref}" s="{style}" t="inlineStr"><is><t xml:space="preserve">{excel_text(value)}</t></is></c>')
                estimated_lines = max([1] + [sum(max(1, (len(part)+43)//44) for part in str(v).splitlines()) for v in values if v is not None])
                height = min(409, max(26, estimated_lines*15+12))
                content.append(f'<row r="{number}" ht="{height}" customHeight="1">{"".join(cells)}</row>')
            frozen = 8 if name == "Comparison" else 1
            cols = "".join(f'<col min="{c}" max="{c}" width="{26 if c == 1 else 46}" customWidth="1"/>' for c in range(1,width+1))
            filter_tag = f'<autoFilter ref="A1:{col_name(width)}{len(rows)}"/>' if name == "Evidence" else ""
            book.writestr(f"xl/worksheets/sheet{sheet_number}.xml", f'<worksheet xmlns="{namespace}"><dimension ref="A1:{col_name(width)}{len(rows)}"/><sheetViews><sheetView workbookViewId="0" showGridLines="0"><pane xSplit="1" ySplit="{frozen}" topLeftCell="B{frozen+1}" activePane="bottomRight" state="frozen"/></sheetView></sheetViews><cols>{cols}</cols><sheetData>{"".join(content)}</sheetData>{filter_tag}<pageMargins left="0.3" right="0.3" top="0.5" bottom="0.5" header="0.2" footer="0.2"/><pageSetup orientation="landscape" paperSize="9"/></worksheet>')


def export_report(result, path):
    def h(value):
        return html.escape(str(value))
    table = comparison_rows(result)
    table_html = "<tr>" + "".join(f"<th>{h(v)}</th>" for v in table[0]) + "</tr>"
    table_html += "".join("<tr>" + "".join(f"<td>{h(v)}</td>" for v in row) + "</tr>" for row in table[1:])
    status = "Five tools returned live results." if result["api_requirement_met"] else "The API requirement is incomplete. Obtain successful live responses from all five tools before submitting final findings."
    demo = "<p><strong>DEMO: all displayed API and DNS responses are synthetic test data.</strong></p>" if result["mode"] == "demo" else ""
    document = f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>OSINT Task 1 report</title>
    <style>body{{font:16px/1.6 Arial,sans-serif;color:#17243a;margin:40px auto;max-width:1400px;padding:0 24px}}h1,h2{{color:#17243a}}table{{border-collapse:collapse;width:100%;font-size:13px}}th{{background:#203864;color:white}}th,td{{border:1px solid #dce2eb;padding:12px;text-align:left;vertical-align:top;white-space:pre-wrap;overflow-wrap:anywhere}}tr:nth-child(even){{background:#f0f4f9}}@media print{{body{{margin:10mm;font-size:10pt}}table{{font-size:8pt}}@page{{size:A4 landscape}}}}</style>
    <h1>OSINT Task 1 IP and DNS information platform</h1><p>Student: {h(result['student_name'] or 'Not entered')}<br>Student ID: {h(result['student_id'] or 'Not entered')}<br>Target: {h(result['target'])}<br>Collection time: {h(result['collected_at'])}<br>Mode: {h(result['mode'])}</p>{demo}
    <h2>Objective and method</h2><p>Compare SecurityTrails, Shodan, VirusTotal, IPinfo and AbuseIPDB through authenticated API requests. Query A, AAAA, CNAME, MX, NS, TXT and SOA using Google DNS over HTTPS as a separate baseline. Query SecurityTrails and VirusTotal for the domain, then enrich the selected public IP addresses using Shodan, IPinfo and AbuseIPDB. Normalize the returned fields and export the comparison to Excel.</p>
    <p>Public IPs selected: {h(', '.join(result['selected_ips']) or 'None')}. Selected {len(result['selected_ips'])} of {result['available_ip_count']} public addresses; default scope is one IP to limit quota use. All discovered addresses remain in DNS evidence. Subdomains are retained exactly as entered.</p>
    <h2>Results</h2><p>{h(status)} Successful tools: {result['successful_tools']} of 5.</p><table>{table_html}</table>
    <h2>Interpretation</h2><p>SecurityTrails contributes indexed DNS records. VirusTotal contributes its latest DNS observations and engine verdict counts. Shodan contributes indexed ports and host information. IPinfo contributes country and ASN ownership data. AbuseIPDB contributes IP abuse confidence and reports for the last 90 days. These sources answer different questions, so a missing field does not indicate an error, zero, or a safe website. VirusTotal verdict counts and AbuseIPDB scores are different measures and are not combined.</p>
    <p>Differences can arise from DNS caching, geographic answers, historical collection times, shared hosting and CDN infrastructure. An IP address may be shared by unrelated domains. Ports and geolocation describe the queried IP, not necessarily the website origin or its owner. Missing observations and failed requests support no security conclusion. AbuseIPDB geolocation and ISP information is sourced from IPinfo, so agreement between them is not independent corroboration.</p>
    <h2>Evidence and limits</h2><p>comparison.xlsx contains the normalized comparison and DNS evidence. results.json retains sanitized successful provider responses and request statuses. Request elapsed time includes network delay and retries, so it does not rank provider accuracy. No active scanning API is called. Queries are disclosed to the providers; VirusTotal states queried indicators may be scanned and included in its community dataset. Use public, non-confidential domains. IPinfo data attribution: <a href="https://ipinfo.io">IPinfo.io</a>.</p>
    <p>The five tools were selected with the student's approval. The supplied Lecture 01 and Lecture 02 documents do not contain the separate Labs OSINT Lecture 1 tool list.</p>
    <h2>References</h2><ul>{''.join(f'<li><a href="{h(url)}">{h(tool)} API documentation</a></li>' for tool, (_,url) in TOOLS.items())}<li><a href="https://developers.google.com/speed/public-dns/docs/doh/json">Google DNS JSON API</a></li></ul></html>'''
    path.write_text(document, encoding="utf-8")


def build_result(domain, keys, timeout=15, max_ips=1, student_name="", student_id=""):
    collected_at = utc_now()
    dns = dns_baseline(domain, timeout)
    selected, count = select_ips(dns, max_ips)
    jobs = [(tool, ip) for tool in TOOLS for ip in
            ([None] if tool in ("SecurityTrails", "VirusTotal") else selected or [None])]
    # Sequential provider requests keep the quota and timing behavior easy to inspect.
    results = [collect_tool(tool, domain, ip, keys[tool], timeout) for tool, ip in jobs]
    successes = sum(all(r["status"] == "OK" for r in results if r["tool"] == tool) for tool in TOOLS)
    return redact({"schema_version": 1, "target": domain, "mode": "live", "collected_at": collected_at,
                   "student_name": student_name, "student_id": student_id, "selected_ips": selected,
                   "available_ip_count": count, "max_ips": max_ips, "dns": dns, "results": results,
                   "successful_tools": successes, "api_requirement_met": successes == 5}, keys.values())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", nargs="?", default="example.com", help="Public domain or website URL")
    parser.add_argument("--env-file", type=Path, default=Path(__file__).with_name(".env"))
    parser.add_argument("--output", type=Path, help="Output directory; defaults to a new timestamped directory")
    parser.add_argument("--timeout", type=int, default=15, help="Per-request timeout in seconds, 1-60")
    parser.add_argument("--max-ips", type=int, default=1, help="Enrich 1-10 public IPs; default 1")
    parser.add_argument("--student-name", default="")
    parser.add_argument("--student-id", default="")
    parser.add_argument("--demo", action="store_true", help="Use labeled synthetic example.com fixtures offline")
    args = parser.parse_args(argv)
    if not 1 <= args.timeout <= 60 or not 1 <= args.max_ips <= 10:
        parser.error("--timeout must be 1-60 and --max-ips must be 1-10.")
    try:
        domain = normalize_domain(args.target)
        if args.demo:
            if domain != "example.com":
                raise ValueError("Demo fixtures are for example.com only; omit --demo for your target.")
            from demo_fixtures import demo_result
            result = demo_result(args.student_name, args.student_id)
        else:
            result = build_result(domain, load_keys(args.env_file), args.timeout, args.max_ips,
                                  args.student_name, args.student_id)
        output = args.output or Path(__file__).parent / "runs" / (domain + "_" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ"))
        output.mkdir(parents=True, exist_ok=True)
        (output / "results.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        export_xlsx(result, output / "comparison.xlsx")
        export_report(result, output / "report.html")
        print(f"Target: {domain} | Mode: {result['mode']}")
        for row in result["results"]:
            print(f"{row['tool']}: {row['status']} ({row['query']})")
        print(f"Saved comparison.xlsx, results.json and report.html in {output.resolve()}")
        if result["mode"] == "demo":
            print("DEMO ONLY: synthetic responses. Run live with your keys before submission.")
            return 0
        if not result["api_requirement_met"]:
            print("INCOMPLETE: all five tools must return live results. Review statuses and rerun.")
            return 2
        print("Five tools returned live results. Review the report and student details before submission.")
        return 0
    except (ValueError, OSError, zipfile.BadZipFile) as exc:
        # Configuration and filesystem errors contain no outgoing authenticated request URL.
        print(f"Could not complete run: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
