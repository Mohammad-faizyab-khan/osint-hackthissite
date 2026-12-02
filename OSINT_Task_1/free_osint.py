#!/usr/bin/env python3
"""Free OSINT collection, explicit credential audit and detailed reporting.

Primary comparison: HackerTarget, Shodan, VirusTotal, IPinfo and AbuseIPDB.
Google and Cloudflare DNS are supplementary resolver checks. No scans are run.
"""
from __future__ import annotations
import argparse
import concurrent.futures
import datetime as dt
import html
import ipaddress
import json
from pathlib import Path
import re
import time
import urllib.parse

import osint_platform as core

FREE_TOOLS = {
    "HackerTarget": "https://hackertarget.com/dns-lookup/",
    "Shodan": "https://book.shodan.io/developer-apis/internetdb/",
    "VirusTotal": "https://docs.virustotal.com/reference/domain-info",
    "IPinfo": "https://support.ipinfo.io/hc/en-us/articles/34121895556242-Legacy-Free-API-vs-IPinfo-Lite",
    "AbuseIPDB": "https://docs.abuseipdb.com/",
}
EXTRA_TYPES = {**core.DNS_TYPES, "CAA": 257, "DS": 43, "DNSKEY": 48}
NA = core.NA


def capture(label, query, endpoint, operation, authenticated=False):
    row = {"tool": label, "query": query, "endpoint": endpoint, "queried_at": core.utc_now(),
           "authenticated": authenticated, "status": "OK", "detail": "", "http_status": 200}
    start = time.perf_counter()
    try:
        response = operation()
        if response.get("error") or response.get("errors"):
            raise core.APIError("PROVIDER_ERROR", "Provider returned a JSON error.")
        row["response"] = response
    except core.APIError as exc:
        row.update(status=exc.status, detail=exc.detail, http_status=exc.http_status)
    row["elapsed_ms"] = round((time.perf_counter()-start)*1000)
    return row


def dns_query(provider, domain, kind, number, timeout):
    base = "https://dns.google/resolve" if provider == "Google DNS" else "https://cloudflare-dns.com/dns-query"
    params = {"name": domain, "type": kind, "do": "true"}
    if provider == "Google DNS":
        params["edns_client_subnet"] = "0.0.0.0/0"
    url = base + "?" + urllib.parse.urlencode(params)
    row = capture(provider, f"{domain} {kind}", url,
                  lambda: core.get_json(base, {"Accept": "application/dns-json"}, params, timeout))
    data = row.get("response", {})
    records = []
    if row["status"] == "OK":
        code = data.get("Status")
        if code != 0:
            row.update(status="NXDOMAIN" if code == 3 else "DNS_ERROR", detail=f"DNS response code {code}")
        else:
            records = [{"name": r.get("name"), "value": r.get("data"), "ttl": r.get("TTL")}
                       for r in data.get("Answer", []) if r.get("type") == number]
            if not records:
                row["status"] = "NO_RECORDS"
    row.update(domain=domain, type=kind, records=records, dnssec_ad=data.get("AD"))
    return row


def empty_fields():
    return {key: NA for key in ("ip", "dns", "country", "asn", "organization", "ports", "reputation", "observed")}


def public_lookup(tool, query, endpoint, timeout):
    row = capture(tool, query, endpoint, lambda: core.get_json(endpoint, timeout=timeout))
    data = row.get("response", {})
    fields = empty_fields()
    if row["status"] == "OK":
        try:
            if tool == "Shodan":
                if data.get("ip") != query:
                    raise ValueError("Unexpected IP")
                fields.update(ip=data["ip"], dns=core.join_values(data.get("hostnames", [])),
                              ports="; ".join(map(str, sorted(set(data.get("ports", []))))) or "No ports returned")
                row["source_mode"] = "InternetDB public API; no API key"
            else:
                if data.get("ip") != query:
                    raise ValueError("Unexpected IP")
                organization = data.get("org", NA)
                asn = organization.split(" ", 1)[0] if organization.startswith("AS") else NA
                fields.update(ip=data["ip"], dns=data.get("hostname", NA), country=data.get("country", NA),
                              organization=organization, asn=asn)
                row["source_mode"] = "Legacy public endpoint; no API key"
        except (TypeError, ValueError, KeyError, AttributeError):
            row.update(status="INVALID_RESPONSE", detail="Response did not contain the requested IP.")
    row["fields"] = fields
    return row


def hacker_lookup(domain, timeout):
    endpoint = "https://api.hackertarget.com/dnslookup/"
    params = {"q": domain, "output": "json"}
    row = capture("HackerTarget", domain, endpoint+"?"+urllib.parse.urlencode(params),
                  lambda: core.get_json(endpoint, params=params, timeout=timeout))
    fields = empty_fields()
    if row["status"] == "OK":
        data = row["response"]
        if not any(k in data for k in core.DNS_TYPES):
            row.update(status="INVALID_RESPONSE", detail="Expected DNS record collections.")
        else:
            fields.update(ip=core.join_values(data.get("A", [])+data.get("AAAA", [])),
                          dns=core.join_values(f"{kind} {value}" for kind, values in data.items()
                                               if isinstance(values, list) for value in values))
    row.update(fields=fields, source_mode="Free DNS JSON API; no API key")
    return row


def normalize_keyed(row):
    row["authenticated"] = row["status"] == "OK"
    row["source_mode"] = "API key" if row["status"] == "OK" else "API key attempted"
    return row


def collect(domain, apex, keys, timeout=15, max_ips=5, student_name="", student_id=""):
    stamp = core.utc_now()
    domains = list(dict.fromkeys([domain, apex]))
    jobs = [(provider, name, kind, number, timeout) for provider in ("Google DNS", "Cloudflare DNS")
            for name in domains for kind, number in EXTRA_TYPES.items()]
    jobs += [(provider, "_dmarc."+apex, "TXT", 16, timeout) for provider in ("Google DNS", "Cloudflare DNS")]
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        dns = list(pool.map(lambda args: dns_query(*args), jobs))
    host_dns = [r for r in dns if r["domain"] == domain and r["tool"] == "Google DNS"]
    selected, count = core.select_ips(host_dns, max_ips)
    if not selected:
        host_dns = [r for r in dns if r["domain"] == domain and r["tool"] == "Cloudflare DNS"]
        selected, count = core.select_ips(host_dns, max_ips)
    rows = [hacker_lookup(name, timeout) for name in domains]
    for name in domains:
        rows.append(normalize_keyed(core.collect_tool("VirusTotal", name, None, keys.get("VirusTotal", ""), timeout)))
        if len(domains) > 1 and name != domains[-1]:
            # Space requests to respect the basic public API's request-per-minute cap.
            time.sleep(16)
    audit = []
    primary = {}
    first_ip = selected[0] if selected else None
    for tool in ("Shodan", "IPinfo"):
        attempt = normalize_keyed(core.collect_tool(tool, domain, first_ip, keys.get(tool, ""), timeout))
        attempt["endpoint"] = (f"https://api.shodan.io/shodan/host/{first_ip}" if tool == "Shodan"
                               else f"https://api.ipinfo.io/lite/{first_ip}")
        audit.append(attempt)
        primary[tool] = attempt
    for ip in selected:
        for tool in ("Shodan", "IPinfo"):
            if primary[tool]["status"] == "OK":
                row = primary[tool] if ip == first_ip else normalize_keyed(
                    core.collect_tool(tool, domain, ip, keys.get(tool, ""), timeout))
            else:
                endpoint = f"https://internetdb.shodan.io/{ip}" if tool == "Shodan" else f"https://ipinfo.io/{ip}/json"
                row = public_lookup(tool, ip, endpoint, timeout)
                row["detail"] = f"Keyed endpoint: {primary[tool]['status']}; public fallback used."
            rows.append(row)
        rows.append(normalize_keyed(core.collect_tool("AbuseIPDB", domain, ip, keys.get("AbuseIPDB", ""), timeout)))
        # PTR is a DNS observation, distinct from indexed Shodan hostname associations.
        reverse = ipaddress.ip_address(ip).reverse_pointer
        dns.append(dns_query("Google DNS", reverse, "PTR", 12, timeout))
    success = sum(bool([r for r in rows if r["tool"] == tool]) and
                  all(r["status"] == "OK" for r in rows if r["tool"] == tool) for tool in FREE_TOOLS)
    result = {"schema_version": 2, "mode": "free", "target": domain, "apex": apex,
              "collected_at": stamp, "completed_at": core.utc_now(), "student_name": student_name,
              "student_id": student_id, "selected_ips": selected, "available_ip_count": count,
              "max_ips": max_ips, "dns": dns, "results": rows, "credential_audit": audit,
              "successful_tools": success, "data_collection_complete": success == 5,
              "api_requirement_met": False,
              "assignment_note": "Free mode replaces SecurityTrails with HackerTarget and may use public fallback APIs. It does not meet a literal requirement for five authenticated tools from the lab list."}
    return core.redact(result, keys.values())


def provider_rows(result, tool):
    return [r for r in result["results"] if r["tool"] == tool]


def vt_attrs(result, domain):
    return next((r.get("response", {}).get("data", {}).get("attributes", {})
                 for r in provider_rows(result, "VirusTotal") if r["query"] == domain), {})


def iso_epoch(value):
    if value is None:
        return NA
    try:
        return dt.datetime.fromtimestamp(value, dt.timezone.utc).isoformat(timespec="seconds")
    except (ValueError, TypeError, OverflowError, OSError):
        return NA


def dns_values(result, domain, kind, provider="Google DNS"):
    return sorted({str(record["value"]) for row in result["dns"]
                   if row["tool"] == provider and row["domain"] == domain and row["type"] == kind
                   for record in row["records"]})


def dns_state(result, domain, kind, provider="Google DNS"):
    return next((r["status"] for r in result["dns"] if r["tool"] == provider
                 and r["domain"] == domain and r["type"] == kind), "NOT_QUERIED")


def ip_profiles(result):
    profiles = []
    for ip in result["selected_ips"]:
        found = {tool: next((r for r in provider_rows(result, tool) if r["query"] == ip), {})
                 for tool in ("Shodan", "IPinfo", "AbuseIPDB")}
        shodan = found["Shodan"].get("response", {})
        info = found["IPinfo"].get("response", {})
        abuse = found["AbuseIPDB"].get("response", {}).get("data", {})
        ports = shodan.get("ports")
        profiles.append({"ip": ip, "country": info.get("country_code", info.get("country", NA)),
                         "city": info.get("city", NA), "region": info.get("region", NA),
                         "asn": found["IPinfo"].get("fields", {}).get("asn", NA),
                         "org": info.get("as_name", info.get("org", NA)),
                         "abuse_isp": abuse.get("isp", NA), "ports": sorted(ports) if isinstance(ports, list) else None,
                         "hostnames": shodan.get("hostnames", []), "cpes": shodan.get("cpes", []),
                         "tags": shodan.get("tags", []), "vulns": shodan.get("vulns", []),
                         "score": abuse.get("abuseConfidenceScore"), "reports": abuse.get("totalReports"),
                         "reporters": abuse.get("numDistinctUsers"), "last_reported": abuse.get("lastReportedAt"),
                         "usage": abuse.get("usageType", NA), "is_tor": abuse.get("isTor"),
                         "ptr": dns_values(result, ipaddress.ip_address(ip).reverse_pointer, "PTR"),
                         "statuses": {tool: row.get("status", "NOT_QUERIED") for tool,row in found.items()}})
    return profiles


def comparison(result):
    rows = [["Metric", *FREE_TOOLS]]
    metrics = [("Queries", "query"), ("Status", "status"), ("Access method", "source_mode"),
               ("IP addresses", "ip"), ("DNS or hostnames", "dns"), ("Country code", "country"),
               ("ASN", "asn"), ("Organization or ISP", "organization"), ("Observed ports", "ports"),
               ("Reputation", "reputation"), ("Provider observation time", "observed")]
    for label, field in metrics:
        values = []
        for tool in FREE_TOOLS:
            items = provider_rows(result, tool)
            if field == 'dns' and tool == 'HackerTarget':
                values.append('\n'.join(r['query']+': '+', '.join(f'{k}={len(v)}' for k,v in r.get('response',{}).items() if isinstance(v,list)) for r in items)+'\nFull values: DNS records sheet')
                continue
            if field == 'dns' and tool == 'Shodan':
                values.append(core.join_values(v for r in items for v in r.get('response',{}).get('hostnames',[])))
                continue
            if field == 'dns' and tool == 'VirusTotal':
                descriptions=[]
                for r in items:
                    records=r.get('response',{}).get('data',{}).get('attributes',{}).get('last_dns_records',[])
                    kinds=sorted({record.get('type',NA) for record in records})
                    descriptions.append(r['query']+': '+', '.join(f"{kind}={sum(record.get('type')==kind for record in records)}" for kind in kinds))
                values.append('\n'.join(descriptions)+'\nFull values: DNS records sheet')
                continue
            if field in ('reputation','observed') and tool == 'VirusTotal':
                values.append('\n'.join(r['query']+': '+str(r.get('fields',{}).get(field,NA)) for r in items))
                continue
            if field == 'observed' and tool == 'AbuseIPDB':
                values.append('Per-IP last-report dates: IP details sheet')
                continue
            if field in ("query", "status", "source_mode"):
                vals = {str(r.get(field, NA)) for r in items}
            else:
                vals = {str(r.get("fields", {}).get(field, NA)) for r in items}
            vals.discard(NA)
            # Detailed per-query observations remain in the evidence tabs and JSON.
            text = "\n".join(sorted(vals)) or NA
            values.append(text)
        rows.append([label, *values])
    return rows


def workbook_data(result):
    summary = [["OSINT Task 1 IP and DNS comparison"], ["Target", result["target"], "Apex domain", result["apex"]],
               ["Mode", "Free APIs with explicit credential and fallback audit"],
               ["Collected at UTC", result["collected_at"]],
               ["Tools with live data", result["successful_tools"], "of 5"],
               ["Original five-key requirement", "Not met — free substitutes and public fallbacks used"], [], *comparison(result)]
    profiles = [["IP address", "Country", "City", "ASN", "Network organization", "AbuseIPDB ISP", "Ports",
                 "Abuse confidence 0-100", "Reports in 90 days", "Distinct reporters", "Last report UTC",
                 "Usage type", "PTR", "Indexed hostnames", "Indexed CPEs", "Indexed CVEs", "Provider statuses"]]
    for p in ip_profiles(result):
        profiles.append([p["ip"],p["country"],p["city"],p["asn"],p["org"],p["abuse_isp"],
                         ", ".join(map(str,p["ports"])) if p["ports"] is not None else NA,
                         p["score"],p["reports"],p["reporters"],p["last_reported"] or NA,p["usage"],
                         core.join_values(p["ptr"]),core.join_values(p["hostnames"]),
                         ('; '.join(p['cpes']) or 'No CPEs returned') if p['statuses']['Shodan']=='OK' else NA,
                         ('; '.join(p['vulns']) or 'No CVEs returned') if p['statuses']['Shodan']=='OK' else NA,
                         json.dumps(p["statuses"])])
    dns = [["Source", "Domain or PTR name", "Type", "Value", "TTL seconds", "Status", "DNSSEC AD flag", "Observation or query UTC", "Source URL"]]
    for r in result["dns"]:
        for record in r["records"] or [{"value":r["detail"] or "No records returned", "ttl":None}]:
            dns.append([r["tool"],r["domain"],r["type"],record["value"],record["ttl"],r["status"],
                        r.get("dnssec_ad"),r["queried_at"],r["endpoint"]])
    for r in provider_rows(result,'HackerTarget'):
        for kind,values in r.get('response',{}).items():
            if not isinstance(values,list):continue
            for value in values:
                dns.append(['HackerTarget',r['query'],kind,value,None,r['status'],None,r['queried_at'],r['endpoint']])
    for r in provider_rows(result,'VirusTotal'):
        attrs=r.get('response',{}).get('data',{}).get('attributes',{})
        for record in attrs.get('last_dns_records',[]):
            value=record.get('value',NA)
            if record.get('type')=='MX' and 'priority' in record:value=f"{record['priority']} {value}"
            if record.get('type')=='CAA' and 'tag' in record:value=f"{record.get('flag',0)} {record['tag']} {value}"
            dns.append(['VirusTotal snapshot',r['query'],record.get('type',NA),value,record.get('ttl'),
                        r['status'],None,iso_epoch(attrs.get('last_dns_records_date')) if attrs.get('last_dns_records_date') else r['queried_at'],r['endpoint']])
    domain = [["Domain", "Category", "Field", "Value", "Source URL", "Source snapshot UTC"]]
    for name in dict.fromkeys([result["target"],result["apex"]]):
        attrs = vt_attrs(result,name)
        source = f"https://www.virustotal.com/api/v3/domains/{name}"
        for key in ("registrar","creation_date","expiration_date","first_seen_date","reputation","categories","total_votes","last_analysis_stats","last_dns_records_date"):
            value = attrs.get(key, NA)
            if key.endswith("_date"):
                value = iso_epoch(value) if value != NA else NA
            if isinstance(value,(dict,list)):
                value=json.dumps(value,ensure_ascii=False)
            domain.append([name,"VirusTotal domain",key,value,source,iso_epoch(attrs.get("last_analysis_date"))])
        for engine, verdict in attrs.get("last_analysis_results",{}).items():
            if verdict.get("category") in ("suspicious","malicious"):
                domain.append([name,"Engine flagged",engine,f"{verdict.get('category')}: {verdict.get('result')}",source,iso_epoch(attrs.get("last_analysis_date"))])
        cert=attrs.get("last_https_certificate",{})
        for key in ("issuer","subject","validity","extensions","thumbprint_sha256"):
            value=cert.get(key,NA)
            if key=="extensions" and isinstance(value,dict):
                value={k:v for k,v in value.items() if k in ("subject_alternative_name","key_usage","extended_key_usage")}
            domain.append([name,"Historical TLS certificate",key,json.dumps(value) if isinstance(value,(dict,list)) else value,
                           source,iso_epoch(attrs.get("last_https_certificate_date"))])
    requests=[["Tool", "Query", "Access method", "Status", "HTTP status", "Elapsed ms", "Queried at UTC", "Endpoint", "Detail"]]
    for r in result["credential_audit"]+result["results"]:
        requests.append([r["tool"],r["query"],r.get("source_mode","API key attempted" if r.get("authenticated") else "Public API"),
                         r["status"],r.get("http_status"),r.get("elapsed_ms"),r["queried_at"],r["endpoint"],r.get("detail","")])
    requests.append(["SecurityTrails",result["target"],"Not called", "REPLACED",None,None,result["collected_at"],
                     "https://docs.securitytrails.com/docs/overview","No key supplied; replaced with free HackerTarget DNS lookup."])
    return {"Comparison":summary,"IP details":profiles,"DNS records":dns,"Domain profile":domain,"Requests":requests}


def generate_findings(result):
    """Return evidence-specific prose; never turn a missing field into a healthy zero."""
    host,apex=result["target"],result["apex"]
    findings=[]
    ips=dns_values(result,host,"A")
    findings.append(("Address scope",f"Google DNS returned {len(ips)} IPv4 addresses for {host}: {', '.join(ips) or 'none'}. "
                     f"The run enriched {len(result['selected_ips'])} of {result['available_ip_count']} public addresses. "
                     f"An empty AAAA response means this resolver returned no IPv6 record for this name at collection time."))
    profiles=ip_profiles(result)
    indexed=[p for p in profiles if p['vulns']]
    if indexed:
        cves=sorted({cve for p in indexed for cve in p['vulns']})
        findings.append(('Indexed vulnerability associations',f"Shodan InternetDB returned {len(cves)} distinct CVE identifiers across {len(indexed)} of {len(profiles)} selected addresses. "
                         "Its documentation says the list can contain both verified and unverified associations, and its compact response does not identify which applies to each entry. "
                         "These observations are leads for authorized validation, not confirmed exploitable vulnerabilities. The returned jQuery CPE is an indexed product fingerprint. "
                         "Reference: https://book.shodan.io/developer-apis/internetdb/"))
    countries=sorted({p['country'] for p in profiles if p['country']!=NA})
    networks=sorted({p['org'] for p in profiles if p['org']!=NA})
    findings.append(("Network ownership and location",f"IPinfo returned country codes {', '.join(countries) or NA} and network labels {'; '.join(networks) or NA}. "
                     "City-level values are approximate network geolocation. They do not identify the website owner or a physical server location. "
                     "AbuseIPDB's ISP label may use a more specific allocation name than IPinfo's routing organization."))
    for p in profiles:
        if p['ports'] is not None:
            findings.append((f"Indexed services on {p['ip']}",f"Shodan returned ports {', '.join(map(str,p['ports'])) or 'none'}; "
                             f"indexed CPEs: {core.join_values(p['cpes'])}; indexed CVEs: {core.join_values(p['vulns'])}. "
                             "Port numbers alone do not verify a protocol, a current listener or a website-specific service. "
                             "An empty CVE list means no entries were returned, not that the host has no vulnerabilities."))
    for name in dict.fromkeys([host,apex]):
        attrs=vt_attrs(result,name)
        stats=attrs.get('last_analysis_stats',{})
        if stats:
            flagged=[f"{engine} ({v.get('category')}: {v.get('result')})" for engine,v in attrs.get('last_analysis_results',{}).items()
                     if v.get('category') in ('suspicious','malicious')]
            findings.append((f"VirusTotal assessment of {name}",f"The snapshot dated {iso_epoch(attrs.get('last_analysis_date'))} reports "
                             +', '.join(f"{k}={v}" for k,v in stats.items())+f". Flagged engines: {'; '.join(flagged) or 'none'}. "
                             "These are third-party classifications, not a verified compromise finding. Undetected means the engine gave no detection verdict, not a clean verdict. "
                             "The apex and www host are different indicators and can have different results."))
        cert=attrs.get('last_https_certificate',{})
        if cert:
            names=cert.get('extensions',{}).get('subject_alternative_name',[])
            validity=cert.get('validity',{})
            findings.append((f"Historical certificate names for {name}",
                             f"The stored certificate subject is {json.dumps(cert.get('subject',{}))}; its subject alternative names include {', '.join(names) or NA}. "
                             f"The saved validity interval is {validity.get('not_before',NA)} through {validity.get('not_after',NA)}. "
                             "A different common name alone is not evidence of a hostname mismatch when the requested hostname appears in the subject alternative names. "
                             "This run did not validate the current certificate chain, revocation status or deployed certificate."))
    for p in profiles:
        if p['score'] is not None:
            findings.append((f"AbuseIPDB evidence for {p['ip']}",f"Abuse confidence {p['score']}/100, {p['reports']} reports and "
                             f"{p['reporters']} distinct reporters within the requested 90-day window. Last report: {p['last_reported'] or 'none returned'}. "
                             "This measures reported IP abuse, not domain content safety. An address shared by unrelated sites can inherit unrelated reports."))
            if p['reports']==0 and p['last_reported']:
                findings.append((f"Report timing for {p['ip']}",
                                 f"The API returned zero reports in the requested 90-day window and also returned a lastReportedAt value of {p['last_reported']}. "
                                 "The old timestamp can fall outside the report-count window, so it is retained separately rather than treated as a contradiction or discarded."))
    for kind,label in (("NS","Nameservers"),("MX","Mail routing"),("TXT","Published TXT records"),("CAA","Certificate authority policy"),("DS","Parent delegation signer"),("DNSKEY","DNS signing keys")):
        values=dns_values(result,apex,kind)
        state=dns_state(result,apex,kind)
        if state not in ('OK','NO_RECORDS'):
            findings.append((label,f"The {apex} {kind} query status was {state}. No conclusion about record presence can be drawn from this query."))
            continue
        findings.append((label,f"For {apex}, Google DNS returned {kind}: {'; '.join(values) if values else 'no records of this type'}. "
                         + ("MX numeric priorities determine delivery preference; these are mail services for the apex, not the www host." if kind=='MX' else
                            "The literal TXT policy is evidence; this run does not evaluate all SPF includes or test mail delivery." if kind=='TXT' else
                            ("These CAA values describe issuance policy; they do not verify the current certificate's trust." if values else "No CAA restriction was observed at the queried name; that absence does not establish a TLS vulnerability.") if kind=='CAA' else
                            "DS and DNSKEY observations must be interpreted with validation flags and query status; record presence alone is not an independent validation of the DNSSEC trust chain." if kind in ('DS','DNSKEY') else
                            "Several hostnames can still depend on one DNS operator; nameserver count alone does not prove administrative diversity.")))
    dmarc=dns_values(result,'_dmarc.'+apex,'TXT')
    dmarc_state=dns_state(result,'_dmarc.'+apex,'TXT')
    dmarc_description=('; '.join(dmarc) if dmarc else 'no records') if dmarc_state in ('OK','NO_RECORDS') else 'query status '+dmarc_state
    findings.append(("DMARC",f"The _dmarc.{apex} TXT lookup returned {dmarc_description}. "
                     "DKIM selectors were not guessed or enumerated, so DKIM is not assessed. A published policy does not prove mail authentication succeeds."))
    if dmarc:
        tags={k.strip().lower():v.strip() for record in dmarc for item in record.split(';') if '=' in item for k,v in [item.split('=',1)]}
        findings.append(('DMARC policy interpretation',f"The published record contains p={tags.get('p',NA)}, sp={tags.get('sp',NA)}, aspf={tags.get('aspf','r')} and adkim={tags.get('adkim','r')}. "
                         "Quarantine expresses a preference for suspicious treatment of messages that fail DMARC. The r alignment value means relaxed alignment. "
                         f"The record also contains pct={tags.get('pct','not present')}. Under historical RFC 7489 this was a sampling request; RFC 9989, published May 2026, removed pct and marks it historic. "
                         "It therefore cannot be presented as a reliable current percentage-enforcement guarantee. Receiver behavior can differ. Review the published record against the current standard rather than assuming legacy tags are enforced. "
                         "Reference: https://www.rfc-editor.org/rfc/rfc9989.html Appendix A.6"))
        if {'0','1'}.issubset(set(tags.get('fo','').split(':'))):
            findings.append(('DMARC failure-reporting syntax',
                             "The observed fo value combines both 0 and 1. RFC 9989 defines those options as mutually exclusive. "
                             "This warrants review of the published failure-reporting policy; this collection did not test how a receiver parses the tag or handles mail. "
                             "Reference: https://www.rfc-editor.org/rfc/rfc9989.html Section 4.7"))
    spf=[v for v in dns_values(result,apex,'TXT') if v.lower().startswith('v=spf1')]
    if spf:
        findings.append(('SPF policy interpretation',
                         "The observed SPF record lists a, mx, explicit IPv4 addresses and include mechanisms. Its -all ending requests an SPF fail for sources not matched earlier. "
                         "The include chains and ten-DNS-lookup evaluation limit were not fully tested, so this is a policy observation rather than a successful SPF validation. "
                         "Reference: https://www.rfc-editor.org/rfc/rfc7208.html"))
    caa=dns_values(result,apex,'CAA')
    if caa:
        authorities=sorted({match.group(1) for value in caa for match in [re.search(r'\bissue(?:wild)?\s+"([^";]+)',value)] if match})
        findings.append(('CAA policy interpretation',
                         "The issue values authorize named certificate authorities for applicable non-wildcard issuance; issuewild governs wildcard issuance when present. "
                         f"The observed authority values name {', '.join(authorities) or NA}. An iodef value, when present, supplies a reporting destination. "
                         "This is a DNS policy snapshot and does not verify a CA's issuance decisions. Reference: https://www.rfc-editor.org/rfc/rfc8659.html"))
    for kind in ('A','AAAA','NS','MX','TXT','CAA','DS'):
        states=[dns_state(result,apex,kind,provider) for provider in ('Google DNS','Cloudflare DNS')]
        if any(state not in ('OK','NO_RECORDS') for state in states):
            findings.append((f"Resolver comparison for apex {kind}",f"The comparison is unavailable because query statuses were Google={states[0]} and Cloudflare={states[1]}. Failed lookups are not counted as matching empty answers."))
            continue
        google=set(dns_values(result,apex,kind,'Google DNS'))
        cloudflare=set(dns_values(result,apex,kind,'Cloudflare DNS'))
        matches=google==cloudflare
        findings.append((f"Resolver comparison for apex {kind}",
                         f"Google and Cloudflare {'returned the same value set' if matches else 'returned different value sets'} "
                         f"({len(google)} versus {len(cloudflare)} values). TTL and answer ordering are excluded from this comparison. "
                         "Matching sets corroborate this observation; differences can reflect cache timing or response geography. Query status remains in the DNS evidence."))
    return findings


def export_report(result,path):
    h=lambda value:html.escape(str(value))
    def table(headers,rows):
        return '<div class="table-wrap"><table><thead><tr>'+''.join('<th>'+h(v)+'</th>' for v in headers)+'</tr></thead><tbody>'+''.join(
            '<tr>'+''.join('<td>'+h(v if v is not None else NA)+'</td>' for v in row)+'</tr>' for row in rows)+'</tbody></table></div>'
    profiles=ip_profiles(result)
    attrs=vt_attrs(result,result['target'])
    stats=attrs.get('last_analysis_stats',{})
    ready=f"{result['successful_tools']} of five primary sources returned live data."
    opening=(f"The target resolved to {result['available_ip_count']} public addresses; {len(result['selected_ips'])} were enriched. "
             f"VirusTotal's www-domain snapshot reports {stats.get('malicious',NA)} malicious and {stats.get('suspicious',NA)} suspicious classifications. "
             "The findings describe DNS, indexed services, network metadata and reputation observations. They do not establish whether the website is currently secure.")
    comp=comparison(result)
    requests=workbook_data(result)['Requests']
    ipheaders=['IP','Country','City','ASN','Network','Ports','Abuse confidence','90-day reports','Distinct reporters']
    iprows=[[p['ip'],p['country'],p['city'],p['asn'],p['org'],', '.join(map(str,p['ports'])) if p['ports'] is not None else NA,
             p['score'],p['reports'],p['reporters']] for p in profiles]
    findings=''.join(f'<h3>{h(title)}</h3><p>{h(text)}</p>' for title,text in generate_findings(result))
    dnsrows=[]
    for r in result['dns']:
        if r['tool']!='Google DNS':continue
        for record in r['records'] or [{'value':'No records returned','ttl':None}]:
            dnsrows.append([r['domain'],r['type'],record['value'],record['ttl'],r['status'],r.get('dnssec_ad')])
    certsections=[]
    for name in dict.fromkeys([result['target'],result['apex']]):
        a=vt_attrs(result,name)
        cert=a.get('last_https_certificate',{})
        regrows=[[key,iso_epoch(a.get(key)) if key.endswith('_date') else a.get(key,NA)] for key in
                 ('registrar','creation_date','expiration_date','first_seen_date','last_update_date')]
        certrows=[[key,json.dumps(cert.get(key,NA),ensure_ascii=False)] for key in ('issuer','subject','validity','thumbprint_sha256')]
        certsections.append(f'<h3>{h(name)}</h3>'+table(['Registration field','Value'],regrows)+
                            f'<p>Certificate snapshot observation time: {h(iso_epoch(a.get("last_https_certificate_date")))}. '
                            'The dates below describe the certificate saved by VirusTotal, not a fresh TLS handshake. '
                            'An expired historical certificate does not establish that the current website certificate is expired.</p>'+
                            table(['Historical certificate field','Value'],certrows))
    sources=''.join(f'<li><a href="{h(url)}">{h(tool)} documentation</a></li>' for tool,url in FREE_TOOLS.items())
    keyed=sorted({r['tool'] for r in result['results'] if r.get('authenticated') and r['status']=='OK'})
    body=f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
    <title>OSINT Task 1 detailed HackThisSite report</title><style>
    body{{max-width:1320px;margin:44px auto;padding:0 28px;font:16px/1.65 Arial,sans-serif;color:#17243a}}h1{{font-size:32px;line-height:1.2}}h2{{margin-top:38px;font-size:23px}}h3{{margin-top:25px;font-size:18px}}a{{color:#2454a6}}.meta{{color:#49596d}}.table-wrap{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;font-size:13px;margin:16px 0 24px}}th,td{{border:1px solid #dce2eb;padding:11px;vertical-align:top;text-align:left;overflow-wrap:anywhere;white-space:pre-wrap}}th{{background:#203864;color:white}}tr:nth-child(even){{background:#f0f4f9}}code{{font:14px Consolas,monospace}}@media print{{body{{font-size:10pt;max-width:none;margin:0;padding:0}}table{{font-size:8pt}}thead{{display:table-header-group}}tr{{break-inside:avoid}}h2,h3{{break-after:avoid}}@page{{size:A4 landscape;margin:14mm}}}}</style>
    <h1>OSINT Task 1</h1><h2>IP and DNS information for HackThisSite</h2>
    <p class="meta">Website host: {h(result['target'])}<br>Apex domain: {h(result['apex'])}<br>
    Collection started UTC: {h(result['collected_at'])}<br>Collection finished UTC: {h(result['completed_at'])}<br>
    Student name: {h(result['student_name'] or 'To be completed')}<br>Student ID: {h(result['student_id'] or 'To be completed')}</p>
    <h2>1 Executive findings</h2><p>{h(ready)} {h(opening)}</p>
    <p>Sources returning authenticated results: {h(', '.join(keyed) or 'none')}. The supplied Shodan and IPinfo credentials were attempted; actual results and fallback choices appear in the request audit. No subscription was purchased and no active scan endpoint was called.</p>
    <p><strong>Assignment scope:</strong> {h(result['assignment_note'])} The separate Labs OSINT Lecture 1 tool list was not included in the supplied preparation and browser lecture documents. This report therefore does not claim exact compliance with that missing list.</p>
    <h2>2 Method and provenance</h2><p>HackerTarget replaces SecurityTrails as the fifth free source. The program queries the www hostname and apex separately. Google and Cloudflare DNS over HTTPS provide supplemental A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, DS and DNSKEY observations. A separate _dmarc TXT query and IP PTR queries add DNS context. It enriches the selected addresses through Shodan, IPinfo and AbuseIPDB and requests domain reports through VirusTotal.</p>
    <p>Public endpoints are used when the keyed Shodan or IPinfo endpoint fails. A fallback's data is attributed to that endpoint and is never presented as proof that the supplied key worked. DNS answer order is normalized for set comparisons. Times are UTC. TTLs are remaining cache lifetimes in seconds and can differ across resolvers. Full sanitized provider responses are retained in results.json.</p>
    <h2>3 Five-source comparison</h2>{table(comp[0],comp[1:])}
    <h2>4 Address-by-address comparison</h2>{table(ipheaders,iprows)}
    <p>Abuse confidence is a provider score from 0 to 100. It is not a probability that the website is malicious. Report counts use a 90-day lookback and should not be added across these IPs as though they were unique incidents. “Not provided” and blank numeric fields indicate unavailable data, not zero.</p>
    <h2>5 Detailed observations and interpretation</h2>{findings}
    <h2>6 DNS evidence</h2>{table(['Name','Type','Value','TTL seconds','Status','DNSSEC AD'],dnsrows)}
    <p>These are Google resolver answers. The Excel DNS records sheet also includes Cloudflare results and source URLs for comparison. A false AD flag is not a diagnosis of malicious DNS; it means the resolver did not assert authenticated data in that response. DS and DNSKEY query outcomes are retained even when no records are returned.</p>
    <h2>7 Registration and historical TLS certificate context</h2>{''.join(certsections)}
    <p>Registration dates and registrar values come from VirusTotal's stored domain object. They are not a fresh registry WHOIS or RDAP verification. Subdomain records may inherit domain-level registration information in that source. No ownership identity is inferred from them.</p>
    <h2>8 API access and fallback audit</h2>{table(requests[0],requests[1:])}
    <h2>9 Limitations and conclusions</h2><p>The collection provides a reproducible snapshot across five primary sources, supported by two DNS resolvers. Source agreement is field-specific. AbuseIPDB uses IPinfo for some location and ISP metadata, so matching values are not independent confirmation. Shared IP addresses and indexed hostname associations do not prove that each observed service belongs exclusively to this website.</p>
    <p>No login attempts, exploitation, brute force, port scans, DKIM selector enumeration or fresh certificate handshake were performed. Open-port and CVE data describe Shodan's index; missing CVEs do not prove absence of vulnerabilities. Historical domain classifications and user-submitted abuse reports require context and do not establish a current incident.</p>
    <p>For a future refresh, run the supplied script with the same target and compare value sets and observation dates. Review the flagged VirusTotal engines individually, validate any changed infrastructure against an authorized source, and obtain correct free-tier credentials before claiming authenticated coverage. The literal five-key lab requirement remains unmet because the free substitute and fallback endpoints do not require keys.</p>
    <h2>10 Reproduction and files</h2><p>Requires Python 3.10 or newer, no additional packages. Copy .env.example to .env and insert your own keys, then run:</p>
    <pre>python free_osint.py www.hackthissite.org --apex hackthissite.org --max-ips 5 --output runs/latest</pre>
    <p>comparison.xlsx contains the comparison, IP details, DNS records, domain profile and request audit. report.html contains this analysis. results.json contains sanitized raw evidence. The ZIP includes source code and offline tests. Credentials are excluded. Complete your student name and ID using the command-line options or the editable report copy before submitting.</p>
    <h2>11 References</h2><ul>{sources}<li><a href="https://developers.google.com/speed/public-dns/docs/doh/json">Google DNS JSON API</a></li><li><a href="https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/">Cloudflare DNS over HTTPS API</a></li><li><a href="https://docs.virustotal.com/reference/domains-object">VirusTotal domain fields and verdict definitions</a></li><li><a href="https://www.rfc-editor.org/rfc/rfc9989.html">DMARC RFC 9989 including removal of pct</a></li><li><a href="https://www.rfc-editor.org/rfc/rfc7208.html">SPF RFC 7208</a></li><li><a href="https://www.rfc-editor.org/rfc/rfc8659.html">CAA RFC 8659</a></li></ul>
    <p>IP address data attribution: <a href="https://ipinfo.io">IPinfo.io</a>. All findings are bounded by the recorded queries and collection times.</p></html>'''
    path.write_text(body,encoding='utf-8')


def export_text(result,path):
    lines=['OSINT TASK 1','IP and DNS information for HackThisSite','',
           'Target: '+result['target'],'Apex domain: '+result['apex'],
           'Collection started UTC: '+result['collected_at'],'Collection finished UTC: '+result['completed_at'],
           'Student name: '+(result['student_name'] or 'To be completed'),
           'Student ID: '+(result['student_id'] or 'To be completed'),'','SCOPE AND METHOD',
           'Five primary tools: HackerTarget, Shodan, VirusTotal, IPinfo and AbuseIPDB.',
           'Google and Cloudflare DNS provide supplementary resolver checks.',
           'No paid subscription or active scan was used. Public fallback requests are labeled.',
           f"Live sources with complete selected-query coverage: {result['successful_tools']} of 5.",
           result['assignment_note'],'','DETAILED FINDINGS']
    for number,(title,text) in enumerate(generate_findings(result),1):
        lines+=['',f'{number}. {title}',text]
    lines+=['','CREDENTIAL AND SOURCE AUDIT']
    for row in result['credential_audit']+result['results']:
        lines.append(f"{row['tool']} | {row['query']} | {row['status']} | {row.get('source_mode',NA)} | {row['queried_at']}")
    lines+=['','INTERPRETATION LIMITS',
            'No score proves website safety. No CVE returned does not prove absence of vulnerabilities.',
            'Indexed ports are not fresh scan results and may describe shared infrastructure.',
            'AbuseIPDB sources some location and ISP metadata from IPinfo, so those fields are not independent evidence.',
            'VirusTotal registration and TLS certificate values are stored observations, not fresh registry or TLS verification.',
            'The HTML report includes full registration and certificate context, DNS evidence, source links and limitations.',
            'Raw sanitized responses and all query timestamps are saved in results.json.','', 'REFERENCES']
    for tool,url in FREE_TOOLS.items():lines.append(tool+': '+url)
    lines+=['Google DNS: https://developers.google.com/speed/public-dns/docs/doh/json',
            'Cloudflare DNS: https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/',
            'IP address data attribution: https://ipinfo.io']
    path.write_text('\n'.join(lines)+'\n',encoding='utf-8')


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target',nargs='?',default='www.hackthissite.org')
    parser.add_argument('--apex',help='Apex domain for NS, mail and registration context; defaults to stripping a literal www prefix')
    parser.add_argument('--env-file',type=Path,default=Path(__file__).with_name('.env'))
    parser.add_argument('--output',type=Path)
    parser.add_argument('--from-json',type=Path,help='Regenerate reports from saved evidence without network calls')
    parser.add_argument('--max-ips',type=int,default=5)
    parser.add_argument('--timeout',type=int,default=15)
    parser.add_argument('--student-name',default='')
    parser.add_argument('--student-id',default='')
    args=parser.parse_args(argv)
    if not 1<=args.max_ips<=10 or not 1<=args.timeout<=60:parser.error('Use --max-ips 1-10 and --timeout 1-60.')
    try:
        keys=core.load_keys(args.env_file)
        if args.from_json:
            result=json.loads(args.from_json.read_text(encoding='utf-8'))
            if result.get('schema_version')!=2 or result.get('mode')!='free':raise ValueError('Expected a saved free-mode evidence file.')
            if args.student_name:result['student_name']=args.student_name
            if args.student_id:result['student_id']=args.student_id
            result=core.redact(result,keys.values())
        else:
            domain=core.normalize_domain(args.target)
            apex=core.normalize_domain(args.apex or (domain[4:] if domain.startswith('www.') else domain))
            if domain!=apex and not domain.endswith('.'+apex):raise ValueError('Apex must contain the target hostname.')
            result=collect(domain,apex,keys,args.timeout,args.max_ips,args.student_name,args.student_id)
        output=args.output or Path(__file__).parent/'runs'/(result['target']+'_free_'+dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
        output.mkdir(parents=True,exist_ok=True)
        (output/'results.json').write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding='utf-8')
        (output/'workbook_data.json').write_text(json.dumps(workbook_data(result),ensure_ascii=False),encoding='utf-8')
        core.export_xlsx(result,output/'comparison.xlsx',workbook_data(result))
        export_report(result,output/'report.html')
        export_text(result,output/'report.txt')
        print(f"Target {result['target']}; {result['successful_tools']}/5 primary tools returned live data.")
        for row in result['credential_audit']:print(f"Credential audit: {row['tool']} {row['status']}")
        print(f'Saved detailed report, Excel and sanitized evidence in {output.resolve()}')
        print('Free mode does not claim five-key assignment compliance. No paid services were purchased.')
        return 0 if result['data_collection_complete'] else 2
    except (ValueError,OSError,KeyError,TypeError) as exc:
        print('Run failed: '+str(exc))
        return 1


if __name__=='__main__':raise SystemExit(main())
