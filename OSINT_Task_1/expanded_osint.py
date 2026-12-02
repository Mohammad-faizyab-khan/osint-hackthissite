#!/usr/bin/env python3
"""Extend saved IP/DNS evidence with free registration, routing and web sources.

Only existing public indexes and ordinary HTTPS/TLS reads are used. No scan is
submitted to urlscan or any other service. New CT names are not probed.
"""
from __future__ import annotations
import argparse
import concurrent.futures
import hashlib
import html
from html.parser import HTMLParser
import ipaddress
import json
from pathlib import Path
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

import free_osint as free
import osint_platform as core

SOURCES = {
    'IANA RDAP bootstrap': ('Registration discovery','https://data.iana.org/rdap/dns.json'),
    'Registry RDAP': ('Domain registration (.org / PIR)','https://lookup.icann.org/'),
    'RIPE Database RDAP': ('IP allocation','https://rdap.db.ripe.net/'),
    'RIPEstat': ('BGP and RPKI','https://stat.ripe.net/docs/data-api/'),
    'crt.sh': ('Certificate Transparency','https://crt.sh/'),
    'Cert Spotter': ('Certificate Transparency','https://sslmate.com/help/reference/ct_search_api_v1'),
    'IPwho.is': ('Additional IP geolocation','https://ipwhois.io/documentation'),
    'urlscan.io': ('Existing public scan index','https://urlscan.io/search/'),
    'Internet Archive': ('Archive availability','https://archive.org/help/wayback_api.php'),
    'Website HTTPS and TLS': ('Direct public metadata','https://www.hackthissite.org/'),
}
SUCCESS={'OK','NO_RECORDS'}


class HTTPSRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        if urllib.parse.urlsplit(newurl).scheme!='https':
            raise urllib.error.URLError('HTTPS downgrade refused')
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def fetch(url,timeout=15,json_response=True,limit=6_000_000):
    req=urllib.request.Request(url,headers={'User-Agent':'OSINT-Class-Task-1/2.0',
                                          'Accept':'application/json, application/rdap+json' if json_response else '*/*'})
    opener=urllib.request.build_opener(HTTPSRedirect())
    with opener.open(req,timeout=timeout) as response:
        body=response.read(limit+1)
        if len(body)>limit:raise ValueError('Response exceeded configured size limit')
        metadata={'final_url':response.geturl(),'http_status':response.status}
        if json_response:
            payload=json.loads(body)
            if not isinstance(payload,(dict,list)):raise ValueError('Expected a JSON object or array')
        else:
            charset=response.headers.get_content_charset() or 'utf-8'
            payload={'body':body.decode(charset,errors='replace'),'headers':dict(response.headers.items()),
                     'content_type':response.headers.get('Content-Type',''),
                     'cookie_attributes':[value.split(';',1)[0].split('=',1)[0]+'; '+value.split(';',1)[1]
                                          if ';' in value else value.split('=',1)[0]
                                          for value in response.headers.get_all('Set-Cookie',[])]}
            # Never retain session cookie values.
            payload['headers']={k:v for k,v in payload['headers'].items() if k.lower()!='set-cookie'}
        return payload,metadata


def query(source,query_text,url,timeout=15,json_response=True):
    row={'source':source,'query':query_text,'url':url,'queried_at':core.utc_now(),
         'status':'OK','detail':'','http_status':None}
    start=time.perf_counter()
    try:
        row['response'],metadata=fetch(url,timeout,json_response)
        row.update(metadata)
        payload=row['response']
        if isinstance(payload,dict) and (payload.get('error') or payload.get('status')=='error' or payload.get('success') is False):
            row.update(status='PROVIDER_ERROR',detail='Provider reported an error in its JSON body.')
    except urllib.error.HTTPError as exc:
        row.update(status='NOT_FOUND' if exc.code==404 else 'RATE_LIMITED' if exc.code==429 else 'HTTP_ERROR',
                   http_status=exc.code,detail=f'HTTP {exc.code}; no data conclusion from this failure.')
    except (urllib.error.URLError,TimeoutError,socket.timeout,ssl.SSLError,OSError):
        row.update(status='NETWORK_ERROR',detail='Network, TLS or timeout failure.')
    except (ValueError,UnicodeError):
        row.update(status='INVALID_RESPONSE',detail='Response was not usable JSON or exceeded the size limit.')
    row['elapsed_ms']=round((time.perf_counter()-start)*1000)
    return row


def tls_query(host,timeout):
    row={'source':'Website HTTPS and TLS','query':'TLS handshake '+host,'url':'https://'+host+':443/',
         'queried_at':core.utc_now(),'status':'OK','http_status':None,'detail':''}
    start=time.perf_counter()
    try:
        with socket.create_connection((host,443),timeout=timeout) as raw:
            with ssl.create_default_context().wrap_socket(raw,server_hostname=host) as conn:
                row['response']={'peer_ip':conn.getpeername()[0],'protocol':conn.version(),'cipher':conn.cipher(),
                                 'certificate':conn.getpeercert(),
                                 'sha256':hashlib.sha256(conn.getpeercert(binary_form=True)).hexdigest()}
    except (ssl.SSLError,OSError,TimeoutError):
        row.update(status='TLS_ERROR',detail='Verified TLS handshake failed; no certificate conclusion recorded.')
    row['elapsed_ms']=round((time.perf_counter()-start)*1000)
    return row


def collect(base,timeout=15):
    host,apex=base['target'],base['apex']
    extension={'started_at':core.utc_now(),'queries':[]}
    bootstrap=query('IANA RDAP bootstrap','.org endpoint discovery','https://data.iana.org/rdap/dns.json',timeout)
    extension['queries'].append(bootstrap)
    tld=apex.rsplit('.',1)[-1]
    registry_url=None
    if bootstrap['status']=='OK':
        for tlds,urls in bootstrap['response'].get('services',[]):
            if tld in tlds:
                registry_url=next((u for u in urls if u.startswith('https://')),None)
                break
    jobs=[]
    if registry_url:
        jobs.append(('Registry RDAP',apex,registry_url.rstrip('/')+'/domain/'+apex,timeout,True))
    else:
        extension['queries'].append({'source':'Registry RDAP','query':apex,'url':'',
            'queried_at':core.utc_now(),'status':'NOT_QUERIED','detail':'No HTTPS RDAP endpoint found in the bootstrap response.','http_status':None})
    for ip in base['selected_ips']:
        jobs.append(('RIPE Database RDAP',ip,'https://rdap.db.ripe.net/ip/'+ip,timeout,True))
        jobs.append(('RIPEstat','network-info '+ip,'https://stat.ripe.net/data/network-info/data.json?'+
                     urllib.parse.urlencode({'resource':ip,'sourceapp':'osint-class-task'}),timeout,True))
        jobs.append(('IPwho.is',ip,'https://ipwho.is/'+ip,timeout,True))
    jobs += [
        ('crt.sh','Unexpired indexed certificates for '+apex,'https://crt.sh/?'+urllib.parse.urlencode({'q':'%.'+apex,'output':'json','exclude':'expired'}),timeout,True),
        ('Cert Spotter','Unexpired certificate issuances for '+apex,'https://api.certspotter.com/v1/issuances?'+urllib.parse.urlencode([('domain',apex),('include_subdomains','true'),('expand','dns_names'),('expand','issuer')]),timeout,True),
        ('urlscan.io','Existing results for host and apex','https://urlscan.io/api/v1/search/?'+urllib.parse.urlencode({'q':f'page.domain:{apex} OR page.domain:{host}','size':10}),timeout,True),
        ('Internet Archive','Archive availability for '+host,'https://archive.org/wayback/available?'+urllib.parse.urlencode({'url':'https://'+host+'/'}),timeout,True),
        ('Website HTTPS and TLS','Homepage headers and title','https://'+host+'/',timeout,False),
        ('Website HTTPS and TLS','robots.txt','https://'+host+'/robots.txt',timeout,False),
        ('Website HTTPS and TLS','security.txt','https://'+host+'/.well-known/security.txt',timeout,False),
    ]
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        extension['queries']+=list(pool.map(lambda args:query(*args),jobs))
    routes=set()
    for row in extension['queries']:
        if row['source']=='RIPEstat' and row['status']=='OK':
            data=row.get('response',{}).get('data',{})
            prefix=data.get('prefix')
            if prefix:
                for asn in data.get('asns',[]):routes.add((str(asn),prefix))
    for asn,prefix in sorted(routes):
        url='https://stat.ripe.net/data/rpki-validation/data.json?'+urllib.parse.urlencode({'resource':asn,'prefix':prefix,'sourceapp':'osint-class-task'})
        extension['queries'].append(query('RIPEstat',f'rpki-validation AS{asn} {prefix}',url,timeout))
    extension['queries'].append(tls_query(host,timeout))
    extension['completed_at']=core.utc_now()
    clean_web_responses(extension)
    return extension


def vcard_name(entity):
    card=entity.get('vcardArray',[])
    if len(card)>1:
        return next((field[3] for field in card[1] if field[0]=='fn' and len(field)>3),core.NA)
    return core.NA


def registrar_names(data):
    return sorted({str(vcard_name(e)) for e in data.get('entities',[]) if 'registrar' in e.get('roles',[])})


class PageInfo(HTMLParser):
    def __init__(self):
        super().__init__();self.in_title=False;self.title=[];self.scripts=[]
    def handle_starttag(self,tag,attrs):
        attrs=dict(attrs)
        if tag=='title':self.in_title=True
        if tag=='script' and attrs.get('src'):self.scripts.append(attrs['src'])
    def handle_endtag(self,tag):
        if tag=='title':self.in_title=False
    def handle_data(self,text):
        if self.in_title:self.title.append(text)


def clean_web_responses(extension):
    """Retain relevant observations, not a full website copy or session body."""
    for row in extension['queries']:
        if row['source'] in ('Registry RDAP','RIPE Database RDAP') and isinstance(row.get('response'),dict):
            # Keep policy links without copying registry legal boilerplate into the evidence.
            for notice in row['response'].get('notices',[]):notice.pop('description',None)
        if row['source']!='Website HTTPS and TLS' or row['status']!='OK':continue
        data=row.get('response',{})
        if row['query']=='Homepage headers and title' and 'body' in data:
            parser=PageInfo();parser.feed(data.pop('body'))
            data['page_title']=' '.join(parser.title)
            data['script_urls']=parser.scripts
        elif row['query']=='security.txt' and 'body' in data:
            data['body']='\n'.join(line for line in data['body'].splitlines() if not line.lstrip().startswith('#'))


def flatten_fields(row):
    """Extract reportable fields with source-specific meaning and preserved errors."""
    if row['status']!='OK':return [('Query status',row['status']+': '+row['detail'])]
    source,data=row['source'],row.get('response',{})
    if source=='IANA RDAP bootstrap':
        return [('Bootstrap publication',data.get('publication')),('Purpose','RDAP endpoint discovery; not a target security observation')]
    if source=='Registry RDAP':
        values=[('Domain',data.get('ldhName')),('Domain status',data.get('status')),('Registrar',registrar_names(data)),
                ('Nameservers',[n.get('ldhName') for n in data.get('nameservers',[])]),('Secure DNS',data.get('secureDNS'))]
        values += [('Event '+e.get('eventAction',''),e.get('eventDate')) for e in data.get('events',[])]
        return values
    if source=='RIPE Database RDAP':
        return [('Network handle',data.get('handle')),('Network name',data.get('name')),('Start address',data.get('startAddress')),
                ('End address',data.get('endAddress')),('Registry country',data.get('country')),('IP version',data.get('ipVersion')),
                ('Network type',data.get('type')),('Allocation status',data.get('status'))]
    if source=='RIPEstat':
        d=data.get('data',{})
        if row['query'].startswith('rpki-validation'):
            return [('Prefix',d.get('prefix')),('Origin ASN',d.get('resource')),('RPKI state',d.get('status')),
                    ('Validator description',d.get('description')),('Validating ROAs',d.get('validating_roas'))]
        return [('Observed prefix',d.get('prefix')),('Observed origin ASNs',d.get('asns')),
                ('Data time',data.get('time')),('Query status',data.get('status'))]
    if source=='crt.sh':
        entries=data if isinstance(data,list) else []
        ids={e.get('id') for e in entries if e.get('id') is not None}
        names=ct_names(row)
        return [('Rows returned',len(entries)),('Distinct certificate IDs',len(ids)),('Matching DNS name count',len(names)),
                ('Scope','Unexpired certificate query only; names were not probed and are not confirmed live assets')]
    if source=='Cert Spotter':
        entries=data if isinstance(data,list) else []
        return [('Issuance objects returned',len(entries)),('Matching DNS name count',len(ct_names(row))),
                ('Scope','First API page of unexpired issuances; not a complete historical inventory'),
                *[(f'Issuance {index+1}',{'id':entry.get('id'),'issuer':entry.get('issuer',{}).get('name'),
                    'not_before':entry.get('not_before'),'not_after':entry.get('not_after'),'dns_names':entry.get('dns_names')})
                  for index,entry in enumerate(entries)]]
    if source=='IPwho.is':
        if data.get('success') is False:return [('Provider result',data.get('message','Query failed'))]
        return [(key,data.get(key)) for key in ('ip','success','type','country','country_code','region','city','latitude','longitude','connection','timezone')]
    if source=='urlscan.io':
        results=data.get('results',[])
        total=data.get('total',core.NA)
        return [('Search total',total),('Rows returned',len(results)),('More results',data.get('has_more')),
                *[(f'Result {i+1}',{'url':r.get('page',{}).get('url'),'ip':r.get('page',{}).get('ip'),
                   'country':r.get('page',{}).get('country'),'asn':r.get('page',{}).get('asn'),
                   'scan_time':r.get('task',{}).get('time'),'result_url':r.get('result')}) for i,r in enumerate(results)]]
    if source=='Internet Archive':
        closest=data.get('archived_snapshots',{}).get('closest',{})
        return [('Archived snapshot available',closest.get('available',False)),('Snapshot timestamp',closest.get('timestamp')),
                ('Archived URL',closest.get('url')),('Archived response status',closest.get('status'))]
    if source=='Website HTTPS and TLS' and row['query'].startswith('TLS handshake'):
        cert=data.get('certificate',{})
        return [('Connected IP',data.get('peer_ip')),('Negotiated TLS version',data.get('protocol')),
                ('Negotiated cipher',data.get('cipher')),('Certificate issuer',cert.get('issuer')),
                ('Certificate subject',cert.get('subject')),('Certificate SAN',cert.get('subjectAltName')),
                ('Certificate not before',cert.get('notBefore')),('Certificate not after',cert.get('notAfter')),
                ('Leaf certificate SHA256',data.get('sha256')),('Validation scope','Default client trust store and hostname checks for this one connection; no separate revocation or full configuration audit')]
    if source=='Website HTTPS and TLS':
        headers={k.lower():v for k,v in data.get('headers',{}).items()}
        if row['query']=='Homepage headers and title':
            values=[('Page title',data.get('page_title',core.NA)),('Script URLs',data.get('script_urls',[])),('Cookie attributes',data.get('cookie_attributes'))]
            for name in ('server','content-type','strict-transport-security','content-security-policy','content-security-policy-report-only',
                         'x-frame-options','x-content-type-options','referrer-policy','permissions-policy'):
                values.append(('Header '+name,headers.get(name,'Not present in this response')))
            return values
        body=data.get('body','')
        if row['query']=='security.txt' and not any(line.lower().startswith('contact:') for line in body.splitlines()):
            return [('File assessment','HTTP success but no Contact field found; not asserted to be a valid security.txt')]
        return [('Published file contents',body[:25000])]
    return []


def ct_names(row):
    apex=row['query'].split()[-1].lower()
    return sorted({name.strip().lower() for entry in row.get('response',[]) if isinstance(entry,dict)
                   for name in (entry.get('dns_names',[]) if row['source']=='Cert Spotter' else entry.get('name_value','').splitlines())
                   if name.strip().lower()==apex or name.strip().lower().endswith('.'+apex)})


def inventory(base,extension):
    rows=[]
    purposes={'HackerTarget':'DNS records','Shodan':'Indexed ports, CPEs and CVEs','VirusTotal':'Domain verdicts and stored TLS',
              'IPinfo':'IP location and ASN','AbuseIPDB':'IP abuse reports','Google DNS':'DNS baseline and PTR',
              'Cloudflare DNS':'DNS resolver comparison'}
    for tool in [*free.FREE_TOOLS,'Google DNS','Cloudflare DNS']:
        items=[r for r in base['results']+base['dns'] if r['tool']==tool]
        count=len(items);ok=sum(r['status'] in SUCCESS for r in items)
        url=free.FREE_TOOLS.get(tool,'https://developers.google.com/speed/public-dns/docs/doh/json' if tool=='Google DNS'
                                else 'https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/')
        mode='; '.join(sorted({r.get('source_mode','Public DNS API') for r in items}))
        rows.append([tool,purposes[tool],mode,'OK' if ok==count and count else 'PARTIAL',count,ok,url,base['collected_at'],
                     'Saved observation window; not refreshed in the expansion'])
    for source,(category,url) in SOURCES.items():
        items=[r for r in extension['queries'] if r['source']==source]
        ok=sum(r['status']=='OK' for r in items)
        state='OK' if items and ok==len(items) else 'PARTIAL' if ok else 'UNAVAILABLE'
        detail='; '.join(sorted({r['status']+(': '+r['detail'] if r['detail'] else '') for r in items if r['status']!='OK'}))
        if source=='Registry RDAP' and items:url=items[0]['url'] or url
        rows.append([source,category,'Public HTTPS; no key',state,len(items),ok,url,extension['started_at'],detail])
    return rows


def workbook_data(base,extension):
    sheets=free.workbook_data(base)
    sheets['Source catalog']=[['Source or tool','Purpose','Access method','Status','Queries','Successful queries','Website or documentation','Collection started UTC','Notes'],*inventory(base,extension)]
    evidence=[['Source','Query','Field','Value','Status','HTTP status','Queried at UTC','Source URL']]
    names=[['Indexed DNS name','Source','Scope','Query time UTC','Source URL']]
    for row in extension['queries']:
        for field,value in flatten_fields(row):
            if value is None:value=core.NA
            if isinstance(value,(dict,list,tuple)):value=json.dumps(value,ensure_ascii=False)
            evidence.append([row['source'],row['query'],field,value,row['status'],row.get('http_status'),row['queried_at'],row['url']])
        if row['source'] in ('crt.sh','Cert Spotter') and row['status']=='OK':
            for name in ct_names(row):names.append([name,row['source'],'Certificate index association only; DNS/live use not checked',row['queried_at'],row['url']])
    if len(names)==1:
        names.append(['No usable names returned','crt.sh','See source status; unavailable query is not an empty certificate history',extension['started_at'],'https://crt.sh/'])
    sheets['Additional evidence']=evidence
    sheets['CT names']=names
    return sheets


def extension_findings(base,extension):
    findings=[]
    for row in extension['queries']:
        source,data=row['source'],row.get('response',{})
        if row['status']!='OK':
            findings.append((source+' '+row['query'],f"Status {row['status']}: {row['detail']} This source supplies no target-data conclusion for this query."))
        elif source=='Registry RDAP':
            findings.append(('Fresh registry registration record',f"The registry response identifies {data.get('ldhName',core.NA)}, registrar names {', '.join(registrar_names(data)) or core.NA}, "
                             f"status values {json.dumps(data.get('status',[]))}, and secureDNS {json.dumps(data.get('secureDNS',{}))}. "
                             "Registration dates, expiry and status codes are reproduced in the evidence table. Registry country or contact redactions are not geolocation or ownership proof."))
        elif source=='RIPE Database RDAP':
            findings.append(('IP allocation for '+row['query'],f"The returned range is {data.get('startAddress',core.NA)} through {data.get('endAddress',core.NA)}, "
                             f"network name {data.get('name',core.NA)}, registry country {data.get('country',core.NA)}. "
                             "This is registry allocation metadata; its country field can differ from the physical location of a server."))
        elif source=='RIPEstat':
            d=data.get('data',{})
            if row['query'].startswith('network-info'):
                findings.append(('Routing observation '+row['query'],f"RIPE RIS reports prefix {d.get('prefix',core.NA)} and origin ASNs {json.dumps(d.get('asns',[]))}. "
                                 "This is an observed route announcement, distinct from IP registry allocation or commercial geolocation."))
            else:
                findings.append(('RPKI origin validation',f"For {row['query']}, the validator returned {d.get('status',core.NA)}. Description: {d.get('description') or 'not returned'}. "
                                 "RPKI origin validity concerns prefix/ASN authorization. It does not prove website safety, validate the full AS path or rule out outages."))
        elif source=='crt.sh':
            findings.append(('Certificate Transparency names',f"The query returned {len(data) if isinstance(data,list) else 0} rows and {len(ct_names(row))} distinct matching DNS names. "
                             "The query excluded expired certificates, so this is not a complete historical inventory. Certificate names and wildcards are not proof of a live DNS record or an operating service. Newly observed names were not probed."))
        elif source=='Cert Spotter':
            findings.append(('Certificate Transparency fallback index',f"Cert Spotter returned {len(data) if isinstance(data,list) else 0} unexpired issuance objects on the first API page, "
                             f"with {len(ct_names(row))} distinct matching DNS names. No subsequent pages or historical expired issuances were requested. "
                             "These are certificate-index observations, not a live-host inventory or evidence of current ownership. The full names are listed separately."))
        elif source=='IPwho.is':
            original=next((p for p in free.ip_profiles(base) if p['ip']==row['query']),{})
            findings.append(('Geolocation cross-check '+row['query'],
                             f"IPwho.is returned {data.get('country_code',core.NA)}, {data.get('city',core.NA)}, network {json.dumps(data.get('connection',{}))}. "
                             f"The saved IPinfo observation was {original.get('country',core.NA)}, {original.get('city',core.NA)}. "
                             "Provider agreement or disagreement is recorded without treating either database as precise physical-location proof; their upstream data sources were not audited."))
        elif source=='urlscan.io':
            findings.append(('Existing urlscan records',f"The public search returned {len(data.get('results',[]))} records, with total metadata {json.dumps(data.get('total',core.NA))}. "
                             "The saved page IPs, countries and scan timestamps describe existing third-party observations. No new scan was submitted, and these results are not fresh website checks."))
        elif source=='Internet Archive':
            closest=data.get('archived_snapshots',{}).get('closest',{})
            findings.append(('Archived homepage availability',f"The availability API returned available={closest.get('available',False)}, timestamp={closest.get('timestamp',core.NA)}, "
                             f"snapshot URL={closest.get('url',core.NA)}. Only availability metadata was queried; archived content was not fetched or compared."))
        elif source=='Website HTTPS and TLS':
            if row['query'].startswith('TLS handshake'):
                findings.append(('Current TLS connection',f"A verified connection to {base['target']} reached {data.get('peer_ip',core.NA)}, negotiated {data.get('protocol',core.NA)} "
                                 f"with cipher {json.dumps(data.get('cipher'))}. Certificate data in the table is from this new connection. "
                                 "It samples one address and one negotiated protocol, not every server or every supported TLS version."))
            elif row['query']=='Homepage headers and title':
                values=dict(flatten_fields(row))
                findings.append(('Current HTTP metadata',f"The homepage returned title {values.get('Page title',core.NA)}. Security-related response headers and script references are listed below. "
                                 "A missing header is limited to this one response and is not, by itself, proof of an exploitable issue. Script URLs alone do not verify a deployed library's version."))
                headers={k.lower():v for k,v in data.get('headers',{}).items()}
                csp=headers.get('content-security-policy','')
                directives={part.strip().split()[0].lower() for part in csp.split(';') if part.strip()}
                if csp:
                    missing=[name for name in ('default-src','script-src','frame-ancestors') if name not in directives]
                    findings.append(('CSP response interpretation',f"The returned CSP defines {', '.join(sorted(directives))}. Directives absent from that header: {', '.join(missing) or 'none of those checked'}. "
                                     "default-src supplies fallback restrictions for fetch directives, whereas frame-ancestors has no default-src fallback. "
                                     "This is a static header observation, not a test of exploitability or every possible in-page policy. Reference: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy"))
                if headers.get('strict-transport-security'):
                    findings.append(('HSTS response interpretation',f"The server returned {headers['strict-transport-security']}. The preload token alone does not demonstrate inclusion in a browser preload list. "
                                     "This run did not query that list. Reference: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security"))
            else:
                findings.append(('Public file '+row['query'],f"The HTTPS request succeeded. The returned content assessment appears in the evidence table. "
                                 "robots.txt rules express crawler preferences, not access controls or authorization to retrieve restricted paths. No listed paths were followed."))
                if row['query']=='security.txt':
                    fields={line.split(':',1)[0].strip().lower():line.split(':',1)[1].strip() for line in data.get('body','').splitlines() if ':' in line and not line.lstrip().startswith('#')}
                    checks=[]
                    if not fields.get('expires'):checks.append('no Expires field was returned')
                    contact=fields.get('contact','')
                    if contact and not urllib.parse.urlsplit(contact).scheme:checks.append('the Contact value is a bare address without a URI scheme')
                    if checks:findings.append(('security.txt format observations','; '.join(checks)+'. RFC 9116 requires Contact URI syntax and an Expires field. This is a file-format observation, not a website compromise finding. Reference: https://www.rfc-editor.org/rfc/rfc9116.html'))
    return findings


def export_reports(base,extension,output):
    free.export_report(base,output/'base_report.html')
    free.export_text(base,output/'base_report.txt')
    h=lambda value:html.escape(str(value))
    def cell(value):
        text=str(value if value is not None else core.NA)
        return '<a href="'+h(text)+'">'+h(text)+'</a>' if text.startswith(('https://','http://')) and not any(c.isspace() for c in text) else h(text)
    def table(headers,rows):
        return '<div class="table-wrap"><table><thead><tr>'+''.join('<th>'+h(v)+'</th>' for v in headers)+'</tr></thead><tbody>'+''.join(
            '<tr>'+''.join('<td>'+cell(v)+'</td>' for v in row)+'</tr>' for row in rows)+'</tbody></table></div>'
    catalog=workbook_data(base,extension)['Source catalog']
    evidence=workbook_data(base,extension)['Additional evidence']
    names=workbook_data(base,extension)['CT names']
    findings=''.join('<h3>'+h(title)+'</h3><p>'+h(text)+'</p>' for title,text in extension_findings(base,extension))
    successful=sum(row[3]=='OK' for row in catalog[1:])
    section=f'''<h2>12 Expanded source collection</h2><p>This extension checked {len(catalog)-1} named sources or tools in total, including the original providers and supporting DNS resolvers. {successful} sources completed every configured query; partial and unavailable checks are shown separately.</p>
    <p>The original evidence window began {h(base['collected_at'])}. New checks ran from {h(extension['started_at'])} through {h(extension['completed_at'])}. Existing API observations were preserved, not silently refreshed. This is a bounded public-information collection, not every fact available on the internet.</p>
    <h2>13 Complete tool and website list</h2>{table(catalog[0],catalog[1:])}
    <h2>14 Additional findings</h2>{findings}
    <h2>15 Additional evidence table</h2>{table(evidence[0],evidence[1:])}
    <h2>16 Certificate index names</h2>{table(names[0],names[1:])}
    <h2>17 Scope and reproduction</h2><p>The registry, routing, certificate, scan-index and archive checks used public read APIs. The website metadata checks used ordinary HTTPS GET requests for the homepage, robots.txt and .well-known/security.txt, plus one verified TLS connection. No vulnerability scan, exploitation, authentication attempt, zone transfer, brute-force search or new urlscan submission was performed. New certificate names were not visited.</p>
    <pre>python expanded_osint.py --base-json results/results.json --output runs/expanded</pre>
    <p>For offline regeneration, add --extension-json results/extension_results.json. Both raw evidence files are included. Source timestamps, failures and scope limits remain visible. Public-source substitutions do not turn the original assignment into five successful authenticated tool calls.</p>'''
    base_html=(output/'base_report.html').read_text(encoding='utf-8')
    base_html=base_html.replace('<title>OSINT Task 1 detailed HackThisSite report</title>','<title>OSINT Task 1 expanded HackThisSite report</title>')
    base_html=base_html.replace('<h1>OSINT Task 1</h1>','<h1>OSINT Task 1</h1><p>Expanded edition. Sections 1 to 11 preserve the original collection. Sections 12 to 17 add the new checks, source catalog and evidence. Statements about unperformed checks in the original sections refer to that earlier collection window.</p>')
    base_html=base_html.replace('No login attempts, exploitation, brute force, port scans, DKIM selector enumeration or fresh certificate handshake were performed.',
                                'The original collection performed no login attempts, exploitation, brute force, port scans, DKIM selector enumeration or fresh certificate handshake. The expanded collection below adds one normal TLS handshake.')
    base_html=base_html.replace('No scan submission endpoint was called.','No scan submission endpoint was called.')
    (output/'report.html').write_text(base_html.replace('</html>',section+'</html>'),encoding='utf-8')
    lines=[(output/'base_report.txt').read_text(encoding='utf-8'),'','EXPANDED SOURCE COLLECTION',
           'Original observation window: '+base['collected_at'],
           'New collection: '+extension['started_at']+' to '+extension['completed_at'],'','ALL TOOLS AND WEBSITES']
    for row in catalog[1:]:lines.append(' | '.join(str(v) for v in row))
    for title,text in extension_findings(base,extension):lines+=['',title,text]
    lines+=['','FULL ADDITIONAL FIELDS']
    for row in evidence[1:]:lines.append(' | '.join(str(v) for v in row))
    lines+=['','CERTIFICATE INDEX NAMES']+[str(row[0]) for row in names[1:]]
    (output/'report.txt').write_text('\n'.join(lines)+'\n',encoding='utf-8')


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base-json',type=Path,required=True)
    parser.add_argument('--extension-json',type=Path,help='Regenerate saved extended evidence offline')
    parser.add_argument('--output',type=Path,default=Path('runs/expanded'))
    parser.add_argument('--timeout',type=int,default=15)
    args=parser.parse_args(argv)
    if not 1<=args.timeout<=45:parser.error('Use a timeout between 1 and 45 seconds.')
    base=json.loads(args.base_json.read_text(encoding='utf-8'))
    if base.get('mode')!='free':parser.error('Expected a saved free-mode result file.')
    extension=json.loads(args.extension_json.read_text(encoding='utf-8')) if args.extension_json else collect(base,args.timeout)
    clean_web_responses(extension)
    args.output.mkdir(parents=True,exist_ok=True)
    (args.output/'results.json').write_text(json.dumps(base,indent=2,ensure_ascii=False),encoding='utf-8')
    (args.output/'extension_results.json').write_text(json.dumps(extension,indent=2,ensure_ascii=False),encoding='utf-8')
    sheets=workbook_data(base,extension)
    (args.output/'workbook_data.json').write_text(json.dumps(sheets,ensure_ascii=False),encoding='utf-8')
    core.export_xlsx(base,args.output/'comparison.xlsx',sheets)
    export_reports(base,extension,args.output)
    for row in inventory(base,extension):print(f'{row[0]}: {row[3]} ({row[5]}/{row[4]} queries)')
    print('Saved expanded report, workbook and raw evidence in '+str(args.output.resolve()))
    return 0


if __name__=='__main__':raise SystemExit(main())
