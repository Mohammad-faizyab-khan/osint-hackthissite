EXPANDED SOURCE EDITION
The current results folder contains the expanded report and eight-sheet Excel
workbook. SOURCES.html lists all 17 named tools and websites, query counts,
statuses and links. Sixteen sources returned data; crt.sh was unavailable.

Added sources: IANA RDAP discovery, the .org registry RDAP service, RIPE
Database RDAP, RIPEstat routing and RPKI, Cert Spotter, IPwho.is, urlscan.io
existing searches, Internet Archive availability, and ordinary website HTTPS
and TLS metadata. Google and Cloudflare DNS remain supporting sources.

Refresh the expansion from the saved original evidence:
  py -3 expanded_osint.py --base-json results/results.json --output runs/expanded

Regenerate the expanded report offline:
  py -3 expanded_osint.py --base-json results/results.json --extension-json results/extension_results.json --output runs/reformatted

The expansion makes ordinary public GET requests for the homepage, robots.txt
and security.txt, plus one verified TLS connection. It submits no scan and
does not follow newly discovered certificate names or robots.txt paths.
The evidence records the two collection windows separately. Keys and full
session cookie values are excluded. Complete your name and student ID before
submitting. The original five-authenticated-tool limitation still applies.

Current workbook tabs: Comparison, IP details, DNS records, Domain profile,
Requests, Source catalog, Additional evidence and CT names.

The original free-edition instructions below explain the initial collection.

OSINT TASK 1
IP and DNS information for www.hackthissite.org

UPDATED FREE EDITION
The included results are live observations, not demo values. Five primary
sources returned data: HackerTarget, Shodan, VirusTotal, IPinfo and AbuseIPDB.
Google and Cloudflare DNS supply additional resolver evidence.
All five discovered public IPv4 addresses were enriched.

CREDENTIAL RESULTS AND SUBSTITUTIONS
VirusTotal and AbuseIPDB returned successful authenticated responses.
The supplied Shodan host-lookup and IPinfo Lite credentials returned HTTP 403.
Free Shodan InternetDB and public IPinfo legacy endpoints supplied the data
for those two providers. Those public responses do not validate the keys.
HackerTarget's free DNS JSON API replaces SecurityTrails because no
SecurityTrails key was supplied. No paid subscription was used or purchased.

This meets the user's updated request to use free sources. It does not claim
the original literal requirement for five authenticated tools from the lab
list: public APIs do not use keys, and the separate Labs OSINT Lecture 1 list
was absent from the supplied two lecture documents.

START WITH THE RESULTS FOLDER
results/report.html        Detailed report with findings and evidence tables
results/report.txt         Plain-text report with the detailed findings
results/comparison.xlsx    Five worksheets: Comparison, IP details, DNS records,
                           Domain profile and Requests
results/results.json       Sanitized raw observations and collection times
PROJECT_REPORT.txt         Copy of the detailed plain-text findings

The report covers host and apex DNS separately, A/AAAA, nameservers, mail
routing, TXT/SPF, DMARC, CAA, DS/DNSKEY, reverse DNS, IP ownership, indexed
ports, CPE/CVE associations, VirusTotal classifications, abuse reports and
stored registration and TLS certificate context. Findings explain limits.

YOUR KEYS ARE NOT INCLUDED
For another live run, copy .env.example to .env in the program folder and
enter your own values. Do not include the completed .env when submitting.
Environment variables override values in .env. The program never executes
.env contents and redacts configured credentials from saved data.

REQUIREMENTS
Python 3.10 or newer and internet access. No pip packages are required.
On Windows use py -3, on macOS/Linux use python3; python also works when set up.

RUN THE FREE EDITION
  py -3 free_osint.py www.hackthissite.org --apex hackthissite.org --max-ips 5 --student-name "Your Name" --student-id "Your Roll Number"

Or double-click RUN_WINDOWS.bat. That shortcut does not fill student details.
The output directory is printed at the end of the run and defaults to runs/.
Use --output runs/latest to choose a stable directory explicitly.
Use --env-file "C:\path\to\.env" to choose another credential file.

REFRESH THE REPORT WITHOUT MORE API CALLS
  py -3 free_osint.py --from-json results/results.json --output runs/reformatted --student-name "Your Name" --student-id "Your Roll Number"

This regenerates reports from the same recorded observations. It does not
change collection times or claim a fresh scan. A new live run can return
different answers, engine counts and IP classifications.

PREPARE A NEW ZIP
  py -3 prepare_submission.py runs/YOUR_COMPLETED_RUN

The ZIP builder accepts a complete free-source run or a complete strict
authenticated run. It excludes .env, cached Python files, unrelated runs
and intermediate workbook data. Review your student details before upload.
No class portal upload has been performed; no submission link was supplied.

UNDERSTAND STATUSES
OK                 A live provider response was collected and parsed.
NO_RECORDS         DNS query succeeded but no records of that type were returned.
ACCESS_DENIED      The keyed endpoint returned HTTP 403; consult the account.
MISSING_KEY        No key was configured for that endpoint.
AUTH_ERROR         Provider rejected authentication with HTTP 401.
RATE_LIMITED       Provider returned HTTP 429; wait before rerunning.
NOT_FOUND          Provider returned HTTP 404.
DNS_ERROR          The resolver reported a DNS failure code.
NXDOMAIN           The resolver reported that the name does not exist.
NETWORK_ERROR      Connection or timeout failure.
INVALID_RESPONSE   The provider reply did not match the expected schema.
REPLACED           SecurityTrails was replaced by HackerTarget in this edition.

Not provided means unavailable, not zero. An old lastReportedAt timestamp
can coexist with zero reports in a recent 90-day window. Indexed CVEs are
not automatically confirmed vulnerabilities. Absence of a returned CVE is
not a vulnerability-free verdict. No reputation score proves website safety.

Free-mode exit 0 means all five configured primary sources returned data;
exit 2 means coverage is incomplete; exit 1 indicates a local error.
It does not imply five authenticated API keys succeeded.

ORIGINAL STRICT EDITION
osint_platform.py retains the original SecurityTrails, Shodan, VirusTotal,
IPinfo and AbuseIPDB mode. That mode requires all five configured keyed
endpoints to succeed. It may require account permissions not available on a
free plan. The free edition is the recommended entry point for this request.

TESTS
  py -3 -m unittest discover -s tests -v

The offline tests cover parsers, validation, errors, credentials, exports,
fallback attribution, DNS error handling and ZIP exclusion rules. The
included evidence additionally records the live requests made for this run.

DEMO
  py -3 osint_platform.py example.com --demo --output runs/demo

Demo responses are synthetic and labeled. They are separate from the live
HackThisSite evidence delivered in results/.

SOURCES AND ACCESS
See API_KEYS_GUIDE.html for free endpoints and official provider links.
The report cites current DMARC RFC 9989, SPF RFC 7208 and CAA RFC 8659.
API quotas and access plans can change. The raw request audit distinguishes
key attempts, public fallback responses and supplemental DNS observations.
