# Disclaimer

**ThreatLens** — author: **Mohamed SABKARI**.

**ThreatLens is for authorized defensive, threat-intelligence, and educational
use only.**

- Use it only against indicators you are **authorized** to investigate as part
  of legitimate defensive operations, incident response, threat research, or
  learning.
- All data sources are **public threat-intel APIs**. You are responsible for
  respecting each provider's **Terms of Service and rate limits**. Do not abuse
  free tiers or attempt to circumvent quotas.
- The bundled sample IOCs (`data/sample_iocs.txt`) are **safe test values**
  (public DNS resolvers, RFC 5737 documentation IPs, IANA documentation
  domains, and the harmless EICAR anti-malware test hash). They are not live
  malware or live malicious infrastructure.
- The ML model ships trained on **synthetic / demo data** for reproducibility.
  It demonstrates the pipeline and must be **retrained on real labeled data**
  before any operational reliance.
- Risk scores and verdicts are **decision support**, not ground truth. Always
  corroborate with analyst judgment before acting.
- The authors accept **no liability** for misuse or for actions taken based on
  this tool's output.

## Credits

ThreatLens enriches data from and gives credit to:

- **VirusTotal** — https://www.virustotal.com
- **AbuseIPDB** — https://www.abuseipdb.com
- **AlienVault OTX** — https://otx.alienvault.com
- **abuse.ch ThreatFox** — https://threatfox.abuse.ch
- **abuse.ch URLhaus** — https://urlhaus.abuse.ch
- **abuse.ch MalwareBazaar** — https://bazaar.abuse.ch
- **MITRE ATT&CK®** — https://attack.mitre.org
- **STIX™** (OASIS) and **MISP** project — interoperability formats
- WHOIS / DNS public infrastructure

MITRE ATT&CK is a registered trademark of The MITRE Corporation.
