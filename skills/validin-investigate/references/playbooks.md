# Validin pivot playbooks

Each playbook is a starting chain, not a script to run blindly. After each step, filter out generic values and check the time windows before going further (see the main skill's Loop and Pitfalls). Replace `<…>` placeholders. Preserve JSON and check errors/truncation before each fan-out using [evidence handling](../../validin-cli/references/evidence.md). Explicit first/last-seen filters are not interval-overlap filters. Commands below are alternatives to choose from, not a mandatory baseline.

## IP → infrastructure

```bash
validin reputation <ip> --json                              # shared/CDN? stop or narrow if so
validin dns <ip> --lookback 90 --json                       # domains that pointed here, with dates
validin dns <ip> --ptr --json                               # operator naming, hoster
validin crawl <ip> --lookback 90 --json                     # what it served: titles, ports, hashes
validin opendirs lookup <ip> --json                         # exposed tooling?
validin registration <ip> --live --json                     # netblock owner
validin dns <ip> --lookback 90 -o list | validin reputation - --json
```

Then take the distinctive `body_hash` / `header_hash` values from the crawl results and run `validin crawl <hash> --json`.

## Domain → infrastructure

```bash
validin reputation <domain> --json
validin registration <domain> --json                        # registrar, NS, created date
validin dns <domain> --json                                 # IPs over time
validin dns <domain> --extra --json                         # TXT / MX / SOA tokens
validin subdomains <domain> -o list
validin certs <domain> --wildcard --json                    # SANs and issuance dates
validin crawl <domain> --json                               # titles and fingerprints
validin dns <domain> --types A -o list | validin dns - --lookback 90 --json   # neighbours on each IP
```

Pivot on: other SANs in the same certs, distinctive TXT values (`validin dns "<value>" --extra`), body/header hashes (`validin crawl <hash>`), and the registrar + nameserver + creation-date pattern.

## Phishing kit

Signature: bulk-registered domains, one page template, shared hosting.

```bash
validin crawl <known-phish> --json | jq -r '.results[].response | [.title, .body_hash, .header_hash] | @tsv' | sort -u
validin crawl <body_hash> --json                            # every host serving the identical page
validin content <body_hash> --json                          # kit resources, exfil endpoints, other domains in the HTML
validin crawl <body_hash> --json | jq -r '.results[].response.host.value // empty' | sort -u > kit_hosts.txt
validin registration - --json < kit_hosts.txt               # registrar / NS / date clustering
validin reputation - --json < kit_hosts.txt
```

If the page is personalised and hashes differ per host, fall back to `header_hash` / `banner_0_hash` plus the registration pattern. Consider a YARA rule on kit-specific strings (see `validin-projects`).

## Fast-flux / C2 rotation

Signature: one domain, many A records over a short window, often with no stable PTR.

```bash
validin dns <domain> --types A --lookback 30 --json | jq '[.results[].value] | unique | length'
validin dns <domain> --types A --lookback 30 -o list | validin dns - --ptr --json
validin dns <domain> --types A --lookback 30 -o list | validin dns - --lookback 30 --json   # sibling domains on the same pool
```

Siblings sharing pool IPs are candidates; CDNs, load balancing and shared hosting can produce similar rotation. Compare distinctive content or other independent evidence before labeling fast flux or a botnet.

## Lookalike → campaign

```bash
validin lookalikes <brand.com> --lookback 7 --depth fqdns -o list > la.txt
validin registration - --json < la.txt                      # group by registrar + nameservers + registered date
validin dns - --types A --json < la.txt                     # shared IPs?
validin crawl - --lookback 7 --json < la.txt                # shared titles/body hashes?
```

Group these observations as candidate relationships. Registrar/NS/date and shared IPs can reflect provider defaults; a common kit can be reused by unrelated operators. Evaluate independence and contrary evidence before assigning campaign membership.

## Smishing infrastructure

Signature: delivery, telecom or bank lookalikes on cheap TLDs, registered in bulk, short-lived.

```bash
validin lookalikes "/^(usps|fedex|dhl|tmobile|att|verizon)[-.]/" --lookback 7 -o list > sms.txt
validin dns - --types A --json < sms.txt
validin crawl - --lookback 7 --json < sms.txt | jq -r '.results[].response | [.host.value, .title, .body_hash] | @tsv'
validin registration - --json < sms.txt
```

## Staging / pre-operational domains

Signature: registered recently, cert issued, little or no DNS yet, or a parking page.

```bash
validin lookalikes <brand.com> --lookback 14 -o list > new.txt
validin certs - --lookback 14 --json < new.txt              # certs issued before DNS goes live
validin dns - --json < new.txt                              # empty or NS-only: intent remains unknown
validin crawl - --lookback 14 --json < new.txt              # parking titles vs real content
```

If the user requested monitoring, add reviewed candidates with an appropriate uncertainty tag and inspect alert settings. Do not infer pre-operational intent from missing observations alone.

## Malware distribution

```bash
validin opendirs files <sha256> --json                      # where the sample was hosted
validin opendirs query 'open_dir.file.ext = "exe"' --lookback 7 --files --json
validin opendirs ls <crawl_id> -R --type file --json        # sibling tooling on the same server
validin dns <hosting-ip> --lookback 30 --json               # domains fronting the server
```

Never execute or open downloaded files (see `validin-opendirs`).

## TXT-token hunt

Use this when an operator reuses a verification or challenge token across domains.

```bash
validin dns "<token-prefix>" --extra --lookback 30 --json   # every domain that published it
validin dns "<token-prefix>" --extra -o list | validin registration - --json
```
