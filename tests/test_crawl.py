from datetime import datetime, timezone

from validin.crawl import Crawl
from validin.domain import Domain
from validin.indicator import IndicatorType
from validin.ip import IP


def _sample_payload():
    return {
        "host": "www.validin.com",
        "ip": "137.184.54.107",
        "scheme": "https",
        "port": 443,
        "time": "2025-03-09T07:27:05Z",
        "banner": "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\nDate: Sun, 09 Mar 2025 07:27:03 GMT\r\nContent-Type: text/html\r\nLast-Modified: Fri, 31 Jan 2025 20:39:35 GMT\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\nVary: Accept-Encoding\r\nETag: W/\"679d3507-345d\"\r\nExpires: Thu, 01 Jan 1970 00:00:01 GMT\r\nCache-Control: no-cache\r\nStrict-Transport-Security: max-age=31536000; includeSubDomains\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: script-src 'self' unpkg.com validin.com www.validin.com;font-src 'self' validin.com www.validin.com data:;img-src 'self' validin.com www.validin.com miro.medium.com data:;\r\nContent-Encoding: gzip\r\n\r\n",
        "title": "Threat Hunting and DNS Enrichment | Validin",
        "meta": [
            {"content": '"Hugo 0.110.0"', "name": '"generator"'},
            {"charset": '"utf-8"'},
            {"content": '"width=device-width, initial-scale=1"', "name": '"viewport"'},
            {"content": '"Validin | Validin"', "name": '"title"'},
            {
                "content": '"Validin - next-generation internet intelligence platform. Pivot through DNS, certificates, and host responses. Annotation with threat intelligence - for tracking and discovering digital threats."',
                "name": '"description"',
            },
            {"content": '"en"', "property": '"og:locale"'},
            {"content": '"website"', "property": '"og:type"'},
            {"content": '"Validin | Validin"', "property": '"og:title"'},
            {
                "content": '"Validin - next-generation internet intelligence platform. Pivot through DNS, certificates, and host responses. Annotation with threat intelligence - for tracking and discovering digital threats."',
                "property": '"og:description"',
            },
            {"content": '"https://www.validin.com/"', "property": '"og:url"'},
            {
                "content": '"https://www.validin.com/images/slider/slide1.webp"',
                "property": '"og:image"',
            },
            {"content": '"Validin"', "property": '"og:site_name"'},
            {"content": '"summary_large_image"', "name": '"twitter:card"'},
            {"content": '"Validin | Validin"', "name": '"twitter:title"'},
            {
                "content": '"Validin - next-generation internet intelligence platform. Pivot through DNS, certificates, and host responses. Annotation with threat intelligence - for tracking and discovering digital threats."',
                "name": '"twitter:description"',
            },
            {"content": '"https://twitter.com/ValidinLLC"', "name": '"twitter:site"'},
            {"content": '"https://twitter.com/ValidinLLC"', "name": '"twitter:creator"'},
            {"content": '"https://www.validin.com/"', "name": '"twitter:url"'},
            {
                "content": '"https://www.validin.com/images/slider/slide1.webp"',
                "name": '"twitter:image"',
            },
        ],
        "length": 13405,
        "ext_links": {
            "meta": ["www.validin.com", "twitter.com"],
            "links": ["www.validin.com"],
            "js": ["www.validin.com"],
            "anchors": ["app.validin.com", "twitter.com", "www.linkedin.com"],
        },
        "cert_fingerprint_sha256": "c44f6738c8ee74b7058e9a97fe6bb3f8921bb04adcb098e51ff3c44aaf4568d3",
        "cert_chain_serials": [
            "09162170B9947805FCA7C560BB84972C",
            "0B259422CED9812A15A04E99528A0EFA",
        ],
        "body_hash": "b33d4ced80dae7e5e57b894a291440c0d509dd4b",
        "favicon_hash": "52ec0f426864bc98b38b85effb309a16",
        "class_0_hash": "a66438c6f99fcb420676889ab7488906",
        "class_1_hash": "0747e6c0d3242123025bb06c288d54dd",
        "banner_0_hash": "12ab132141b147c4750b6775b8fe9e1c",
        "date_info": {"date_format": "rfc-1123"},
        "header_hash": "e5e1f4adf1852ff99579",
        "start_line": "HTTP/1.1 200 OK",
        "cert": {
            "cert_issuer": {
                "C": "US",
                "O": "DigiCert Inc",
                "OU": "www.digicert.com",
                "CN": "RapidSSL TLS RSA CA G1",
            },
            "chain_fingerprints": ["cbfe9eb43b3b37fe0dfbc4c2eb2d4e07d08bd8e8"],
            "not_before": "2024-09-05T00:00:00Z",
            "not_after": "2025-09-16T23:59:59Z",
            "verification_status": 0,
            "issuer": "/C=US/O=DigiCert Inc/OU=www.digicert.com/CN=RapidSSL TLS RSA CA G1",
            "verification_reason": "ok",
        },
        "cert_details": {
            "jarm": "2ad2ad0002ad2ad00042d42d0000005d86ccb1a0567e012264097a0315d7a7",
            "fingerprint": "44c465cfc920f026bf4e51f0811079df95a70965",
            "domains": ["*.validin.com", "validin.com"],
        },
        "type": 443,
        "banner_full": [
            "HTTP/1.1 200 OK",
            "Server: nginx/1.18.0 (Ubuntu)",
            "Date: Sun, 09 Mar 2025 07:27:03 GMT",
            "Content-Type: text/html",
            "Last-Modified: Fri, 31 Jan 2025 20:39:35 GMT",
            "Transfer-Encoding: chunked",
            "Connection: keep-alive",
            "Vary: Accept-Encoding",
            'ETag: W/"679d3507-345d"',
            "Expires: Thu, 01 Jan 1970 00:00:01 GMT",
            "Cache-Control: no-cache",
            "Strict-Transport-Security: max-age=31536000; includeSubDomains",
            "X-Content-Type-Options: nosniff",
            "Content-Security-Policy: script-src 'self' unpkg.com validin.com www.validin.com;font-src 'self' validin.com www.validin.com data:;img-src 'self' validin.com www.validin.com miro.medium.com data:;",
            "Content-Encoding: gzip",
        ],
        "response_line": "HTTP/1.1 200 OK",
    }


def test_crawl_from_payload_parses_expected_objects():
    payload = _sample_payload()
    crawl = Crawl.from_payload(payload)

    assert isinstance(crawl.host, Domain)
    assert crawl.host.value == "www.validin.com"
    assert isinstance(crawl.ip, IP)
    assert crawl.ip.value == "137.184.54.107"
    assert crawl.port == 443
    assert crawl.type == 443
    assert crawl.time == datetime(2025, 3, 9, 7, 27, 5, tzinfo=timezone.utc)

    assert crawl.body_hash and crawl.body_hash.type == IndicatorType.HASH
    assert crawl.favicon_hash.value == payload["favicon_hash"]
    assert crawl.header_hash.value == payload["header_hash"]

    assert crawl.ext_links is not None
    assert len(crawl.ext_links.anchors) == 3
    assert crawl.ext_links.anchors[0].value == "app.validin.com"

    assert crawl.meta and len(crawl.meta) == 19
    assert crawl.meta[0].name == '"generator"'

    assert crawl.certificate is not None
    assert crawl.certificate.fingerprint_sha256 == payload["cert_fingerprint_sha256"]
    assert crawl.certificate.domains[0].value == "*.validin.com"

    serialized = crawl.to_dict()
    assert serialized["host"]["value"] == "www.validin.com"
    assert serialized["ext_links"]["anchors"][1]["value"] == "twitter.com"
    assert serialized["certificate"]["fingerprint_sha256"] == payload["cert_fingerprint_sha256"]
