import http.client
import ipaddress
import json
import socket
import ssl
from datetime import datetime, timezone
from functools import lru_cache
from html.parser import HTMLParser
from urllib.parse import parse_qsl, quote, urljoin, urlparse, urlsplit

import tldextract


MAX_HTML_LENGTH = 200_000
MAX_RDAP_RESPONSE_LENGTH = 1_000_000
NETWORK_TIMEOUT = 3
RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
_PUBLIC_SUFFIX_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


FEATURE_NAMES = (
    "url_length",
    "hostname_length",
    "hostname_dot_count",
    "subdomain_count",
    "hyphen_count",
    "has_at_symbol",
    "is_ip_address",
    "uses_https",
    "has_nonstandard_port",
    "query_parameter_count",
    "path_length",
    "suspicious_token_count",
    "has_punycode",
    "tld_length",
)

SUSPICIOUS_TOKENS = (
    "account",
    "bank",
    "login",
    "password",
    "secure",
    "signin",
    "update",
    "verify",
    "wallet",
)

SCRIPT_PATTERNS = (
    "eval(",
    "document.write",
    "window.location",
    "location.href",
    "atob(",
    "fromcharcode",
)


def _parse_url(url):
    candidate = url.strip()
    if not candidate:
        raise ValueError("Enter a URL.")
    if "://" not in candidate:
        candidate = "https://" + candidate

    try:
        parsed = urlparse(candidate)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Enter a valid HTTP or HTTPS URL.") from exc

    if parsed.scheme.lower() not in ("http", "https") or not hostname:
        raise ValueError("Enter a valid HTTP or HTTPS URL with a hostname.")

    hostname = hostname.lower().rstrip(".")
    return parsed, hostname, port, candidate


def extract_features(url):
    """Extract URL-only signals without making network requests."""
    parsed, hostname, port, candidate = _parse_url(url)
    try:
        ipaddress.ip_address(hostname)
        is_ip_address = 1
    except ValueError:
        is_ip_address = 0

    labels = hostname.split(".")
    searchable_url = (hostname + parsed.path + "?" + parsed.query).lower()
    return {
        "url_length": len(candidate),
        "hostname_length": len(hostname),
        "hostname_dot_count": hostname.count("."),
        "subdomain_count": max(0, len(labels) - 2),
        "hyphen_count": hostname.count("-"),
        "has_at_symbol": int("@" in candidate),
        "is_ip_address": is_ip_address,
        "uses_https": int(parsed.scheme.lower() == "https"),
        "has_nonstandard_port": int(port is not None and port not in (80, 443)),
        "query_parameter_count": len(parse_qsl(parsed.query, keep_blank_values=True)),
        "path_length": len(parsed.path),
        "suspicious_token_count": sum(token in searchable_url for token in SUSPICIOUS_TOKENS),
        "has_punycode": int("xn--" in hostname),
        "tld_length": len(labels[-1]) if len(labels) > 1 else 0,
    }


def explain_features(features):
    """Return human-readable URL indicators; these are not causal explanations."""
    indicators = []
    if features["is_ip_address"]:
        indicators.append("The hostname is an IP address rather than a domain name.")
    if features["has_at_symbol"]:
        indicators.append("The URL contains an @ symbol, which can obscure the destination.")
    if features["uses_https"] == 0:
        indicators.append("The URL does not use HTTPS.")
    if features["has_nonstandard_port"]:
        indicators.append("The URL uses a non-standard port.")
    if features["subdomain_count"] >= 3:
        indicators.append("The hostname has several subdomains.")
    if features["hyphen_count"] >= 2:
        indicators.append("The hostname contains multiple hyphens.")
    if features["suspicious_token_count"]:
        indicators.append("The URL contains words often used in credential-bait links.")
    if features["has_punycode"]:
        indicators.append("The hostname uses punycode encoding.")
    if not indicators:
        indicators.append("No obvious warning signals were found in the URL structure.")
    return indicators


def predict_url(model, url):
    features = extract_features(url)
    probabilities = model.predict_proba(
        [[features[name] for name in FEATURE_NAMES]]
    )[0]
    classes = list(model.classes_)
    if "phishing" not in classes:
        raise ValueError("The trained model does not include the 'phishing' class.")
    risk_score = float(probabilities[classes.index("phishing")])
    prediction = str(model.predict([[features[name] for name in FEATURE_NAMES]])[0])
    return {
        "prediction": prediction,
        "risk_score": risk_score,
        "features": features,
        "indicators": explain_features(features),
    }


class _PageHTMLParser(HTMLParser):
    def __init__(self, base_url):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.base_hostname = urlparse(base_url).hostname.lower().rstrip(".")
        self.base_domain = _PUBLIC_SUFFIX_EXTRACTOR(self.base_hostname).top_domain_under_public_suffix
        self.form_count = 0
        self.password_input_count = 0
        self.password_form_count = 0
        self.script_count = 0
        self.inline_script_count = 0
        self.event_handler_count = 0
        self.external_link_count = 0
        self.external_form_count = 0
        self.external_resource_count = 0
        self.external_hosts = set()
        self.script_text = []
        self.in_script = False
        self.form_has_password = False
        self.form_open = False

    def _record_external(self, value):
        if not value:
            return False
        try:
            destination = urlparse(urljoin(self.base_url, value))
        except ValueError:
            return False
        target_host = destination.hostname
        if not target_host or target_host.lower().rstrip(".") == self.base_hostname:
            return False
        target_domain = _PUBLIC_SUFFIX_EXTRACTOR(target_host).top_domain_under_public_suffix
        if self.base_domain and target_domain == self.base_domain:
            return False
        self.external_hosts.add(target_host.lower().rstrip("."))
        return True

    def handle_starttag(self, tag, attrs):
        attributes = {name.lower(): value or "" for name, value in attrs}
        if tag == "form":
            self.form_count += 1
            self.form_has_password = False
            self.form_open = True
            if self._record_external(attributes.get("action")):
                self.external_form_count += 1
        elif tag == "input" and attributes.get("type", "").lower() == "password":
            self.password_input_count += 1
            if "form" in attributes or self.form_open:
                self.form_has_password = True

        if tag == "script":
            self.script_count += 1
            self.in_script = True
            if attributes.get("src"):
                if self._record_external(attributes["src"]):
                    self.external_resource_count += 1
            else:
                self.inline_script_count += 1
        elif tag in ("iframe", "embed", "object"):
            source = attributes.get("src") or attributes.get("data")
            if self._record_external(source):
                self.external_resource_count += 1

        if tag in ("a", "link") and self._record_external(attributes.get("href")):
            self.external_link_count += 1
        self.event_handler_count += sum(name.startswith("on") for name, _ in attrs)

    def handle_endtag(self, tag):
        if tag == "form":
            if self.form_has_password:
                self.password_form_count += 1
            self.form_has_password = False
            self.form_open = False
        elif tag == "script":
            self.in_script = False

    def handle_data(self, data):
        if self.in_script:
            self.script_text.append(data.lower())


def inspect_page_html(html, page_url):
    """Inspect pasted HTML as inert text; scripts are never executed."""
    if len(html) > MAX_HTML_LENGTH:
        raise ValueError(f"Pasted HTML must be no more than {MAX_HTML_LENGTH:,} characters.")

    _, _, _, normalized_url = _parse_url(page_url)
    parser = _PageHTMLParser(normalized_url)
    parser.feed(html)
    script_text = " ".join(parser.script_text)
    script_pattern_count = sum(script_text.count(pattern) for pattern in SCRIPT_PATTERNS)
    external_host_count = len(parser.external_hosts)

    indicators = []
    if parser.form_count:
        indicators.append(
            f"Found {parser.form_count} form(s), including {parser.password_form_count} with password fields."
        )
    if parser.external_form_count:
        indicators.append(f"{parser.external_form_count} form(s) submit to a different domain.")
    if parser.external_link_count or parser.external_resource_count:
        indicators.append(
            f"Found links or embedded resources on {external_host_count} different domain(s)."
        )
    if parser.event_handler_count:
        indicators.append(
            f"Found {parser.event_handler_count} inline JavaScript event handler(s); they were not run."
        )
    if script_pattern_count:
        indicators.append(
            f"Found {script_pattern_count} commonly abused JavaScript pattern(s); scripts were not run."
        )
    if not indicators:
        indicators.append("No forms, external domains, or listed script patterns were found in the pasted HTML.")

    return {
        "form_count": parser.form_count,
        "password_input_count": parser.password_input_count,
        "password_form_count": parser.password_form_count,
        "script_count": parser.script_count,
        "inline_script_count": parser.inline_script_count,
        "external_link_count": parser.external_link_count,
        "external_form_count": parser.external_form_count,
        "external_resource_count": parser.external_resource_count,
        "external_host_count": external_host_count,
        "event_handler_count": parser.event_handler_count,
        "script_pattern_count": script_pattern_count,
        "indicators": indicators,
    }


def _resolve_public_addresses(hostname, port=443):
    if "%" in hostname:
        raise ValueError("Network checks do not support scoped IP addresses.")
    try:
        literal_ip = ipaddress.ip_address(hostname)
        addresses = [literal_ip]
    except ValueError:
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii")
            records = socket.getaddrinfo(ascii_hostname, port, type=socket.SOCK_STREAM)
        except (UnicodeError, socket.gaierror) as exc:
            raise OSError("The hostname could not be resolved.") from exc
        addresses = list(
            dict.fromkeys(ipaddress.ip_address(record[4][0].split("%")[0]) for record in records)
        )
    if not addresses:
        raise OSError("The hostname did not resolve to an IP address.")
    if any(not address.is_global for address in addresses):
        raise PermissionError("Network checks are blocked for non-public IP addresses.")
    return addresses[:4]


def _tls_check(hostname, port):
    if port not in (None, 443):
        return {"status": "Skipped", "detail": "Network checks only use standard HTTPS port 443."}
    try:
        addresses = _resolve_public_addresses(hostname)
    except PermissionError as exc:
        return {"status": "Blocked", "detail": str(exc)}
    except (OSError, ValueError) as exc:
        return {"status": "Unavailable", "detail": str(exc)}

    context = ssl.create_default_context()
    last_error = "The HTTPS endpoint could not be reached."
    for address in addresses:
        try:
            with socket.create_connection((str(address), 443), timeout=NETWORK_TIMEOUT) as raw_socket:
                with context.wrap_socket(raw_socket, server_hostname=hostname.encode("idna").decode("ascii")):
                    return {"status": "Verified", "detail": "The TLS certificate passed verification."}
        except ssl.SSLCertVerificationError:
            return {"status": "Failed", "detail": "The TLS certificate could not be verified."}
        except (TimeoutError, OSError, ssl.SSLError):
            last_error = "The HTTPS endpoint timed out or rejected the TLS connection."
    return {"status": "Unavailable", "detail": last_error}


def _https_get(url):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.port not in (None, 443):
        raise ValueError("RDAP endpoints must use standard HTTPS.")
    hostname = parsed.hostname.encode("idna").decode("ascii")
    addresses = _resolve_public_addresses(hostname)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    context = ssl.create_default_context()
    last_error = OSError("The RDAP endpoint could not be reached.")

    for address in addresses:
        connection = http.client.HTTPSConnection(
            hostname, 443, timeout=NETWORK_TIMEOUT, context=context
        )
        try:
            raw_socket = socket.create_connection(
                (str(address), 443), timeout=NETWORK_TIMEOUT
            )
            connection.sock = context.wrap_socket(raw_socket, server_hostname=hostname)
            connection.request(
                "GET",
                path,
                headers={"Accept": "application/rdap+json, application/json", "User-Agent": "PhantomTrace/1.0"},
            )
            response = connection.getresponse()
            body = response.read(MAX_RDAP_RESPONSE_LENGTH + 1)
            if len(body) > MAX_RDAP_RESPONSE_LENGTH:
                raise OSError("The RDAP response exceeded the size limit.")
            if response.status in (301, 302, 303, 307, 308):
                raise OSError("The RDAP endpoint requested a redirect; redirects are not followed.")
            if response.status not in (200, 404):
                raise OSError(f"The RDAP endpoint returned HTTP {response.status}.")
            return response.status, body
        except (TimeoutError, OSError, ssl.SSLError, http.client.HTTPException) as exc:
            last_error = exc
        finally:
            connection.close()
    raise OSError(str(last_error))


@lru_cache(maxsize=1)
def _load_rdap_bootstrap():
    status, body = _https_get(RDAP_BOOTSTRAP_URL)
    if status != 200:
        raise OSError(f"The RDAP bootstrap returned HTTP {status}.")
    data = json.loads(body.decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("services"), list):
        raise OSError("The RDAP bootstrap response has an invalid format.")
    return data["services"]


def _rdap_url(domain):
    tld = domain.rsplit(".", 1)[-1].lower()
    for service in _load_rdap_bootstrap():
        if not isinstance(service, list) or len(service) != 2:
            continue
        suffixes, endpoints = service
        if tld not in [str(suffix).lower() for suffix in suffixes]:
            continue
        for endpoint in endpoints:
            parsed = urlsplit(endpoint)
            if parsed.scheme == "https" and parsed.hostname and parsed.port in (None, 443):
                return endpoint.rstrip("/") + "/domain/" + quote(domain, safe="")
    return None


def _registration_check(hostname):
    parsed_host = _PUBLIC_SUFFIX_EXTRACTOR(hostname)
    domain = parsed_host.top_domain_under_public_suffix
    if not domain:
        return {"status": "Unavailable", "detail": "No registrable public domain was found."}
    try:
        endpoint = _rdap_url(domain)
        if not endpoint:
            return {"status": "Unavailable", "detail": "No RDAP service is listed for this domain suffix."}
        status, body = _https_get(endpoint)
        if status == 404:
            return {"status": "Unavailable", "detail": "The RDAP registry has no record for this domain."}
        record = json.loads(body.decode("utf-8"))
    except (OSError, ValueError, UnicodeError, ssl.SSLError, http.client.HTTPException) as exc:
        return {"status": "Unavailable", "detail": f"RDAP lookup failed: {exc}"}

    if not isinstance(record, dict):
        return {"status": "Unavailable", "detail": "The RDAP registry returned an invalid record."}

    events = record.get("events", [])
    for event in events:
        if not isinstance(event, dict):
            continue
        if event.get("eventAction", "").lower() not in ("registration", "registered"):
            continue
        date_text = event.get("eventDate")
        if not isinstance(date_text, str) or not date_text:
            continue
        try:
            registered = datetime.fromisoformat(date_text.replace("Z", "+00:00"))
        except ValueError:
            continue
        if registered.tzinfo is None:
            registered = registered.replace(tzinfo=timezone.utc)
        age_days = max(0, (datetime.now(timezone.utc) - registered).days)
        return {
            "status": "Available",
            "detail": f"Registration date: {registered.date().isoformat()} ({age_days} days ago).",
        }
    return {"status": "Unavailable", "detail": "The RDAP record did not include a registration date."}


def check_network_signals(url):
    """Check TLS and RDAP only after explicit user opt-in; never fetch the page."""
    _, hostname, port, _ = _parse_url(url)
    try:
        ipaddress.ip_address(hostname)
        is_ip_address = True
    except ValueError:
        is_ip_address = False
    if is_ip_address:
        registration = {"status": "Unavailable", "detail": "IP addresses do not have domain registration dates."}
    else:
        registration = _registration_check(hostname)
    return {
        "tls": _tls_check(hostname, port),
        "registration": registration,
    }


def analyze_submission(model, url, html="", network_checks=False):
    """Combine the URL model with optional, separately reported evidence."""
    result = predict_url(model, url)
    if html:
        result["page_analysis"] = inspect_page_html(html, url)
    if network_checks:
        result["network_analysis"] = check_network_signals(url)
    return result
