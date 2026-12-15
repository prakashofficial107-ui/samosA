import certifi
import socket
import ssl
import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlsplit

import dns.resolver


def resolve_domain(hostname):
    """Retrieve public DNS A and AAAA records."""

    results = {"A": [], "AAAA": []}

    for record_type in ("A", "AAAA"):
        try:
            answers = dns.resolver.resolve(
                hostname,
                record_type,
                lifetime=5
            )

            for answer in answers:
                ip = str(answer)

                if ipaddress.ip_address(ip).is_global:
                    results[record_type].append(ip)

        except Exception:
            continue

    return results


def get_public_ips(hostname):
    """Resolve host and reject private or non-public addresses."""

    try:
        records = socket.getaddrinfo(
            hostname,
            None,
            type=socket.SOCK_STREAM
        )

        addresses = list({
            item[4][0].split("%")[0]
            for item in records
        })

        if not addresses:
            raise ValueError("No IP addresses found.")

        # Reject the entire target if any address is non-public.
        for address in addresses:
            if not ipaddress.ip_address(address).is_global:
                raise ValueError(
                    "Target resolves to a non-public IP address."
                )

        return addresses

    except socket.gaierror:
        raise ValueError("Unable to resolve target hostname.")


def inspect_http(hostname, port, use_tls, ip_address):
    """Send one HEAD request to a pre-resolved public IP."""

    context = ssl.create_default_context(
    cafile=certifi.where()
)

    raw_socket = socket.create_connection(
        (ip_address, port),
        timeout=5
    )

    try:
        if use_tls:
            connection = context.wrap_socket(
                raw_socket,
                server_hostname=hostname
            )
        else:
            connection = raw_socket

        try:
            connection.settimeout(5)

            request = (
                f"HEAD / HTTP/1.1\r\n"
                f"Host: {hostname}\r\n"
                f"User-Agent: PentestAI/1.0\r\n"
                f"Connection: close\r\n\r\n"
            )

            connection.sendall(request.encode("ascii"))

            response = connection.makefile("rb")

            status_line = response.readline(4096).decode(
                "iso-8859-1"
            ).strip()

            headers = {}

            for _ in range(100):
                line = response.readline(8192)

                if not line or line in (b"\r\n", b"\n"):
                    break

                decoded = line.decode(
                    "iso-8859-1"
                ).strip()

                if ":" in decoded:
                    key, value = decoded.split(":", 1)
                    headers[key.strip()] = value.strip()

            return {
                "status": status_line,
                "headers": headers
            }

        finally:
            connection.close()

    except Exception:
        raw_socket.close()
        raise


def inspect_tls(hostname, port, ip_address):
    """Inspect the TLS certificate of a public HTTPS target."""

    context = ssl.create_default_context(
    cafile=certifi.where()
)

    with socket.create_connection(
        (ip_address, port),
        timeout=5
    ) as raw_socket:

        with context.wrap_socket(
            raw_socket,
            server_hostname=hostname
        ) as connection:

            certificate = connection.getpeercert()

            expiry = datetime.fromtimestamp(
                ssl.cert_time_to_seconds(
                    certificate["notAfter"]
                ),
                tz=timezone.utc
            )

            return {
                "tls_version": connection.version(),
                "issuer": str(certificate.get("issuer")),
                "subject": str(certificate.get("subject")),
                "expires": expiry.isoformat(),
                "certificate_valid": True
            }


def run_recon(target_url):
    """Run basic passive reconnaissance."""

    parsed = urlsplit(target_url.strip())

    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Invalid target URL.")

    hostname = parsed.hostname.lower()
    port = parsed.port or (
        443 if parsed.scheme == "https" else 80
    )

    if (
        port < 1
        or port > 65535
        or hostname == "localhost"
        or hostname.endswith(".localhost")
    ):
        raise ValueError("Unsupported target.")

    # Resolve and validate before making a connection.
    public_ips = get_public_ips(hostname)

    if not public_ips:
        raise ValueError("No public IP addresses available.")

    dns_records = resolve_domain(hostname)

    # Use a pre-resolved address to avoid another DNS lookup.
    selected_ip = public_ips[0]

    result = {
        "target": target_url,
        "hostname": hostname,
        "ip_addresses": public_ips,
        "dns_records": dns_records,
        "http": None,
        "tls": None
    }

    # One HEAD request; redirects are not followed.
    try:
        result["http"] = inspect_http(
            hostname,
            port,
            parsed.scheme == "https",
            selected_ip
        )
    except Exception as error:
        result["http_error"] = str(error)

    # Inspect TLS certificate for HTTPS.
    if parsed.scheme == "https":
        try:
            result["tls"] = inspect_tls(
                hostname,
                port,
                selected_ip
            )
        except Exception as error:
            result["tls_error"] = str(error)

    return result
