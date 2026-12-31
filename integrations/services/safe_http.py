import ipaddress
import socket
from urllib.parse import urlsplit
from requests.adapters import HTTPAdapter
from requests.utils import select_proxy
class UnsafeDestinationError(ValueError):
    pass
_BLOCKED_HOSTS = {
    'localhost',
    'metadata',
    'metadata.google.internal',
    'metadata.azure.internal',
    'instance-data.ec2.internal',
}
_BLOCKED_IPS = {ipaddress.ip_address('168.63.129.16')}
_BLOCKED_SUFFIXES = ('.localhost', '.local', '.internal')
def canonical_hostname(host):
    try:
        return host.rstrip('.').encode('idna').decode('ascii').lower()
    except UnicodeError as error:
        raise UnsafeDestinationError('The destination hostname is invalid.') from error
def _system_resolver(host, port):
    return tuple(
        record[4][0]
        for record in socket.getaddrinfo(
            host,
            port,
            type=socket.SOCK_STREAM,
        )
    )
def resolve_safe_address(host, port, resolver=None):
    hostname = canonical_hostname(host)
    if hostname in _BLOCKED_HOSTS or hostname.endswith(_BLOCKED_SUFFIXES):
        raise UnsafeDestinationError('The destination hostname is not permitted.')
    lookup = resolver or _system_resolver
    try:
        resolved = lookup(hostname, port)
    except (OSError, socket.gaierror) as error:
        raise UnsafeDestinationError('The destination hostname could not be resolved safely.') from error
    if not resolved:
        raise UnsafeDestinationError('The destination hostname has no usable address.')
    addresses = []
    for value in resolved:
        try:
            address = ipaddress.ip_address(str(value).split('%', 1)[0])
        except ValueError as error:
            raise UnsafeDestinationError('The destination resolved to an invalid IP address.') from error
        if address in _BLOCKED_IPS:
            raise UnsafeDestinationError('The destination resolves to a prohibited platform address.')
        if not address.is_global:
            raise UnsafeDestinationError('The destination resolves to a non-public IP address.')
        if address not in addresses:
            addresses.append(address)
    return addresses[0]
class PinnedAddressHTTPAdapter(HTTPAdapter):
    """Connect to a validated IP while retaining the URL hostname for TLS and Host."""
    def __init__(self, address_resolver=None):
        self.address_resolver = address_resolver
        super().__init__(max_retries=0)
    def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
        if select_proxy(request.url, proxies):
            raise UnsafeDestinationError('Proxies are not permitted for external application requests.')
        parsed = urlsplit(request.url)
        hostname = canonical_hostname(parsed.hostname or '')
        port = parsed.port or (443 if parsed.scheme == 'https' else 80)
        address = resolve_safe_address(hostname, port, self.address_resolver)
        host_params, pool_kwargs = self.build_connection_pool_key_attributes(
            request,
            verify,
            cert,
        )
        host_params['host'] = address.compressed
        if parsed.scheme == 'https':
            pool_kwargs['server_hostname'] = hostname
            pool_kwargs['assert_hostname'] = hostname
        default_port = 443 if parsed.scheme == 'https' else 80
        host_header = f'[{hostname}]' if ':' in hostname else hostname
        if port != default_port:
            host_header = f'{host_header}:{port}'
        request.headers['Host'] = host_header
        return self.poolmanager.connection_from_host(
            **host_params,
            pool_kwargs=pool_kwargs,
        )
