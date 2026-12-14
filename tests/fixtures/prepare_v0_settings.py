"""Synthetic legacy profile builder for setup regression tests."""
import base64, binascii, hashlib, ipaddress, secrets


def authorized_key(path):
    # v0 expects a single plain Ed25519 public key. Discard optional comments.
    lines = path.read_bytes().strip().splitlines()
    fields = lines[0].split(maxsplit=2) if len(lines) == 1 else []
    if len(fields) < 2 or fields[0] != b'ssh-ed25519':
        raise ValueError('expected a single ssh-ed25519 public key')
    try:
        blob = base64.b64decode(fields[1], validate=True)
    except binascii.Error:
        raise ValueError('invalid public key encoding') from None
    prefix = b'\0\0\0\x0bssh-ed25519\0\0\0\x20'
    if len(blob) != len(prefix) + 32 or not blob.startswith(prefix):
        raise ValueError('invalid Ed25519 public key record')
    return fields[0] + b' ' + base64.b64encode(blob) + b'\n'


def profile_files(camera, client, flags, public_key, ssid, password):
    if '/' not in camera:
        raise ValueError('the camera address needs its DHCP prefix length (CIDR)')
    interface = ipaddress.IPv4Interface(camera)
    peer = ipaddress.IPv4Address(client)
    net = interface.network
    for addr in (interface.ip, peer):
        if (addr not in net or addr.is_multicast or addr.is_unspecified or addr.is_loopback
                or (net.prefixlen < 31 and addr in (net.network_address, net.broadcast_address))):
            raise ValueError('camera and stream client must be usable addresses on the camera LAN')
    if interface.ip == peer:
        raise ValueError('camera and stream client need separate addresses')
    if not 0 <= flags <= 0xffffffff:
        raise ValueError('stream flags must fit an unsigned 32-bit integer')

    ssid_bytes = ssid.encode('utf-8')
    if not 1 <= len(ssid_bytes) <= 32:
        raise ValueError('SSID must occupy 1 to 32 UTF-8 bytes')
    if not 8 <= len(password) <= 63 or not all(' ' <= c <= '~' for c in password):
        raise ValueError('WPA2 passphrase must contain 8 to 63 printable ASCII characters')
    psk = hashlib.pbkdf2_hmac('sha1', password.encode('ascii'), ssid_bytes, 4096, 32)
    wpa = ('ctrl_interface=/tmp/parapet/wpa\nnetwork={\n'
           f'    ssid={ssid_bytes.hex()}\n    psk={psk.hex()}\n'
           '    proto=RSN\n    key_mgmt=WPA-PSK\n    pairwise=CCMP\n}\n')
    return {
        'wpa_supplicant.conf': wpa.encode('ascii'),
        'network.conf': f'ADDRESS={interface.ip}\nNETMASK={net.netmask}\n'.encode('ascii'),
        'stream.conf': f'CLIENT={peer}\nFLAGS={flags}\n'.encode('ascii'),
        'authorized_keys': authorized_key(public_key),
        'random-seed': secrets.token_bytes(32),
    }
