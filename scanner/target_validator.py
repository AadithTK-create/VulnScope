
import ipaddress


# Only allow devices in our isolated VirtualBox lab
ALLOWED_NETWORK = ipaddress.ip_network("192.168.56.0/24")


def validate_target(target: str) -> bool:
    try:
        ip = ipaddress.ip_address(target)

        if ip not in ALLOWED_NETWORK:
            return False

        if ip == ALLOWED_NETWORK.network_address:
            return False

        if ip == ALLOWED_NETWORK.broadcast_address:
            return False

        return True

    except ValueError:
        return False
