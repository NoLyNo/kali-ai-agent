"""Protocol adapters (SSH, SNMPv3, HTTPS/REST, WinRM)."""

from backend.equipment.adapters.base import AdapterCapability, BaseDeviceAdapter


def build_adapter(protocol: str, target: str, config: dict, credential: dict | None = None) -> BaseDeviceAdapter:
    from backend.equipment.adapters.https_rest import HttpsRestAdapter
    from backend.equipment.adapters.snmp_v3 import SNMPv3Adapter
    from backend.equipment.adapters.ssh import SSHAdapter
    from backend.equipment.adapters.winrm import WinRMAdapter

    registry = {
        "ssh": SSHAdapter,
        "snmp_v3": SNMPv3Adapter,
        "https_rest": HttpsRestAdapter,
        "winrm": WinRMAdapter,
    }
    adapter_class = registry.get(protocol)
    if adapter_class is None:
        from backend.core.errors import ValidationError

        raise ValidationError("Unknown connection protocol", {"protocol": protocol, "available": sorted(registry)})
    return adapter_class(target=target, config=config, credential=credential or {})


__all__ = ["AdapterCapability", "BaseDeviceAdapter", "build_adapter"]
