"""Common adapter contract for device management protocols.

An adapter declares the operations it REALLY supports: anything else returns an
explicit `unavailable` - never a fake success. A responding port never proves a
device is manageable.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from enum import Enum
from typing import Any


class AdapterCapability(str, Enum):
    TEST = "test_connection"
    INFO = "get_device_info"
    INTERFACES = "get_interfaces"
    STATUS = "get_system_status"
    CONFIG = "collect_configuration"


class BaseDeviceAdapter(ABC):
    protocol: str = "base"
    capabilities: frozenset[AdapterCapability] = frozenset({AdapterCapability.TEST})

    def __init__(self, target: str, config: dict[str, Any], credential: dict[str, Any] | None = None) -> None:
        self.target = target
        self.config = config or {}
        self.credential = credential or {}

    def supports(self, capability: AdapterCapability) -> bool:
        return capability in self.capabilities

    def _unsupported(self, capability: AdapterCapability) -> dict[str, Any]:
        return {"status": "unavailable", "reason": f"{capability.value} non supporté par l'adaptateur {self.protocol}", "protocol": self.protocol}

    # Lifecycle (stateless adapters may no-op).
    def connect(self) -> None:
        return None

    def authenticate(self) -> None:
        return None

    @abstractmethod
    def test_connection(self) -> dict[str, Any]:
        ...

    def get_device_info(self) -> dict[str, Any]:
        return self._unsupported(AdapterCapability.INFO)

    def get_interfaces(self) -> dict[str, Any]:
        return self._unsupported(AdapterCapability.INTERFACES)

    def get_system_status(self) -> dict[str, Any]:
        return self._unsupported(AdapterCapability.STATUS)

    def collect_configuration(self) -> dict[str, Any]:
        return self._unsupported(AdapterCapability.CONFIG)

    def disconnect(self) -> None:
        return None

    def health_check(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "target": self.target,
            "capabilities": sorted(c.value for c in self.capabilities),
            "credential_present": bool(self.credential),
        }
