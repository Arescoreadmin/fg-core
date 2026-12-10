"""Stage C2.3A test support: request validation against the pinned AWS SDK
service models.

``ModelValidatingClient`` wraps a synthetic client and validates every call's
parameters with botocore's own ``ParamValidator`` against the operation's
input shape in the installed botocore data (no client is created, no
credentials are resolved, nothing is sent). A request the real API would
reject at the SDK fails the test instead of passing silently against a fake.
It proves request well-formedness for the pinned SDK, not service semantics.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from botocore.session import get_session
from botocore.validate import ParamValidator


class ModelValidatingClient:
    """Validates every call's parameters against the pinned botocore service
    model before delegating (no client is created, no credentials resolved,
    no network)."""

    _models: dict[str, Any] = {}

    def __init__(self, inner: Any, service: str) -> None:
        if service not in self._models:
            self._models[service] = get_session().get_service_model(service)
        self._model = self._models[service]
        self._inner = inner
        self._ops = {
            name: self._model.operation_model(name)
            for name in self._model.operation_names
        }
        self.validated: list[str] = []

    def __getattr__(self, name: str) -> Callable[..., Any]:
        op_name = "".join(p.capitalize() for p in name.split("_"))
        # botocore names e.g. ListObjectVersions / GetObjectLockConfiguration.
        if op_name not in self._ops:
            raise AttributeError(name)
        target = getattr(self._inner, name)
        shape = self._ops[op_name].input_shape

        def call(**kwargs: Any) -> Any:
            report = ParamValidator().validate(kwargs, shape)
            if report.has_errors():
                raise AssertionError(f"{op_name}: {report.generate_report()}")
            self.validated.append(op_name)
            return target(**kwargs)

        return call
