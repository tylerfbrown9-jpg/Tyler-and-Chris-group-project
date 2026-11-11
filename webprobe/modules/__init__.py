"""Module registry. New modules register themselves here by name so the
CLI's --modules flag and the engine's "all" shortcut both work without
having to import every module file by hand elsewhere."""

from __future__ import annotations

from webprobe.modules.base import TestModule
from webprobe.modules.headers import SecurityHeadersModule
from webprobe.modules.cookies import CookieFlagsModule
from webprobe.modules.xss_reflected import ReflectedXssModule
from webprobe.modules.xss_stored import StoredXssModule
from webprobe.modules.sqli import SqlInjectionModule
from webprobe.modules.csrf import CsrfModule
from webprobe.modules.open_redirect import OpenRedirectModule
from webprobe.modules.info_disclosure import InfoDisclosureModule

REGISTRY: dict[str, type[TestModule]] = {
    cls.name: cls
    for cls in [
        SecurityHeadersModule,
        CookieFlagsModule,
        ReflectedXssModule,
        StoredXssModule,
        SqlInjectionModule,
        CsrfModule,
        OpenRedirectModule,
        InfoDisclosureModule,
    ]
}


def resolve_modules(names: list[str]) -> list[type[TestModule]]:
    if names == ["all"] or not names:
        return list(REGISTRY.values())
    unknown = [n for n in names if n not in REGISTRY]
    if unknown:
        raise ValueError(f"Unknown module(s): {unknown}. Available: {sorted(REGISTRY)}")
    return [REGISTRY[n] for n in names]
