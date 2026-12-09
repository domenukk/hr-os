"""
HR-OS UI Test Automation Framework
===================================
A modular, high-fidelity testing framework for the HR-OS microkernel and Servo browser.
Provides virtual hardware control, input automation, visual assertions, and multi-route HTTP testbeds.
"""
import importlib
import sys

sys.dont_write_bytecode = True

_LAZY_EXPORTS: dict[str, str] = {
    "QemuSession": ".qemu",
    "QemuMonitorClient": ".qemu",
    "CrashAuditor": ".qemu",
    "BrowserDriver": ".driver",
    "UIElementCoordinates": ".driver",
    "VisualAssertions": ".assertions",
    "ImageDiffResult": ".assertions",
    "Acid2Report": ".assertions",
    "UITestbedServer": ".server",
    "HTTPTransaction": ".server",
    "UITestCase": ".framework",
    "UITestSuite": ".framework",
    "UITestRunner": ".framework",
    "TestResult": ".framework",
    "TestReport": ".framework",
}


def __getattr__(name: str) -> object:
    mod_name = _LAZY_EXPORTS.get(name)
    if mod_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module = importlib.import_module(mod_name, __name__)
    value: object = getattr(module, name)
    globals()[name] = value
    return value


__all__ = list(_LAZY_EXPORTS.keys())
