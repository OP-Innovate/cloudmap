"""cloudmap tfgen mapping registry: importing this package registers one mapping per inventory resource type."""
from . import compute, data, dns, iam, network, org, security, settings  # noqa: F401  (registration side effects)
from .core import REGISTRY, MapCtx, TfRes, FK, Var  # noqa: F401
