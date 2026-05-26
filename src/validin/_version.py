"""SDK version, read from installed package metadata."""
import os
from importlib.metadata import version

__version__ = os.environ.get("VALIDIN_SDK_VERSION") or version("validin-python-sdk")
