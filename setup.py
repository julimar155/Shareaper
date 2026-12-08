# Compatibility shim so `pip install -e .` works on older pip/setuptools that
# predate PEP 660 editable installs. All real metadata lives in pyproject.toml.
from setuptools import setup

setup()
