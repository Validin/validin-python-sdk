from setuptools import setup, find_packages

setup(
    name="validin-python",
    version="0.1.0",
    package_dir={"": "src"},
    packages=find_packages(where="src"),
    entry_points={
        "console_scripts": [
            "validin=validin.cli:main",
        ],
    },
)
