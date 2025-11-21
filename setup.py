from setuptools import setup, find_packages

setup(
    name="pkgsecurity",
    version="0.1.0",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    install_requires=[
        "requests",
        "packaging",
        "portage",
    ],
    entry_points={
        "console_scripts": [
            "pkgsecurity=pkgsecurity.main:main",
        ],
    },
)
