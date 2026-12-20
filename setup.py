from setuptools import find_packages, setup

setup(
    name="reverse-engineering-triage",
    version="1.1.0",
    package_dir={"": "src"},
    packages=find_packages(where="src"),
    python_requires=">=3.9",
    install_requires=[
        "pefile>=2023.2.7",
        "capstone>=5.0.0",
    ],
    entry_points={
        "console_scripts": [
            "re-triage-cli=reverse_engineering_triage.cli:main",
        ]
    },
)
