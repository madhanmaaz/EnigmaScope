from pathlib import Path

from setuptools import setup

setup(
    name="enigmascope",
    version="2.0.1",
    description="Encrypted file capsule stored inside an image or other binary file.",
    long_description=Path(__file__).with_name("README.md").read_text(encoding="utf-8"),
    long_description_content_type="text/markdown",
    author="Madhan (Madhanmaaz)",
    license="MIT",
    license_files=["LICENSE"],
    py_modules=["enigmascope"],
    python_requires=">=3.9",
    install_requires=["cryptography==50.0.1", "tabulate==0.10.0"],
    entry_points={"console_scripts": ["enigmascope=enigmascope:main"]},
    keywords=["enigmascope", "encryption", "aes-gcm", "scrypt", "cli", "vault"],
    classifiers=[
        "Environment :: Console",
        "Programming Language :: Python :: 3",
        "Topic :: Security :: Cryptography",
    ],
)
