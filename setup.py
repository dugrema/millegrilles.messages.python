from setuptools import setup, find_packages
from os import environ

__VERSION__ = environ.get("VBUILD") or "2024.0.0"


def parse_requirements(filename):
    with open(filename, 'r') as f:
        return [line.strip() for line in f if line.strip() and not line.startswith('#')]


setup(
    name='millegrilles_messages',
    version=__VERSION__,
    packages=find_packages(),
    url='https://github.com/dugrema/millegrilles.messages.python',
    license='AFFERO',
    author='Mathieu Dugre',
    author_email='mathieu.dugre@mdugre.info',
    description='Scripts Python de messaging (MQ) pour MilleGrilles',
    install_requires=[
        'pika>=1.5.1',
        'urllib3>=2.8.0',
        'requests>=2.34.2',
        'aiohttp>=3.14.5',
        'certifi>=2026.11.20',
        'certvalidator>=0.11.1',
        'cryptography>=51,<52',
        'pycryptodome>=4.7.0,<5',
        'base58>=2.1.1',
        'py-multihash>=4.0.0',
        'py-multibase>=2.1.0',
        'pyopenssl>=26.5.1',
        'pynacl>=1.6.2',
        'pytz>=2026.6',
        'psutil>=7.2.2',
        'docker>=7.2.0',
        'redis>=8.2.0',
    ],
)
