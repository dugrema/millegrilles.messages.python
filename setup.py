from setuptools import setup, find_packages
from os import environ

__VERSION__ = environ.get("VBUILD") or "2024.0.0"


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
        'pika>=1.3.2',
        'urllib3>=2.0.0',
        'requests>=2.31.0',
        'asyncio>=3.4.3,<4',
        'aiohttp>=3.10.0',
        'certifi>=2023.7.22',
        'certvalidator>=0.11.1',
        'cryptography>=44,<46',
        'pycryptodome>=3.15.0,<4',
        'base58>=2.0.1',
        'py-multihash>=2.0.1',
        'py-multibase>=1.0.3',
        'pyopenssl>=24.0.0',
        'pynacl>=1.5.0',
        'pytz>=2023.3',
        'psutil>=5.8.0',
        'docker>=7.0.0',
        'redis>=5.0.0'
    ]
)
