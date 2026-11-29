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
    install_requires=parse_requirements('requirements.txt'),
)
