#!/bin/bash
set -euo pipefail
IFS=$'\n\t'

# Builds PyPI package from the last commit (e.g. ./extra/shutils/pypi.sh /tmp/dist). Upload is being done by .github/workflows/release.yml

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUTPUT="$(mkdir -p "$1" && cd "$1" && pwd)"
VERSION=$(git -C "$ROOT" show HEAD:lib/core/settings.py | grep -E "^VERSION =" | cut -d '"' -f 2)
TYPE=pip
TMP_DIR="$(mktemp -d -t pypi.XXXXXXXX)"
cleanup() { rm -rf -- "${TMP_DIR:?}"; }
trap cleanup EXIT
cd "$TMP_DIR"
cat > "$TMP_DIR/setup.py" << EOF
#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

from setuptools import setup, find_packages

setup(
    name='sqlmap',
    version='$VERSION',
    description='Automatic SQL injection and database takeover tool',
    long_description=open('README.rst').read(),
    long_description_content_type='text/x-rst',
    author='Miroslav Stampar, Bernardo Damele Assumpcao Guimaraes',
    author_email='miroslav@sqlmap.org, bernardo@sqlmap.org',
    url='https://sqlmap.org',
    project_urls={
        'Documentation': 'https://github.com/sqlmapproject/sqlmap/wiki',
        'Source': 'https://github.com/sqlmapproject/sqlmap/',
        'Tracker': 'https://github.com/sqlmapproject/sqlmap/issues',
    },
    download_url='https://github.com/sqlmapproject/sqlmap/archive/$VERSION.zip',
    license='GNU General Public License v2 (GPLv2)',
    packages=['sqlmap'],
    package_dir={'sqlmap':'sqlmap'},
    include_package_data=True,
    zip_safe=False,
    # https://pypi.org/classifiers/
    classifiers=[
        'Development Status :: 5 - Production/Stable',
        'License :: OSI Approved :: GNU General Public License v2 (GPLv2)',
        'Natural Language :: English',
        'Operating System :: OS Independent',
        'Programming Language :: Python',
        'Environment :: Console',
        'Topic :: Database',
        'Topic :: Security',
    ],
    entry_points={
        'console_scripts': [
            'sqlmap = sqlmap.sqlmap:main',
        ],
    },
)
EOF
git -C "$ROOT" archive --prefix=sqlmap/ HEAD | tar x
cat > sqlmap/__init__.py << EOF
#!/usr/bin/env python

"""
Copyright (c) 2006-2027 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib.utils.library import scan, scanFromRequest, SqlmapError

__all__ = ["scan", "scanFromRequest", "SqlmapError"]
EOF
cat > README.rst << "EOF"
sqlmap
======

|Python 2.7|3.x| |License| |X|

sqlmap is an open source penetration testing tool that automates the
process of detecting and exploiting SQL injection flaws and taking over
database servers. It comes with a powerful detection engine, many
niche features for the ultimate penetration tester, and a broad range of
switches including database fingerprinting, data fetching from the
database, accessing the underlying file system, and executing commands
on the operating system via out-of-band connections.

Screenshots
-----------

.. figure:: https://raw.github.com/wiki/sqlmapproject/sqlmap/images/sqlmap_screenshot.png
   :alt: Screenshot

The same target in the graphical user interface, which opens in the web browser (new in version 2.0):

::

    sqlmap --gui

.. figure:: https://raw.github.com/wiki/sqlmapproject/sqlmap/images/sqlmap_gui_findings.png
   :alt: Graphical user interface


You can visit the `collection of
screenshots <https://github.com/sqlmapproject/sqlmap/wiki/Screenshots>`__
demonstrating some of the features on the wiki.

Installation
------------

You can use pip to install and/or upgrade sqlmap to the latest (monthly) tagged version with: ::

    pip install --upgrade sqlmap

Alternatively, you can download the latest tarball by clicking
`here <https://github.com/sqlmapproject/sqlmap/tarball/master>`__ or the
latest zipball by clicking
`here <https://github.com/sqlmapproject/sqlmap/zipball/master>`__.

If you prefer fetching daily updates, you can download sqlmap by cloning the
`Git <https://github.com/sqlmapproject/sqlmap>`__ repository:

::

    git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git sqlmap-dev

sqlmap works out of the box with
`Python <https://www.python.org/download/>`__ version **2.7** and
**3.x** on any platform.

Usage
-----

To get a list of basic options and switches use:

::

    sqlmap -h

To get a list of all options and switches use:

::

    sqlmap -hh

To use the graphical user interface (in the web browser) use:

::

    sqlmap --gui

To use the textual user interface (inside of the terminal) use:

::

    sqlmap --tui

You can find a sample run `here <https://asciinema.org/a/46601>`__. To
get an overview of sqlmap capabilities, a list of supported features, and a
description of all options and switches, along with examples, you are
advised to consult the `user's
manual <https://github.com/sqlmapproject/sqlmap/wiki/Usage>`__.

Authors
-------

-  Miroslav Stampar (`@stamparm <https://github.com/stamparm>`__) — co-author,
   lead developer and maintainer
-  Bernardo Damele Assumpcao Guimaraes
   (`@inquisb <https://github.com/inquisb>`__) — co-author and early lead
   developer

Links
-----

-  Homepage: https://sqlmap.org
-  Download:
   `.tar.gz <https://github.com/sqlmapproject/sqlmap/tarball/master>`__
   or `.zip <https://github.com/sqlmapproject/sqlmap/zipball/master>`__
-  Commits RSS feed:
   https://github.com/sqlmapproject/sqlmap/commits/master.atom
-  Issue tracker: https://github.com/sqlmapproject/sqlmap/issues
-  User's manual: https://github.com/sqlmapproject/sqlmap/wiki
-  Frequently Asked Questions (FAQ):
   https://github.com/sqlmapproject/sqlmap/wiki/FAQ
-  X: https://x.com/sqlmap
-  Demos: https://www.youtube.com/user/inquisb/videos
-  Screenshots: https://github.com/sqlmapproject/sqlmap/wiki/Screenshots

.. |Python 2.7|3.x| image:: https://img.shields.io/badge/python-2.7|3.x-yellow.svg
   :target: https://www.python.org/
.. |License| image:: https://img.shields.io/badge/license-GPLv2-red.svg
   :target: https://raw.githubusercontent.com/sqlmapproject/sqlmap/master/LICENSE
.. |X| image:: https://img.shields.io/badge/x-@sqlmap-blue.svg
   :target: https://x.com/sqlmap

.. pandoc --from=markdown --to=rst --output=README.rst sqlmap/README.md
.. https://web.archive.org/web/20151231145306/http://rst.ninjs.org/
EOF
sed -i "s/^TYPE =.*/TYPE = \"$TYPE\"/g" sqlmap/lib/core/settings.py
: > MANIFEST.in
while IFS= read -r -d '' file; do
    case "$file" in
        *.git|*.yml) continue ;;
    esac
    echo "include $file" >> MANIFEST.in
done < <(find sqlmap -type f -print0)
python3 setup.py -q sdist bdist_wheel --python-tag py2.py3
twine check --strict dist/*
cp dist/* "$OUTPUT"
