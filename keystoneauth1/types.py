# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

"""Common types for keystoneauth.

The names listed in __all__ are part of our public API.
"""

from collections.abc import Iterable
import sys
from typing import TypeAlias

__all__ = [
    'AUTH_INTERFACE',
    'InterfaceNames',
    'InterfaceSelector',
    'VersionInput',
    'VersionTuple',
]

if sys.version_info < (3, 15):
    from typing_extensions import sentinel

#: Sentinel requesting the original authentication URL rather than a catalog
#: endpoint when passed as the ``interface`` argument to an auth plugin.
AUTH_INTERFACE = sentinel('AUTH_INTERFACE')

#: A single catalog interface name or a collection of interface preferences.
InterfaceNames: TypeAlias = str | list[str] | tuple[str, ...] | set[str]

#: Catalog interface preferences or the sentinel requesting the authentication
#: URL instead of a catalog endpoint.
InterfaceSelector: TypeAlias = InterfaceNames | AUTH_INTERFACE

#: An unnormalized version supplied as a string, number, or iterable of version
#: components, accepted by
#: :func:`keystoneauth1.discover.normalize_version_number`.
VersionInput: TypeAlias = str | int | float | Iterable[str | int | float]

#: A normalized tuple of numeric version components. Positive infinity denotes
#: ``latest``.
VersionTuple: TypeAlias = tuple[int | float, ...]
