from typing import TypeAlias

from _typeshed import SupportsRead, SupportsWrite

_JSONValue: TypeAlias = dict[str, _JSONValue] | list[_JSONValue] | str | int | float | bool | None

def load(fp: SupportsRead[str | bytes]) -> _JSONValue: ...
def dump(obj: object, fp: SupportsWrite[str]) -> None: ...
