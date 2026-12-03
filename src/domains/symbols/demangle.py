"""Bounded Itanium display names from the runtime ABI library, never target execution."""
import ctypes
import ctypes.util
from functools import lru_cache


@lru_cache(maxsize=1)
def abi():
    name=ctypes.util.find_library('stdc++')
    if not name:
        return None
    library=ctypes.CDLL(name)
    decoder=library.__cxa_demangle
    decoder.argtypes=[ctypes.c_char_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.POINTER(ctypes.c_int)]
    decoder.restype=ctypes.c_void_p
    free=ctypes.CDLL(None).free
    free.argtypes=[ctypes.c_void_p]
    free.restype=None
    return decoder,free


@lru_cache(maxsize=2048)
def display(symbol):
    encoded=symbol.partition('@')[0]
    if not encoded.startswith('_Z') or not encoded.isascii() or len(encoded)>7000:
        return None
    try:
        functions=abi()
    except (OSError, AttributeError):
        return None
    if not functions:
        return None
    decoder,free=functions
    status=ctypes.c_int()
    pointer=decoder(encoded.encode(),None,None,ctypes.byref(status))
    if not pointer:
        return None
    try:
        if status.value==0:
            text=ctypes.string_at(pointer).decode('utf-8')
            return text if len(text)<=2400 else None
    finally:
        free(pointer)


def describe(records):
    result=[]
    size=0
    for row in records:
        if row.get('status') not in ('pending','unresolved'):
            continue
        name=display(row['symbol'])
        if not name:
            continue
        size+=len(name)+len(row['symbol'])
        if size>14000 or len(result)>=40:
            break
        result.append(dict(symbol=row['symbol'],display=name,library=row['library']))
    return result
