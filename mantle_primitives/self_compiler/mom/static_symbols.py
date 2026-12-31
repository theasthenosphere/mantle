"""Validate the bounded set of same-module 64-bit static symbols."""
def static_initializers(symbols, initializers):
    if len(symbols) > 4096 or len(initializers) > len(symbols):
        raise ValueError("invalid static symbol count")
    result = {}
    for i, symbol in enumerate(symbols):
        if type(symbol) is not str or not symbol or symbol in result:
            raise ValueError("invalid or duplicate static symbol")
        value = initializers[i] if i < len(initializers) else 0
        if type(value) is not int or not -(1 << 63) <= value < (1 << 64):
            raise ValueError("invalid static initializer")
        result[symbol] = value
    return result
