"""Tests for dynamic code execution utilities."""
import pytest


METHOD_1 = """
import binascii

def printme(value: str):
    return "Printing %s" % value

def printbin(value: bytes):
    hex_value = binascii.hexlify(value).decode('utf-8')
    return "Hex value: %s" % hex_value

ret_value = {"response": "Allo from inside"}
"""


def test_exec_basic():
    """Test basic dynamic code execution."""
    values = {"input1": "My value 2", "input2": b"01234"}
    compiled_code = compile(METHOD_1, "<string>", "exec")
    exec(compiled_code, values)
    output = values['ret_value']
    assert output == {"response": "Allo from inside"}


def test_exec_with_functions():
    """Test dynamic code with function calls."""
    values = {"input1": "hello", "input2": b"\\x00\\x01\\x02"}
    compiled_code = compile(METHOD_1, "<string>", "exec")
    exec(compiled_code, values)

    # Functions should be available
    printme = values['printme']
    printbin = values['printbin']

    assert printme("test") == "Printing test"
    assert "Hex value:" in printbin(b"\\xff")


def test_exec_isolation():
    """Test that exec doesn't pollute the calling scope."""
    local_vars = {}
    exec("x = 42", local_vars)
    assert local_vars['x'] == 42

    # x should not be in the global scope
    assert 'x' not in globals()
