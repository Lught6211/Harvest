"""Shared test helpers: the PE builder lives in tools/."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "tools"))
from pebuilder import CODE, DATA, RWX, build_pe  # noqa: E402,F401

INJECTION = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "GetProcAddress"] + [f"Fn{i}" for i in range(8)]
DOS_SENTENCE = b"This program cannot be run in DOS mode"


def with_dos_sentence(program):
    """Real compilers put this sentence in the header; the test builder does not."""
    data = bytearray(program)
    data[0x4E:0x4E + len(DOS_SENTENCE)] = DOS_SENTENCE
    return bytes(data)
