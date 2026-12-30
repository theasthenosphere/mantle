"""Synthetic regressions for the MantleOS guest shell challenge (no QEMU)."""
import unittest
from types import SimpleNamespace

from tools import test_mantleos_binary_vertical as gate


class SerialBuffer:
    def __init__(self):
        self.data = b"boot\nRDY> "

    def exists(self):
        return True

    def stat(self):
        return SimpleNamespace(st_size=len(self.data))

    def read_bytes(self):
        return self.data


class FakeQMP:
    def __init__(self, serial, response, state=None):
        self.serial = serial
        self.response = response
        self.state = state or {"cpl": 0, "cs_rpl": 0, "rip": 0x100000}

    def type_text(self, command):
        nonce = command.split()[1].encode()
        self.serial.data += self.response(nonce)

    def info_registers(self):
        return self.state


class ShellChallengeTests(unittest.TestCase):
    def challenge(self, response, state=None):
        serial = SerialBuffer()
        return gate.shell_liveness_challenge(FakeQMP(serial, response, state), serial, 0.2)

    def test_prompt_must_follow_nonce_output(self):
        ok, _, _, _ = self.challenge(lambda n: b"RDY> echo " + n + b"\r\n" + n + b"\r\n")
        self.assertFalse(ok)

    def test_nonce_then_fresh_prompt_passes(self):
        ok, _, _, _ = self.challenge(lambda n: b"echo " + n + b"\r\n" + n + b"\r\nRDY> ")
        self.assertTrue(ok)

    def test_typed_command_echo_is_not_nonce_output(self):
        ok, _, _, _ = self.challenge(lambda n: b"echo " + n + b"\r\nRDY> ")
        self.assertFalse(ok)

    def test_user_cpu_state_cannot_pass(self):
        ok, _, _, _ = self.challenge(
            lambda n: b"\r\n" + n + b"\r\nRDY> ",
            {"cpl": 3, "cs_rpl": 3, "rip": 0x4000100},
        )
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
