"""Import-combination rules in detectors/pe.py: known attack techniques need several specific functions together,
so one function alone (often legitimate) must not fire, but the whole set should."""
import unittest

from helpers import build_pe

from harvest.scanner import analyze


def rules_of(data, name="a.exe"):
    return {f.rule for f in analyze(name, data).findings}


class ImportCombos(unittest.TestCase):
    def assert_combo(self, rule_id, full, partial):
        """full: every group of the combo satisfied -> fires. partial: one group missing -> must not fire."""
        self.assertIn(rule_id, rules_of(build_pe({"kernel32.dll": full})))
        self.assertNotIn(rule_id, rules_of(build_pe({"kernel32.dll": partial})))

    def test_remote_thread_injection(self):
        self.assert_combo("pe.inject-remote-thread",
                          ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
                          ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory"])

    def test_thread_context_injection(self):
        self.assert_combo("pe.inject-thread-context", ["GetThreadContext", "SetThreadContext", "ResumeThread"],
                          ["GetThreadContext", "ResumeThread"])

    def test_apc_injection(self):
        self.assert_combo("pe.inject-apc", ["OpenThread", "QueueUserAPC", "WriteProcessMemory"],
                          ["OpenThread", "QueueUserAPC"])

    def test_process_hollowing(self):
        self.assert_combo("pe.process-hollowing",
                          ["NtUnmapViewOfSection", "WriteProcessMemory", "SetThreadContext", "ResumeThread"],
                          ["NtUnmapViewOfSection", "WriteProcessMemory", "SetThreadContext"])

    def test_credential_dump(self):
        self.assert_combo("pe.credential-dump", ["OpenProcess", "MiniDumpWriteDump"], ["OpenProcess"])

    def test_keylogger(self):
        self.assert_combo("pe.keylogger", ["SetWindowsHookExA", "GetAsyncKeyState"], ["SetWindowsHookExA"])

    def test_raise_privilege(self):
        self.assert_combo("pe.raise-privilege", ["OpenProcessToken", "LookupPrivilegeValueW", "AdjustTokenPrivileges"],
                          ["OpenProcessToken", "AdjustTokenPrivileges"])

    def test_install_service(self):
        self.assert_combo("pe.install-service", ["OpenSCManagerA", "CreateServiceA", "StartServiceA"],
                          ["OpenSCManagerA", "CreateServiceA"])

    def test_mass_encrypt_files(self):
        self.assert_combo("pe.mass-encrypt-files", ["FindFirstFileW", "FindNextFileW", "CryptEncrypt", "DeleteFileW"],
                          ["FindFirstFileW", "FindNextFileW", "DeleteFileW"])

    def test_anti_debug(self):
        self.assert_combo("pe.anti-debug", ["IsDebuggerPresent", "ExitProcess"], ["IsDebuggerPresent"])

    def test_kill_process(self):
        self.assert_combo("pe.kill-process", ["CreateToolhelp32Snapshot", "OpenProcess", "TerminateProcess"],
                          ["CreateToolhelp32Snapshot", "OpenProcess"])

    def test_a_normal_program_fires_none_of_them(self):
        found = rules_of(build_pe({"kernel32.dll": ["CreateFileA", "ReadFile", "WriteFile", "CloseHandle", "ExitProcess"]}))
        self.assertFalse(found & {rule for rule, *_ in __import__("harvest.detectors.pe", fromlist=["x"]).IMPORT_COMBOS})


if __name__ == "__main__":
    unittest.main()
