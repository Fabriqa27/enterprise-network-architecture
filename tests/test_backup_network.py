import contextlib
from datetime import datetime, timezone
import hashlib
import importlib
import io
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock
from uuid import uuid4

from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException, ReadTimeout
from paramiko import BadHostKeyException, ECDSAKey, HostKeys, SSHException

from scripts import backup_network as backup
from scripts.backup_storage import BackupDirectory


SCRIPT = Path(backup.__file__).resolve()
EXAMPLE = SCRIPT.parent.parent / "docs" / "management_inventory.example.csv"
HEADER = "name,management_ip,device_type,port\n"
IOS = "router,192.0.2.10,cisco_ios,\n"
ASA = "firewall,198.51.100.20,cisco_asa,2222\n"
CONFIG = "hostname Offline-Lab\ninterface Loopback0\nend\n"


class WorkspaceTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.inventory = self.root / "inventory.csv"
        self.inventory.write_text(HEADER + IOS + ASA, encoding="utf-8")
        self.keys = self.root / "known_hosts"
        self.output = self.root / "backups"
        self.output.mkdir(mode=0o700)
        self.env = {variable: f" {uuid4().hex}\t" for variable in backup.ENVIRONMENT.values()}
        self.args = ["--inventory", str(self.inventory), "--known-hosts", str(self.keys),
                     "--output-dir", str(self.output), "--acknowledge-private-windows-directory"]
        self.connector = mock.Mock(side_effect=lambda **_: self.session())
        self.sessions = []

    def session(self):
        session = mock.Mock()
        session.disable_paging.return_value = ""
        session.send_command.return_value = CONFIG
        self.sessions.append(session)
        return session


class InventoryTests(WorkspaceTest):
    def test_example_uses_only_documentation_addresses(self):
        devices = backup.load_inventory(EXAMPLE)
        self.assertEqual([(d.address, d.kind, d.port) for d in devices],
                         [("192.0.2.10", "cisco_ios", 22), ("198.51.100.20", "cisco_asa", 2222)])

    def test_headers_can_omit_port_and_reorder(self):
        self.inventory.write_text("device_type,management_ip,name\ncisco_ios,2001:db8::1,Lab-1\n",
                                  encoding="utf-8")
        self.assertEqual(backup.load_inventory(self.inventory)[0].port, 22)

    def test_invalid_inventory_variants(self):
        bad = {
            "absent header": IOS,
            "duplicate": HEADER.replace("port", "name") + IOS,
            "extra": HEADER.replace("port", "hostname") + IOS,
            "no rows": HEADER,
            "short": HEADER + "foo,192.0.2.10,cisco_ios\n",
            "extra field": HEADER + IOS.rstrip() + ",extra\n",
            "unterminated quote": HEADER + '"broken',
            "escaping name": HEADER + IOS.replace("router", "../r"),
            "windows device name": HEADER + IOS.replace("router", "NUL"),
            "no name": HEADER + IOS.replace("router", ""),
            "no IP": HEADER + IOS.replace("192.0.2.10", ""),
            "hostname": HEADER + IOS.replace("192.0.2.10", "router.example"),
            "loopback": HEADER + IOS.replace("192.0.2.10", "127.0.0.1"),
            "multicast": HEADER + IOS.replace("192.0.2.10", "ff02::1"),
            "IPv4 mapping": HEADER + IOS.replace("192.0.2.10", "::ffff:192.0.2.10"),
            "scope": HEADER + IOS.replace("192.0.2.10", "fe80::1%eth0"),
            "unsupported driver": HEADER + IOS.replace("cisco_ios", "cisco_ios_telnet"),
            "zero port": HEADER + IOS.rstrip() + "0\n",
            "high port": HEADER + IOS.rstrip() + "65536\n",
            "negative port": HEADER + IOS.rstrip() + "-1\n",
            "duplicate case-insensitive name": HEADER + IOS + ASA.replace("firewall", "ROUTER"),
            "duplicate canonical destination": HEADER
            + "one,2001:db8::1,cisco_ios,\ntwo,2001:0db8::1,cisco_asa,22\n",
            "too many rows": HEADER + "".join(f"r{i},2001:db8::{i+1:x},cisco_ios,\n" for i in range(257)),
            "too many bytes": HEADER + "r" * (256 * 1024),
        }
        for label, data in bad.items():
            with self.subTest(label=label):
                self.inventory.write_text(data, encoding="utf-8")
                with self.assertRaises(backup.PreparationError):
                    backup.load_inventory(self.inventory)


class RuntimeTests(WorkspaceTest):
    @classmethod
    def setUpClass(cls):
        cls.key = ECDSAKey.generate()

    def setUp(self):
        super().setUp()
        self.write_keys("192.0.2.10", "[198.51.100.20]:2222")

    def write_keys(self, *hosts):
        text = "".join(f"{host} {self.key.get_name()} {self.key.get_base64()}\n" for host in hosts)
        self.keys.write_text(text, encoding="utf-8")

    def execute(self, env=None, args=None):
        output = io.StringIO()
        with (mock.patch.dict(os.environ, self.env if env is None else env, clear=True),
              mock.patch("netmiko.ConnectHandler", self.connector),
              contextlib.redirect_stdout(output), contextlib.redirect_stderr(output)):
            status = backup.main(self.args if args is None else args)
        result = output.getvalue()
        for credential in self.env.values():
            self.assertFalse(credential.strip() in result, "Sensitive fixture in CLI output")
        return status, result

    def test_import_has_no_environment_io_or_connections(self):
        with (mock.patch.dict(sys.modules, {"netmiko": None, "paramiko": None}),
              mock.patch("os.environ.get", side_effect=AssertionError),
              mock.patch.object(Path, "open", side_effect=AssertionError),
              mock.patch("os.open", side_effect=AssertionError)):
            self.assertTrue(callable(importlib.reload(backup).main))

    def test_missing_blank_or_space_only_credentials(self):
        for variable in self.env:
            for value in (None, "", " \t "):
                with self.subTest(variable=variable, kind=repr(value)):
                    env = self.env.copy()
                    if value is None:
                        del env[variable]
                    else:
                        env[variable] = value
                    status, output = self.execute(env=env)
                    self.assertEqual(status, 1)
                    self.assertIn(variable, output)
        status, output = self.execute(env={})
        self.assertEqual(status, 1)
        self.assertTrue(all(variable in output for variable in self.env))
        self.connector.assert_not_called()
        self.assertFalse(any(self.output.iterdir()))

    def test_invalid_cli_does_not_echo_unknown_arguments(self):
        for args in ([], self.args + ["--password", "synthetic-dont-echo"]):
            status, output = self.execute(args=args)
            self.assertEqual(status, 1)
            self.assertNotIn("synthetic-dont-echo", output)
        self.connector.assert_not_called()

    def test_invalid_inventory_keys_and_storage_prevent_connections(self):
        original = self.inventory.read_text(encoding="utf-8")
        self.inventory.write_text(HEADER, encoding="utf-8")
        self.assertEqual(self.execute()[0], 1)
        self.inventory.write_text(original, encoding="utf-8")
        for content in ("", "# comments only\n", "broken entry\n", "foo ssh-ed25519 bogus\n"):
            self.keys.write_text(content, encoding="utf-8")
            self.assertEqual(self.execute()[0], 1)
        self.write_keys("192.0.2.10")
        self.output.rmdir()
        self.assertEqual(self.execute()[0], 1)
        self.connector.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_success_uses_exact_targets_parameters_and_credentials(self):
        status, output = self.execute()
        self.assertEqual(status, 0)
        calls = [call.kwargs for call in self.connector.call_args_list]
        self.assertEqual([(c["host"], c["port"], c["device_type"]) for c in calls],
                         [("192.0.2.10", 22, "cisco_ios"), ("198.51.100.20", 2222, "cisco_asa")])
        for call in calls:
            for field, variable in backup.ENVIRONMENT.items():
                self.assertTrue(call[field] == self.env[variable])
            self.assertTrue(call["ssh_strict"] and call["alt_host_keys"])
            self.assertEqual(call["alt_key_file"], str(self.keys))
            self.assertFalse(any(call[key] for key in ("auto_connect", "system_host_keys", "use_keys",
                                                       "allow_agent", "allow_auto_change")))
            for key in ("conn_timeout", "auth_timeout", "banner_timeout", "blocking_timeout",
                        "timeout", "session_timeout", "read_timeout_override"):
                self.assertIn(call[key], range(1, 31))
        for session, paging in zip(self.sessions, backup.PAGING_COMMANDS.values()):
            self.assertEqual(session.method_calls, [
                mock.call.establish_connection(), mock.call.set_base_prompt(), mock.call.enable(),
                mock.call.disable_paging(command=paging),
                mock.call.send_command("show running-config", read_timeout=30),
                mock.call.paramiko_cleanup(), mock.call.disconnect(),
            ])
        files = sorted(self.output.glob("*.running-config.txt"))
        self.assertEqual(len(files), 2)
        for file in files:
            self.assertEqual(file.read_bytes(), CONFIG.encode())
            self.assertIn(hashlib.sha256(file.read_bytes()).hexdigest(), output)

    def test_untrusted_targets_are_skipped_and_partial_or_total_failure_reported(self):
        self.write_keys(HostKeys.hash_host("192.0.2.10"))
        status, output = self.execute()
        self.assertEqual(status, 2)
        self.assertIn("firewall fallo categorias=clave_desconocida", output)
        self.connector.assert_called_once()
        self.write_keys("203.0.113.5")
        self.connector.reset_mock()
        status, output = self.execute()
        self.assertEqual(status, 3)
        self.assertIn("exitosos=0 fallidos=2", output)
        self.connector.assert_not_called()

    def test_connection_timeout_authentication_and_changed_key_are_distinct(self):
        bad_key = ECDSAKey.generate()
        failures = (
            (BadHostKeyException("192.0.2.10", bad_key, self.key), "clave_modificada"),
            (TimeoutError(), "timeout"),
            (NetmikoAuthenticationException(), "autenticacion"),
            (ConnectionRefusedError(), "conexion"),
        )
        for error, category in failures:
            with self.subTest(category=category):
                session = self.session()
                wrapped = NetmikoTimeoutException()
                wrapped.__context__ = error
                session.establish_connection.side_effect = wrapped
                self.connector.side_effect = None
                self.connector.return_value = session
                status, output = self.execute()
                self.assertEqual(status, 3)
                self.assertIn(f"categorias={category}", output)
                self.assertEqual(session.disconnect.call_count, 2)

    def test_invalid_command_output_and_read_timeout_fail_without_backups(self):
        session = self.session()
        self.connector.side_effect = None
        self.connector.return_value = session
        for response in (" ", "% Invalid input detected at '^' marker.", "line one\n--More--", "ERROR: Access denied"):
            with self.subTest(response=response):
                session.send_command.return_value = response
                status, output = self.execute()
                self.assertEqual(status, 3)
                self.assertIn("respuesta_invalida", output)
        session.send_command.side_effect = ReadTimeout()
        self.assertIn("categorias=timeout", self.execute()[1])
        self.assertFalse(any(self.output.iterdir()))
        self.assertEqual(session.disconnect.call_count, 10)

    def test_transport_cleanup_and_storage_failures_are_reported(self):
        session = self.session()
        self.connector.side_effect = None
        self.connector.return_value = session
        session.send_command.side_effect = RuntimeError(repr(self.env))
        session.paramiko_cleanup.side_effect = OSError(repr(self.env))
        status, output = self.execute()
        self.assertEqual(status, 3)
        self.assertIn("extraccion,desconexion", output)
        self.assertEqual(session.disconnect.call_count, 2)
        self.assertFalse(any(self.output.iterdir()))
        session.send_command.side_effect = None
        session.paramiko_cleanup.side_effect = None
        with mock.patch("os.fsync", side_effect=OSError(repr(self.env))):
            status, output = self.execute()
        self.assertEqual(status, 3)
        self.assertIn("categorias=almacenamiento", output)
        self.assertFalse(any(self.output.iterdir()))

    def test_real_netmiko_and_paramiko_policy_without_network(self):
        session = ConnectHandler(device_type="cisco_asa", host="192.0.2.10",
                                 auto_connect=False, ssh_strict=True, system_host_keys=False,
                                 alt_host_keys=True, alt_key_file=str(self.keys))
        client = session._build_ssh_client()
        self.addCleanup(session.disconnect)
        self.addCleanup(client.close)
        self.assertEqual(client.get_host_keys()["192.0.2.10"][self.key.get_name()], self.key)
        transport = mock.Mock()
        remote_key = ECDSAKey.generate()
        transport.get_remote_server_key.return_value = remote_key
        transport.get_security_options.return_value.key_types = [self.key.get_name()]
        with mock.patch.object(socket, "socket", side_effect=AssertionError("Socket creation")):
            with self.assertRaisesRegex(SSHException, "not found in known_hosts"):
                client.connect("unknown.example", sock=mock.Mock(),
                               transport_factory=lambda *args, **kwargs: transport)
            with self.assertRaises(BadHostKeyException):
                client.connect("192.0.2.10", sock=mock.Mock(),
                               transport_factory=lambda *args, **kwargs: transport)

    def test_explicit_paths_work_from_different_directories(self):
        self.write_keys("203.0.113.5")
        env = {**os.environ, **self.env}
        for cwd in (self.root, self.output):
            result = subprocess.run([sys.executable, "-B", str(SCRIPT), *self.args],
                                    cwd=cwd, env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 3)
            self.assertIn("fallidos=2", result.stdout)
        self.assertFalse(any(self.output.iterdir()))


class StorageTests(WorkspaceTest):
    def setUp(self):
        super().setUp()
        self.run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid4().hex

    def publish(self):
        with BackupDirectory(self.output, True) as storage:
            return storage.store("device", self.run_id, CONFIG)

    def test_publish_is_exclusive_even_with_concurrent_writers(self):
        def attempt(_):
            try:
                return self.publish()
            except FileExistsError:
                return None

        with ThreadPoolExecutor(max_workers=2) as workers:
            completed = [result for result in workers.map(attempt, range(2)) if result is not None]
        self.assertEqual(len(completed), 1)
        filename, digest = completed[0]
        self.assertEqual(list(self.output.iterdir()), [self.output / filename])
        data = (self.output / filename).read_bytes()
        self.assertEqual(data, CONFIG.encode())
        self.assertEqual(digest, hashlib.sha256(data).hexdigest())

    def test_rejects_escape_and_cleans_temporaries_after_write_error(self):
        with BackupDirectory(self.output, True) as storage:
            for name in ("../outside", "CON", "/absolute", "a\\b", "n\nx"):
                with self.assertRaises(ValueError):
                    storage.store(name, self.run_id, CONFIG)
            with self.assertRaises(ValueError):
                storage.store("device", "../escape", CONFIG)
            with mock.patch("os.fsync", side_effect=OSError):
                with self.assertRaises(OSError):
                    storage.store("device", self.run_id, CONFIG)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_existing_symlink_destination_is_not_followed(self):
        destination = self.output / f"device-{self.run_id}.running-config.txt"
        external = self.root / "external.txt"
        external.write_bytes(b"unmodified")
        try:
            destination.symlink_to(external)
        except OSError as error:
            self.skipTest(f"Symbolic links unavailable ({error.__class__.__name__})")
        with self.assertRaises(FileExistsError):
            self.publish()
        self.assertEqual(external.read_bytes(), b"unmodified")
        self.assertEqual(list(self.output.iterdir()), [destination])

    def test_rejects_symlink_in_output_path(self):
        alias = self.root / "alias"
        try:
            alias.symlink_to(self.output, target_is_directory=True)
        except OSError as error:
            self.skipTest(f"Symbolic links unavailable ({error.__class__.__name__})")
        with self.assertRaises(OSError):
            with BackupDirectory(alias, True):
                self.fail("Symlink unexpectedly accepted")

    @unittest.skipUnless(os.name == "posix", "POSIX mode enforcement")
    def test_detects_excess_directory_permissions_and_applies_mode_0600(self):
        self.output.chmod(0o755)
        with self.assertRaises(OSError):
            self.publish()
        self.output.chmod(0o700)
        filename, _ = self.publish()
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.output / filename).stat().st_mode), 0o600)

    @unittest.skipUnless(os.name == "nt", "Windows private ACL workflow")
    def test_windows_requires_operator_acl_confirmation(self):
        with self.assertRaises(OSError):
            with BackupDirectory(self.output):
                self.fail("Windows ACL acknowledgment was not required")
        self.publish()
