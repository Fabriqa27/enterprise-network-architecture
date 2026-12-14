import contextlib
import importlib.util
import io
import os
from pathlib import Path
import runpy
import sys
import tempfile
from types import ModuleType
import unittest
from unittest import mock
from uuid import uuid4


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "backup_network.py"
VARIABLES = ("NET_USER", "NET_PASS", "NET_SECRET")
SYNTHETIC_CONFIG = "! synthetic running-config\n"


class FakeAuthenticationError(Exception):
    pass


class FakeTimeoutError(Exception):
    pass


def load_backup_module():
    spec = importlib.util.spec_from_file_location("backup_network", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    with mock.patch.object(sys, "dont_write_bytecode", True):
        spec.loader.exec_module(module)
    return module


class BackupCredentialsTests(unittest.TestCase):
    def setUp(self):
        self.credentials = {name: f" {uuid4().hex}\t" for name in VARIABLES}
        self.connection = mock.Mock()
        self.connection.send_command.return_value = SYNTHETIC_CONFIG
        netmiko = ModuleType("netmiko")
        netmiko.ConnectHandler = mock.Mock(return_value=self.connection)
        exceptions = ModuleType("netmiko.exceptions")
        exceptions.NetmikoAuthenticationException = FakeAuthenticationError
        exceptions.NetmikoTimeoutException = FakeTimeoutError
        self.fake_modules = {"netmiko": netmiko, "netmiko.exceptions": exceptions}
        self.connect = netmiko.ConnectHandler

    def run_backup(self, environment, with_inventory=False):
        result = io.StringIO()
        original_directory = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            working_directory = Path(directory)
            if with_inventory:
                (working_directory / "tabla_direccionamiento.csv").write_text(
                    "Dispositivo,IP_Asignada\n"
                    "LAB-RTR-01,192.0.2.10\n"
                    "LAB-RTR-02,192.0.2.11\n",
                    encoding="utf-8",
                )
            os.chdir(working_directory)
            try:
                with (
                    mock.patch.dict(os.environ, environment, clear=True),
                    mock.patch.dict(sys.modules, self.fake_modules),
                    contextlib.redirect_stdout(result),
                    contextlib.redirect_stderr(result),
                    self.assertRaises(SystemExit) as exit_result,
                ):
                    runpy.run_path(str(SCRIPT), run_name="__main__")
                backup_directory = working_directory / "backups"
                backups = [
                    file.read_text(encoding="utf-8")
                    for file in sorted(backup_directory.glob("*.txt"))
                ]
                return exit_result.exception.code, result.getvalue(), backups, backup_directory.exists()
            finally:
                os.chdir(original_directory)

    def assert_no_credentials(self, output):
        for value in self.credentials.values():
            self.assertFalse(value.strip() in output, "La salida incluyó una credencial de prueba")

    def test_import_has_no_runtime_side_effects(self):
        with (
            mock.patch.dict(sys.modules, {"netmiko": None, "netmiko.exceptions": None}),
            mock.patch("os.environ.get", side_effect=AssertionError("Lectura de entorno al importar")),
            mock.patch("builtins.open", side_effect=AssertionError("Apertura de archivo al importar")),
            mock.patch("os.makedirs", side_effect=AssertionError("Creación de directorio al importar")),
        ):
            self.assertTrue(callable(load_backup_module().main))

    def test_no_credentials_are_used_by_default(self):
        status, output, backups, has_directory = self.run_backup({}, with_inventory=True)
        self.assertNotEqual(status, 0)
        self.connect.assert_not_called()
        self.assertFalse(has_directory)
        self.assertEqual(len(backups), 0)
        for variable in VARIABLES:
            self.assertTrue(variable in output, f"Falta el nombre {variable} en la salida")
        self.assert_no_credentials(output)

    def test_each_invalid_variable_fails_before_backups_or_connections(self):
        for variable in VARIABLES:
            for invalid in (None, "", " \t "):
                with self.subTest(variable=variable, invalid=repr(invalid)):
                    environment = self.credentials.copy()
                    if invalid is None:
                        del environment[variable]
                    else:
                        environment[variable] = invalid
                    status, output, backups, has_directory = self.run_backup(
                        environment, with_inventory=True
                    )
                    self.assertNotEqual(status, 0)
                    self.connect.assert_not_called()
                    self.assertFalse(has_directory)
                    self.assertEqual(len(backups), 0)
                    self.assertTrue(variable in output, f"Falta el nombre {variable} en la salida")
                    self.assert_no_credentials(output)

    def test_valid_values_reach_transport_without_changes(self):
        status, output, backups, has_directory = self.run_backup(
            self.credentials, with_inventory=True
        )
        self.assertEqual(status, 0)
        self.assertEqual(self.connect.call_count, 2)
        self.assertTrue(has_directory)
        self.assertEqual(len(backups), 2)
        self.assertTrue(all(content == SYNTHETIC_CONFIG for content in backups))
        for call in self.connect.call_args_list:
            for argument, variable in zip(("username", "password", "secret"), VARIABLES):
                self.assertTrue(
                    call.kwargs[argument] == self.credentials[variable],
                    f"El transporte recibió un valor distinto para {variable}",
                )
        self.assertEqual(
            self.connection.mock_calls,
            [
                mock.call.enable(),
                mock.call.send_command("show running-config"),
                mock.call.disconnect(),
            ] * 2,
        )
        self.assert_no_credentials(output + "".join(backups))

    def test_connection_errors_do_not_report_exception_details(self):
        for error, message in (
            (FakeAuthenticationError, "Autenticación fallida"),
            (FakeTimeoutError, "Timeout al conectar"),
            (RuntimeError, "Error respaldando"),
        ):
            with self.subTest(error=error.__name__):
                self.connect.side_effect = error(repr(self.credentials))
                status, output, backups, _ = self.run_backup(self.credentials, with_inventory=True)
                self.assertEqual(status, 0)
                self.assertTrue(message in output, "Falta el mensaje de error esperado")
                self.assert_no_credentials(output)
                self.assertEqual(len(backups), 0)
                self.connection.disconnect.assert_not_called()

    def test_command_failure_closes_connection_without_reporting_credentials(self):
        self.connection.send_command.side_effect = RuntimeError(repr(self.credentials))
        self.connection.disconnect.side_effect = RuntimeError(repr(self.credentials))
        status, output, backups, _ = self.run_backup(self.credentials, with_inventory=True)
        self.assertEqual(status, 0)
        self.assertTrue("Error respaldando" in output, "Falta el mensaje de respaldo fallido")
        self.assertEqual(self.connection.disconnect.call_count, 2)
        self.assert_no_credentials(output)
        self.assertEqual(len(backups), 0)
