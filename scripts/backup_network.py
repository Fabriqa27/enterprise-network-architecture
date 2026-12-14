"""Back up explicitly inventoried Cisco IOS and ASA devices."""

import argparse
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import io
from ipaddress import IPv4Address, ip_address
import logging
import os
from pathlib import Path
import re
import stat
import sys
from uuid import uuid4

if __package__:
    from .backup_storage import BackupDirectory, StagingCleanupError, safe_device_name
else:
    from backup_storage import BackupDirectory, StagingCleanupError, safe_device_name


REQUIRED_COLUMNS = {"name", "management_ip", "device_type"}
PAGING_COMMANDS = {"cisco_ios": "terminal length 0", "cisco_asa": "terminal pager 0"}
MAX_INPUT_BYTES = 256 * 1024
MAX_DEVICES = 256
ENVIRONMENT = {"username": "NET_USER", "password": "NET_PASS", "secret": "NET_SECRET"}
COMMAND_ERRORS = re.compile(
    r"^\s*(?:%\s*(?:invalid|incomplete|ambiguous|unrecognized|unknown|error|access denied|"
    r"authorization failed|permission denied)|(?:ERROR|Error):|Command authorization failed|"
    r"Permission denied)|--\s*More\s*--",
    re.I | re.M,
)


class PreparationError(ValueError):
    """Configuration error with a message safe to display."""


class BackupParser(argparse.ArgumentParser):
    def error(self, _message):
        self.print_usage(sys.stderr)
        raise PreparationError("Argumentos inválidos. Consulta --help.")


@dataclass(frozen=True)
class Device:
    name: str
    address: str
    kind: str
    port: int

    @property
    def host_key_name(self):
        return self.address if self.port == 22 else f"[{self.address}]:{self.port}"


def bounded_text(path, label):
    if not stat.S_ISREG(path.stat().st_mode):
        raise PreparationError(f"{label} debe ser un archivo regular.")
    with path.open("rb") as source:
        data = source.read(MAX_INPUT_BYTES + 1)
    if not data or len(data) > MAX_INPUT_BYTES:
        raise PreparationError(f"{label} está vacío o supera 256 KiB.")
    return data.decode("utf-8-sig")


def load_inventory(path):
    rows = csv.reader(io.StringIO(bounded_text(path, "El inventario"), newline=""), strict=True)
    header = next(rows, [])
    columns = set(header)
    if len(columns) != len(header) or columns not in (REQUIRED_COLUMNS, REQUIRED_COLUMNS | {"port"}):
        raise PreparationError("Encabezados CSV inválidos o duplicados.")

    devices, names, endpoints = [], set(), set()
    try:
        for fields in rows:
            row_number = rows.line_num
            if len(devices) == MAX_DEVICES:
                raise PreparationError("El inventario supera 256 dispositivos.")
            if len(fields) != len(header):
                raise PreparationError(f"Fila CSV malformada en línea {row_number}.")
            row = dict(zip(header, map(str.strip, fields)))
            name, kind = row["name"], row["device_type"]
            try:
                address = ip_address(row["management_ip"])
            except ValueError:
                raise PreparationError(f"IP de gestión inválida en línea {row_number}.") from None
            if (address.is_unspecified or address.is_multicast or address.is_loopback
                    or address.is_link_local or address == IPv4Address("255.255.255.255")
                    or getattr(address, "scope_id", None) or getattr(address, "ipv4_mapped", None)):
                raise PreparationError(f"IP de gestión ambigua en línea {row_number}.")
            value = row.get("port") or "22"
            if not re.fullmatch(r"[0-9]{1,5}", value) or not 1 <= int(value) <= 65535:
                raise PreparationError(f"Puerto inválido en línea {row_number}.")
            port = int(value)
            if not safe_device_name(name) or kind not in PAGING_COMMANDS:
                raise PreparationError(f"Nombre o tipo de dispositivo inválido en línea {row_number}.")
            endpoint = (str(address), port)
            if name.casefold() in names or endpoint in endpoints:
                raise PreparationError(f"Nombre o destino duplicado en línea {row_number}.")
            names.add(name.casefold())
            endpoints.add(endpoint)
            devices.append(Device(name, str(address), kind, port))
    except csv.Error:
        raise PreparationError(f"CSV malformado cerca de la línea {rows.line_num}.") from None

    if not devices:
        raise PreparationError("El inventario no contiene dispositivos.")
    return devices


def load_host_keys(path):
    from paramiko import HostKeys
    from paramiko.hostkeys import HostKeyEntry

    trusted = HostKeys()
    entries = set()
    for number, line in enumerate(bounded_text(path, "known_hosts").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            fields = line.split(maxsplit=3)
            if len(fields) < 3 or fields[0].startswith("@"):
                raise ValueError
            entry = HostKeyEntry.from_line(" ".join(fields[:3]), number)
            if entry is None:
                raise ValueError
            for host in entry.hostnames:
                key_type = entry.key.get_name()
                if (host, key_type) in entries:
                    raise ValueError
                # Validate hashed host patterns before invoking HostKeys.lookup.
                if host.startswith("|") and not re.fullmatch(r"\|1\|[A-Za-z0-9+/]{27}=\|[A-Za-z0-9+/]{27}=", host):
                    raise ValueError
                if any(character in host for character in "*?!"):
                    raise ValueError
                entries.add((host, key_type))
                trusted.add(host, key_type, entry.key)
        except Exception:
            raise PreparationError(f"Entrada known_hosts inválida o no admitida en línea {number}.") from None
    if not entries:
        raise PreparationError("known_hosts no contiene claves admitidas.")
    return trusted


def classify_transport_error(error, phase):
    from netmiko.exceptions import NetmikoAuthenticationException, ReadTimeout
    from paramiko.ssh_exception import AuthenticationException, BadHostKeyException

    seen = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        if isinstance(error, BadHostKeyException):
            return "clave_modificada"
        if isinstance(error, (AuthenticationException, NetmikoAuthenticationException)):
            return "autenticacion"
        if isinstance(error, (TimeoutError, ReadTimeout)):
            return "timeout"
        error = error.__cause__ or error.__context__
    return phase


def create_session(device, credentials, host_keys):
    from netmiko import ConnectHandler
    from paramiko import SSHClient

    client = SSHClient()
    for key_type, key in host_keys.items():
        client.get_host_keys().add(device.host_key_name, key_type, key)
    session = ConnectHandler(
        device_type=device.kind, host=device.address, port=device.port, **credentials,
        ssh_strict=True, system_host_keys=False, alt_host_keys=False,
        use_keys=False, allow_agent=False, allow_auto_change=False, auto_connect=False,
        conn_timeout=10, banner_timeout=15, auth_timeout=15, blocking_timeout=10,
        timeout=20, session_timeout=20, read_timeout_override=30,
    )
    # Netmiko 4.8.0 applies RejectPolicy to this client without reloading any keys.
    session._get_ssh_client_instance = lambda: client
    return session


def read_configuration(session, kind):
    session.set_base_prompt()
    session.enable()
    session.set_base_prompt()
    if kind == "cisco_ios":
        width = session.send_command("terminal width 511", read_timeout=30)
        if COMMAND_ERRORS.search(width):
            return None
    paging = session.disable_paging(command=PAGING_COMMANDS[kind])
    if COMMAND_ERRORS.search(paging):
        return None
    response = session.send_command("show running-config", read_timeout=30)
    if isinstance(response, str) and response.strip() and not COMMAND_ERRORS.search(response):
        return response
    return None


def backup_device(device, credentials, trusted, storage, run_id):
    host_keys = trusted.lookup(device.host_key_name)
    if host_keys is None:
        return "clave_desconocida",

    session = None
    configuration = None
    problems = []
    phase = "conexion"
    try:
        session = create_session(device, credentials, host_keys)
        session.establish_connection()
        phase = "extraccion"
        configuration = read_configuration(session, device.kind)
        if configuration is None:
            problems.append("respuesta_invalida")
    except Exception as error:
        problems.append(classify_transport_error(error, phase))
    finally:
        if session is not None:
            client = getattr(session, "remote_conn_pre", None)
            try:
                # Netmiko disconnect suppresses transport close errors. Call the
                # underlying cleanup first, then release Netmiko's logger filter.
                if client is not None:
                    session.paramiko_cleanup()
            except Exception:
                problems.append("desconexion")
                try:
                    client.close()
                except Exception:
                    pass  # The close failure is already recorded.
            finally:
                try:
                    session.disconnect()
                except Exception:
                    if "desconexion" not in problems:
                        problems.append("desconexion")

    if problems:
        return tuple(problems)
    try:
        published = storage.store(device.name, run_id, configuration)
    except StagingCleanupError:
        return "almacenamiento", "limpieza_temporal"
    except (OSError, ValueError):
        return "almacenamiento",
    return "ok", published


def main(argv=None):
    parser = BackupParser(description="Respaldo SSH de dispositivos Cisco inventariados.")
    parser.add_argument("--inventory", type=Path, required=True, help="CSV administrativo")
    parser.add_argument("--known-hosts", type=Path, required=True, help="Claves SSH verificadas")
    parser.add_argument("--output-dir", type=Path, required=True, help="Directorio privado existente")
    parser.add_argument("--acknowledge-private-windows-directory", action="store_true",
                        help="Confirma que el directorio Windows tiene una ACL privada preaprovisionada")
    try:
        args = parser.parse_args(argv)
        credentials = {field: os.environ.get(variable) for field, variable in ENVIRONMENT.items()}
        missing = [ENVIRONMENT[field] for field, value in credentials.items() if not value or value.isspace()]
        if missing:
            raise PreparationError("Variables de entorno requeridas sin valor: " + ", ".join(missing))
        devices = load_inventory(args.inventory)
        trusted = load_host_keys(args.known_hosts)
    except PreparationError as error:
        print(error, file=sys.stderr)
        return 1
    except (OSError, UnicodeError, csv.Error, ImportError):
        print("No se pudo preparar el inventario, known_hosts o las dependencias.", file=sys.stderr)
        return 1

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid4().hex
    succeeded = 0
    warnings = 0
    try:
        with BackupDirectory(args.output_dir, args.acknowledge_private_windows_directory) as storage:
            for device in devices:
                result = backup_device(device, credentials, trusted, storage, run_id)
                if result[0] == "ok":
                    published = result[1]
                    succeeded += 1
                    notice = ""
                    if published.cleanup_warning:
                        warnings += 1
                        notice = " advertencia=limpieza_temporal"
                    print(f"{device.name} ok archivo={published.filename} sha256={published.digest}{notice}")
                else:
                    print(f"{device.name} fallo categorias={','.join(result)}")
    except (OSError, ImportError):
        print("No se pudo preparar o cerrar el directorio privado, o cargar Netmiko.", file=sys.stderr)
        return 1
    failed = len(devices) - succeeded
    print(f"Ejecución {run_id} solicitados={len(devices)} exitosos={succeeded} "
          f"fallidos={failed} advertencias={warnings}")
    if failed == 0:
        return 0
    return 2 if succeeded else 3


if __name__ == "__main__":
    # Paramiko may otherwise log raw exceptions through the root fallback.
    logging.disable(logging.CRITICAL)
    raise SystemExit(main())
