# Technical Design Document (TDD)
## Arquitectura de Infraestructura de Red - TecnoNet Solutions


**Versión:** 1.0  

---

## 1. Resumen Ejecutivo

El presente documento detalla la arquitectura técnica para la modernización de la infraestructura de red corporativa de TecnoNet Solutions. El diseño tiene como objetivo reemplazar la infraestructura legada en la sede central (Costa Rica), estandarizar las operaciones en el centro regional (sede Remota) y asegurar la conectividad remota para operadores (Nicaragua), estableciendo un modelo base escalable para futuras expansiones en la región de LATAM.

La arquitectura garantiza una disponibilidad mínima del 99.5% mediante un diseño jerárquico redundante de tres capas (Núcleo, Distribución, Acceso), alta disponibilidad perimetral (HA), y segmentación segura del tráfico.

---

## 2. Arquitectura de Red (Modelo Jerárquico)

La solución se basa en el modelo de tres capas recomendado por las mejores prácticas de la industria, garantizando aislamiento de fallos, escalabilidad hasta 1.045 usuarios locales y rendimiento óptimo de los servicios.

### 2.1. Capa de Núcleo (Core)

El backbone de la red central en Costa Rica está diseñado para enrutamiento de alta velocidad y conmutación sin bloqueos.

* **Hardware:** 2x Cisco Catalyst 9300 (C9300-48UXM) ubicados en el centro de datos principal.
* **Alta Disponibilidad:** Configuración en clúster lógico mediante tecnología StackWise, operando como un único plano de control y compartiendo la función de puerta de enlace predeterminada.
* **Enrutamiento Dinámico:** Implementación de OSPF (Área 0) como protocolo de enrutamiento interior (IGP). Se inyecta explícitamente la superred corporativa `10.1.0.0/16` en el proceso OSPF del enrutador de distribución (CR-RTR-1) para garantizar que el tráfico de retorno desde los túneles VPN conozca la ruta exacta hacia las VLANs de usuarios.

### 2.2. Capa de Distribución

Esta capa actúa como límite entre las políticas de usuario y el enrutamiento de alta velocidad, consolidando los enlaces del edificio de 5 niveles.

* **Hardware:** 2x Cisco Catalyst 9300L (C9300L-48T-4G).
* **Agregación y Redundancia:** Uplinks redundantes de fibra a 10 Gbps hacia la capa de núcleo, empaquetados mediante EtherChannel (LACP) para balanceo de carga y tolerancia a fallos físicos.
* **Políticas y QoS:** Aplicación de políticas de Calidad de Servicio (QoS) para priorizar tráfico sensible a la latencia (voz IP y videoconferencia) antes de inyectarlo al backbone.

### 2.3. Capa de Acceso

Proporciona la conectividad final a los dispositivos de los usuarios corporativos, aplicando los controles de seguridad de Capa 2 (Blue Team).

* **Hardware:** 12x Cisco Catalyst 9200L (C9200L-24T-4G) distribuidos en los 5 niveles en Costa Rica, y 3 unidades en la sede Remota. Uplinks de 1 Gbps hacia distribución.
* **Segmentación Lógica:** Asignación de VLANs dedicadas por departamento operativo (VLAN 10: Soporte, VLAN 20: Finanzas, VLAN 30: Ingeniería, VLAN 40: Innovación, VLAN 50: Gerencia).
* **Seguridad de Puerto (L2):** * Implementación de `Rapid-PVST+` para convergencia acelerada del árbol de expansión.
  * Habilitación de `Spanning-Tree PortFast` exclusivo en puertos de usuario final.
  * Activación global de `BPDU Guard` para desactivar automáticamente interfaces ante la conexión no autorizada de switches de terceros (prevención de bucles).
  * Asignación de todos los puertos inactivos a una VLAN de Blackhole (ej. VLAN 999) en estado administratively down.

---

## 3. Conectividad WAN y Seguridad Perimetral

### 3.1. Acceso a Internet y Alta Disponibilidad WAN

* **Equipamiento:** 2x Routers Cisco ISR 4331 en Costa Rica operando en esquema Activo/Respaldo.
* **Conectividad:** Enlaces de fibra duales de 1 Gbps provistos por operadores locales (ej. ICE en Costa Rica, Tigo en Remota) eliminando el punto único de fallo hacia la red pública.

### 3.2. Seguridad Perimetral (NGFW)

* **Equipamiento:** Firewalls Cisco Firepower 2110 (o serie ASA en borde).
* **Control de Acceso:** Inspección profunda de paquetes y listas de control de acceso (ACL) de estado. Se implementó una arquitectura de ACL estricta ("Outside-In") evitando problemas de *Shadowing*, garantizando que el tráfico IPsec (UDP 500) y el tráfico desencapsulado retornen a la LAN sin ser descartados por reglas de denegación implícitas.

### 3.3. Interconexión VPN IPsec (Sede Nicaragua)

Para dar soporte a 400 operadores remotos en el centro de Nicaragua, se desplegó un túnel VPN Site-to-Site robusto:

* **Fase 1 (IKEv1):** Políticas endurecidas utilizando encriptación `AES-256`, hashing `SHA`, autenticación mediante llave precompartida y Diffie-Hellman `Group 5`.
* **Fase 2 (IPsec):** `Transform-set` configurado con `esp-aes-256` y `esp-sha-hmac` para asegurar la integridad y confidencialidad de la carga útil, mitigando discrepancias criptográficas entre equipos.
* **Exención de NAT:** Tráfico interesante (red `10.3.0.0/22` hacia `10.1.0.0/16`) correctamente excluido de las traducciones de direcciones (NAT0) para permitir el flujo transparente bidireccional.

---

## 4. Mitigación de Riesgos & Hardening de Infraestructura

Para evitar ataques vectoriales comunes dentro de la infraestructura local de **TecnoNet Solutions**, se aplicaron políticas estrictas de endurecimiento (*Hardening*) basadas en las mejores prácticas de Cisco y guías de la NSA:

### 4.1. Seguridad de Capa 2 (Switching Hardening)

* **Port Security:** Configuración de límites de direcciones MAC en los switches de acceso corporativos para evitar ataques de inundación de tablas MAC (*MAC Flooding*). Los puertos no utilizados fueron desactivados administrativamente (`shutdown`) y asignados a una VLAN muerta (VLAN 999).
* **DHCP Snooping & DAI:** Activación de DHCP Snooping en las VLANs de usuarios para bloquear servidores DHCP no autorizados (*Rogue DHCP*) y mitigar ataques Man-in-the-Middle (MitM), complementado con *Dynamic ARP Inspection (DAI)*.
* **Mitigación de STP Attacks:** Despliegue de `Spanning-Tree PortFast` y `BPDU Guard` en los puertos de acceso perimetrales para evitar que dispositivos de usuarios alteren la topología lógica del árbol de expansión.

### 4.2. Control de Acceso Administrativo (Plano de Gestión)

* **Acceso Seguro Exclusivo:** Desactivación absoluta de Telnet en toda la red. Toda la gestión CLI se realiza bajo **SSHv2** con criptografía RSA de 2048 bits.
* **Seguridad de Contraseñas:** Encriptación robusta de credenciales locales mediante `service password-encryption` y contraseñas de enable con algoritmos tipo `enable secret`.
* **Aislamiento de Gestión:** Creación de una VLAN de Gestión Out-of-Band (VLAN 100) exclusiva para los administradores, restringiendo el acceso administrativo desde las VLANs comunes de empleados mediante Listas de Control de Acceso (ACLs).

---

## 5. Telemetría, Observabilidad y Gestión Centralizada

Esta red tiene un monitoreo proactivo para garantizar el cumplimiento de los SLAs de disponibilidad. El diseño teórico y técnico incluye los siguientes componentes de visibilidad:

* **5.1. Recolección de Eventos (Syslog):** Todos los firewalls Cisco y routers centrales redirigen sus logs de auditoría técnica y alertas de seguridad hacia un servidor Syslog centralizado para correlación de eventos.
* **5.2. Monitoreo de Infraestructura (SNMPv3):** Implementación de SNMPv3 (garantizando autenticación y cifrado SHA/AES) para que un servidor de monitoreo central (CR-SERVER-1) vigile métricas de rendimiento como uso de CPU, memoria de los switches Catalyst y ancho de banda en interfaces WAN.
* **5.3. Análisis de Tráfico (NetFlow):** Habilitación de NetFlow en interfaces del router central `CR-RTR-1` para mapear los patrones de tráfico, identificar cuellos de botella y detectar anomalías de red o comportamientos sospechosos (como exfiltración de datos).

---

## 6. Automatización de respaldos (NetDevOps)

El script `scripts/backup_network.py` valida el inventario y las claves de host, abre una sesión SSH por dispositivo y guarda una copia de `show running-config` en un directorio privado. Admite Cisco IOS y ASA. `docs/tabla_direccionamiento.csv` sigue siendo la referencia de diseño. Usa un inventario de gestión distinto para los respaldos.

### 6.1. Instalación

Usa CPython 3.12 o 3.13 en Linux o Windows x86-64. Crea un entorno aislado con `python -m venv .venv` y actívalo antes de instalar. El lock incluye Netmiko 4.8.0 y sus dependencias transitivas.

```shell
python -m pip install --require-hashes --index-url https://pypi.org/simple -r requirements.txt
python -m pip check
```

### 6.2. Inventario y acceso SSH

Copia [el CSV de ejemplo](docs/management_inventory.example.csv) fuera del repositorio y sustituye las direcciones de documentación por las aprobadas. El programa solo usa el archivo indicado con `--inventory`. El CSV UTF-8 requiere `name`, `management_ip` y `device_type`. La columna `port` usa 22 si se omite o queda vacía. Admite IP literales IPv4 e IPv6 sin ámbito, `cisco_ios` y `cisco_asa`, hasta 256 dispositivos y un tamaño máximo de 256 KiB. Los nombres son ASCII, tienen de 1 a 63 caracteres y empiezan con una letra o un dígito. Pueden incluir guiones y guiones bajos. Se comparan sin distinguir mayúsculas y cada par IP normalizada y puerto debe ser único.

Configura `NET_USER` y `NET_PASS` para SSH y `NET_SECRET` para el modo enable mediante el entorno del proceso o un gestor de secretos. Si usas un archivo `.env`, cárgalo mediante una herramienta externa. Antes de guardar las claves públicas en `known_hosts`, confirma las huellas con el propietario o en la consola de administración por un canal de confianza. Usa `[IP]:puerto` para puertos distintos de 22. Se admiten entradas OpenSSH literales o con hash, con los tipos de clave que entiende Paramiko.

Las claves se validan una vez y se conservan en memoria durante toda la ejecución. Aplica las rotaciones antes de iniciar el respaldo. Si falta la clave del destino, el programa omite la conexión y la registra como fallo del dispositivo. Una discrepancia durante SSH se distingue cuando la biblioteca conserva la excepción correspondiente.

### 6.3. Ejecución y resultado

Con rutas absolutas, el comando se puede lanzar desde cualquier directorio. En Windows agrega `--acknowledge-private-windows-directory` después de configurar la ACL descrita abajo.

```shell
python /ruta/al/repositorio/scripts/backup_network.py --inventory /ruta/privada/management.local.csv --known-hosts /ruta/privada/known_hosts.local --output-dir /ruta/privada/backups
```

| Código | Resultado |
| --- | --- |
| 0 | Todos los dispositivos se respaldaron. |
| 1 | Argumentos, credenciales, inventario o preparación inválidos. |
| 2 | Algunos dispositivos se respaldaron y otros fallaron. |
| 3 | Fallaron todos los respaldos solicitados. |

El script resume cada dispositivo y la ejecución. Registra los fallos de cierre y descarta la copia de esa sesión. Distingue autenticación, timeout cuando es identificable por tipo de excepción, conexión, extracción, respuesta inválida y almacenamiento. Tras entrar en modo enable, vuelve a leer el prompt. En IOS ajusta el ancho con un comando de la sesión y en ASA usa el ancho solicitado al abrir el canal SSH. La paginación se desactiva en ambas plataformas.

Netmiko recibe 10 s para la conexión TCP, 15 s para el banner y otros 15 s para la autenticación, 10 s para el bloqueo de lectura del canal y 30 s para las lecturas de comandos. El bloqueo de sesión y el parámetro general `timeout` se fijan en 20 s. Estos ajustes acotan fases concretas y no garantizan un plazo global. La ejecución es secuencial.

### 6.4. Protección de las copias y límites

Prepara el directorio privado antes de ejecutar. En Linux debe pertenecer al usuario y tener modo `0700`. Los archivos se crean con permisos de hasta `0600`. En Windows, restringe la ACL NTFS del directorio y la herencia antes de confirmar el aprovisionamiento. El script verifica que la ruta exista y carezca de puntos de reanálisis. La revisión de la ACL queda a cargo del operador. Usa un sistema de archivos local como ext4 en Linux o NTFS en Windows y conserva el directorio y sus padres bajo tu control.

La publicación usa un enlace duro en Linux o un renombrado exclusivo en Windows. Cada nombre combina dispositivo, fecha UTC e identificador de ejecución. Si ya existe, el programa informa un fallo de almacenamiento y conserva el archivo anterior. Un fallo de escritura o publicación cuenta como respaldo fallido. Si además falla la retirada del temporal, el resultado incluye la categoría `limpieza_temporal`.

Cuando Linux publica la copia pero no puede retirar el temporal, informa `advertencia=limpieza_temporal`, mantiene el archivo definitivo y muestra su SHA-256. Esa copia cuenta como publicada a efectos del código de salida. El resumen contabiliza las advertencias por separado. Revisa cualquier `.netbackup-*.tmp` residual dentro del directorio privado. El archivo se sincroniza antes de publicarlo, pero la persistencia del nombre tras una pérdida de energía no está garantizada. Mantén las copias, el inventario real y las claves de confianza fuera de Git.

Una respuesta aceptada podría ser parcial cuando el equipo no muestra un error reconocible. Las pruebas offline cubren parámetros con dobles y ejercitan la política de claves de las bibliotecas con transporte simulado. El funcionamiento en dispositivos y Packet Tracer queda por validar. El proyecto original de Packet Tracer y los commits anteriores pueden conservar valores ficticios del laboratorio. Los exports de texto son referencias y sus marcadores se aprovisionan localmente antes de aplicarlos.

```shell
python -B -m unittest discover -s tests -v
```

---

## 7. Diseño de Direccionamiento IP (VLSM)

El esquema de direccionamiento IPv4 se planificó utilizando enrutamiento interdominios sin clases (CIDR/VLSM) sobre el bloque maestro `10.0.0.0/8`, garantizando un 20% de margen para crecimiento y minimizando el desperdicio de direcciones.

**Control de DHCP:** Para evitar colisiones de IP e interrupciones en la gestión de switches (Capa 2), los pools de DHCP en los routers de distribución incluyen exclusiones explícitas de las primeras 10 direcciones de cada subred (ej. `10.3.0.1` a `10.3.0.10`).

| Subred | Descripción | Hosts Necesarios | Máscara | Subnet ID | Rango Usable | Gateway |
| --- | --- | --- | --- | --- | --- | --- |
| **CR-N1-Soporte** | Nivel 1 CR (420 usuarios) | 420 | /22 | `10.1.0.0/22` | `10.1.0.1 - 10.1.3.254` | `10.1.0.1` |
| **CR-N3-Ingeniería** | Nivel 3 CR (310 usuarios) | 310 | /23 | `10.1.4.0/23` | `10.1.4.1 - 10.1.5.254` | `10.1.4.1` |
| **CR-N2-Finanzas** | Nivel 2 CR (160 usuarios) | 160 | /24 | `10.1.6.0/24` | `10.1.6.1 - 10.1.6.254` | `10.1.6.1` |
| **CR-N4-Innovación** | Nivel 4 CR (95 usuarios) | 95 | /25 | `10.1.7.0/25` | `10.1.7.1 - 10.1.7.126` | `10.1.7.1` |
| **CR-N5-Gerencia** | Nivel 5 CR (60 usuarios) | 60 | /26 | `10.1.7.128/26` | `10.1.7.129 - 10.1.7.190` | `10.1.7.129` |
| **Sede-Remota-Total** | 230 usuarios | 230 | /24 | `10.2.0.0/24` | `10.2.0.1 - 10.2.0.254` | `10.2.0.1` |
| **Nicaragua-VPN** | 400 operadores | 400 | /22 | `10.3.0.0/22` | `10.3.0.1 - 10.3.3.254` | `10.3.0.1` |
| **WAN-Enlaces** | Punto-punto | 2 hosts | /30 | `10.255.255.0/30` | `10.255.255.1 - 10.255.255.2` | N/A |

*(Referencia extraída del plan maestro de direccionamiento)*

---

## 8. Lista de Materiales (BoM) y Estimación Financiera

La proyección económica contempla hardware enterprise Cisco, licencias y costos operativos recurrentes. El presupuesto de inversión en capital (CAPEX) asciende a aproximadamente $255.000 USD, cubriendo la infraestructura principal.

### 8.1. Inversión en Capital (CAPEX) - Equipamiento

| Categoría | Cantidad | Costo por unidad (USD) | Subtotal (USD) |
| --- | --- | --- | --- |
| **Core switches** | 2 | 15.000 | 30.000 |
| **Switches de distribución** | 3 | 8.000 | 24.000 |
| **Switches de acceso** | 15 | 3.500 | 52.500 |
| **Routers ISR** | 3 | 10.000 | 30.000 |
| **Firewalls perimetrales** | 2 | 20.000 | 40.000 |
| **APs WiFi** | 20 | 800 | 16.000 |
| **Cables, fibra y accesorios** | - | - | 20.000 |
| **Instalación y pruebas** | - | - | 42.500 |
| **Total Estimado CAPEX** | | | **255.000 USD** |

### 8.2. Gastos Operativos Anuales (OPEX)

| Concepto | Descripción | Costo anual (USD) |
| --- | --- | --- |
| **Servicios ISP sede Costa Rica** | Dos enlaces de fibra 1 Gbps para redundancia | 60.000 |
| **Servicios ISP sede Remota** | Enlace de fibra dedicado para 230 usuarios | 24.000 |
| **Servicios en la nube** | Uso de base de datos transaccional en IBM Cloud | 24.000 |
| **Licencias y software** | Licencias de firewall, IPS, VPN y gestión de red | 18.000 |
| **Total Estimado OPEX** | | **126.000 USD** |
