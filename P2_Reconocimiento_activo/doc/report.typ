// Práctica 2: Reconocimiento Activo
// Técnicas de Hacking | Universidad Europea de Madrid
// ============================================================

// ---- Metadatos del documento --------------------------------
#set document(
  title: "Práctica 2: Reconocimiento Activo",
  author: "Marco Arizmendi Garcia",
)

// ---- Configuración de página --------------------------------
#set page(
  paper: "a4",
  margin: (x: 2.5cm, y: 2.8cm),
  header: context {
    if counter(page).get().first() > 1 {
      set text(8pt, fill: luma(130))
      grid(
        columns: (1fr, 1fr),
        align(left)[Técnicas de Hacking — UE Madrid],
        align(right)[P2: Reconocimiento Activo],
      )
      line(length: 100%, stroke: 0.4pt + luma(180))
    }
  },
  footer: context {
    if counter(page).get().first() > 1 {
      set text(8pt, fill: luma(130))
      line(length: 100%, stroke: 0.4pt + luma(180))
      align(center)[
        #counter(page).display("1 de 1", both: true)
      ]
    }
  },
)

// ---- Tipografía ---------------------------------------------
#set text(font: "New Computer Modern", size: 11pt, lang: "es")
#set par(justify: true, leading: 0.7em, spacing: 1.2em)
#set heading(numbering: "1.1.")
#show heading.where(level: 1): it => {
  v(1.2em)
  text(weight: "bold", size: 14pt)[#it]
  v(0.4em)
}
#show heading.where(level: 2): it => {
  v(0.8em)
  text(weight: "bold", size: 12pt)[#it]
  v(0.2em)
}

// ---- Bloques de código --------------------------------------
#show raw.where(block: true): it => {
  set text(size: 9pt, font: "New Computer Modern Mono")
  block(
    fill: luma(245),
    inset: (x: 1em, y: 0.8em),
    radius: 4pt,
    width: 100%,
    it,
  )
}

// ============================================================
// PORTADA
// ============================================================
#align(center)[
  #v(3.5cm)

  #text(13pt, weight: "bold", fill: luma(80))[TÉCNICAS DE HACKING]
  #v(0.6cm)
  #line(length: 60%, stroke: 1pt + luma(200))
  #v(0.6cm)
  #text(22pt, weight: "bold")[Práctica 2: Reconocimiento Activo]
  #v(1.2cm)

  #text(13pt)[Marco Arizmendi Garcia]
  #v(0.3cm)
  #text(11pt, fill: luma(80))[NIA: 22490423]
  #v(0.5cm)
  #text(11pt)[Universidad Europea de Madrid]
  #v(0.2cm)
  #text(11pt)[Grado en Ingeniería Informática en Ciberseguridad]
  #v(0.2cm)
  #text(11pt, fill: luma(80))[Curso 2025–2026]
  #v(0.2cm)
  #text(11pt, fill: luma(80))[Abril, 2026]

  #v(1.5cm)
  #line(length: 60%, stroke: 1pt + luma(200))
  #v(0.5cm)
  #text(10pt, fill: luma(100), style: "italic")[
    Profesor: Robledano Abasolo, Alfredo \
    alfredo.robledano\@universidadeuropea.es
  ]
]

#pagebreak()

// ============================================================
// RESUMEN
// ============================================================
#heading(level: 1, numbering: none)[Resumen]

Esta práctica aborda el reconocimiento activo de redes como etapa fundamental en
el proceso de auditoría de seguridad. En la primera parte, se implementa en Python
una función genérica de descubrimiento de hosts mediante la librería Scapy
@scapy2024, empleando tres protocolos de red y transporte: UDP @rfc768,
TCP con bandera ACK @rfc793 e ICMP Timestamp @rfc792. Los paquetes construidos se
envían sobre un entorno simulado con contenedores Docker, identificando hosts activos
a partir de las respuestas recibidas. En la segunda parte, se analiza el comportamiento
por defecto de Nmap @lyon2009nmap al realizar un escaneo de puertos, caracterizando
los paquetes enviados, su volumen y la interpretación de respuestas para determinar el
estado de un puerto (abierto, cerrado o filtrado). Los resultados se validan mediante
capturas de tráfico con tcpdump.

*Palabras clave:* reconocimiento activo, Scapy, Nmap, descubrimiento de hosts,
escaneo de puertos, TCP SYN, ICMP Timestamp, UDP.

#pagebreak()

// ============================================================
// ÍNDICE
// ============================================================
#outline(
  title: [Índice],
  indent: 1.5em,
)

#pagebreak()

// ============================================================
// 1. INTRODUCCIÓN
// ============================================================
= Introducción

El reconocimiento activo constituye la segunda fase del ciclo de auditoría de
seguridad, una vez completada la etapa pasiva. A diferencia del reconocimiento
pasivo, en esta fase el auditor envía paquetes hacia los sistemas objetivo y analiza
las respuestas para obtener información sobre hosts activos, servicios expuestos y
topología de la red @mcnab2016network. Este tráfico es visible para los sistemas de
detección de intrusiones, por lo que su uso debe limitarse a entornos controlados y
con autorización explícita.

El presente trabajo se desarrolla íntegramente sobre un laboratorio virtualizado
compuesto por contenedores Docker, en cumplimiento con el aviso legal y ético de la
práctica. Las herramientas empleadas son:

- *Scapy* @scapy2024: librería Python para construcción y envío de paquetes de red
  a bajo nivel, que permite craftar paquetes con precisión a nivel de cada campo de
  cabecera.
- *Nmap* @lyon2009nmap: escáner de red ampliamente utilizado en administración de
  sistemas y auditorías de seguridad.
- *tcpdump*: capturador de tráfico de línea de comandos que actúa como snifer de
  paquetes para validar y evidenciar los resultados.
- *Docker*: plataforma de contenedores utilizada para crear el entorno de pruebas
  aislado.

La topología del laboratorio consiste en una red Docker privada (`172.20.0.0/24`)
con un contenedor objetivo que expone HTTP en el puerto 80 (nginx) y SSH en el
puerto 22 (openssh-server). Kali Linux actúa como máquina atacante con IP `172.20.0.1`
a través de la interfaz bridge de Docker.

// ============================================================
// 2. DESARROLLO
// ============================================================
= Desarrollo

== Descubrimiento de hosts con Scapy

El descubrimiento de hosts tiene por objetivo determinar qué direcciones IP de una
red corresponden a dispositivos activos. Dado que los hosts pueden bloquear ciertos
tipos de tráfico, el uso de múltiples protocolos de forma complementaria aumenta la
probabilidad de detección. A continuación se describen los tres mecanismos
implementados.

=== Protocolo UDP

El protocolo UDP (User Datagram Protocol) @rfc768 es un protocolo de transporte no
orientado a conexión y sin mecanismo de confirmación de entrega. Su uso para
descubrimiento de hosts se basa en una característica del estándar IP: cuando un
datagrama UDP llega a un puerto cerrado de un host activo, el sistema operativo
genera automáticamente un mensaje ICMP de tipo 3 (Destino inalcanzable), código 3
(Puerto inalcanzable) @rfc792, dirigido al emisor.

#figure(
  table(
    columns: (auto, 1fr),
    align: (left, left),
    stroke: 0.5pt + luma(180),
    table.header(
      table.cell(fill: luma(230))[*Campo*],
      table.cell(fill: luma(230))[*Valor*],
    ),
    [Estímulo enviado], [Datagrama UDP → IP destino, puerto 80],
    [Respuesta (host activo)], [ICMP tipo 3, código 3 (Port Unreachable)],
    [Respuesta (host inactivo)], [Ninguna (timeout)],
    [Limitación], [Cortafuegos puede filtrar ICMP saliente],
  ),
  caption: [Mecanismo de descubrimiento UDP],
)

En Scapy, el paquete se construye como: `IP(dst=ip) / UDP(dport=port)`.

=== Protocolo TCP con bandera ACK

En el protocolo TCP @rfc793, la bandera ACK se utiliza para confirmar la recepción
de segmentos dentro de una conexión establecida. Al enviar un segmento TCP con
únicamente la bandera ACK activa hacia un host sin que exista ninguna conexión
TCP previa, dicho segmento es inválido desde el punto de vista del protocolo. Un
host accesible responde con un segmento RST (Reset), independientemente del estado
del puerto destino, siempre que no haya un cortafuegos de inspección de estado
(stateful) que descarte el paquete.

#figure(
  table(
    columns: (auto, 1fr),
    align: (left, left),
    stroke: 0.5pt + luma(180),
    table.header(
      table.cell(fill: luma(230))[*Campo*],
      table.cell(fill: luma(230))[*Valor*],
    ),
    [Estímulo enviado], [Segmento TCP flag=ACK → IP destino, puerto 80],
    [Respuesta (host activo, sin fw stateful)], [Segmento TCP flag=RST],
    [Respuesta (host con fw stateful / inactivo)], [Ninguna (timeout)],
    [Ventaja], [Atraviesa cortafuegos sin estado],
  ),
  caption: [Mecanismo de descubrimiento TCP ACK],
)

En Scapy: `IP(dst=ip) / TCP(dport=port, flags="A")`.

=== Protocolo ICMP Timestamp Request

El estándar ICMP @rfc792 define el tipo 13 (Timestamp Request) como una consulta
al host destino para que devuelva su hora actual del sistema. Un host que procesa
este tipo de mensaje responde con ICMP tipo 14 (Timestamp Reply), confirmando
inequívocamente que está activo y alcanzable. Sin embargo, muchos sistemas operativos
modernos y dispositivos de seguridad bloquean o ignoran este tipo de mensajes por
razones de privacidad, por lo que la ausencia de respuesta no implica necesariamente
que el host esté inactivo.

#figure(
  table(
    columns: (auto, 1fr),
    align: (left, left),
    stroke: 0.5pt + luma(180),
    table.header(
      table.cell(fill: luma(230))[*Campo*],
      table.cell(fill: luma(230))[*Valor*],
    ),
    [Estímulo enviado], [ICMP tipo 13, código 0 (Timestamp Request)],
    [Respuesta (host activo)], [ICMP tipo 14, código 0 (Timestamp Reply)],
    [Respuesta (host bloqueado / inactivo)], [Ninguna (timeout)],
    [Limitación], [Frecuentemente filtrado por SO y cortafuegos],
  ),
  caption: [Mecanismo de descubrimiento ICMP Timestamp],
)

En Scapy: `IP(dst=ip) / ICMP(type=13, code=0)`.

=== Diseño e implementación de `craft_discovery_pkts`

La función `craft_discovery_pkts` implementa la construcción de paquetes para los
tres protocolos de forma modular y reutilizable. Su firma es:
```python
def craft_discovery_pkts(
  protocols: Union[list[str], str],   # Obligatorio
  ip_range: str,                       # Obligatorio
  pkt_count: dict[str, int] | None = None,  # Opcional (def: 1 paquete)
  port: int = 80,                      # Opcional (def: puerto 80)

) -> list:
```
Los argumentos obligatorios protocols e ip_range permiten especificar uno o
varios protocolos (hasta 3) y el destino como IP individual o rango CIDR. El
argumento opcional pkt_count permite controlar el número de paquetes por protocolo,
y port establece el puerto para las capas de transporte TCP y UDP.

La función normaliza los protocolos a lista, valida que sean válidos, resuelve el
rango de IPs mediante ipaddress.ip_network() y construye los paquetes iterando
sobre todas las IPs y protocolos.

== Comportamiento por defecto de Nmap y estado de puertos

=== Definición de estado de puerto

El estado de un puerto en el contexto del reconocimiento de red refleja el
comportamiento observable de ese puerto ante un estímulo externo @lyon2009nmap.
Nmap define seis estados posibles; los tres principales son:

#figure(
table(
columns: (auto, auto, 1fr),
align: (left, left, left),
stroke: 0.5pt + luma(180),
table.header(
table.cell(fill: luma(230))[Estado],
table.cell(fill: luma(230))[Estímulo (SYN scan)],
table.cell(fill: luma(230))[Respuesta y significado],
),
[Abierto],
[SYN → puerto],
[SYN-ACK: existe un servicio escuchando y aceptando conexiones],

[*Cerrado*],
[SYN → puerto],
[RST: el puerto es accesible pero ningún servicio está escuchando],

[*Filtrado*],
[SYN → puerto],
[Sin respuesta o ICMP Unreachable: un cortafuegos descarta el paquete
 antes de que llegue al servicio],
),
caption: [Estados de puerto y su determinación mediante SYN scan],
)

=== Comportamiento por defecto de Nmap

Al ejecutar Nmap como usuario root sin argumentos de escaneo adicionales
(nmap <IP>), la herramienta realiza por defecto un SYN scan (-sS).
Este tipo de escaneo envía un segmento TCP con únicamente la bandera SYN activa
hacia cada puerto, sin completar el handshake TCP de tres vías. Por ello también
se denomina half-open scan o stealth scan.

Los parámetros por defecto relevantes son:

Tipo de escaneo: SYN scan (-sS)

Puertos analizados: los 1.000 puertos TCP más comunes según la base de
datos nmap-services

Paquetes enviados: exactamente 1 paquete SYN por puerto → 1.000 paquetes SYN

Descubrimiento de hosts: activado por defecto (ICMP echo + TCP-SYN/443 +
TCP-ACK/80 + ICMP timestamp), desactivado en este análisis con -Pn

Resolución DNS: activada por defecto, desactivada con -n

El uso de -Pn en el análisis de la Parte 2 permite aislar exclusivamente el
tráfico de escaneo de puertos, descartando los paquetes de descubrimiento de hosts
tal como indica el enunciado de la práctica.

=== Análisis de los paquetes capturados

La captura de tráfico con tcpdump durante un escaneo nmap -sS -Pn 172.20.0.2
revela el comportamiento descrito:

tcpdump -r captura_nmap.pcap -n 'tcp[tcpflags] & tcp-syn != 0 and
  tcp[tcpflags] & tcp-ack == 0'
Se observa una ráfaga de paquetes SYN salientes desde Kali (172.20.0.1) hacia
todos los puertos del objetivo (172.20.0.2). Las respuestas obtenidas son:

Puerto 22 (SSH): SYN-ACK → estado abierto (openssh-server en ejecución)

Puerto 80 (HTTP): SYN-ACK → estado abierto (nginx en ejecución)

Puerto 443 (HTTPS): RST → estado cerrado (sin servicio HTTPS)

Puertos 1–21, 23–79, 81–442, 444–65535 (top 1000): RST → estado cerrado

// ============================================================
// 3. RESULTADOS
// ============================================================
= Resultados

== Resultados: Descubrimiento de hosts con Scapy

El entorno de pruebas consistió en la red Docker 172.20.0.0/24 con un contenedor
activo en 172.20.0.2 (nginx en puerto 80, openssh-server en puerto 22) y la IP
172.20.0.100 sin host asignado.

#figure(
image("images/Screenshot1.png", width: 88%),
caption: [
DEMO 1 — Los tres protocolos (UDP, TCP_ACK, ICMP_TS) contra el host activo
172.20.0.2. Se reciben respuestas en los cuatro paquetes enviados (4/4),
confirmando que el host está activo.
],
)

#figure(
image("images/Screenshot2.png", width: 88%),
caption: [
DEMO 2 — Protocolo UDP contra el host inactivo 172.20.0.100.
No se recibe ninguna respuesta (0/1), lo que indica ausencia de host
o tráfico filtrado.
],
)

#figure(
image("images/Screenshot3.png", width: 88%),
caption: [
DEMO 3 — ICMP Timestamp sobre el rango 172.20.0.0/28 (14 hosts posibles).
Solo responde 172.20.0.2, confirmando que es el único host activo del rango.
],
)

#figure(
table(
columns: (auto, auto, auto, auto, auto),
align: (left, center, center, center, center),
stroke: 0.5pt + luma(180),
table.header(
table.cell(fill: luma(230))[IP destino],
table.cell(fill: luma(230))[UDP],
table.cell(fill: luma(230))[TCP_ACK],
table.cell(fill: luma(230))[ICMP_TS],
table.cell(fill: luma(230))[¿Activo?],
),
[172.20.0.2 (target1)],   [✓ Port Unreach.], [✓ RST],  [✓ TS Reply], [Sí],
[172.20.0.100 (sin host)], [✗ Sin resp.],    [✗ —],    [✗ —],        [No],
),
caption: [Tabla resumen de resultados del descubrimiento de hosts],
)

#figure(
image("images/Screenshot3.png", width: 88%),
caption: [
Captura tcpdump durante el escaneo Scapy. Se observan los paquetes UDP,
TCP-ACK e ICMP tipo 13 enviados y las respuestas ICMP Port Unreachable,
RST y ICMP tipo 14 recibidas.
],
)

== Resultados: Comportamiento por defecto de Nmap

#figure(
image("images/Screenshot4.png", width: 88%),
caption: [
Salida de nmap -sS -Pn 172.20.0.2. Se observan los puertos abiertos
22 (ssh) y 80 (http), con el resto de los 1.000 puertos en estado cerrado.
],
)

#figure(
image("images/Screenshot5.png", width: 88%),
caption: [
Captura tcpdump durante el escaneo nmap. Se aprecia la ráfaga de paquetes
SYN salientes, las respuestas SYN-ACK de los puertos abiertos (22 y 80) y
los RST de los puertos cerrados.
],
)

#figure(
table(
columns: (1fr, auto),
align: (left, center),
stroke: 0.5pt + luma(180),
table.header(
table.cell(fill: luma(230))[Métrica],
table.cell(fill: luma(230))[Valor],
),
[Tipo de escaneo por defecto],          [-sS (SYN scan)],
[Puertos TCP analizados],               [1.000 (top ports)],
[Paquetes SYN enviados],                [1.000],
[Puertos abiertos detectados],        [2 (22/tcp, 80/tcp)],
[Puertos cerrados detectados],        [998],
[Puertos filtrados detectados],       [0],
[Tiempo total de escaneo],              [≈ 1–2 segundos],
),
caption: [Resumen cuantitativo del escaneo por defecto de Nmap contra 172.20.0.2],
)

// ============================================================
// 4. CONCLUSIONES
// ============================================================
= Conclusiones

La implementación de craft_discovery_pkts demuestra que Scapy permite construir
paquetes de descubrimiento a medida con total control sobre cada campo de las
cabeceras de red y transporte. Los tres protocolos analizados ofrecen mecanismos
complementarios: donde un cortafuegos stateful puede bloquear ICMP Timestamp o
TCP-ACK sin conexión previa, el protocolo UDP puede atravesarlo generando la
respuesta ICMP Port Unreachable desde el propio sistema operativo destino.

El análisis del comportamiento por defecto de Nmap confirma que, al ejecutarse como
root, realiza un SYN scan semi-abierto sobre los 1.000 puertos TCP más comunes,
enviando exactamente un paquete SYN por puerto. La interpretación de las respuestas
— SYN-ACK para puertos abiertos, RST para puertos cerrados y ausencia de respuesta
para puertos filtrados — permite determinar el estado de cada puerto de forma precisa
y con un tráfico mínimo hacia el objetivo.

Las evidencias capturadas con tcpdump validan ambas implementaciones, mostrando
con claridad los paquetes generados y sus respuestas. El uso de un entorno Docker
aislado garantiza el cumplimiento del marco ético y legal de la práctica.

// ============================================================
// BIBLIOGRAFÍA
// ============================================================
#pagebreak()
#bibliography("bibliography.bib", style: "ieee", title: "Bibliografía")
