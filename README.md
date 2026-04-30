# Técnicas de Hacking — Prácticas

Repositorio de prácticas de la asignatura **Técnicas de Hacking**  
Universidad Europea de Madrid | Curso 2025–2026

## Estructura

```
tecnicas-hacking/
├── P1_Reconocimiento_pasivo/
│   └── doc/                    # Reporte, bibliografía e imágenes
├── P2_Reconocimiento_activo/
│   ├── doc/                    # Reporte (Typst + PDF), bibliografía e imágenes
│   └── src/                    # Código fuente Python
│       ├── host_discovery.py   # Función craft_discovery_pkts + script principal
│       ├── host_discovery.ipynb# Jupyter Notebook con demostraciones
│       └── pyproject.toml      # Dependencias del proyecto (uv)
├── pyproject.toml              # Configuración uv raíz
├── uv.lock                     # Lockfile de dependencias
└── README.md                   # Este archivo
```

## P2: Reconocimiento Activo

**Objetivo:** Implementar estímulos para descubrimiento de hosts con Scapy
(UDP, TCP ACK, ICMP Timestamp) y analizar el comportamiento por defecto de Nmap.

### Entorno de laboratorio

```bash
# Crear red Docker
docker network create --subnet=172.20.0.0/24 lab_net

# Arrancar contenedor objetivo
docker run -d --name target1 --network lab_net --ip 172.20.0.2 target-lab
```
