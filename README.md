# Warehouse Sentinel

Sistema agéntico de monitoreo en tiempo real para proteger datos **PII** (Información Personal Identificable) y **PCI-DSS** (Datos de Tarjetas de Pago) en warehouses de datos.

---

## Tabla de contenidos

- [Qué hace](#qué-hace)
- [Arquitectura](#arquitectura)
- [Flujo de detección](#flujo-de-detección)
- [Agentes](#agentes)
- [Detectores de pre-scan](#detectores-de-pre-scan)
- [Modo local — synthetic data](#modo-local--synthetic-data)
- [Instalación](#instalación)
- [Configuración](#configuración)
- [Modos de ejecución](#modos-de-ejecución)
- [Ejemplos de uso](#ejemplos-de-uso)
- [Regulaciones cubiertas](#regulaciones-cubiertas)
- [Reglas de seguridad](#reglas-de-seguridad)

---

## Qué hace

Warehouse Sentinel conecta a tu warehouse (Snowflake, BigQuery, Redshift) y analiza continuamente:

- Consultas SQL ejecutadas y los datos que retornan
- Cambios de esquema (columnas nuevas, tablas nuevas)
- Exportaciones masivas de datos
- Cambios de permisos sospechosos
- Patrones de acceso anómalos

Cuando detecta datos sensibles o comportamiento de riesgo, **actúa automáticamente** o **escala a un humano** dependiendo de la severidad.

---

## Arquitectura

```
┌─────────────────────────────────────────────────────────────┐
│                     Warehouse Sentinel                      │
│                                                             │
│  Warehouse          Monitor Pipeline       Agent Layer      │
│  ─────────          ────────────────       ───────────      │
│  Snowflake ──────►  stream_events()  ────► Orchestrator     │
│  BigQuery  ──────►  (async, bounded  │         │            │
│  Redshift  ──────►   semaphore)      │         ├─► Classifier
│                                      │         ├─► Investigator
│                                      │         ├─► Remediator
│                                      │         └─► Reporter  │
│                                                   │          │
│  Outputs                                          ▼          │
│  ───────                              AuditService + AlertService
│  PostgreSQL (audit log)                           │          │
│  Slack / Webhook (alertas)  ◄─────────────────────          │
│  FastAPI REST (dashboard)                                    │
└─────────────────────────────────────────────────────────────┘
```

---

## Flujo de detección

Cada evento del warehouse pasa por el siguiente pipeline:

```
1. EVENTO INGRESADO
   └─ WarehouseEvent: tipo, base de datos, usuario, query, muestra de datos

2. ORCHESTRATOR (Claude planea la respuesta)
   └─ Decide qué agentes invocar y en qué orden

3. CLASSIFIER (siempre se ejecuta)
   ├─ Pre-scan rápido: PIIDetector + PCIDetector (regex, Presidio, Luhn)
   └─ Claude clasifica entidades, asigna confianza y riesgo

4. INVESTIGATOR (si has_sensitive_data = true)
   ├─ Evalúa si el acceso es anómalo
   ├─ Estima el blast radius (tablas, registros, usuarios)
   └─ Clasifica la amenaza: accidental | insider | breach | mala configuración

5. REMEDIATOR (si severidad = HIGH o CRITICAL)
   ├─ Propone: MASK, REVOKE, QUARANTINE, ALERT, ENCRYPT
   ├─ Marca qué acciones pueden aplicarse automáticamente
   └─ DELETE siempre requiere aprobación humana (regla fija)

6. REPORTER (siempre se ejecuta)
   ├─ Resumen ejecutivo y técnico
   ├─ Impacto por regulación (GDPR, CCPA, PCI-DSS, HIPAA)
   └─ Timeline de notificación obligatoria

7. PERSISTENCIA Y ALERTAS
   ├─ AuditService: guarda resultado completo en PostgreSQL
   └─ AlertService: envía a Slack y/o webhook
```

---

## Agentes

### OrchestratorAgent

El director del sistema. Recibe un `WarehouseEvent`, planea la estrategia con Claude y coordina a los demás agentes en secuencia.

**Prompt base:** razona paso a paso, retorna JSON con `agents_invoked`, `findings`, `severity`, `recommended_actions`, `escalate`.

---

### ClassifierAgent

Identifica todas las entidades sensibles en una muestra de datos. Opera en dos capas:

| Capa | Mecanismo | Velocidad |
|------|-----------|-----------|
| Pre-scan | Regex + Presidio + Luhn | Milisegundos |
| Clasificación profunda | Claude (LLM) | ~1-2 segundos |

Entidades detectadas: emails, SSNs, teléfonos, fechas de nacimiento, direcciones, nombres, PANs de tarjetas, CVVs, cuentas bancarias, IBANs, números de pasaporte, IPs.

---

### InvestigatorAgent

Analiza el contexto del evento para determinar si es un incidente real:

- Tipo de anomalía (acceso inusual, volumen atípico, horario fuera de rango)
- Blast radius estimado (registros y usuarios comprometidos)
- Categoría de amenaza: `accidental_exposure | insider_threat | external_breach | misconfiguration`
- Indicadores de Compromiso (IoCs) específicos

---

### RemediatorAgent

Propone acciones de remediación ordenadas por prioridad:

| Acción | Descripción | Auto-apply |
|--------|-------------|------------|
| `MASK` | Aplica dynamic data masking a la columna | Sí (configurable) |
| `REVOKE` | Revoca permisos al usuario o rol | Sí en CRITICAL |
| `QUARANTINE` | Mueve el dataset a zona restringida | Requiere aprobación |
| `ALERT` | Notifica al equipo de seguridad | Siempre automático |
| `ENCRYPT` | Re-encripta con nueva clave | Requiere aprobación |
| `DELETE` | Elimina los datos sensibles | **Nunca automático** |

---

### ReporterAgent

Genera documentación lista para auditorías de compliance:

- Resumen ejecutivo (2-3 oraciones)
- Resumen técnico detallado
- Impacto por regulación con deadline de notificación
- Tags de auditoría para clasificación y búsqueda

---

## Detectores de pre-scan

Los detectores son la primera línea de defensa: rápidos, sin LLM, sin costo de API.

### PIIDetector

```
Columna "user_email"    → hint: EMAIL_ADDRESS (confianza 0.75)
Valor "123-45-6789"     → Presidio: US_SSN (confianza 0.95)
Columna "first_name"    → hint: PERSON (confianza 0.75)
```

Usa **Microsoft Presidio** para análisis de valores + heurísticas de nombres de columna en español e inglés.

### PCIDetector

```
Columna "cvv"                → hint: CVV (confianza 0.95)
Valor "4532015112830366"     → Luhn válido: CREDIT_CARD (confianza 0.95)
Valor "%B4111111111111111^"  → Track data magnético: TRACK_DATA (confianza 0.99)
```

Valida PANs con el **algoritmo de Luhn** para eliminar falsos positivos.

---

## Modo local — synthetic data

### Qué es

El **LocalFileConnector** permite ejecutar el sistema completo de agentes sin conectarse a ningún warehouse real. Lee archivos locales de la carpeta `synthetic_data/` (u otra que especifiques) y los trata como si fueran tablas de un warehouse.

Es útil para:
- Desarrollo y pruebas sin credenciales de cloud
- Auditar datasets exportados o recibidos de terceros
- Validar archivos antes de cargarlos a producción
- Demostraciones y entrenamiento del equipo

---

### Cómo se adapta a la arquitectura existente

El sistema de agentes **no cambia en absoluto**. El único componente nuevo es el conector:

```
ANTES (warehouse real):
  SnowflakeConnector.stream_events()
        ↓ WarehouseEvent
  OrchestratorAgent → Classifier → Investigator → Remediator → Reporter

DESPUÉS (archivos locales):
  LocalFileConnector.stream_events()   ← ÚNICO CAMBIO
        ↓ WarehouseEvent (mismo modelo)
  OrchestratorAgent → Classifier → Investigator → Remediator → Reporter
```

El `LocalFileConnector` implementa la misma interfaz `BaseConnector` que el `SnowflakeConnector`. Cada archivo se convierte en un `WarehouseEvent` de tipo `BULK_ACCESS` con el mismo esquema que usarían los eventos de un warehouse real.

| Campo del evento | Warehouse real | Archivo local |
|-----------------|---------------|---------------|
| `warehouse` | `"snowflake"` | `"local"` |
| `database` | Nombre de la BD | Nombre del directorio |
| `schema_name` | Nombre del schema | Subdirectorio (o `"root"`) |
| `table_name` | Nombre de la tabla | Nombre del archivo sin extensión |
| `data_sample` | Filas de la query | Columnas → valores del archivo |
| `metadata` | Query ID, rol | Ruta, tamaño, formato, timestamp |

---

### Estructura de la carpeta synthetic_data

```
synthetic_data/
├── customers.csv        # PII: nombres, emails, SSNs, teléfonos
├── transactions.csv     # PCI: PANs, CVVs, expiry dates
├── employees.json       # PII mixto: nombres, salarios, cuentas bancarias
└── safe_products.csv    # Sin datos sensibles — archivo limpio de control
```

Formatos soportados: `.csv`, `.json`, `.jsonl`, `.parquet`, `.xlsx`, `.xls`

Los archivos `*_masked.csv` generados por la remediación se omiten automáticamente en scans posteriores.

---

### Remediación en archivos locales

Cuando el `RemediatorAgent` propone una acción `MASK`, el conector genera un archivo nuevo con el sufijo `_masked` al lado del original:

```
synthetic_data/customers.csv          ← original intacto
synthetic_data/customers_masked.csv   ← columnas sensibles → "***REDACTED***"
```

Las acciones `REVOKE` no son aplicables a archivos locales — el sistema emite una advertencia recomendando restringir permisos a nivel de sistema operativo.

---

## Instalación

**Requisitos:** Python 3.11+

```bash
# 1. Clonar o crear el directorio
cd warehouse-sentinel

# 2. Crear entorno virtual
python -m venv .venv
source .venv/bin/activate        # Linux/Mac
.venv\Scripts\activate           # Windows

# 3. Instalar dependencias
pip install -e ".[dev]"

# 4. Descargar modelo de idioma para Presidio
python -m spacy download en_core_web_lg

# 5. Copiar y editar variables de entorno
cp .env.example .env
```

---

## Configuración

Edita el archivo `.env`:

```env
# Requerido
ANTHROPIC_API_KEY=sk-ant-...
API_SECRET_KEY=una-clave-segura

# Warehouse (al menos uno)
SNOWFLAKE_ACCOUNT=myorg-myaccount
SNOWFLAKE_USER=sentinel_user
SNOWFLAKE_PASSWORD=secret
SNOWFLAKE_WAREHOUSE=COMPUTE_WH
SNOWFLAKE_DATABASE=PROD_DB

# Alertas (opcional pero recomendado)
SLACK_BOT_TOKEN=xoxb-...
SLACK_ALERT_CHANNEL=#security-alerts

# Ajuste fino
SCAN_INTERVAL_SECONDS=60        # Frecuencia de polling al warehouse
MAX_ROWS_PER_SCAN=10000         # Máximo de filas por muestra
PII_CONFIDENCE_THRESHOLD=0.85   # Umbral mínimo para reportar
```

---

## Modos de ejecución

### Modo API (recomendado para producción)

```bash
python -m warehouse_sentinel api
# Servidor en http://localhost:8000
```

### Modo Monitor (streaming continuo contra warehouse real)

```bash
python -m warehouse_sentinel monitor
# Se conecta al warehouse y monitorea en tiempo real
```

### Modo scan-local (archivos locales)

```bash
# Escanea la carpeta synthetic_data/ por defecto
python -m warehouse_sentinel scan-local

# O apunta a otro directorio
python -m warehouse_sentinel scan-local /ruta/a/mis/datos
```

### Ejecutar tests

```bash
pytest tests/ -v --cov=warehouse_sentinel
```

---

## Ejemplos de uso

### 1. Escanear archivos locales (CLI)

La forma más rápida de probar el sistema sin ninguna credencial de warehouse:

```bash
python -m warehouse_sentinel scan-local
```

Salida esperada en consola:

```
============================================================
  WAREHOUSE SENTINEL — LOCAL SCAN REPORT
============================================================
  Files scanned  : 4
  Files flagged  : 3
  Clean files    : 1

  Severity breakdown:
    CRITICAL   1 file(s)
    HIGH       2 file(s)

  Sensitive fields detected (9 unique):
    - bank_account (IBAN_CODE)
    - card_expiry (CARD_EXPIRY)
    - card_number (CREDIT_CARD)
    - cvv (CVV)
    - dob (DATE_TIME)
    - email (EMAIL_ADDRESS)
    - full_name (PERSON)
    - phone (PHONE_NUMBER)
    - ssn (US_SSN)

  Per-file results:
    [FLAGGED]  id=a1b2c3d4...  severity=HIGH
    [FLAGGED]  id=e5f6g7h8...  severity=CRITICAL
    [FLAGGED]  id=i9j0k1l2...  severity=HIGH
    [clean  ]  id=m3n4o5p6...  severity=—
============================================================
```

---

### 2. Escanear archivos locales via API

```bash
# Escaneo síncrono — espera a que terminen todos los archivos
curl -X POST http://localhost:8000/scan/local \
  -H "Content-Type: application/json" \
  -d '{"data_dir": "synthetic_data", "max_rows": 5000}'
```

**Respuesta:**

```json
{
  "total_files": 4,
  "flagged_files": 3,
  "clean_files": 1,
  "results": [
    {
      "event_id": "a1b2c3d4-...",
      "classification": {
        "has_sensitive_data": true,
        "entities": [
          {"field": "ssn", "type": "US_SSN", "category": "PII", "confidence": 0.99},
          {"field": "email", "type": "EMAIL_ADDRESS", "category": "PII", "confidence": 0.97}
        ],
        "risk_level": "HIGH"
      },
      "investigation": {
        "severity": "HIGH",
        "anomaly_type": "bulk_pii_exposure",
        "blast_radius": {"tables": 1, "records_estimated": 10, "users_affected": 10}
      },
      "remediation": {
        "actions": [
          {"action_type": "MASK", "target": "customers.ssn",   "priority": 1, "auto_apply": true},
          {"action_type": "MASK", "target": "customers.email", "priority": 2, "auto_apply": true}
        ]
      }
    }
  ]
}
```

```bash
# Escaneo asíncrono — responde inmediatamente, procesa en background
curl -X POST http://localhost:8000/scan/local/async \
  -H "Content-Type: application/json" \
  -d '{"data_dir": "synthetic_data"}'

# {"status": "accepted", "data_dir": "/abs/path/synthetic_data"}
```

---

### 3. Scan manual via API

Útil para testear el sistema o escanear eventos históricos:

```bash
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{
    "event": {
      "event_type": "QUERY_EXECUTION",
      "warehouse": "snowflake",
      "database": "PROD_DB",
      "schema_name": "PUBLIC",
      "table_name": "customers",
      "user_id": "analyst_01",
      "user_role": "ANALYST",
      "query_text": "SELECT * FROM customers LIMIT 1000",
      "row_count": 1000,
      "data_sample": {
        "email": ["alice@example.com", "bob@corp.io"],
        "ssn": ["123-45-6789", "987-65-4321"],
        "first_name": ["Alice", "Bob"],
        "purchase_amount": [99.99, 149.00]
      }
    }
  }'
```

**Respuesta esperada:**

```json
{
  "event_id": "a3f2c1d0-...",
  "has_sensitive_data": true,
  "severity": "HIGH",
  "summary": "Se detectaron campos PII (email, SSN, nombre) en una consulta masiva ejecutada por analyst_01. El acceso a 1000 registros con SSN representa un riesgo GDPR/CCPA significativo. Se recomienda aplicar data masking inmediatamente.",
  "full_result": {
    "classification": {
      "has_sensitive_data": true,
      "entities": [
        {"field": "email", "type": "EMAIL_ADDRESS", "category": "PII", "regulation": ["GDPR", "CCPA"], "confidence": 0.97},
        {"field": "ssn",   "type": "US_SSN",        "category": "PII", "regulation": ["CCPA"],          "confidence": 0.99},
        {"field": "first_name", "type": "PERSON",   "category": "PII", "regulation": ["GDPR"],          "confidence": 0.88}
      ],
      "risk_level": "HIGH"
    },
    "investigation": {
      "severity": "HIGH",
      "anomaly_type": "bulk_pii_access",
      "blast_radius": {"tables": 1, "records_estimated": 1000, "users_affected": 1},
      "threat_category": "accidental_exposure",
      "iocs": ["query uses SELECT *", "accesses SSN column without masking policy"]
    },
    "remediation": {
      "actions": [
        {"action_type": "MASK",   "target": "PROD_DB.PUBLIC.customers.ssn",   "priority": 1, "auto_apply": true},
        {"action_type": "MASK",   "target": "PROD_DB.PUBLIC.customers.email", "priority": 2, "auto_apply": true},
        {"action_type": "ALERT",  "target": "security-team",                  "priority": 3, "auto_apply": true}
      ],
      "requires_human_approval": false
    }
  }
}
```

---

### 2. Ingesta asíncrona de eventos desde tu pipeline

Si tienes un sistema externo que genera eventos, puedes enviarlos al endpoint de ingesta sin bloquear:

```python
import httpx
import asyncio

async def report_event(event: dict) -> None:
    async with httpx.AsyncClient() as client:
        response = await client.post(
            "http://localhost:8000/events/ingest",
            json=event,
            timeout=5,
        )
    print(response.json())
    # {"status": "accepted", "event_id": "b9e1..."}

# Ejemplo: exportación masiva detectada
event = {
    "event_type": "DATA_EXPORT",
    "warehouse": "bigquery",
    "database": "analytics",
    "schema_name": "finance",
    "table_name": "transactions",
    "user_id": "etl_service@company.com",
    "row_count": 500000,
    "data_sample": {
        "card_number": ["4532015112830366", "5425233430109903"],
        "cvv": ["123", "456"],
        "card_expiry": ["12/26", "08/25"],
    },
    "metadata": {"export_destination": "gs://external-bucket/dump.csv"}
}

asyncio.run(report_event(event))
```

---

### 3. Usar los agentes directamente en código Python

Puedes invocar cada agente de forma independiente:

```python
import asyncio
from warehouse_sentinel.agents.classifier import ClassifierAgent
from warehouse_sentinel.agents.orchestrator import OrchestratorAgent

async def main():
    # Clasificación directa
    classifier = ClassifierAgent()
    result = await classifier.run({
        "data_sample": {
            "nombre": ["María García", "Juan López"],
            "tarjeta": ["4532015112830366"],
            "monto": [1200.00, 450.00]
        },
        "metadata": {"table": "ventas", "schema": "pos"}
    })
    print(f"Sensible: {result['has_sensitive_data']}")
    print(f"Riesgo: {result['risk_level']}")
    for entity in result['entities']:
        print(f"  - {entity['field']}: {entity['type']} ({entity['confidence']:.0%})")

    # Flujo completo via Orchestrator
    orchestrator = OrchestratorAgent()
    full_result = await orchestrator.run({
        "event_type": "SCHEMA_CHANGE",
        "warehouse": "snowflake",
        "database": "PROD",
        "user_id": "dba_admin",
        "metadata": {"change": "ADD COLUMN credit_score INT TO users"}
    })
    print(f"\nOrchestrator severidad: {full_result.get('investigation', {}).get('severity')}")

asyncio.run(main())
```

---

### 4. Escenario: cambio de esquema sospechoso

Un administrador agrega una columna `credit_score` a la tabla `users`. Sentinel detecta:

```
EVENT: SCHEMA_CHANGE — dba_admin agregó columna credit_score a users
  └─ Classifier: credit_score → posible PCI/PII (confianza 0.72)
  └─ Investigator: anomaly_type=unauthorized_schema_change, severity=MEDIUM
  └─ Reporter: requiere revisión manual, no hay notificación obligatoria aún
  └─ Alert → Slack #security-alerts: "[MEDIUM] Schema change detected..."
```

---

### 5. Escenario: fuga masiva de tarjetas de crédito

Un usuario exporta 500,000 filas con PANs válidos a un bucket externo:

```
EVENT: DATA_EXPORT — etl_service, 500k rows, destino externo
  └─ PCIDetector: CREDIT_CARD (Luhn válido) en card_number, CVV en cvv → pre-scan positivo
  └─ Classifier: CRITICAL risk — PAN + CVV + expiry = datos completos de tarjeta
  └─ Investigator: severity=CRITICAL, threat=potential_breach, blast_radius=500k records
  └─ Remediator:
       1. REVOKE acceso de etl_service (auto_apply=true)
       2. QUARANTINE tabla transactions (requiere aprobación)
       3. ALERT equipo de seguridad (auto_apply=true)
       4. AUDIT obligatorio PCI-DSS (auto_apply=true)
  └─ Reporter: notificación PCI-DSS requerida en 72h, posible reporte a emisores
  └─ Alert → Slack [CRITICAL] 🆘 + webhook → SIEM
```

---

## Regulaciones cubiertas

| Regulación | Tipo de dato protegido | Deadline de notificación |
|------------|------------------------|--------------------------|
| GDPR | Datos personales de ciudadanos EU | 72 horas |
| CCPA | Datos personales de residentes California | Sin delay específico |
| PCI-DSS | PANs, CVVs, track data, PINs | Inmediato a emisores |
| HIPAA | Registros médicos, números de seguro | 60 días |

---

## Reglas de seguridad

Estas reglas están implementadas directamente en el código y **no pueden ser cambiadas por Claude**:

1. **`DELETE` nunca es automático** — `RemediatorAgent` fuerza `auto_apply=False` y `requires_human_approval=True` para cualquier acción de eliminación, independientemente de lo que responda el LLM.

2. **Umbral de confianza configurable** — Solo se reportan entidades que superen `PII_CONFIDENCE_THRESHOLD` (default 0.85) para reducir falsos positivos.

3. **Muestras limitadas** — El sistema nunca envía más de `MAX_ROWS_PER_SCAN` filas a Claude, evitando exponer datos reales en exceso.

4. **Audit trail inmutable** — Cada evento se persiste en el audit log antes de ejecutar cualquier remediación.
