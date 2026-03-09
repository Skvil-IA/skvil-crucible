# Skvil Crucible — API Reference

Base URL (produção): `https://api-crucible.skvil.com` _(ou `http://localhost:4000` internamente)_

Todos os endpoints aceitam e retornam **JSON** (`Content-Type: application/json`).
Erros seguem o formato `{ "error": "<mensagem>" }`.

---

## Endpoints

### `GET /health`

Verifica se o serviço e o banco de dados estão operacionais.

**Auth:** não requerida

**Response 200 — serviço saudável**
```json
{
  "status": "ok",
  "service": "skvil-crucible",
  "version": "0.1.0",
  "db": "ok"
}
```

**Response 503 — banco indisponível**
```json
{
  "status": "degraded",
  "service": "skvil-crucible",
  "version": "0.1.0",
  "db": "error"
}
```

---

### `POST /submit`

Enfileira uma skill para análise estática. Se já houver um job `pending` ou `running`
para a mesma URL, retorna o job existente sem criar duplicata.

**Auth:** não requerida (campo `api_key` opcional; submissões com chave ganham prioridade maior na fila)

**Request body**
```json
{
  "skill_url": "https://github.com/<owner>/<repo>",
  "api_key": "opcional"
}
```

| Campo | Tipo | Obrigatório | Descrição |
|---|---|---|---|
| `skill_url` | string | sim | URL HTTPS de um repositório GitHub. Deve começar com `https://github.com/`. |
| `api_key` | string | não | Chave de API do submissor. Aumenta a prioridade do job na fila (valor 10 vs 0). |

**Response 202**
```json
{
  "job_id": "550e8400-e29b-41d4-a716-446655440000",
  "status": "pending",
  "message": "job enqueued — poll /job/:id for status"
}
```

Se já existia um job ativo para a URL:
```json
{
  "job_id": "550e8400-e29b-41d4-a716-446655440000",
  "status": "pending",
  "message": "job already queued for this URL — poll /job/:id for status"
}
```

**Response 400**
```json
{ "error": "skill_url must be a GitHub HTTPS URL" }
```

---

### `GET /job/:id`

Consulta o status e resultado de um job de análise.

**Auth:** não requerida

**Path param:** `id` — UUID retornado por `/submit`

**Response 200**
```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "skill_url": "https://github.com/owner/repo",
  "status": "passed",
  "result": { ... },
  "error": null,
  "created_at": "2026-02-21T15:04:00Z",
  "completed_at": "2026-02-21T15:04:42Z"
}
```

**Valores possíveis de `status`**

| Valor | Descrição |
|---|---|
| `pending` | Na fila, aguardando o worker |
| `running` | Clone + análise em andamento |
| `passed` | Análise concluída, certificado emitido (score ≥ 50) |
| `failed` | Análise concluída, certificado **não** emitido (score < 50) |
| `error` | Falha técnica (clone falhou, repo inacessível, etc.) |

**Campo `result`** — presente quando `status` é `passed` ou `failed`:
```json
{
  "composite_hash": "sha256hex...",
  "file_count": 12,
  "file_hashes": [
    { "path": "skill/main.py", "sha256": "abc123..." }
  ],
  "findings": [
    {
      "category": "network",
      "severity": "medium",
      "description": "HTTP request to external host",
      "file": "skill/main.py",
      "line": 42,
      "snippet": "requests.get(url)"
    }
  ],
  "score": 85,
  "risk_level": "safe"
}
```

**Severidades de finding**

| Severity | Dedução no score |
|---|---|
| `low` | −5 |
| `medium` | −15 |
| `high` | −25 |
| `critical` | −40 |

**Níveis de risco (`risk_level`)**

| Score | Risk level | Certificado |
|---|---|---|
| 80 – 100 | `safe` | Emitido ✅ |
| 50 – 79 | `caution` | Emitido ✅ |
| 0 – 49 | `danger` | **Não emitido** ❌ |

**Categorias de finding possíveis:**
`network`, `credentials`, `shell`, `file_access`, `obfuscation`, `deserialization`,
`native_code`, `reverse_shell`, `prompt_injection`, `environment`

**Response 404**
```json
{ "error": "not found" }
```

---

### `GET /cert/:hash`

Verifica se um certificado foi emitido para um dado composite hash.

O **composite hash** é calculado sobre o conteúdo do repositório (SHA-256 dos caminhos e
hashes dos arquivos, ordenados lexicograficamente). O algoritmo é idêntico ao de
`skvil-skill/lib/hasher.py`, permitindo que o cliente valide localmente antes de consultar.

**Auth:** não requerida

**Path param:** `hash` — composite hash SHA-256 em hexadecimal (64 chars)

**Response 200 — certificado existe e está ativo**
```json
{
  "certified": true,
  "composite_hash": "sha256hex...",
  "skill_url": "https://github.com/owner/repo",
  "level": "static",
  "score": 85,
  "issued_at": "2026-02-21T15:04:42Z",
  "revoked": false
}
```

**Response 200 — certificado revogado**
```json
{
  "certified": false,
  "composite_hash": "sha256hex...",
  "skill_url": "https://github.com/owner/repo",
  "level": "static",
  "score": 85,
  "issued_at": "2026-02-21T15:04:42Z",
  "revoked": true
}
```

**Response 200 — hash desconhecido (nunca certificado)**
```json
{
  "certified": false,
  "composite_hash": "sha256hex...",
  "skill_url": null,
  "level": null,
  "score": null,
  "issued_at": null,
  "revoked": false
}
```

> **Nota:** este endpoint nunca retorna 404. Hash desconhecido retorna 200 com `certified: false`.

**Valores possíveis de `level`**

| Nível | Descrição |
|---|---|
| `static` | Análise estática de padrões (atual — Fase 1) |
| `dynamic` | Estático + sandbox EvilFactory (Fase 2, não implementado ainda) |

---

## Fluxo típico de integração

```
1. POST /submit { skill_url }
        └─→ { job_id, status: "pending" }

2. poll GET /job/:id  (a cada 2–5s)
        └─→ status: "running" | "pending"  → aguardar
        └─→ status: "passed"               → certificado emitido
              result.composite_hash = <hash>
        └─→ status: "failed"               → análise concluída sem cert
        └─→ status: "error"                → falha técnica, registrar erro

3. (opcional) GET /cert/:hash
        └─→ certified: true   → hash está no registro de certificados
        └─→ certified: false  → hash não certificado ou revogado
```

**Tempo médio de análise:** 10–60 s dependendo do tamanho do repositório.

---

## Erros comuns

| HTTP | `error` | Causa |
|---|---|---|
| 400 | `skill_url must be a GitHub HTTPS URL` | URL não começa com `https://github.com/` |
| 404 | `not found` | `job_id` inválido em `GET /job/:id` |
| 500 | `internal server error` | Erro interno; verificar logs do serviço |

---

## Notas de segurança

- `api_key` em `/submit` é opcional e não validada no momento (Fase 1). Submissões com chave recebem prioridade mas qualquer valor é aceito.
- O serviço não possui rate limiting por IP atualmente.
- Certificados não expiram automaticamente; a revogação é manual.
