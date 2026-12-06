# Security Analyst — автономний SOC-агент

Система розслідує security alerts, перевіряє IP, виконує безпечне mock-сканування,
зіставляє виявлені версії з CVE, оцінює severity,
звертається до SOC-бази знань і блокує IP лише після рішення людини.

> Усі доменні джерела і `block_ip` є детермінованими mock-реалізаціями. Код не сканує
> реальні хости й не змінює firewall.

## Реалізовані вимоги

- Pydantic v2 схеми з `Field` і `field_validator` для 6 доменних tools та RAG-tool;
- стандартна відповідь tools: `{"status":"success","data":...}` або
  `{"status":"error","error":{"code":...,"message":...}}`;
- LangGraph ReAct із `max_steps=10`, timeout `120s`, детекцією повторів і JSON-аудитом;
- Plan-and-Execute: structured `Plan`, вкладений ReAct executor, structured `ReplanDecision`;
- файловий `SqliteSaver`, `thread_id`, `get_state()` і restore в іншому процесі;
- ChromaDB з 12 документами про MITRE, OWASP, CVSS та incident response;
- literal `interrupt_before=["risky_action"]` для `block_ip`;
- approve/reject/edit логіка (demo показує approve і reject);
- 27 автономних pytest-тестів без API key і мережі.

## Архітектура

```mermaid
flowchart LR
    S((START)) --> A[agent]
    A -->|tool calls| T[tools]
    T --> A
    A -->|готово| F[formatter]
    T -->|safety stop| F
    F --> E((END))
```

```mermaid
flowchart LR
    S((START)) --> P[planner: Plan]
    P --> X[executor: вкладений ReAct]
    X -->|safe| R[replanner: ReplanDecision]
    X -->|block_ip| H{{interrupt_before}}
    H --> B[risky_action]
    B --> R
    R -->|continue/replan| X
    R -->|finish| E((END))
    P & X & R -. checkpoint .-> DB[(SQLite)]
```

## Tools

| Tool | Призначення |
|---|---|
| `ip_reputation` | Mock threat intelligence; не вигадує score для private IP |
| `port_scan` | Mock non-intrusive scan діапазону до 1024 портів |
| `whois_lookup` | Mock WHOIS/RDAP із коректною обробкою RFC1918 |
| `cve_search` | Mock CVE-каталог для точної software/version |
| `severity_score` | Відтворювана CVSS-aligned оцінка indicators |
| `search_security_knowledge` | Agentic RAG у ChromaDB |
| `block_ip` | Ризикова mock-дія лише після HITL |

Адреса завдання `192.168.45.12` належить RFC1918. Тому публічні WHOIS і reputation
не можуть встановити її внутрішнього власника — потрібна кореляція з CMDB, DHCP,
VPN/NAT та журналами організації.

## Встановлення

Підтримувана версія: Python 3.9+.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Заповнити OPENAI_API_KEY; OPENAI_BASE_URL потрібен лише для compatible gateway.
export PYTHONPATH=src
```

## Запуск

### ReAct та Agentic RAG

```bash
PYTHONPATH=src python -m security_analyst.cli react \
  --query "Перевір 192.168.45.12 і класифікуй активність за MITRE ATT&CK"
```

LLM сам обирає operational tools і `search_security_knowledge`. Запит лише про
reputation не вимагає RAG, а класифікація scanning через MITRE — вимагає.

### Plan-and-Execute

```bash
PYTHONPATH=src python -m security_analyst.cli plan --thread-id incident-001 \
  --query "Отримано алерт з 192.168.45.12: reputation, WHOIS, порти, CVE і severity"

PYTHONPATH=src python -m security_analyst.cli state --thread-id incident-001
```

## Checkpoint: pause → process restart → restore

Команди навмисно запускаються як окремі Python-процеси:

```bash
PYTHONPATH=src python demo_checkpoint.py pause --thread-id checkpoint-demo
PYTHONPATH=src python demo_checkpoint.py state --thread-id checkpoint-demo
PYTHONPATH=src python demo_checkpoint.py restore --thread-id checkpoint-demo
```

`state` викликає `graph.get_state()` і показує `values`, `next` та metadata.
`restore` відкриває той самий SQLite-файл і продовжує з вузла `risky_action`, не
запускаючи planner повторно. Сесії ізолюються за `thread_id`.

## HITL: approve та reject

```bash
# Зупинка перед block_ip; у state next == ["risky_action"]
PYTHONPATH=src python demo_hitl.py start --thread-id hitl-approve
PYTHONPATH=src python demo_hitl.py state --thread-id hitl-approve
PYTHONPATH=src python demo_hitl.py approve --thread-id hitl-approve

# Окрема сесія: tool не виконається
PYTHONPATH=src python demo_hitl.py start --thread-id hitl-reject
PYTHONPATH=src python demo_hitl.py reject --thread-id hitl-reject \
  --reason "False positive: authorized vulnerability scanner"
```

## JSON-траєкторія

ReAct атомарно записує повний аудит у `artifacts/trajectories/<run_id>.json`, а
`trajectory.json` є прикладом останнього запуску. Крок містить node, input/output,
tool calls, UTC timestamp, duration і elapsed time. API keys не логуються.

## Тести

```bash
PYTHONPATH=src pytest -v
```

## Відповіді на аналітичні питання

### 1. Чому блокування IP потребує HITL навіть при високому threat score?

Threat score є сигналом, а не доказом. IP може належати CDN, NAT gateway, VPN,
корпоративному scanner або shared hosting. Автоматичне блокування може спричинити
відмову бізнес-сервісу, заблокувати легітимних користувачів або знищити можливість
спостерігати атакувальника. Людина перевіряє контекст, незалежні сигнали,
change window, строк і rollback.

### 2. Як JSON-траєкторія забезпечує аудитованість дій у SOC?

JSON-траєкторія відтворює послідовність рішень: що отримав кожен вузол, який tool та аргументи
було обрано, що повернуло джерело, коли і скільки часу тривав крок, чому виконання
зупинилось. Це дає матеріал для incident review, контролю помилок і доказ того, що
ризикова дія мала людське погодження. Траєкторія в локальних файлах не є незмінним WORM-аудитом;
у production її треба відправляти в захищений SIEM/object storage.

### 3. Навіщо `field_validator` для IP?

Валідатор відхиляє синтаксично некоректні IPv4/IPv6 і нормалізує адресу до виклику
tool. Додаткова класифікація private, loopback, multicast і reserved запобігає
хибному публічному WHOIS/reputation. Private IP не відхиляється, бо внутрішні alerts
є валідними; натомість результат явно вимагає внутрішньої кореляції.

### 4. Як RAG із MITRE ATT&CK допомагає класифікувати атаку?

Operational tool повертає спостереження, наприклад багато probe портів. RAG знаходить
документ T1046 Network Service Discovery і пояснює зв'язок із тактикою Discovery,
не змушуючи модель покладатися на пам'ять. Агент також бачить обмеження: scanning
сам по собі не доводить компрометацію, тому потрібна кореляція з EDR, DNS і proxy.

### 5. Приклад false positive, де HITL запобігає помилці

`192.168.45.12` може бути авторизованим внутрішнім vulnerability scanner. Port scan
виглядатиме агресивно, а евристична severity - високою, але SOC-аналітик знайде адресу
в allowlist і change calendar. Reject збереже сервісну доступність і зафіксує причину,
не виконавши `block_ip`.

## Обмеження

- Дані tools навчальні та не є актуальною threat intelligence.
- Timeout кооперативний: перевіряється між вузлами/викликами й не може примусово
  перервати сторонній синхронний код, який уже заблокував Python thread.
- SQLite підходить для локальної роботи; distributed deployment потребує Postgres saver.
- Chroma default embedding підходить для demo; production потребує контрольованої
  multilingual embedding-моделі, versioning документів і access control.