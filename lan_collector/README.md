# Linktelligence Topology Collector

Умный аналог `nmap` для сбора топологии локальной вычислительной сети (ЛВС) в
формате JSON, ожидаемом сервисом **Linktelligence** (`POST /api/v1/platform/topology`).
Сборщик определяет узлы сети (7 типов), строит рёбра между ними и оценивает
пропускную способность (`bandwidth`) и нагрузку (`throughput`),
после чего выдаёт JSON, готовый к отправке в GNN-сервис оценки качества
топологии.

Помимо сбора из реальной сети, есть режимы генерации эталонных и
параметрических топологий, а также отдельный клиент для отправки
топологии в API и нормализации вердикта.

## Состав

| Файл | Назначение |
| --- | --- |
| `linktelligence_collector.py` | Сборщик топологии: режимы `collect` / `demo` / `simulate` / `send` / `validate` |
| `linktelligence_client.py` | Клиент API: `POST /api/analyze` + нормализация обеих форм ответа (`heuristic` и `diagnostics`) |
| `test_collector.py` | Юнит-тесты классификатора (sysServices/sysDescr/OUI/HTTP/promiscuous) |
| `test_http_fingerprint.py` | Интеграционный тест HTTP-fingerprint против моков Fortinet/Snort/Cisco |
| `topology_demo.json` | Эталонная worst-case топология из примера API (5 узлов, 3 issue) |
| `topo_collect.json` | Топология, собранная из этого хоста (результат `collect` без доп. флагов) |
| `topo_collect_v2.json` | `collect` с `--http-fingerprint --promiscuous-detect` |
| `topo_cc15.json` | Сгенерированная collapsed-core топология на 15 узлов |
| `topo_star_bn.json` | Star-топология с инъекцией bottleneck |
| `topo_mesh_sec.json` | Mesh-backbone с инъекцией проблем безопасности |
| `README.md` | Этот файл |

## Формат выходного JSON

То, что съест API (раздел 4 гида):

```json
{
  "nodes": [{"id": 1, "type": "router"}, ...],
  "edges": [{"source": 1, "target": 2, "bandwidth": 1000, "throughput": 100}, ...]
}
```

- `node.type` ∈ `router | switch | printer | host | firewall | ids_ips | l3_switch`
- `bandwidth` — пропускная способность ребра, Мбит/с (int)
- `throughput` — нагрузка, Мбит/с (int)
- `id` — целые числа, уникальные в пределах топологии
- `metadata`, если есть, игнорируется сервером

## Быстрый старт

```bash
# 1) Эталонная worst-case топология (точно как в примере API)
python linktelligence_collector.py demo -o topology.json

# 2) Сгенерировать правдоподобную топологию на 20 узлов
python linktelligence_collector.py simulate --shape collapsed-core --size 20 -o topology.json

# 3) Проверить, что файл соответствует схеме API (без отправки)
python linktelligence_collector.py validate topology.json

# 4) Отправить в сервис и получить вердикт
python linktelligence_collector.py send topology.json --url http://localhost:8000
# или через отдельный клиент:
python linktelligence_client.py topology.json --url http://localhost:8000
```

## Режимы работы

### `collect` — реальное обнаружение из этого хоста

Собирает топологию из доступных источников в порядке приоритета с
корректной деградацией: если утилита не установлена, соответствующий
пробник пропускается, а сборщик работает на том, что осталось.

```bash
# Минимум — только ARP + локальные интерфейсы + шлюз по умолчанию
python linktelligence_collector.py collect -o topology.json

# С nmap-сканированием подсети (нужен установленный nmap)
python linktelligence_collector.py collect \
    --subnet 10.0.0.0/24 \
    --nmap-service --top-ports 30 \
    -o topology.json

# С SNMP-опросом коммутаторов и маршрутизаторов (нужны snmpget/snmpwalk)
python linktelligence_collector.py collect \
    --subnet 10.0.0.0/24 \
    --snmp-community public \
    -o topology.json

# С HTTP-fingerprint management-интерфейсов (детектит firewall/IDS по web-UI)
python linktelligence_collector.py collect \
    --subnet 10.0.0.0/24 \
    --http-fingerprint \
    -o topology.json

# С promiscuous-детектором (намёк на пассивные IDS-сенсоры; медленно)
python linktelligence_collector.py collect \
    --subnet 10.0.0.0/24 \
    --http-fingerprint --promiscuous-detect \
    --snmp-community public \
    -o topology.json
```

**Источники данных** (приоритет сверху вниз, с деградацией):

| Источник | Что даёт | Доступность |
| --- | --- | --- |
| `ip neigh` / `arp -n` | список соседей (IP+MAC) | всегда (stdlib + `ip`/`arp`) |
| `ip route show default` | шлюз по умолчанию → помечается как `router` | всегда |
| `nmap -sn` / `-sV` | хосты подсети + открытые порты | если установлен `nmap` |
| SNMP `sysServices`/`sysDescr` | точная классификация типа узла | если задан `--snmp-community` и есть `snmpget`/`snmpwalk` |
| SNMP `ifSpeed` | пропускная способность интерфейса | то же |
| HTTP-fingerprint management-UI | вендор firewall/switch/IDS по web-интерфейсу | если задан `--http-fingerprint` (stdlib) |
| Promiscuous-mode детектор | намёк на пассивный IDS-сенсор | если задан `--promiscuous-detect` (stdlib) |


### Источники связей и измерений

По умолчанию коллектор строит расчётную схему `collapsed_core`. В ней конечные
устройства получают связь с единственным коммутатором. Если коммутаторов нет,
используется единственный узел ядра (например, роутер). При нескольких кандидатах
устройство остаётся на графе без расчётной связи. Это означает, что точка подключения
неизвестна. Такой снимок может содержать несколько компонент связности.

Префикс `00:0c:29` обозначает адаптер VMware. Сам по себе он не определяет
роль устройства. Без других признаков гостевая машина получает тип `host`.
Из таблицы соседей исключаются записи без пригодного MAC и в состояниях
`FAILED` и `INCOMPLETE`. Запись `STALE` с известным MAC может остаться
в снимке. Состав снимка может отличаться от списка активных клиентов роутера.
Изменения применяются к новым снимкам, архив сохраняет исходные данные.

Для учёта наблюдений
подготовьте локальный файл `links.json` из имеющейся инвентаризации или системы
мониторинга. Файл читает сам коллектор при каждом запуске. За обновление файла
отвечает источник данных. Время в примере условное.

```json
{
  "observed_at": "2026-12-19T10:00:00+03:00",
  "links": [
    {
      "source_mac": "02:00:00:00:00:01",
      "target_mac": "02:00:00:00:00:02",
      "link": "lldp",
      "bandwidth": 1000,
      "throughput": 0
    },
    {
      "source_mac": "02:00:00:00:00:02",
      "target_mac": "02:00:00:00:00:03",
      "link": "fdb"
    }
  ]
}
```

Укажите `--links-file` или переменную `COLLECTOR_LINKS_FILE` в окружении коллектора.
Для Docker Compose в корне проекта есть дополнительный файл `compose.topology.yaml`.
Укажите в `.env` переменную `TOPOLOGY_EXPORT_DIR` с путём к отдельному каталогу,
содержащему только `links.json`. Подключите `-f compose.yaml -f compose.topology.yaml`
при штатном развёртывании профиля `collector`. Каталог монтируется только для чтения.
Обновляйте файл атомарной заменой.

| Источник | Интерпретация |
|---|---|
| `lldp` | Соседство по выгрузке LLDP. Оба MAC должны принадлежать конкретным узлам снимка. |
| `inventory` | Связь по инвентаризации. Нужна проверка актуальности. |
| `fdb` | Косвенная связь по таблице коммутации. Достижимость не доказывает прямое соседство. Измерения канала для неё запрещены. |

При `--backbone auto` для каждой неориентированной пары предпочтение отдаётся
LLDP, затем инвентаризации, затем FDB. Метрики между источниками не смешиваются.
Режимы `lldp` и `fdb` выбирают только указанный тип записей. Режим
`collapsed-core` принудительно строит расчётный граф.

Выгрузка не обязана охватывать все узлы. Недостающие связи не достраиваются.
Оба MAC каждой выбранной пары должны сопоставляться с единственным узлом.
Неизвестный или неоднозначный MAC, петля, конфликт метрик одного источника,
пустая выборка и неверное время прерывают сбор этого снимка.
При ошибке предыдущий сохранённый снимок остаётся на панели.

Для загрузки готового графа через UI или `POST /api/v1/platform/topology` используйте
идентификаторы узлов и необязательное поле `evidence` внутри каждого ребра.
Пример одного ребра в массиве `edges` приведён ниже.

```json
{
  "source": 1, "target": 2, "bandwidth": 1000, "throughput": 0,
  "evidence": {
    "link": "lldp", "bandwidth": "measured", "throughput": "measured",
    "observed_at": "2026-12-19T10:00:00+03:00"
  }
}
```

Старые графы без `evidence` принимаются с неизвестным источником. API проверяет
формат, опирается на сведения отправителя и сохраняет их вместе со снимком.
В `diagnostics.input_quality` доступны количества связей по источникам, компоненты
связности, изолированные узлы и число наблюдений старше часа на момент приёма.
Панель пересчитывает возраст при обновлении. Порог в один час служит для предупреждения.
Оценка GNN относится только к переданному графу. При пустом наборе рёбер панель
скрывает оценку и выводы. Старый маршрут `/api/analyze` получает только поля модели.

### `demo` — эталонная worst-case топология

Генерирует топологию `09_worst_case` из примера API: router (1), switch (2),
host (3, 4), printer (5); 3 issue (перегруз router, хосты без firewall/IDS,
принтер напрямую к router). Поле-в-поле совпадает с `topology` в
`api_response_example.json` — используется для проверки формата и
сравнения с эталонным ответом API.

```bash
python linktelligence_collector.py demo -o topology.json
```

### `simulate` — параметрическая генерация

Создаёт правдоподобные топологии заданного размера для тестов GNN и
отладки интеграции. Полезно, когда нужно прогнать через API много
топологий разной сложности без доступа к реальной сети.

```bash
# collapsed-core на 15 узлов (router + firewall + switch'ы + хосты/принтеры)
python linktelligence_collector.py simulate --shape collapsed-core --size 15 -o t.json

# mesh-backbone с инъекцией проблем безопасности (printer↔router, нет firewall)
python linktelligence_collector.py simulate \
    --shape mesh-backbone --size 18 --seed 3 \
    --inject-secure-issue --no-firewall -o t.json

# star с инъекцией bottleneck на случайном router/firewall
python linktelligence_collector.py simulate \
    --shape star --size 10 --seed 1 \
    --inject-bottleneck -o t.json
```

Шаблоны (`--shape`):
- `star` — router+firewall+switch в центре, вокруг хосты/принтеры
- `collapsed-core` — router+firewall, несколько switch'ов, остальные концы
- `mesh-backbone` — полносвязный backbone из router/firewall/l3_switch, концы к нему
- `random-tree` — случайное дерево с router в корне

Инъекции дефектов (для проверки, что GNN их ловит):
- `--inject-bottleneck` — завышает throughput на случайном router/firewall так,
  чтобы сумма по инцидентным рёбрам превысила bandwidth
- `--inject-secure-issue` — добавляет прямое ребро printer↔router
  (`printer_router_connection`)
- `--no-firewall` — убирает firewall из топологии (`unprotected_hosts`)

### `send` — POST в API

```bash
python linktelligence_collector.py send topology.json --url http://localhost:8000
```

Отправляет готовый JSON в `POST /api/analyze`, перед этим проверяя схему.
Печатает полный ответ сервера. При ошибке валидации схемы выходит с кодом 2,
при HTTP-ошибке — с кодом 1.

### `validate` — проверка схемы без отправки

```bash
python linktelligence_collector.py validate topology.json
```

Проверяет, что JSON соответствует схеме API: все 7 типов узлов валидны, id
уникальны, рёбра не ссылаются на несуществующие узлы, нет self-loop'ов,
`bandwidth`/`throughput` — неотрицательные int. Несоответствие схемы —
самая частая причина `422` от сервера, поэтому `validate` стоит
запускать перед `send`.

## Компаньон-клиент API

`linktelligence_client.py` — модуль без внешних зависимостей (только
stdlib), инкапсулирующий HTTP-вызов и разбор ответа. Соответствует
разделу 8 гайда: нормализует обе формы ответа сервера (`heuristic` и
`diagnostics`) в единый объект `Verdict`.

```python
from linktelligence_client import analyze

topology = {"nodes": [...], "edges": [...]}
v = analyze(topology, base_url="http://localhost:8000")

print(v.score, v.bottleneck_predicted, v.security_class)
for issue in v.issues:
    print(issue["code"], issue.get("affected_nodes", []))

print(v.brief())   # человекочитаемый отчёт
print(v.to_dict()) # нормализованный словарь
```

Атрибуты `Verdict` (раздел 8 гайда):

| Атрибут | Тип | Источник |
| --- | --- | --- |
| `score` | float | `model.score` |
| `bottleneck_predicted` | int 0/1 | `model.bottleneck.predicted` |
| `bottleneck_probability` | float | `model.bottleneck.probability` |
| `security_class` | int 0/1/2 | `model.security.predicted_class` |
| `security_label` | str | `model.security.label` |
| `security_probabilities` | list[float×3] | `model.security.probabilities` |
| `issues` | list[dict] | `diagnostics.issues` или реконструкция из `heuristic` |
| `offending_nodes` | list[dict] | перегруженные router/firewall |
| `comparison` | dict \| None | `diagnostics.comparison` (только форма diagnostics) |
| `shape` | 'diagnostics' \| 'heuristic' | какая форма пришла от сервера |

CLI:
```bash
python linktelligence_client.py topology.json --url http://localhost:8000
python linktelligence_client.py topology.json --json   # нормализованный JSON
```

При сетевых и HTTP-ошибках выбрасывается `LinktelligenceError` с детализацией
(HTTP-код и тело `detail`), что встраивается в существующую обработку
исключений.

## Классификатор типов узлов

Сборщик решает, какой из 7 типов поставить узлу, по приоритету сигналов
(от сильного к слабому):

1. **Локальный DMI-хинт** (если сборщик запущен на самом устройстве и
   смог прочитать тип из `lshw`/DMI) — высший приоритет.
2. **SNMP `sysServices`** (RFC 1213, битовая маска слоёв OSI): L3+L2 →
   `l3_switch` или `router` (по `sysDescr`), только L3 → `router`, только L2 →
   `switch`.
3. **HTTP-fingerprint management-интерфейса** (`--http-fingerprint`):
   опрашивает порты 80/443/8000/8443/7788 и сравнивает HTTP-заголовки и HTML
   с подписями вендоров (Palo Alto, Fortinet, Check Point, SonicWall,
   Cisco Catalyst, Aruba/ProCurve, Snort/Snorby web-UI, Security Onion) —
   возвращает `firewall`/`switch`/`ids_ips`.
4. **SNMP `sysDescr`** по ключевым словам: `pix`/`asa`/`fortigate` → `firewall`,
   `ids`/`ips`/`snort`/`suricata`/`sensor`/`security onion` → `ids_ips`,
   `cisco ios`/`mikrotik` → `router`, `catalyst`/`procurve`/`comware`/`flexnetwork`
   → `switch`, `laserjet`/`brother` → `printer`.
5. **Порты печати**: `9100` (RAW), `631` (IPP), `515` (LPD) → `printer`.
6. **OUI-вендор** по первым 3 октетам MAC (расширенная база):
   - `cisco`/`juniper`/`arista`/`huawei`/`h3c`/`dlink`/`extreme`/`allied_telesis`/
     `aruba`/`hp_procurve`/`hpe_aruba` → `switch`
   - `mikrotik` → `router`
   - `mellanox` (дата-центровое L3-ядро) → `l3_switch`
   - `fortinet`/`paloalto`/`checkpoint`/`sonicwall`/`juniper_srx` → `firewall`
   - `suricata_appliance`/`ids_appliance` → `ids_ips`
   - `brother`/`ricoh`/`lexmark`/`xerox`/`canon`/`hp_printer` → `printer`
7. **Promiscuous-mode hint** (`--promiscuous-detect`): хост есть в ARP, но не
   отвечает на ICMP/TCP-probe — намёк на пассивный сенсор. **Консервативно**:
   метка `ids_ips` ставится только при наличии типичного IDS-web-порта
   (8000/8443/7788); одного отсутствия ICMP недостаточно (иначе любой хост с
   заблокированным ping превращается в IDS).
8. **Порты управления**: `161` + (`23` или `830`) → `router`, только `161`
   → `switch`.
9. **Шлюз по умолчанию** (только в `collect`): если `ip route show default`
   указывает на этот IP и неопределённый класс — переопределяется как `router`.
   Срабатывает после promiscuous-проверки, чтобы не пометить шлюз как IDS.
10. **Default** — `host`.

### Детекция коммутаторов (`switch`, `l3_switch`)

Коммутаторы обнаруживаются **надёжно при наличии SNMP** и **эвристически без него**:

- **С SNMP (лучший случай)**: `sysServices` бит L2 = `switch`, L2+L3 = `l3_switch`
  (если `sysDescr` содержит `catalyst 3550/3750/6500`, `layer 3`, `l3`).
  `sysDescr` даёт вендора и модель (`Cisco Catalyst 2960`, `HP ProCurve 2530`,
  `H3C Comware`, `Aruba 2930F`). Точность ~100%.
- **Без SNMP, через OUI**: Cisco, Juniper, Arista, Huawei, H3C, D-Link,
  Extreme, Allied Telesis, Aruba/ProCurve, HPE Aruba → `switch`. Mellanox/NVIDIA
  → `l3_switch`. Точность ~80% (Cisco делает и маршрутизаторы, но в
  корпоративных ЛВС большинство устройств с этим OUI — именно коммутаторы).
- **Без SNMP, через HTTP-fingerprint** (`--http-fingerprint`): web-UI на
  80/443 с `Server: cisco-IOS` или HTML со словом `catalyst`/`procurve` →
  `switch`. Поднимает точность для управляемых коммутаторов с web-UI, но без
  SNMP-community.
- **Без SNMP и web-UI**: только порт `161` (SNMP-open без management-портов)
  → `switch`. Слабая эвристика, много ложных срабатываний.

### Детекция IDS/IPS

IDS/IPS — это **пассивные сенсоры**; по определению они не излучают трафик и
не отвечают на активное сканирование, поэтому 100% гарантии нет. Используются
четыре независимых сигнала, и метка `ids_ips` ставится только при подтверждении
хотя бы одного сильного сигнала:

1. **SNMP `sysDescr` с ключевыми словами** `ids`/`ips`/`snort`/`suricata`/
   `sensor`/`security onion` — самый надёжный, но требует, чтобы сенсор отвечал
   по SNMP (многие production-IDS намеренно отключают SNMP).
2. **HTTP-fingerprint web-UI** (`--http-fingerprint`): страницы Snort/Snorby
   (HTML с `snorby`/`snort`), Security Onion (HTML с `security onion`/`squert`),
   Suricata management — на портах 80/443/8000/8443/7788.
3. **OUI appliance-сенсора**: специализированные IDS-апплайансы имеют
   вендорские OUI, отличные от обычных x86-серверов (`suricata_appliance`,
   `ids_appliance`). Слабо распространено, но даёт точное попадание.
4. **Promiscuous-mode hint** (`--promiscuous-detect`): хост виден в ARP, но
   не отвечает на ICMP/TCP-probe, **и** открыт порт типичного IDS-web-UI
   (8000/8443/7788). Одного отсутствия ICMP недостаточно — это консервативное
   правило, чтобы любой хост с заблокированным ping не превращался в IDS.

Что **сознательно не делается** (за пределами stdlib-сборщика):
- Прослушивание LLDP/CDP raw-socket требует root/CAP_NET_RAW; вместо этого
  парсится уже собранный tcpdump-дамп через `parse_lldp_from_pcap`.
- Поведенческий тест «отправить подозрительный пакет и поймать RST от IPS»
  потенциально опасен в production и не делается активным зондом.

Список OUI заведомо неполный — это эвристика. Для точной классификации
всегда предпочтительнее SNMP `sysServices`/`sysDescr`.

## Оценка `bandwidth` и `throughput`

Оба значения задаются целыми числами в Мбит/с. Для LLDP и инвентаризации
передавайте только реальные измерения конкретного канала. Если скорость
неизвестна, коллектор берёт оценку по скорости интерфейсов узлов (`node_hint`)
или типу связи (`default`). При отсутствии измерения нагрузки в модель
передаётся 10% скорости с минимумом 1 Мбит/с. Нулевая измеренная нагрузка
сохраняется. Показания локального интерфейса не переносятся на другие узлы.

## Зависимости

- **Python 3.8+**, только стандартная библиотека (никаких `pip install`).
- Опционально для более глубокого сбора:
  - `nmap` — обнаружение хостов и сервисов (`--subnet`)
  - `snmpget` / `snmpwalk` (пакет `snmp` / `net-snmp-utils`) — SNMP-опрос

Ничего из этого не требуется для режимов `demo` / `simulate` / `validate` и
для companion-клиента.

## Ограничения

- Без выгрузки схема остаётся расчётной. Сборщик не устанавливает физическую
  смежность по одному номеру порта и не измеряет трафик всех каналов самостоятельно.
- **Классификация по OUI** — эвристика; точный тип даёт только SNMP
  `sysServices`/`sysDescr` или DMI.
- **Сборщик запускается с правами того пользователя**, под которым
  запущен. `nmap -sn` без root видит только хосты в ARP; для `-sV`/`-O`
  и полного сканирования нужны root или `setcap`.

### Скорости локальных интерфейсов

Сервис коллектора в Linux добавляет в снимок массив
`topology.collector_interfaces`. Сначала обновите API, затем коллектор и
панель. Перенос базы не требуется. Старые снимки остаются доступны.
Для локальной проверки из корня репозитория выполните
`python3 -m lan_collector.interface_capacity`. Команда только читает
параметры ОС, не создаёт тестовый трафик и не отправляет снимок.

- `speed_mbps` — скорость активного соединения по ethtool или sysfs.
- `max_supported_mbps` — максимальный режим из Supported link modes в
  ethtool. Для отключённого адаптера этот параметр может оставаться доступным.
- `null` означает отсутствие данных. Wi-Fi требует отдельной телеметрии.
  Скорость виртуального устройства может отличаться от скорости порта хоста.

Данные относятся к сетевому пространству имён коллектора. В штатном Compose
используется сеть хоста. Значения не описывают пропускную способность пути
до другого узла и не заменяют метрики рёбер графа. Сведения о других
машинах нельзя вывести из скорости локального интерфейса.
