# Мониторинг сети

Сервис читает локальные счётчики Linux без тестового трафика. Он работает независимо от LAN Collector,
Host Agent и исполнителя обновлений. Достаточно одного экземпляра на каждую машину.
Веб-интерфейс получает данные через `GET /api/v1/platform/telemetry` с административным ключом.
Сборщик может только отправлять замеры через `POST /api/v1/platform/telemetry`.
Для записи выделите отдельный случайный ключ TELEMETRY_API_KEY. Все отправители с этим ключом
считаются доверенными для всех машин данной установки. Не передавайте им административный ключ.
Используйте HTTPS или локальный SSH-туннель. Клоны ВМ должны иметь разные /etc/machine-id.

## Docker Compose на основном сервере

В корне репозитория один раз задайте ключ. Команда не заменяет существующее значение.
Если переменная уже существует, убедитесь, что она непустая. Не коммитьте .env.

```bash
umask 077
grep -q '^TELEMETRY_API_KEY=' .env || printf '\nTELEMETRY_API_KEY=%s\n' "$(openssl rand -hex 32)" >> .env
sudo docker compose --profile telemetry build api dashboard network-telemetry
sudo docker compose --profile telemetry up -d --no-deps api dashboard network-telemetry
sudo docker compose --profile telemetry logs --tail=10 network-telemetry
```

По умолчанию TELEMETRY_URL=http://127.0.0.1:8000, TELEMETRY_INTERVAL_SECONDS=15.
Допустимый диапазон от 5 до 30 секунд. Профиль telemetry использует сеть и имя хоста,
монтирует только /etc/machine-id для идентификации и не требует Docker Socket.
После перезагрузки контейнер перезапускается, если его не останавливали вручную.

## Удалённый Linux-хост без Docker

Нужны Python 3.10+, iproute2 и ethtool. Для sparse checkout добавьте
`git sparse-checkout add cve_researcher lan_collector systemd` в актуальной копии репозитория.
Выполните из корня проекта от root. Команды копируют только файлы телеметрии.

```bash
dest=/opt/linktelligence-telemetry
install -d -m 0755 "$dest/cve_researcher" "$dest/lan_collector"
install -m 0644 cve_researcher/telemetry.py cve_researcher/interface_traffic.py \
  cve_researcher/network_identity.py "$dest/cve_researcher/"
install -m 0644 lan_collector/interface_capacity.py "$dest/lan_collector/"
install -m 0644 systemd/linktelligence-network-telemetry.service /etc/systemd/system/
umask 077
touch /etc/linktelligence-telemetry.env
chmod 600 /etc/linktelligence-telemetry.env
nano /etc/linktelligence-telemetry.env
```

Пример для ВМ с настроенным автозапуском SSH-туннеля на 18000.
Подставьте выданный для телеметрии ключ через защищённый канал.

```ini
TELEMETRY_URL=http://127.0.0.1:18000
TELEMETRY_API_KEY=replace_with_telemetry_key
TELEMETRY_INTERVAL_SECONDS=15
```

```bash
systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/linktelligence-network-telemetry.service
systemctl enable --now linktelligence-network-telemetry
journalctl -u linktelligence-network-telemetry -n 10 --no-pager
```

После изменения файлов или параметров перезапустите службу. Если туннель временно недоступен,
сервис повторит подключение в следующем цикле. Очереди для пропущенных измерений нет.

## Проверка и интерпретация

Откройте http://127.0.0.1:8080/#monitor и подключитесь к API. Первый опрос устанавливает
начальные значения счётчиков, второй даёт скорость. Выберите хост, интерфейс и период.
Время точки можно выбрать мышью, касанием или стрелками. Панель обновляется каждые 15 секунд.
Если последнее измерение старше 75 секунд, появится предупреждение. При ответе 401 проверьте
ключ отправителя, при 503 проверьте ключ API-сервера, при 422 проверьте часы и формат отчёта.

- Средняя скорость направления в Мбит/с равна разности счётчиков байтов, умноженной на восемь,
  делённой на фактическое число секунд и миллион. Пропуски не заменяются нулём.
- Для RX и TX отдельно рассчитывается доля текущей скорости соединения.
  Предупреждение появляется от 80%, критический уровень от 95%. Это индикация последнего
  интервала без внешних уведомлений. У виртуального адаптера лимит может быть условным.
- Подробные значения хранятся 24 часа, часовые средние с весом по длительности замера
  хранятся 30 дней. Очистка выполняется при записи или запросе телеметрии.
  Часовые интервалы привязаны к UTC. В режиме суток график группируется по пять минут.
- Раздел мониторинга работает и без регистрации актива. Основной IP известного актива меняется,
  только если адрес и machine-id уже относятся к этому активу. При следующем отчёте обновлённого
  Host Agent первым передаётся адрес активного маршрута по умолчанию. Данные телеметрии
  не обновляют last_agent_seen, APT, старый network_sample или оценки рёбер GNN.
