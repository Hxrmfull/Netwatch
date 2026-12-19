[English](README.md) · **Русский**

<p align="center"><img src="assets/icon.png" width="104" alt=""></p>
<h1 align="center">Netwatch</h1>
<p align="center">Диагностика VPN на Linux и управление 3x-ui через VPNBot.</p>

<p align="center">
  <a href="https://github.com/Hxrmfull/Netwatch/releases/latest"><img alt="Выпуск" src="https://img.shields.io/github/v/release/Hxrmfull/Netwatch?label=выпуск"></a>
  <a href="https://github.com/Hxrmfull/Netwatch/releases"><img alt="Загрузки" src="https://img.shields.io/github/downloads/Hxrmfull/Netwatch/total?label=загрузки"></a>
  <img alt="Система: Linux" src="https://img.shields.io/badge/система-Linux-blue">
</p>

![Команды установщика Netwatch](docs/screenshot.png)

## Скачать

| Файл | Версия |
| --- | --- |
| [Установщик для Linux](https://github.com/Hxrmfull/Netwatch/releases/latest/download/install-vpn-stack.sh) | Последняя |
| [Контрольная сумма SHA-256](https://github.com/Hxrmfull/Netwatch/releases/latest/download/install-vpn-stack.sh.sha256) | Последняя |

```bash
release=https://github.com/Hxrmfull/Netwatch/releases/download/v0.4.1
curl -fLO "$release/install-vpn-stack.sh" &&
curl -fLO "$release/install-vpn-stack.sh.sha256" &&
sha256sum -c install-vpn-stack.sh.sha256 &&
bash install-vpn-stack.sh --help
```

## Возможности

- Сбор результатов проверок по IPv4 и IPv6, истории инцидентов и локальных данных 3x-ui и Xray.
- Установка нового VPNBot или обновление действующего VPNBot в `/opt/vpnbot`.
- До 32 панелей в одном VPNBot. Администратор может управлять клиентами и просматривать или выгружать отчёт каждого узла.
- Отправка отчётов на один или два адреса VPNBot. При сбое доставки история сохраняется на узле.
- Установка Telegram WEB-прокси и проверка ответа Telegram через них. VPNBot может выдавать, заменять и отзывать ключи.

## Установка

Нужны Linux с systemd и Python 3.10+. На хосте VPNBot под Debian или Ubuntu установите `python3 ca-certificates qrencode openssh-client`. На сервере панели установите `python3 ca-certificates iproute2 iputils-ping mtr-tiny openssh-server`. 3x-ui устанавливается отдельно.

### 1. Подготовьте VPNBot

Выполните одну из команд на хосте бота. При новой установке введите токен из BotFather.

```bash
sudo bash install-vpn-stack.sh bot --admin-id YOUR_TELEGRAM_ID
# Или обновите действующий VPNBot.
sudo bash install-vpn-stack.sh upgrade-bot
```

Для приёма отчётов добавьте этот блок в HTTPS-конфигурацию nginx на хосте бота. Выполните `sudo nginx -t` и перечитайте конфигурацию nginx. Приёмник VPNBot слушает loopback.

```nginx
location ^~ /netwatch-reports/ {
    client_max_body_size 1m;
    proxy_connect_timeout 3s;
    proxy_read_timeout 10s;
    access_log off;
    proxy_pass http://127.0.0.1:18097;
}
```

### 2. Подключите панель через SSH одной командой

В установщике с командой `pair` запускайте её **на основном хосте VPNBot**.
Нужен существующий административный SSH-доступ по ключу к серверу панели
и, при HA, к резервному хосту. Учётная запись SSH должна быть root или иметь
возможность выполнить `sudo -n /usr/bin/python3`. Ключ для такого доступа
может быть загружен в SSH-agent. Каждый хост VPNBot должен иметь возможность
установить SSH-соединение с сервером панели, а сервер панели — отправить
HTTPS-отчёт на каждый указанный адрес бота.

```bash
sudo --preserve-env=SSH_AUTH_SOCK bash install-vpn-stack.sh pair \
  --node edge-3 --title 'Третий сервер' \
  --panel-ssh admin@panel.example.org \
  --primary-report-base https://bot-a.example.org \
  --standby-ssh admin@bot-b.example.org \
  --standby-report-base https://bot-b.example.org \
  --tls-name panel.example.org
```

Если бот работает на одном хосте, опустите оба параметра `--standby-*`.
Нестандартные SSH-порты задаются через `--panel-ssh-port` и
`--standby-ssh-port`. Если локальная панель использует HTTP по loopback,
опустите `--tls-name`. Для HTTPS подставьте имя из сертификата 3x-ui.

Установщик узнаёт порт и путь стандартной панели из её локальных настроек.
Для нестандартной установки укажите `--panel-url` с адресом панели по
loopback. Если не передать `--peer` и `--ports`, Netwatch будет проверять
адрес HTTPS-приёмника основного бота. Эти параметры можно задать явно.

Остаётся сверить отпечатки SSH с выводом команды ниже в доверенной консоли
соответствующего сервера и ввести токен управления 3x-ui. Если у панели есть
отдельный токен для диагностики, введите его в следующем приглашении. Enter
использует тот же токен и для опроса панели.

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Установщик создаёт отдельную пару ключей на каждом хосте бота, поднимает
системные службы туннелей с локальными портами, проверяет доступ к панели и
регистрирует её. На сервере панели он устанавливает Netwatch с одним ключом
отчётов для всех настроенных приёмников. Успех выводится после получения
первого отчёта каждым хостом. Процесс рассчитан на новый ID панели и сервер,
где Netwatch ещё не установлен.

При ошибке установщик пытается убрать ресурсы, добавленные этим запуском.
Если один из хостов недоступен во время отката, он сообщает, какой откат
остался незавершённым. Локальная история Netwatch при удалении службы
сохраняется.

### Ручная регистрация через готовый защищённый канал

На хосте бота выполните команду ниже. Введите доступный ему URL API 3x-ui и токен управления. Используйте HTTPS с проверкой сертификата или loopback через защищённый туннель. Для HTTPS через loopback можно указать имя сертификата через `--tls-name`.

```bash
sudo bash install-vpn-stack.sh register --node edge-1 --title 'Edge 1'
```

Сохраните выданный ключ отчётов. Токен управления панелью хранится на хосте бота.

#### Установите Netwatch на сервере панели

Подставьте адрес проверяемого VPN-сервера, его TCP-порты и HTTPS-адрес VPNBot.

```bash
sudo bash install-vpn-stack.sh node --node edge-1 \
  --peer vpn.example.org --ports 443,8443 \
  --report-url https://bot.example.org/netwatch-reports/edge-1
```

Установщик запросит локальный URL панели, токен диагностики и ключ отчётов. Откройте меню **Клиенты** новой панели и примерно через минуту проверьте **Статус → Отчёты подключённых серверов**. Для каждой следующей панели повторите регистрацию и установку с уникальным ID.

Для HA зарегистрируйте панель на обоих хостах VPNBot с одинаковым ID и ключом отчётов. На узле Netwatch передайте второй `--report-url`. Чтобы отключить узел, выполните `revoke --node edge-1` на каждом хосте VPNBot.

## Telegram WEB-прокси

[Руководство по прокси](PROXY.ru.md) описывает установку с нуля, мониторинг и управление ключами.

## Захват заголовков TCP между серверами

Для диагностики обрывов установите `tcpdump` и запустите команду на обоих узлах. На каждом укажите IPv4 второго узла и тот же TCP-порт. Пример использует адрес из документационного диапазона.

```bash
sudo bash install-vpn-stack.sh capture --peer 192.0.2.10 --port 443
umask 077
sudo python3 /usr/local/lib/netwatch-packet-capture.py --export-seconds 300 > capture.jsonl
```

Отдельная служба хранит метаданные SYN, SYN-ACK и RST локально до семи дней с лимитом 150 000 записей. Содержимое трафика не сохраняется. Синхронизируйте часы и сравнивайте выборки за общий период.

## Сборка из исходников

```bash
python3 deploy/build-netwatch-installer.py install-vpn-stack.sh
```

Сборщик выводит SHA-256. Команда `install` ставит Netwatch отдельно, а `--help` показывает команды установщика.

[История изменений](CHANGELOG.ru.md)
