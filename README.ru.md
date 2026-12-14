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
release=https://github.com/Hxrmfull/Netwatch/releases/download/v0.1.0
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

## Установка

Нужны Linux с systemd и Python 3.10+. На хосте VPNBot под Debian или Ubuntu установите `python3 ca-certificates qrencode`. На сервере панели установите `python3 ca-certificates iproute2 iputils-ping mtr-tiny`. 3x-ui устанавливается отдельно.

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

### 2. Зарегистрируйте каждую панель

На хосте бота выполните команду ниже. Введите доступный ему URL API 3x-ui и токен управления. Используйте HTTPS с проверкой сертификата или loopback через защищённый туннель. Для HTTPS через loopback можно указать имя сертификата через `--tls-name`.

```bash
sudo bash install-vpn-stack.sh register --node edge-1 --title 'Edge 1'
```

Сохраните выданный ключ отчётов. Токен управления панелью хранится на хосте бота.

### 3. Установите Netwatch на сервере панели

Подставьте адрес проверяемого VPN-сервера, его TCP-порты и HTTPS-адрес VPNBot.

```bash
sudo bash install-vpn-stack.sh node --node edge-1 \
  --peer vpn.example.org --ports 443,8443 \
  --report-url https://bot.example.org/netwatch-reports/edge-1
```

Установщик запросит локальный URL панели, токен диагностики и ключ отчётов. Откройте меню **Клиенты** новой панели и примерно через минуту проверьте **Статус → Отчёты подключённых серверов**. Для каждой следующей панели повторите шаги 2 и 3 с уникальным ID.

Для HA зарегистрируйте панель на обоих хостах VPNBot с одинаковым ID и ключом отчётов. На узле Netwatch передайте второй `--report-url`. Чтобы отключить узел, выполните `revoke --node edge-1` на каждом хосте VPNBot.

## Сборка из исходников

```bash
python3 deploy/build-netwatch-installer.py install-vpn-stack.sh
```

Сборщик выводит SHA-256. Команда `install` ставит Netwatch отдельно, а `--help` показывает команды установщика.

[История изменений](CHANGELOG.ru.md)
