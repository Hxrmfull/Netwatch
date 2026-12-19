[English](PROXY.md) · **Русский**

# Telegram WEB-прокси

## Подключить мониторинг действующего прокси

Для сквозной проверки нужен системный пакет `python3-cryptography`.

```bash
sudo bash install-vpn-stack.sh proxy adopt
sudo bash install-vpn-stack.sh proxy status
```

По умолчанию Netwatch читает существующий профиль `default` из `/etc/tproxy-server`. Если уже есть отдельный ключ для мониторинга, укажите `--profile ИМЯ`. Установщик сохраняет профиль как учётные данные systemd и перезапускает только Netwatch.

Раз в две минуты Netwatch открывает HTTPS-мост и сессию relay, затем проверяет ответ Telegram. В отчёте видны этап, задержка и число ошибок подряд. VPNBot показывает результат в разделе Netwatch. Оповещения о сбоях прокси следуют действующим настройкам уведомлений Netwatch.

`proxy probe` запускает такую же проверку однократно. Для проверки из другой сети передайте `--relay-config ФАЙЛ --profiles ФАЙЛ` с публичным именем хоста и отдельным профилем мониторинга. Храните файл профиля с закрытыми правами.

## Установить прокси по одному домену

Используйте Debian или Ubuntu на сервере x86-64 с systemd. Направьте DNS домена на сервер и откройте входящие TCP-порты 80 и 443. Выберите имя, которое ещё не занято другим сайтом nginx.

```bash
sudo bash install-vpn-stack.sh proxy bootstrap --domain proxy.example.org
```

Установщик проверяет SHA-256 архивов зафиксированных версий исходников и инструментария Go, затем собирает tproxy-server и MTProxy без прав root. Он устанавливает зависимости, создаёт отдельный сайт nginx, выпускает и настраивает продление сертификата Let's Encrypt через Certbot и включает Netwatch после проверки ответа Telegram. Общая ссылка выводится в интерактивном терминале. Чтобы получить её снова, выполните `sudo bash install-vpn-stack.sh proxy link`.

## Проверить, обновить или удалить

```bash
sudo bash install-vpn-stack.sh proxy bootstrap --domain proxy.example.org --check
sudo bash install-vpn-stack.sh proxy upgrade
sudo bash install-vpn-stack.sh proxy remove --domain proxy.example.org
```

`--check` проверяет DNS, конфигурацию nginx и локальные слушающие порты без установки и записи. Доступность портов из интернета подтверждается при выпуске сертификата и сквозной проверке.

Обновление и удаление доступны для установок, сделанных новым `proxy bootstrap` с отметкой о созданных файлах. Обновление сохраняет настройки и ключи, проверяет ответ Telegram и возвращает прежние программы при сбое. Чтобы переустановить те же версии, передайте `--rebuild`.

Удаление выключает прокси и его проверку в Netwatch, убирает его файлы и сохраняет закрытую резервную копию в `/var/backups`. Файлы сертификата, история Netwatch и VPNBot сохраняются.

## Установить прокси со своими бинарниками

Сначала установите Netwatch на сервер Linux с systemd. Подготовьте запись DNS, действующий HTTPS-сайт nginx с сертификатом и локальное веб-приложение на `127.0.0.1:3000`. Добавьте строку в выбранный блок `server` для HTTPS.

```nginx
include /etc/nginx/netwatch-telegram.conf;
```

Создайте пустой файл для этого include до перезагрузки конфигурации nginx. Скачайте установщик из [релиза](https://github.com/Hxrmfull/Netwatch/releases/tag/v0.3.0) и проверьте его контрольную сумму. На Debian или Ubuntu установите `python3-cryptography`, `ca-certificates`, `iproute2`, `iputils-ping`, `mtr-tiny` и `nftables`. Подготовьте доверенные сборки [tproxy-server](https://github.com/telegramdesktop/tproxy-server) и [MTProxy](https://github.com/TelegramMessenger/MTProxy) для вашего Linux. Укажите контрольные суммы сборок в `RELAY_SHA256` и `MTPROXY_SHA256`.

Для отдельного прокси используйте его публичное имя и для TCP-проверки Netwatch. Замените `proxy.example.com` в обеих командах. Если Netwatch уже настроен и запущен, пропустите первую команду.

```bash
sudo bash install-vpn-stack.sh install --node proxy --peer proxy.example.com --ports 443 --activate
sudo bash install-vpn-stack.sh proxy setup \
  --server proxy.example.com --base-path telegram \
  --nginx-include /etc/nginx/netwatch-telegram.conf \
  --relay-binary ./tproxy-server --relay-sha256 "$RELAY_SHA256" \
  --mtproxy-binary ./mtproto-proxy --mtproxy-sha256 "$MTPROXY_SHA256"
```

Команда `proxy setup` устанавливает relay и MTProxy, настраивает выбранный location nginx и проверяет общий и первый личный профиль перед включением мониторинга.

Для двух серверов сначала выполните эту команду на выходном. Действующий VPN должен перенаправлять локальный TCP-порт входного сервера к MTProxy на выходном через его loopback. На входном сервере укажите свой HTTPS-домен и include для nginx, а вместо двух параметров `--mtproxy-*` передайте `--forward-port 2398 --import-keys`. В скрытых приглашениях введите значения из `/root/tproxy/slots.key` и `/root/tproxy/legacy.secret` выходного сервера. Число слотов должно совпадать на обоих серверах. Маршрут задаётся действующей конфигурацией VPN.

## Подключить VPNBot

Установите или обновите VPNBot этим же установщиком. На каждом прокси-сервере включите сокет управления для группы, которой разрешён доступ к нему локально или по SSH.

```bash
sudo bash install-vpn-stack.sh proxy enable-key-control --group vpnbot
```

На сервере бота зарегистрируйте адрес прокси и сокет. Если бот работает на другом сервере, добавьте `--import-keys` и введите те же два секрета в скрытых приглашениях.

```bash
sudo bash install-vpn-stack.sh proxy register \
  --node local --server proxy.example.com --base-path telegram \
  --socket /run/netwatch-proxy/keys.sock
```

Для удалённого сервера дайте SSH-учётной записи доступ к сокету управления. Используйте заранее проверенный ключ сервера и пробросьте сокет. Команду SSH запускайте от имени учётной записи VPNBot с её отдельной конфигурацией SSH. Для постоянной работы запустите её через systemd.

```bash
ssh -NT -o StrictHostKeyChecking=yes -o ExitOnForwardFailure=yes \
  -L /run/netwatch-proxy-client/entry.sock:/run/netwatch-proxy/keys.sock entry
```

Перед запуском SSH создайте каталог `/run/netwatch-proxy-client` для учётной записи бота. Зарегистрируйте проброшенный сокет через `--node entry --socket /run/netwatch-proxy-client/entry.sock`. Если пользователям нужна ссылка и на этот адрес, укажите `--server` и `--base-path`. Зарегистрируйте каждый сервер общего пула ключей, чтобы бот мог подтвердить отзыв на каждом. В схеме HA сокеты должны быть доступны обоим экземплярам VPNBot.

Если на обоих прокси уже работает VPNBot HA с подписанными HTTPS-запросами между экземплярами, используйте этот канал для управления ключами. Включите и зарегистрируйте локальный сокет на каждом сервере, затем выполните команду ниже на обоих. Укажите публичный домен и путь второго сервера, если бот должен выдавать ссылку и для него.

```bash
sudo bash install-vpn-stack.sh proxy register --node peer --ha-peer
```

На экране администратора **Ключи прокси** можно выдавать, заменять и отзывать ключи, а также повторять отключение, которое подтвердили не все серверы. Для выдачи используется свободный слот. При восстановлении слота старая ссылка снова действует. После изменения активных слотов клиентам может понадобиться переподключение к relay.
