<p align="center">
  <img src="https://github.com/user-attachments/assets/2ee846c2-b6e7-449b-ab8f-c2d097acd82b" alt="S.O.W.A Security" width="180">
</p>

<h1 align="center">S.O.W.A Security</h1>

<p align="center">
  DNS-защита для всей сети · DNS protection for the whole network<br>
  <sub>C.N.S (Clear Net Sky)</sub>
</p>

<p align="center">
  <a href="https://github.com/ClearNetSky/CNS-SOWA-SECURITY/releases"><img src="https://img.shields.io/github/v/release/ClearNetSky/CNS-SOWA-SECURITY?color=blue&label=version" alt="Version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/ClearNetSky/CNS-SOWA-SECURITY" alt="License"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go" alt="Go"></a>
  <a href="https://github.com/ClearNetSky/CNS-SOWA-SECURITY/stargazers"><img src="https://img.shields.io/github/stars/ClearNetSky/CNS-SOWA-SECURITY?style=flat" alt="Stars"></a>
</p>

<p align="center">
  <a href="#ru">🇷🇺 Русский</a> · <a href="#en">🇬🇧 English</a>
</p>

---

<a id="ru"></a>

## Что это

S.O.W.A Security — DNS-сервер с веб-интерфейсом для дома и небольшого офиса. Он блокирует рекламу, слежку, вирусы и мошеннические сайты сразу для всех устройств в сети: компьютеров, телефонов, телевизоров и приставок. На сами устройства ничего ставить не нужно, достаточно указать адрес сервера в роутере.

Прежде чем открыть сайт, устройство спрашивает у DNS-сервера его адрес. Если это реклама или опасный сайт, S.O.W.A Security адрес не выдаёт, и содержимое не загружается.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dashboard-ru-dark.png">
  <img src="docs/dashboard-ru-light.png" alt="Главная страница: состояние защиты, число запросов и блокировок, график по часам">
</picture>

## Возможности

**Блокировка**

- 29 списков C.N.S S.O.W.A и каталог из 68 известных списков, среди них AdGuard, HaGeZi, OISD и Steven Black. Можно добавить любой список по ссылке и писать свои правила.
- Отдельная защита от вирусов, фишинга и мошенников. Она включена сразу.
- 142 сервиса, от TikTok до Steam, блокируются одним нажатием.
- Распознаются и трекеры, которые прячутся за поддоменом самого сайта (CNAME).

**Семья**

- Девять категорий: контент для взрослых, азартные игры, знакомства, наркотики и алкоголь, насилие и экстремизм, социальные сети, онлайн-игры, видео, обход защиты.
- Расписание интернета для каждого дня недели.
- Безопасный поиск в Google, YouTube, Bing, Яндексе, DuckDuckGo, Ecosia, Brave и Pixabay.

**Устройства**

- У каждого устройства могут быть свои правила, категории, сервисы и DNS-серверы.
- Интернет на устройстве можно выключить на полчаса, до утра или пока вы не включите его сами.
- Имена устройств программа узнаёт у роутера. К устройствам можно обращаться по имени, например `printer.lan`, а к самой программе — `http://sowa.lan:8080`.

**DNS**

- Запросы уходят в интернет зашифрованными (DNS-over-HTTPS и DNS-over-TLS). Программа сама выбирает самый быстрый сервер, а если основные не отвечают, обращается к резервным.
- Отдельным доменам, например домену компании, можно назначить свои серверы.
- Программа и сама принимает DoH и DoT, например от «Персонального DNS-сервера» в Android.
- Кэш, перезапись DNS, защита от DNS rebinding, ограничение доступа и частоты запросов. На незашифрованные запросы из интернета программа не отвечает, чтобы её не использовали для атак.
- DHCP-сервер на случай, если роутер не позволяет сменить DNS.

**Наглядность**

- Графики и рейтинги за период до 90 дней, журнал запросов с причиной каждой блокировки, выгрузка в CSV и JSON.
- Проверка домена по всем правилам, DNS-запрос, сведения о владельце (WHOIS).
- Светлая и тёмная тема, русский и английский язык, удобный вид на телефоне.

## Быстрый старт

### Windows

1. Скачайте `sowa-security.exe` со страницы [Releases](https://github.com/ClearNetSky/CNS-SOWA-SECURITY/releases) и положите в отдельную папку. Рядом появится папка `data` с настройками. Нужна Windows 10 или новее.
2. Запустите программу. У неё нет платной цифровой подписи, поэтому Windows может показать окно «Система Windows защитила ваш компьютер»: нажмите «Подробнее», затем «Выполнить в любом случае». Если спросит брандмауэр, разрешите доступ в частных сетях.
3. В браузере откроется мастер настройки (`http://localhost:8080`). Придумайте имя и пароль администратора и выберите, что блокировать.
4. Мастер покажет адрес DNS-сервера. Впишите его в настройки DNS роутера. Пошаговые инструкции для роутера и отдельных устройств есть в разделе «Подключить устройства».

Чтобы потом открыть веб-интерфейс, достаточно запустить программу ещё раз.

### Linux и macOS

Выберите файл для своего компьютера. Если сомневаетесь, введите в терминале `uname -m`.

| Компьютер | `uname -m` | Файл |
|-----------|------------|------|
| Linux на обычном компьютере или сервере | `x86_64` | `sowa-security-linux-amd64` |
| Raspberry Pi и другие с ARM, 64-битная система | `aarch64` | `sowa-security-linux-arm64` |
| Raspberry Pi, 32-битная система | `armv6l`, `armv7l` | `sowa-security-linux-arm` |
| Mac с процессором Apple (M1 и новее) | `arm64` | `sowa-security-macos-arm64` |
| Mac с процессором Intel | `x86_64` | `sowa-security-macos-amd64` |

Скачайте его в отдельную папку (в адресе замените имя файла на своё) и запустите с правами администратора: без них нельзя занять порт 53.

```bash
sudo mkdir -p /opt/sowa && cd /opt/sowa
sudo curl -fLo sowa-security https://github.com/ClearNetSky/CNS-SOWA-SECURITY/releases/latest/download/sowa-security-linux-amd64
sudo chmod +x sowa-security
sudo ./sowa-security
```

Веб-интерфейс откроется по адресу `http://localhost:8080`, с других устройств — `http://адрес-сервера:8080`.

Нужна macOS 12 или новее. Файл, скачанный браузером, macOS запускать откажется, поэтому скачивайте его командой.

### Запуск вместе с компьютером

Если DNS-сервер выключен, устройства не находят сайты. Поэтому компьютер с программой должен работать постоянно, а программу лучше установить как службу: ей не нужно окно, и она запускается вместе с компьютером. В Windows для этого есть кнопка «Установить как службу» на странице «Настройки → Система». Windows спросит разрешение, затем окно программы закроется, а служба продолжит работу. То же самое делает команда в терминале с правами администратора:

```bash
.\sowa-security.exe service install      # Windows
sudo ./sowa-security service install     # Linux (systemd) и macOS
```

Если программа ещё открыта в окне, закройте его: служба сразу продолжит работу. Другие команды: `uninstall`, `start`, `stop`, `restart`, `status`.

### Если порт 53 занят

Программа сообщит об этом при запуске и на главной странице.

**Windows.** Обычно порт занимает общий доступ к интернету, Hyper-V, WSL или Docker. Программу, которая его держит, покажет PowerShell:

```powershell
Get-Process -Id (Get-NetUDPEndpoint -LocalPort 53).OwningProcess
```

**Linux.** Обычно это `systemd-resolved`. Освободить порт можно так:

```bash
sudo mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNS=127.0.0.1\nDNSStubListener=no\n' | sudo tee /etc/systemd/resolved.conf.d/sowa.conf
sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
sudo systemctl restart systemd-resolved
```

## Параметры запуска

| Параметр | Что делает |
|----------|------------|
| `--data ПАПКА` | где хранить данные (по умолчанию папка `data` рядом с программой) |
| `--config ФАЙЛ` | другой файл настроек |
| `--dns-port ПОРТ` | порт DNS-сервера, обычно 53 |
| `--web-port ПОРТ` | порт веб-интерфейса, обычно 8080 |
| `--host АДРЕС` | на каком адресе принимать запросы; `0.0.0.0` — на всех |
| `--verbose` | записывать в журнал программы каждый запрос |
| `--log ФАЙЛ` | другой файл журнала; `none` отключает его |
| `--no-browser` | не открывать браузер при первом запуске |
| `--reset-password` | удалить учётную запись администратора, если пароль забыт |
| `--version` | показать версию |

Порты, адрес и `--verbose` сохраняются в настройках. Относительные пути считаются от папки с программой.

**Забыли пароль?** Остановите программу (службу — командой `service stop`), выполните `sowa-security.exe --reset-password` и запустите её снова (службу — командой `service start`). Веб-интерфейс предложит создать новую учётную запись, остальные настройки сохранятся.

## Данные и обновление

```
data/
├── config/
│   ├── config.json        настройки (предыдущая копия — config.json.bak)
│   ├── stats.json         статистика
│   ├── querylog.jsonl     журнал запросов
│   ├── sessions.json      входы в веб-интерфейс
│   ├── sowa.lock          занят, пока программа работает
│   └── tls/               созданные сертификаты
├── filters/               загруженные списки
├── logs/sowa.log          журнал программы
└── dhcp_leases.json       адреса, выданные DHCP-сервером
```

Чтобы перенести программу на другой компьютер, скопируйте папку `data` или скачайте настройки на странице «Настройки → Резервная копия».

**Обновление.** Остановите программу (службу — командой `service stop`), замените её файл новым и снова запустите (службу — командой `service start`). Папка `data` остаётся на месте.

**Обновление с версии 1.x.** Настройки перейдут сами, прежний файл останется под именем `config.json.v1`. Войти в веб-интерфейс нужно будет заново. Статистика начнётся с нуля, старая сохранится в `stats.json.v1`. Папка `data/blacklist` больше не нужна, её можно удалить. Если ваши списки почти не блокируют рекламу, главная страница предложит добавить подходящий.

## Свои правила

| Правило | Что делает |
|---------|------------|
| `\|\|example.com^` или `example.com` | блокирует домен и все его поддомены |
| `@@\|\|example.com^` | разрешает домен, даже если он есть в списке |
| `\|www.example.com^` | блокирует только это имя |
| `\|\|ads*.example.com^` | `*` заменяет любые символы |
| `192.168.1.10 nas.home` | отвечает вашим адресом |
| `203.0.113.7` или `203.0.113.0/24` | блокирует все сайты с этим адресом или в этой сети |
| `/^ads?[0-9]*\./` | регулярное выражение |
| `# текст` | комментарий |

Подходят списки в форматах AdGuard и hosts, а также простые списки доменов. Правила для веб-страниц (скрытие элементов, `$script` и подобные) к DNS неприменимы и пропускаются.

## Конфиденциальность

Настройки, статистика и журнал хранятся только на вашем компьютере. Программа ничего не сообщает разработчикам. В интернет она обращается за:

- ответами на DNS-запросы — к серверам, которые вы выбрали (сначала это Cloudflare и Google);
- обновлениями включённых списков — к их авторам;
- сведениями о новой версии — на GitHub, проверку можно отключить в настройках;
- сведениями о владельце домена — к службам RDAP и WHOIS, только по вашему нажатию.

<a id="ru-build"></a>

## Сборка

Нужен [Go](https://go.dev/dl/) 1.26 или новее. Веб-интерфейс встраивается в программу, отдельно собирать его не нужно.

```bash
git clone https://github.com/ClearNetSky/CNS-SOWA-SECURITY.git
cd CNS-SOWA-SECURITY
go build -ldflags="-s -w" -o build/sowa-security.exe ./cmd/sowa    # Windows
go build -ldflags="-s -w" -o build/sowa-security ./cmd/sowa        # Linux и macOS
```

В Windows можно запустить `build.bat`. Чтобы собрать программу для другой системы, задайте `GOOS` и `GOARCH`, например `GOOS=linux GOARCH=arm64` для Raspberry Pi.

## Разработка

```bash
go vet ./...
go test ./...
```

С параметром `--web ПАПКА` веб-интерфейс берётся из папки `web`, а не из программы: изменения видны после обновления страницы.

| Папка | Что внутри |
|-------|------------|
| `cmd/sowa` | запуск и параметры командной строки |
| `internal/app` | запускает и останавливает все части программы |
| `internal/dnsserver` | DNS-сервер: UDP, TCP, DoH, DoT, кэш, вышестоящие серверы, имена `.lan` |
| `internal/filtering` | правила, списки, сервисы, категории, безопасный поиск |
| `internal/devices` | имена и адреса устройств в сети |
| `internal/dhcp` | DHCP-сервер |
| `internal/stats` | статистика и журнал запросов |
| `internal/api`, `internal/auth` | API веб-интерфейса, вход и сеансы |
| `internal/config` | настройки, их проверка и перенос со старых версий |
| `internal/service` | служба Windows, systemd и launchd |
| `web` | веб-интерфейс: модули JavaScript без сборки и сторонних библиотек |

## Ссылки

- [Сайт Clear Net Sky](https://clearnetsky.github.io/C.N.S-Clear.Net.Sky-S.O.W.A/)
- [Списки блокировки C.N.S S.O.W.A](https://github.com/ClearNetSky/CNS-SOWA-DNS-BLACKLIST-FILTERING)

## Благодарности

- [Go](https://go.dev/) и [miekg/dns](https://github.com/miekg/dns) (**Miek Gieben**) — основа программы;
- [AdGuard HostlistsRegistry](https://github.com/AdguardTeam/HostlistsRegistry) — каталог списков и правила для сервисов;
- [HaGeZi](https://github.com/hagezi/dns-blocklists) и авторы всех остальных списков;
- [Lucide](https://lucide.dev/) — значки веб-интерфейса;
- [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome) и [Pi-hole](https://pi-hole.net/) — вдохновение.

Лицензии компонентов собраны в [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Лицензия

[GNU General Public License v3.0](LICENSE). Программу можно свободно использовать, изменять и распространять. Изменённые версии нужно распространять под той же лицензией и с открытым исходным кодом.

## Команда

Разработано **C.N.S (Clear Net Sky)** совместно с **S.A** и **OpcoderZ-Security**.

<p align="center"><a href="#en">🇬🇧 Read in English ↓</a></p>

---

<a id="en"></a>

## What it is

S.O.W.A Security is a DNS server with a web interface for homes and small offices. It blocks ads, tracking, malware and scam sites for every device in the network at once: computers, phones, TVs and game consoles. Nothing has to be installed on the devices, it is enough to enter the address of the server in the router.

Before a device opens a site, it asks a DNS server for the address. If the site is an ad or dangerous, S.O.W.A Security does not give the address, and the content is not loaded.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dashboard-en-dark.png">
  <img src="docs/dashboard-en-light.png" alt="Dashboard: state of the protection, number of queries and blocked queries, chart by hour">
</picture>

## Features

**Blocking**

- 29 C.N.S S.O.W.A lists and a catalog of 68 well-known lists, among them AdGuard, HaGeZi, OISD and Steven Black. You can add any list by its address and write rules of your own.
- Separate protection from malware, phishing and scams, turned on from the start.
- 142 services, from TikTok to Steam, can be blocked with one click.
- Trackers that hide behind a subdomain of the site itself (CNAME) are recognized as well.

**Family**

- Nine categories: adult content, gambling, dating, drugs and alcohol, violence and extremism, social networks, online games, video, ways around the filter.
- An internet schedule for each day of the week.
- Safe search in Google, YouTube, Bing, Yandex, DuckDuckGo, Ecosia, Brave and Pixabay.

**Devices**

- Every device can have its own rules, categories, services and DNS servers.
- The internet of a device can be turned off for half an hour, until the morning or until you turn it on again.
- The program learns the names of the devices from the router. They can be reached by name, for example `printer.lan`, and the program itself as `http://sowa.lan:8080`.

**DNS**

- Queries leave your network encrypted (DNS-over-HTTPS and DNS-over-TLS). The program chooses the fastest server and uses reserve servers when the others do not answer.
- Certain domains, for example the one of your company, can have servers of their own.
- The program also accepts DoH and DoT, for example from “Private DNS” on Android.
- Cache, DNS rewrites, protection from DNS rebinding, access control and rate limits. Unencrypted queries from the internet are refused, so that nobody can use the program for attacks.
- A DHCP server for routers that do not let you change the DNS server.

**Insight**

- Charts and rankings for up to 90 days, a query log with the reason for every blocked query, export to CSV and JSON.
- Check a domain against all rules, look up DNS records, find out who owns a domain (WHOIS).
- Light and dark theme, English and Russian, comfortable on phones.

## Quick start

### Windows

1. Download `sowa-security.exe` from [Releases](https://github.com/ClearNetSky/CNS-SOWA-SECURITY/releases) and put it into a folder of its own. The folder `data` with the settings appears next to it. Windows 10 or later is required.
2. Start the program. It has no paid digital signature, so Windows may show “Windows protected your PC”: click “More info”, then “Run anyway”. If Windows Firewall asks, allow access in private networks.
3. The setup assistant opens in the browser (`http://localhost:8080`). Choose a user name and a password and what should be blocked.
4. The assistant shows the address of the DNS server. Enter it in the DNS settings of your router. The page “Connect devices” has step-by-step instructions for routers and single devices.

To open the web interface later, just start the program once more.

### Linux and macOS

Choose the file for your computer. If you are not sure, enter `uname -m` in the terminal.

| Computer | `uname -m` | File |
|----------|------------|------|
| Linux on a usual computer or server | `x86_64` | `sowa-security-linux-amd64` |
| Raspberry Pi and others with ARM, 64-bit system | `aarch64` | `sowa-security-linux-arm64` |
| Raspberry Pi, 32-bit system | `armv6l`, `armv7l` | `sowa-security-linux-arm` |
| Mac with an Apple processor (M1 and later) | `arm64` | `sowa-security-macos-arm64` |
| Mac with an Intel processor | `x86_64` | `sowa-security-macos-amd64` |

Download it into a folder of its own (put the name of your file into the address) and run it with administrator rights: port 53 is not available without them.

```bash
sudo mkdir -p /opt/sowa && cd /opt/sowa
sudo curl -fLo sowa-security https://github.com/ClearNetSky/CNS-SOWA-SECURITY/releases/latest/download/sowa-security-linux-amd64
sudo chmod +x sowa-security
sudo ./sowa-security
```

The web interface is at `http://localhost:8080`, on other devices at `http://address-of-the-server:8080`.

macOS 12 or later is required. macOS refuses to start a file that was downloaded with a browser, so use the command.

### Start together with the computer

Devices find no web sites while their DNS server is switched off. So the computer with the program has to run all the time, and it is best to install the program as a service: that needs no window and starts together with the computer. On Windows the page “Settings → System” has a button “Install as a service”. Windows asks for permission, then the window of the program closes and the service goes on. A command in a terminal with administrator rights does the same:

```bash
.\sowa-security.exe service install      # Windows
sudo ./sowa-security service install     # Linux (systemd) and macOS
```

If the program is still open in a window, close it: the service takes over right away. The other commands are `uninstall`, `start`, `stop`, `restart` and `status`.

### When port 53 is in use

The program tells you at the start and on the dashboard.

**Windows.** Usually Internet Connection Sharing, Hyper-V, WSL or Docker uses the port. PowerShell shows which program it is:

```powershell
Get-Process -Id (Get-NetUDPEndpoint -LocalPort 53).OwningProcess
```

**Linux.** Usually it is `systemd-resolved`. This frees the port:

```bash
sudo mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNS=127.0.0.1\nDNSStubListener=no\n' | sudo tee /etc/systemd/resolved.conf.d/sowa.conf
sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
sudo systemctl restart systemd-resolved
```

## Command line options

| Option | What it does |
|--------|--------------|
| `--data DIRECTORY` | where the data is stored (default: the folder `data` next to the program) |
| `--config FILE` | another settings file |
| `--dns-port PORT` | port of the DNS server, usually 53 |
| `--web-port PORT` | port of the web interface, usually 8080 |
| `--host ADDRESS` | which address accepts queries; `0.0.0.0` means all |
| `--verbose` | write every query to the program log |
| `--log FILE` | another log file; `none` turns it off |
| `--no-browser` | do not open the browser on the first start |
| `--reset-password` | remove the administrator account when the password is lost |
| `--version` | show the version |

The ports, the address and `--verbose` are saved in the settings. Relative paths start at the folder of the program.

**Forgot the password?** Stop the program (a service with `service stop`), run `sowa-security.exe --reset-password` and start it again (a service with `service start`). The web interface asks for a new account, all other settings stay.

## Data and updates

```
data/
├── config/
│   ├── config.json        settings (previous copy: config.json.bak)
│   ├── stats.json         statistics
│   ├── querylog.jsonl     query log
│   ├── sessions.json      sign-ins to the web interface
│   ├── sowa.lock          in use while the program is running
│   └── tls/               certificates made by the program
├── filters/               downloaded lists
├── logs/sowa.log          program log
└── dhcp_leases.json       addresses given out by the DHCP server
```

To move the program to another computer, copy the folder `data` or download the settings on the page “Settings → Backup”.

**Updating.** Stop the program (a service with `service stop`), replace its file with the new one and start it again (a service with `service start`). The folder `data` stays where it is.

**Updating from 1.x.** The settings are converted, and the old file stays as `config.json.v1`. You have to sign in again. The statistics start from zero, the old ones stay in `stats.json.v1`. The folder `data/blacklist` is no longer needed and can be deleted. If your lists hardly block any ads, the dashboard offers one that does.

## Rules of your own

| Rule | What it does |
|------|--------------|
| `\|\|example.com^` or `example.com` | blocks the domain and all its subdomains |
| `@@\|\|example.com^` | allows the domain even if a list blocks it |
| `\|www.example.com^` | blocks only this name |
| `\|\|ads*.example.com^` | `*` stands for any characters |
| `192.168.1.10 nas.home` | answers with your address |
| `203.0.113.7` or `203.0.113.0/24` | blocks all sites at this address or in this network |
| `/^ads?[0-9]*\./` | regular expression |
| `# text` | comment |

Lists in AdGuard and hosts format and plain lists of domains work. Rules for web pages (hiding elements, `$script` and the like) make no sense for DNS and are skipped.

## Privacy

Settings, statistics and logs stay on your computer. The program does not report anything to its developers. It uses the internet for:

- answers to DNS queries, from the servers you chose (Cloudflare and Google at first);
- updates of the lists that are turned on, from their authors;
- news about a new version, from GitHub; this check can be turned off in the settings;
- the owner of a domain, from RDAP and WHOIS services, only when you ask for it.

<a id="en-build"></a>

## Build

You need [Go](https://go.dev/dl/) 1.26 or later. The web interface is embedded in the program and needs no build step.

```bash
git clone https://github.com/ClearNetSky/CNS-SOWA-SECURITY.git
cd CNS-SOWA-SECURITY
go build -ldflags="-s -w" -o build/sowa-security.exe ./cmd/sowa    # Windows
go build -ldflags="-s -w" -o build/sowa-security ./cmd/sowa        # Linux and macOS
```

On Windows you can also run `build.bat`. To build for another system, set `GOOS` and `GOARCH`, for example `GOOS=linux GOARCH=arm64` for a Raspberry Pi.

## Development

```bash
go vet ./...
go test ./...
```

With `--web DIRECTORY` the web interface comes from the folder `web` instead of the program: changes are visible after reloading the page.

| Folder | Contents |
|--------|----------|
| `cmd/sowa` | start and command line options |
| `internal/app` | starts and stops all parts of the program |
| `internal/dnsserver` | DNS server: UDP, TCP, DoH, DoT, cache, upstream servers, `.lan` names |
| `internal/filtering` | rules, lists, services, categories, safe search |
| `internal/devices` | names and addresses of the devices in the network |
| `internal/dhcp` | DHCP server |
| `internal/stats` | statistics and query log |
| `internal/api`, `internal/auth` | API of the web interface, sign-in and sessions |
| `internal/config` | settings, their validation and conversion from older versions |
| `internal/service` | Windows service, systemd and launchd |
| `web` | web interface: JavaScript modules without a build step or third-party libraries |

## Links

- [Clear Net Sky web site](https://clearnetsky.github.io/C.N.S-Clear.Net.Sky-S.O.W.A/)
- [C.N.S S.O.W.A blocklists](https://github.com/ClearNetSky/CNS-SOWA-DNS-BLACKLIST-FILTERING)

## Acknowledgments

- [Go](https://go.dev/) and [miekg/dns](https://github.com/miekg/dns) (**Miek Gieben**), the foundation of the program;
- [AdGuard HostlistsRegistry](https://github.com/AdguardTeam/HostlistsRegistry), the catalog of lists and the rules for the services;
- [HaGeZi](https://github.com/hagezi/dns-blocklists) and the authors of all other lists;
- [Lucide](https://lucide.dev/), the icons of the web interface;
- [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome) and [Pi-hole](https://pi-hole.net/), the inspiration.

The licenses of the components are collected in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## License

[GNU General Public License v3.0](LICENSE). You may use, change and share the program freely. Changed versions have to be shared under the same license and with their source code.

## Team

Developed by **C.N.S (Clear Net Sky)** together with **S.A** and **OpcoderZ-Security**.

<p align="center"><a href="#ru">🇷🇺 Читать на русском ↑</a></p>

---

<p align="center"><sub>© 2024–2026 C.N.S (Clear Net Sky)</sub></p>
