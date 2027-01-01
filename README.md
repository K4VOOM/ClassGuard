# ClassGuard

Інструмент керування класом для вчителя інформатики. Зараз агент знаходить учителя в локальній мережі та підтримує
автентифіковане WebSocket-з'єднання з підписаним heartbeat. Команди керування ще не реалізовані.

## Тест пошуку (Windows)

Потрібні два ноутбуки в одній мережі: один «вчитель», другий «учень». Поточна версія лише шукає вчителя й підтримує
WebSocket-з'єднання; керування комп'ютером ще не реалізоване.

Усі команди вводяться в **PowerShell** на **обох** ноутбуках.

### 1. Встановити Git і Python

```powershell
git --version
py --version
```

Python потрібен 3.11 або новіший. Якщо чогось немає:

```powershell
winget install --id Git.Git -e
winget install --id Python.Python.3.14 -e
```

Після встановлення закрийте PowerShell і відкрийте знову.

### 2. Завантажити та встановити проєкт

```powershell
cd $HOME\Desktop
git clone https://github.com/K4VOOM/ClassGuard.git
cd ClassGuard
py -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

`Set-ExecutionPolicy` діє лише в поточному вікні PowerShell.

У новому вікні PowerShell:

```powershell
cd $HOME\Desktop\ClassGuard
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

Якщо проєкт уже завантажений, оновіть його:

```powershell
git pull
```

### 3. Підготувати ключі

Згенеруйте окрему пару на кожному ноутбуці. Вихідні теки розташовані поза репозиторієм:

```powershell
# На ноутбуці вчителя
$teacherKeyDir = "$env:LOCALAPPDATA\ClassGuard\keys\teacher"
$agentPublicDir = "$env:LOCALAPPDATA\ClassGuard\keys\agents"
python -m classguard.core.keygen teacher --output-dir "$teacherKeyDir"
New-Item -ItemType Directory -Force "$agentPublicDir" | Out-Null

# На ноутбуці учня; використайте цей UUID і під час запуску агента
$deviceId = [guid]::NewGuid().ToString()
$deviceId
$agentKeyDir = "$env:LOCALAPPDATA\ClassGuard\keys\agent"
python -m classguard.core.keygen agent --output-dir "$agentKeyDir" --device-uuid $deviceId
```

Передайте лише публічні файли через USB-диск або загальну теку. Створіть на обох ноутбуках окрему тимчасову
теку:

```powershell
$transferDir = "$env:USERPROFILE\Documents\ClassGuard-transfer"
New-Item -ItemType Directory -Force "$transferDir" | Out-Null
```

На ноутбуці вчителя:

```powershell
Copy-Item "$teacherKeyDir\teacher_public.raw" "$transferDir\"
Copy-Item "$transferDir\*.pub" "$agentPublicDir\"
```

На ноутбуці учня:

```powershell
Copy-Item "$transferDir\teacher_public.raw" "$agentKeyDir\"
Copy-Item "$agentKeyDir\$deviceId.pub" "$transferDir\"
```

Завантажте `teacher_public.raw` у `$agentKeyDir\teacher_public.raw` і `<UUID>.pub` у
`$agentPublicDir\<UUID>.pub`. У назві публічного файлу є `.pub`, але сам UUID у змінній `$deviceId` містить
лише GUID без `.pub`. **Приватні PEM-файли не копіюйте.** Генератор не перезаписує наявні файли.
На кожному учнівському ноутбуці створюйте окремий UUID і запишіть його. Якщо хочете запускати агента без
`--device-uuid`, замініть рядок `[guid]::NewGuid().ToString()` до запуску генератора на:

```powershell
$deviceId = (python -c "from classguard.agent.client import load_or_create_device_uuid; print(load_or_create_device_uuid())").Trim()
```

Це створює або читає UUID у `%LOCALAPPDATA%\ClassGuard\device_uuid`; передайте його генератору через `--device-uuid`,
а під час запуску агента опустіть цей параметр. У новому вікні PowerShell змінні `$deviceId` і `$agentKeyDir`
зникають: задайте їх знову. Для явного UUID введіть записане значення; для збереженого прочитайте його командою
`$deviceId = (Get-Content "$env:LOCALAPPDATA\ClassGuard\device_uuid").Trim()`. Шлях до теки задайте знову:
`$agentKeyDir = "$env:LOCALAPPDATA\ClassGuard\keys\agent"`.
Обмеження щодо профільного зберігання під час розробки та майбутньої служби Windows описані в `docs/PROTOCOL.md`.

### 4. Ноутбук «учень» (запустити першим)

Замініть шляхи на свої provision-овані файли та використайте той самий UUID, для якого вчитель має `<device_uuid>.pub`:

```powershell
$deviceId = ([guid]::Parse(((Read-Host "Введіть записаний UUID без суфікса .pub").Trim() -replace "\.pub$", "")).ToString()
$agentKeyDir = "$env:LOCALAPPDATA\ClassGuard\keys\agent"
python -m classguard.agent.client --teacher-id t1 --device-uuid $deviceId `
  --private-key "$agentKeyDir\agent_private.pem" `
  --teacher-public-key "$agentKeyDir\teacher_public.raw"
```

Для варіанта зі збереженим UUID замініть `Read-Host` на команду читання з файлу й приберіть `--device-uuid $deviceId`
із команди запуску агента. Якщо `--device-uuid` не вказати, агент зберігає UUID у каталозі даних користувача й
перевикористовує після перезапуску.
Якщо `--teacher-id` не вказати, агент закріпить ID учителя після першого коректного підписаного `HEARTBEAT_ACK`.

### 5. Ноутбук «вчитель»

```powershell
$teacherKeyDir = "$env:LOCALAPPDATA\ClassGuard\keys\teacher"
$agentPublicDir = "$env:LOCALAPPDATA\ClassGuard\keys\agents"
python -m classguard.teacher.server --teacher-id t1 --ws-port 8765 `
  --private-key "$teacherKeyDir\teacher_private.pem" `
  --agent-public-keys-dir "$agentPublicDir"
```

Сервер учителя одночасно надсилає UDP-маяки й приймає WebSocket-з'єднання. Якщо Windows запитає про брандмауер,
дозвольте доступ у **приватній** мережі. WebSocket використовує підписане рукостискання й підписані HEARTBEAT/ACK; без
ключів або при невідповідному підписі з'єднання відхиляється.

### 6. Що має статися

1. На «учні» з'явиться `Знайшов учителя t1 за адресою ...`, потім `Підключився до вчителя`.
2. На «вчителі» з'явиться повідомлення про підключення ПК, а потім heartbeat підтверджуватиме, що він онлайн.
3. Зупиніть сервер учителя клавішами `Ctrl+C`. Агент продовжить спроби підключення, не зупиняючи слухач.
4. Запустіть сервер учителя знову: агент має підключитися автоматично, навіть якщо адреса не змінилася.

## Якщо «учень» не знаходить учителя

На «вчителі» дізнайтеся його адресу:

```powershell
ipconfig
```

Якщо маска `255.255.255.0`, замініть в адресі IPv4 останнє число на `255`. Наприклад, для `192.168.1.34`:

```powershell
python -m classguard.teacher.server --teacher-id t1 --ws-port 8765 --broadcast-address 192.168.1.255
```

Перевірте також, чи бачать ноутбуки один одного (`IP_УЧНЯ` замініть на адресу «учня»):

```powershell
ping IP_УЧНЯ
arp -a
```
