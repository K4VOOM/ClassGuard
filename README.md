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

До запуску потрібно provision-увати ключі вручну (автоматичне створення пар і прив'язка ще не реалізовані):

- Приватний ключ учня у PEM та закріплений публічний ключ учителя у форматі 32 raw-байтів Ed25519.
- Приватний ключ учителя у PEM та каталог публічних ключів учнів. Файл кожного учня має назву
  `<device_uuid>.pub` і містить 32 raw-байти Ed25519. UUID має збігатися з `--device-uuid`.

Не кладіть приватні ключі в репозиторій. Обмеження щодо профільного зберігання під час розробки та майбутньої служби
Windows описані в `docs/PROTOCOL.md`.

### 4. Ноутбук «учень» (запустити першим)

Замініть шляхи на свої provision-овані файли та використайте той самий UUID, для якого вчитель має `<device_uuid>.pub`:

```powershell
$deviceId = "2c9198dd-3c72-4fb9-93cf-663b385ed7e4"
python -m classguard.agent.client --teacher-id t1 --device-uuid $deviceId `
  --private-key .\keys\agent_private.pem `
  --teacher-public-key .\keys\teacher_public.raw
```

Якщо `--device-uuid` не вказати, агент зберігає UUID у каталозі даних користувача й перевикористовує після перезапуску.
Якщо `--teacher-id` не вказати, агент закріпиться за першим знайденим учителем.

### 5. Ноутбук «вчитель»

```powershell
python -m classguard.teacher.server --teacher-id t1 --ws-port 8765 `
  --private-key .\keys\teacher_private.pem `
  --agent-public-keys-dir .\keys\agents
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
