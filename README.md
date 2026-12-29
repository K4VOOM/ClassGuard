# ClassGuard

Інструмент керування класом для вчителя інформатики. Зараз агент знаходить учителя в локальній мережі та підтримує
тимчасове WebSocket-з'єднання з heartbeat. Команди керування ще не реалізовані.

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

### 3. Ноутбук «учень» (запустити першим)

```powershell
python -m classguard.agent.client --teacher-id t1
```

Агент зберігає свій `device_uuid` у каталозі даних користувача й перевикористовує його після перезапуску. Якщо
`--teacher-id` не вказати, агент закріпиться за першим знайденим учителем.

### 4. Ноутбук «вчитель»

```powershell
python -m classguard.teacher.server --teacher-id t1 --ws-port 8765
```

Сервер учителя одночасно надсилає UDP-маяки й приймає WebSocket-з'єднання. Якщо Windows запитає про брандмауер,
дозвольте доступ у **приватній** мережі.

Поточне WebSocket-з'єднання використовує тимчасовий HELLO без автентифікації. Це режим розробки, не використовуйте
його в класі.

### 5. Що має статися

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
