# ClassGuard

Інструмент керування класом для вчителя інформатики. Зараз готовий лише перший крок: комп'ютер учня знаходить учителя в
локальній мережі.

## Тест пошуку (Windows)

Потрібні два ноутбуки в одній мережі: один «вчитель», другий «учень». Програма нічого не блокує, не знімає екран і не
змінює налаштувань системи.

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
python -m classguard.agent.listener
```

### 4. Ноутбук «вчитель»

```powershell
python -m classguard.teacher.beacon --teacher-id t1 --ws-port 8765
```

Якщо Windows запитає про брандмауер, дозвольте доступ у **приватній** мережі.

### 5. Що має статися

1. На «учні» з'явиться `Знайшов учителя t1 за адресою ...`
2. Зупиніть «вчителя» клавішами `Ctrl+C`. Приблизно за 15 секунд на «учні» з'явиться `Маяк учителя t1 зник`.
3. Запустіть «вчителя» знову: «учень» має знайти його без перезапуску.
4. Залиште обидві програми працювати на 10 хвилин. Повідомлення `зник` з'являтися не повинно.

## Якщо «учень» не знаходить учителя

На «вчителі» дізнайтеся його адресу:

```powershell
ipconfig
```

Якщо маска `255.255.255.0`, замініть в адресі IPv4 останнє число на `255`. Наприклад, для `192.168.1.34`:

```powershell
python -m classguard.teacher.beacon --teacher-id t1 --ws-port 8765 --broadcast-address 192.168.1.255
```

Перевірте також, чи бачать ноутбуки один одного (`IP_УЧНЯ` замініть на адресу «учня»):

```powershell
ping IP_УЧНЯ
arp -a
```

## Що надіслати розробнику

- весь текст з обох вікон PowerShell (або фото екрана);
- номер кабінету та тип мережі (Wi-Fi чи кабель);
- вивід `ipconfig` з обох ноутбуків;
- чи довелося вказувати `--broadcast-address`;
- чи з'являлося хибне `зник` за 10 хвилин.