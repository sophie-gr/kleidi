# Установка Kleidi на компьютер или сервер с Windows одной командой (PowerShell):
#
#   powershell -ExecutionPolicy Bypass -File install.ps1
#
# Нужен Docker Desktop (https://www.docker.com/products/docker-desktop/), запущенный.
# Установщик проверяет Docker, создаёт .env с секретами, спрашивает e-mail
# администратора, ключ GigaChat (необязательно) и адрес компьютера в офисе, скачивает
# образы и локальную модель, создаёт служебные учётные записи и первого администратора,
# запускает шлюз, веб-чат и HTTPS. Повторный запуск безопасен: выполняются только
# недостающие шаги. Без вопросов — те же переменные окружения, что у install.sh
# (KLEIDI_ADMIN_EMAIL, GIGACHAT_AUTH_KEY, GIGACHAT_SCOPE, KLEIDI_OFFICE_ADDRESS, KLEIDI_ASSUME_YES).

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot
$GigaChatLocal = "hf.co/ai-sage/GigaChat3.1-10B-A1.8B-GGUF:Q4_K_M"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Step($n, $text) { Write-Host ""; Write-Host "[$n/8] $text" -ForegroundColor White }
function Ok($text) { Write-Host "  + $text" -ForegroundColor Green }
function Warn($text) { Write-Host "  ! $text" -ForegroundColor Yellow }
function Die($text) { Write-Host "Ошибка: $text" -ForegroundColor Red; exit 1 }

function Ask($envName, $question, $default) {
    $value = [Environment]::GetEnvironmentVariable($envName)
    if ($value) { return $value }
    if ($env:KLEIDI_ASSUME_YES) { return $default }
    $prompt = if ($default) { "$question [$default]" } else { $question }
    $answer = Read-Host $prompt
    if ($answer) { return $answer } else { return $default }
}

function EnvGet($name) {
    if (-not (Test-Path .env)) { return "" }
    $line = Get-Content .env -Encoding UTF8 | Where-Object { $_ -like "$name=*" } | Select-Object -Last 1
    if ($line) { return $line.Substring($name.Length + 1) } else { return "" }
}

function EnvSet($name, $value) {
    $lines = @(Get-Content .env -Encoding UTF8)
    $found = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -like "$name=*") { $lines[$i] = "$name=$value"; $found = $true }
    }
    if (-not $found) { $lines += "$name=$value" }
    # UTF-8 без BOM: иначе Docker Compose не прочитает первую строку .env
    [IO.File]::WriteAllLines((Join-Path $PWD ".env"), [string[]]$lines, (New-Object Text.UTF8Encoding $false))
}

function RandomHex($bytes) {
    $buf = New-Object byte[] $bytes
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
    return -join ($buf | ForEach-Object { $_.ToString("x2") })
}

function RandomPassword($length) {
    $alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789".ToCharArray()
    $buf = New-Object byte[] $length
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
    return -join ($buf | ForEach-Object { $alphabet[$_ % $alphabet.Length] })
}

# Внешние команды: ошибка определяется по коду возврата, а не по исключению
function Dc { & docker compose @args }
function InKleidi { & docker compose exec -T kleidi @args }

function Retry($times, $pause, [scriptblock]$block) {
    # Вывод команды — на экран, а не в результат функции: она возвращает только $true/$false
    for ($i = 1; $i -le $times; $i++) {
        $ErrorActionPreference = "Continue"
        & $block | Out-Host
        $code = $LASTEXITCODE
        $ErrorActionPreference = "Stop"
        if ($code -eq 0) { return $true }
        if ($i -lt $times) { Start-Sleep -Seconds $pause }
    }
    return $false
}

# --------------------------------------------------------------------------------------
Step 1 "Проверка Docker"
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Die "Docker не установлен. Установите Docker Desktop: https://www.docker.com/products/docker-desktop/"
}
$ErrorActionPreference = "Continue"
docker compose version *> $null; $composeOk = ($LASTEXITCODE -eq 0)
docker info *> $null; $dockerOk = ($LASTEXITCODE -eq 0)
$memGb = 0
try { $memGb = [math]::Floor([double](docker info --format "{{.MemTotal}}" 2>$null) / 1GB) } catch { }
$ErrorActionPreference = "Stop"
if (-not $composeOk) { Die "Нет Docker Compose v2 (команда «docker compose»). Обновите Docker Desktop." }
if (-not $dockerOk) { Die "Docker не запущен. Запустите Docker Desktop и дождитесь надписи «Engine running»." }
Ok "Docker работает"
if ($memGb -gt 0 -and $memGb -lt 8) { Warn "Docker доступно $memGb ГБ памяти; для локальной модели и чата нужно не меньше 8 ГБ (Docker Desktop → Settings → Resources)." }

# --------------------------------------------------------------------------------------
Step 2 "Настройки и секреты (.env)"
$fresh = $false
if ((Test-Path .env) -and (EnvGet "KLEIDI_KEY_PEPPER")) {
    Ok "Найден .env от предыдущей установки — настройки сохраняются, выполняются недостающие шаги"
} else {
    if (-not (Test-Path .env.example)) { Die "Нет .env.example: запустите установщик из папки Kleidi" }
    Copy-Item .env.example .env -Force
    $fresh = $true
    EnvSet "KLEIDI_KEY_PEPPER" (RandomHex 32)
    Ok "Создан .env с секретом для API-ключей (не удаляйте и не публикуйте этот файл)"
}
if (-not (EnvGet "OPENWEBUI_ADMIN_PASSWORD")) {
    EnvSet "OPENWEBUI_ADMIN_EMAIL" "kleidi@kleidi.local"
    EnvSet "OPENWEBUI_ADMIN_PASSWORD" (RandomPassword 24)
    Ok "Создана служебная учётная запись веб-чата (через неё шлюз заводит сотрудников)"
}

$adminEmail = Ask "KLEIDI_ADMIN_EMAIL" "E-mail администратора (логин в панели и в чате)" ""
if ($adminEmail -notmatch "^[^@\s]+@[^@\s]+\.[^@\s]+$") { Die "Нужен e-mail вида admin@firm.ru" }

if (-not (EnvGet "GIGACHAT_AUTH_KEY")) {
    $gigaKey = $env:GIGACHAT_AUTH_KEY
    if (-not $gigaKey -and -not $env:KLEIDI_ASSUME_YES) {
        Write-Host "Ключ GigaChat (Authorization key из личного кабинета developers.sber.ru)."
        Write-Host "Можно пропустить (Enter) — тогда вместо облачной модели будет тестовая; ключ можно добавить в .env позже."
        $secure = Read-Host "Ключ GigaChat" -AsSecureString
        $gigaKey = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
    }
    if ($gigaKey) {
        EnvSet "GIGACHAT_AUTH_KEY" $gigaKey.Trim()
        $scope = $env:GIGACHAT_SCOPE
        if (-not $scope) {
            Write-Host "Тип договора GigaChat: 1 — юрлицо, оплата по факту; 2 — юрлицо, пакеты токенов; 3 — физлицо"
            $choice = Ask "KLEIDI_GIGACHAT_SCOPE_CHOICE" "Выберите" "1"
            $scope = switch ($choice) { "2" { "GIGACHAT_API_B2B" } "3" { "GIGACHAT_API_PERS" } default { "GIGACHAT_API_CORP" } }
        }
        EnvSet "GIGACHAT_SCOPE" $scope
        Ok "Ключ GigaChat записан ($scope)"
    } else {
        Warn "Ключ GigaChat не задан: облачные запросы обработает тестовая модель"
    }
}

# адрес в офисе спрашивается при первой установке (потом — правка .env, см. docs/ADMIN_GUIDE.md)
if ($fresh) {
    $guess = $null
    try {
        $guess = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" -and $_.PrefixOrigin -ne "WellKnown" } |
            Select-Object -First 1).IPAddress
    } catch { }
    if (-not $guess) { $guess = "none" }
    Write-Host "Сотрудники будут открывать чат с других компьютеров офиса? Укажите адрес этого компьютера"
    Write-Host "в локальной сети (IP или имя). «none» — работать только на этом компьютере."
    $office = Ask "KLEIDI_OFFICE_ADDRESS" "Адрес сервера" $guess
    if ($office -and $office -ne "none") {
        EnvSet "KLEIDI_DOMAIN" $office
        EnvSet "COMPOSE_PROFILES" "https"
        Ok "Доступ из офиса по HTTPS: https://$office/"
    } else {
        Ok "Только этот компьютер (доступ из сети можно включить позже, см. docs/ADMIN_GUIDE.md)"
    }
}
# Локальная модель по объёму памяти: от 16 ГБ — российская GigaChat 3.1 Lightning (MIT,
# 6,5 ГБ), иначе — Qwen2.5-1.5B (Apache 2.0, 1 ГБ). Выбор можно изменить в .env.
if ($fresh -and -not (EnvGet "KLEIDI_OLLAMA_MODEL")) {
    if ($env:KLEIDI_OLLAMA_MODEL) { EnvSet "KLEIDI_OLLAMA_MODEL" $env:KLEIDI_OLLAMA_MODEL; Ok "Локальная модель: $($env:KLEIDI_OLLAMA_MODEL)" }
    elseif ($memGb -ge 16) { EnvSet "KLEIDI_OLLAMA_MODEL" $GigaChatLocal; Ok "Локальная модель: GigaChat 3.1 Lightning (памяти $memGb ГБ)" }
    else { EnvSet "KLEIDI_OLLAMA_MODEL" "qwen2.5:1.5b"; Ok "Локальная модель: Qwen2.5-1.5B (памяти $memGb ГБ; для GigaChat 3.1 Lightning нужно от 16 ГБ)" }
}
$httpsOn = ((EnvGet "COMPOSE_PROFILES") -eq "https")

# --------------------------------------------------------------------------------------
Step 3 "Загрузка программ (образы Docker)"
if (Retry 1 0 { Dc pull kleidi *> $null }) {
    Ok "Шлюз: готовый образ"
} else {
    Warn "Готовый образ шлюза недоступен — собираю из исходников (несколько минут)"
    if (-not (Retry 1 0 { Dc build kleidi })) { Die "Не удалось собрать образ шлюза" }
}
$services = @("ollama", "open-webui"); if ($httpsOn) { $services += "caddy" }
if (-not (Retry 3 10 { Dc pull @services })) { Die "Не удалось скачать образы. Проверьте интернет и запустите установщик ещё раз" }
Ok "Образы скачаны"

# --------------------------------------------------------------------------------------
Step 4 "Запуск шлюза и локальной модели"
if (-not (Retry 1 0 { Dc up -d ollama kleidi })) { Die "Не удалось запустить контейнеры" }
if (-not (Retry 30 2 { InKleidi python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')" *> $null })) {
    Dc logs --tail 30 kleidi; Die "Шлюз не запустился (журнал выше)"
}
Ok "Шлюз работает"

Step 5 "Локальная модель (1–6,5 ГБ, загрузка продолжается после обрыва)"
$ErrorActionPreference = "Continue"
$models = @(InKleidi python -m kleidi.cli local-models) | Where-Object { $_.Trim() } | ForEach-Object { $_.Trim() }
$present = @(Dc exec -T ollama ollama list 2>$null | Select-Object -Skip 1 | ForEach-Object { ($_ -split "\s+")[0] })
$ErrorActionPreference = "Stop"
foreach ($model in $models) {
    if ($present -contains $model) { Ok "Модель $model уже есть"; continue }
    if (-not (Retry 20 15 { Dc exec -T ollama ollama pull $model })) {
        Die "Модель $model не скачалась. Запустите установщик ещё раз, когда наладится интернет"
    }
    Ok "Модель $model скачана"
}

# --------------------------------------------------------------------------------------
Step 6 "Учётные записи"
$ErrorActionPreference = "Continue"
$boot = @(InKleidi python -m kleidi.cli bootstrap --admin $adminEmail 2>$null)
$ErrorActionPreference = "Stop"
$webuiKey = ($boot | Where-Object { $_ -like "KLEIDI_WEBUI_KEY=*" } | Select-Object -Last 1) -replace "^KLEIDI_WEBUI_KEY=", ""
$adminKey = ($boot | Where-Object { $_ -like "ADMIN_KEY=*" } | Select-Object -Last 1) -replace "^ADMIN_KEY=", ""
if ($webuiKey) { EnvSet "KLEIDI_WEBUI_KEY" $webuiKey.Trim(); Ok "Ключ веб-чата создан" }
if (-not (EnvGet "KLEIDI_WEBUI_KEY")) { Die "В .env нет KLEIDI_WEBUI_KEY. Выпустите ключ пользователю open-webui (docs/ADMIN_GUIDE.md)" }
if ($adminKey) { Ok "Администратор $adminEmail создан" } else { Ok "Администратор $adminEmail уже был" }

# --------------------------------------------------------------------------------------
Step 7 ("Запуск веб-чата" + $(if ($httpsOn) { " и HTTPS" } else { "" }))
if (-not (Retry 1 0 { Dc up -d })) { Die "Не удалось запустить контейнеры" }
Write-Host "Первый запуск веб-чата занимает 1–3 минуты…"
if (-not (Retry 90 3 { InKleidi python -c "import urllib.request; urllib.request.urlopen('http://open-webui:8080/health')" *> $null })) {
    Dc logs --tail 30 open-webui; Die "Веб-чат не запустился (журнал выше)"
}
Ok "Веб-чат работает"
$chatLine = ""; $chatDone = $false
for ($i = 1; $i -le 5 -and -not $chatLine; $i++) {
    $ErrorActionPreference = "Continue"
    $out = @(InKleidi python -m kleidi.cli user chat --create-only $adminEmail 2>&1)
    $code = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($code -eq 0) { $chatLine = ($out | Where-Object { "$_" -like "* / *" } | Select-Object -Last 1); $chatDone = $true; break }
    elseif ($i -lt 5) { Start-Sleep -Seconds 5 }
}
if ($chatLine) { Ok "Учётная запись администратора в чате создана" }
elseif ($chatDone) { Ok "Учётная запись администратора в чате уже была" }
else { Warn "Учётная запись в чате не создана: $out" }
if ($httpsOn) {
    if (Retry 15 2 { Dc cp caddy:/data/caddy/pki/authorities/local/root.crt ./kleidi-root.crt *> $null }) {
        Ok "Корневой сертификат офиса сохранён: kleidi-root.crt"
    } else {
        Warn "Сертификат пока не готов; позже: docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./kleidi-root.crt"
    }
}

# --------------------------------------------------------------------------------------
Step 8 "Проверка моделей"
if (-not (Retry 1 0 { InKleidi python -m kleidi.cli check --timeout 180 })) {
    Warn "Не все модели ответили — см. сообщения выше (docs/ADMIN_GUIDE.md, «Если что-то не работает»)"
}

$addr = EnvGet "KLEIDI_DOMAIN"
$summary = @("Kleidi — данные для входа ($(Get-Date -Format 'dd.MM.yyyy HH:mm'))",
    "Перенесите их в надёжное место (менеджер паролей) и удалите этот файл.", "",
    "Веб-панель администратора: http://127.0.0.1:8000/")
if ($httpsOn) { $summary += "  из офиса: https://${addr}:8443/" }
if ($adminKey) { $summary += "  API-ключ администратора: $adminKey" }
$summary += @("", "Веб-чат: http://127.0.0.1:3000/")
if ($httpsOn) { $summary += "  из офиса: https://$addr/" }
if ($chatLine) { $summary += "  логин / пароль: $("$chatLine".Trim())" }
# Новые секреты дописываются в first-login.txt, а не заменяют прежние
if ($adminKey -or $chatLine) {
    $file = Join-Path $PWD "first-login.txt"
    $lines = if (Test-Path $file) { @("") + $summary } else { $summary }
    [IO.File]::AppendAllText($file, (($lines -join "`r`n") + "`r`n"), (New-Object Text.UTF8Encoding $false))
}

Write-Host ""
Write-Host "Kleidi установлен." -ForegroundColor Green
$summary | ForEach-Object { Write-Host $_ }
if (-not $adminKey) {
    Write-Host "(API-ключ администратора выдавался при первой установке — см. first-login.txt или выпустите новый:"
    Write-Host " docker compose exec kleidi python -m kleidi.cli key issue $adminEmail)"
}
Write-Host ""
Write-Host "Дальше: откройте веб-панель, войдите по API-ключу и добавьте сотрудников на странице «Сотрудники»."
if ($httpsOn) { Write-Host "На компьютерах сотрудников один раз установите сертификат kleidi-root.crt (docs/ADMIN_GUIDE.md)." }
Write-Host "Обновление: update.ps1   ·   Резервная копия: docker compose exec kleidi python -m kleidi.cli backup"
