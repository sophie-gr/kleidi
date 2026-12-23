# Обновление Kleidi (Windows): резервная копия базы → новая версия → перезапуск.
#
#   powershell -ExecutionPolicy Bypass -File update.ps1
#
# Данные (пользователи, ключи, журнал аудита, модели, чаты) хранятся в томах Docker
# и при обновлении сохраняются. Перед обновлением делается резервная копия базы шлюза.

$ErrorActionPreference = "Continue"
Set-Location -Path $PSScriptRoot
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
function Ok($text) { Write-Host "  + $text" -ForegroundColor Green }
function Warn($text) { Write-Host "  ! $text" -ForegroundColor Yellow }
function Die($text) { Write-Host "Ошибка: $text" -ForegroundColor Red; exit 1 }

if (-not (Test-Path .env)) { Die "Kleidi здесь ещё не установлен — запустите install.ps1" }
docker info *> $null; if ($LASTEXITCODE -ne 0) { Die "Docker не запущен" }

Write-Host "1. Резервная копия базы"
docker compose exec -T kleidi python -m kleidi.cli backup
if ($LASTEXITCODE -eq 0) {
    New-Item -ItemType Directory -Force backups | Out-Null
    docker compose cp kleidi:/data/backups/. ./backups/ *> $null
    if ($LASTEXITCODE -eq 0) { Ok "Копии также сохранены в папке backups\" }
} else { Warn "Шлюз не запущен — резервная копия не сделана" }

Write-Host "2. Новая версия"
if (Test-Path .git) {
    git pull --ff-only
    if ($LASTEXITCODE -ne 0) { Warn "Не удалось обновить файлы через git (есть локальные изменения?) — продолжаю с текущими" }
}
docker compose pull kleidi *> $null
if ($LASTEXITCODE -eq 0) { Ok "Шлюз: готовый образ" } else { docker compose build kleidi; Ok "Шлюз: собран из исходников" }
$services = @("ollama", "open-webui")
if ((Get-Content .env -Encoding UTF8 | Where-Object { $_ -eq "COMPOSE_PROFILES=https" })) { $services += "caddy" }
docker compose pull @services

Write-Host "3. Перезапуск"
docker compose up -d --remove-orphans
for ($i = 0; $i -lt 30; $i++) {
    docker compose exec -T kleidi python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')" *> $null
    if ($LASTEXITCODE -eq 0) { break }
    Start-Sleep -Seconds 2
}
foreach ($model in @(docker compose exec -T kleidi python -m kleidi.cli local-models) | Where-Object { $_.Trim() }) {
    docker compose exec -T ollama ollama pull $model.Trim() *> $null
    if ($LASTEXITCODE -eq 0) { Ok "Модель $($model.Trim()) актуальна" }
}
docker compose ps
Ok "Обновление завершено"
