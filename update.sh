#!/usr/bin/env bash
# Обновление Kleidi: резервная копия базы → новая версия → перезапуск.
#
#   ./update.sh
#
# Данные (пользователи, ключи, журнал аудита, модели, чаты) хранятся в томах Docker
# и при обновлении сохраняются. Перед обновлением делается резервная копия базы шлюза.

set -euo pipefail
cd "$(dirname "$0")"

ok() { printf '\033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '\033[33m! %s\033[0m\n' "$*"; }
die() { printf '\033[31mОшибка: %s\033[0m\n' "$*" >&2; exit 1; }
dc() { docker compose "$@"; }

[ -f .env ] || die "Kleidi здесь ещё не установлен — запустите ./install.sh"
docker info >/dev/null 2>&1 || die "Docker не запущен"

echo "1. Резервная копия базы"
if dc exec -T kleidi python -m kleidi.cli backup; then
  mkdir -p backups && dc cp kleidi:/data/backups/. ./backups/ >/dev/null 2>&1 && ok "Копии также сохранены в папке backups/"
else
  warn "Шлюз не запущен — резервная копия не сделана"
fi

echo "2. Новая версия"
if [ -d .git ]; then
  git pull --ff-only || warn "Не удалось обновить файлы через git (есть локальные изменения?) — продолжаю с текущими"
fi
if dc pull kleidi >/dev/null 2>&1; then ok "Шлюз: готовый образ"; else dc build kleidi; ok "Шлюз: собран из исходников"; fi
services="ollama open-webui"; [ "$(grep -E '^COMPOSE_PROFILES=' .env | cut -d= -f2-)" = "https" ] && services="$services caddy"
# shellcheck disable=SC2086
dc pull $services

echo "3. Перезапуск"
dc up -d --remove-orphans
for _ in $(seq 30); do
  dc exec -T kleidi python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')" >/dev/null 2>&1 && break
  sleep 2
done
for model in $(dc exec -T kleidi python -m kleidi.cli local-models | tr -d '\r'); do
  dc exec -T ollama ollama pull "$model" >/dev/null && ok "Модель $model актуальна"
done
dc ps
ok "Обновление завершено"
