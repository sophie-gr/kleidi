#!/usr/bin/env bash
# Установка Kleidi на сервер предприятия (Linux, macOS) одной командой:
#
#   ./install.sh
#
# Что делает: проверяет Docker, создаёт .env с секретами, спрашивает e-mail
# администратора, ключ GigaChat (необязательно) и адрес сервера в офисе, скачивает
# образы и локальную модель, создаёт служебные учётные записи и первого
# администратора, запускает шлюз, веб-чат и HTTPS. Повторный запуск безопасен:
# выполняются только недостающие шаги.
#
# Без вопросов (для автоматической установки) — через переменные окружения:
#   KLEIDI_ADMIN_EMAIL=admin@firm.ru GIGACHAT_AUTH_KEY=... GIGACHAT_SCOPE=GIGACHAT_API_CORP \
#   KLEIDI_OFFICE_ADDRESS=192.168.1.10 KLEIDI_ASSUME_YES=1 ./install.sh
# (KLEIDI_OFFICE_ADDRESS=none — только этот компьютер, без доступа из сети.)

set -euo pipefail
cd "$(dirname "$0")"

GIGACHAT_LOCAL="hf.co/ai-sage/GigaChat3.1-10B-A1.8B-GGUF:Q4_K_M"

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
ok() { printf '\033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '\033[33m! %s\033[0m\n' "$*"; }
die() { printf '\033[31mОшибка: %s\033[0m\n' "$*" >&2; exit 1; }
step() { printf '\n'; bold "[$1/8] $2"; }

ask() {  # ask ПЕРЕМЕННАЯ "вопрос" "по умолчанию"
  local __var=$1 __q=$2 __def=${3:-} __ans
  if [ -n "${!__var:-}" ]; then return; fi
  if [ -n "${KLEIDI_ASSUME_YES:-}" ]; then printf -v "$__var" '%s' "$__def"; return; fi
  read -rp "$__q${__def:+ [$__def]}: " __ans
  printf -v "$__var" '%s' "${__ans:-$__def}"
}

env_get() { grep -E "^$1=" .env 2>/dev/null | tail -1 | cut -d= -f2- || true; }

env_set() {  # env_set ИМЯ значение — заменить строку ИМЯ=… в .env или добавить её
  local tmp
  tmp=$(mktemp)
  awk -v k="$1" -v v="$2" 'BEGIN { done = 0 }
    index($0, k "=") == 1 { print k "=" v; done = 1; next } { print }
    END { if (!done) print k "=" v }' .env > "$tmp"
  cat "$tmp" > .env && rm -f "$tmp"
}

rand_hex() { if command -v openssl >/dev/null 2>&1; then openssl rand -hex "$1"; else head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; fi; }
rand_pass() { LC_ALL=C tr -dc 'A-HJ-NP-Za-km-z2-9' < /dev/urandom | head -c "$1"; }

dc() { docker compose "$@"; }
in_kleidi() { dc exec -T kleidi "$@"; }

retry() {  # retry ПОПЫТОК ПАУЗА команда…
  local n=$1 pause=$2 i
  shift 2
  for ((i = 1; i <= n; i++)); do
    if "$@"; then return 0; fi
    [ "$i" -lt "$n" ] && sleep "$pause"
  done
  return 1
}

# --------------------------------------------------------------------------------------
step 1 "Проверка Docker"
command -v docker >/dev/null 2>&1 || die "Docker не установлен. Инструкция: https://docs.docker.com/engine/install/"
docker compose version >/dev/null 2>&1 || die "Нет Docker Compose v2 (команда «docker compose»). Обновите Docker."
docker info >/dev/null 2>&1 || die "Docker не запущен или нет прав. Linux: sudo systemctl start docker; добавьте себя в группу docker (sudo usermod -aG docker \$USER) и перезайдите."
ok "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null || echo '')"
mem_gb=$(docker info --format '{{.MemTotal}}' 2>/dev/null | awk '{ printf "%d", $1 / 1024 / 1024 / 1024 }')
if [ "${mem_gb:-0}" -gt 0 ] && [ "$mem_gb" -lt 8 ]; then
  warn "Docker доступно ${mem_gb} ГБ памяти; для локальной модели и чата нужно не меньше 8 ГБ."
fi

# --------------------------------------------------------------------------------------
step 2 "Настройки и секреты (.env)"
fresh=""
if [ -f .env ] && [ -n "$(env_get KLEIDI_KEY_PEPPER)" ]; then
  ok "Найден .env от предыдущей установки — настройки сохраняются, выполняются недостающие шаги"
else
  [ -f .env.example ] || die "Нет .env.example: запустите установщик из папки Kleidi"
  cp .env.example .env
  fresh=1
  chmod 600 .env 2>/dev/null || true
  env_set KLEIDI_KEY_PEPPER "$(rand_hex 32)"
  ok "Создан .env с секретом для API-ключей (не удаляйте и не публикуйте этот файл)"
fi
if [ -z "$(env_get OPENWEBUI_ADMIN_PASSWORD)" ]; then
  env_set OPENWEBUI_ADMIN_EMAIL "kleidi@kleidi.local"
  env_set OPENWEBUI_ADMIN_PASSWORD "$(rand_pass 24)"
  ok "Создана служебная учётная запись веб-чата (через неё шлюз заводит сотрудников)"
fi

ask KLEIDI_ADMIN_EMAIL "E-mail администратора (логин в панели и в чате)"
case "$KLEIDI_ADMIN_EMAIL" in *@*.*) ;; *) die "Нужен e-mail вида admin@firm.ru" ;; esac

if [ -z "$(env_get GIGACHAT_AUTH_KEY)" ]; then
  if [ -z "${GIGACHAT_AUTH_KEY:-}" ] && [ -z "${KLEIDI_ASSUME_YES:-}" ]; then
    echo "Ключ GigaChat (Authorization key из личного кабинета developers.sber.ru)."
    echo "Можно пропустить (Enter) — тогда вместо облачной модели будет тестовая; ключ можно добавить в .env позже."
    read -rsp "Ключ GigaChat: " GIGACHAT_AUTH_KEY; echo
  fi
  if [ -n "${GIGACHAT_AUTH_KEY:-}" ]; then
    env_set GIGACHAT_AUTH_KEY "$GIGACHAT_AUTH_KEY"
    if [ -z "${GIGACHAT_SCOPE:-}" ]; then
      echo "Тип договора GigaChat: 1 — юрлицо, оплата по факту; 2 — юрлицо, пакеты токенов; 3 — физлицо"
      scope_choice=""
      ask scope_choice "Выберите" "1"
      case "$scope_choice" in 2) GIGACHAT_SCOPE=GIGACHAT_API_B2B ;; 3) GIGACHAT_SCOPE=GIGACHAT_API_PERS ;; *) GIGACHAT_SCOPE=GIGACHAT_API_CORP ;; esac
    fi
    env_set GIGACHAT_SCOPE "$GIGACHAT_SCOPE"
    ok "Ключ GigaChat записан ($GIGACHAT_SCOPE)"
  else
    warn "Ключ GigaChat не задан: облачные запросы обработает тестовая модель"
  fi
fi

# адрес в офисе спрашивается при первой установке (потом — правка .env, см. docs/ADMIN_GUIDE.md)
if [ -n "$fresh" ]; then
  guess=$( (hostname -I 2>/dev/null || ipconfig getifaddr en0 2>/dev/null || echo "") | awk '{print $1}')
  echo "Сотрудники будут открывать чат с других компьютеров офиса? Укажите адрес этого сервера"
  echo "в локальной сети (IP или имя). «none» — работать только на этом компьютере."
  ask KLEIDI_OFFICE_ADDRESS "Адрес сервера" "${guess:-none}"
  if [ "$KLEIDI_OFFICE_ADDRESS" != "none" ] && [ -n "$KLEIDI_OFFICE_ADDRESS" ]; then
    env_set KLEIDI_DOMAIN "$KLEIDI_OFFICE_ADDRESS"
    env_set COMPOSE_PROFILES "https"
    ok "Доступ из офиса по HTTPS: https://$KLEIDI_OFFICE_ADDRESS/"
  else
    ok "Только этот компьютер (доступ из сети можно включить позже, см. docs/ADMIN_GUIDE.md)"
  fi
fi
# Локальная модель по объёму памяти: от 16 ГБ — российская GigaChat 3.1 Lightning (MIT,
# 6,5 ГБ), иначе — Qwen2.5-1.5B (Apache 2.0, 1 ГБ). Выбор можно изменить в .env.
if [ -n "$fresh" ] && [ -z "$(env_get KLEIDI_OLLAMA_MODEL)" ]; then
  if [ "${mem_gb:-0}" -ge 16 ]; then
    env_set KLEIDI_OLLAMA_MODEL "${KLEIDI_OLLAMA_MODEL:-$GIGACHAT_LOCAL}"
    ok "Локальная модель: GigaChat 3.1 Lightning (памяти ${mem_gb} ГБ)"
  else
    env_set KLEIDI_OLLAMA_MODEL "${KLEIDI_OLLAMA_MODEL:-qwen2.5:1.5b}"
    ok "Локальная модель: Qwen2.5-1.5B (памяти ${mem_gb:-?} ГБ; для GigaChat 3.1 Lightning нужно от 16 ГБ)"
  fi
fi
https_on=$([ "$(env_get COMPOSE_PROFILES)" = "https" ] && echo 1 || echo "")

# --------------------------------------------------------------------------------------
step 3 "Загрузка программ (образы Docker)"
if dc pull kleidi >/dev/null 2>&1; then
  ok "Шлюз: готовый образ"
else
  warn "Готовый образ шлюза недоступен — собираю из исходников (несколько минут)"
  dc build kleidi || die "Не удалось собрать образ шлюза"
fi
services="ollama open-webui"; [ -n "$https_on" ] && services="$services caddy"
# shellcheck disable=SC2086
retry 3 10 dc pull $services || die "Не удалось скачать образы ($services). Проверьте интернет и повторите ./install.sh"
ok "Образы скачаны"

# --------------------------------------------------------------------------------------
step 4 "Запуск шлюза и локальной модели"
dc up -d ollama kleidi
retry 30 2 in_kleidi python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')" >/dev/null 2>&1 \
  || { dc logs --tail 30 kleidi; die "Шлюз не запустился (журнал выше)"; }
ok "Шлюз работает"

step 5 "Локальная модель (1–6,5 ГБ, загрузка продолжается после обрыва)"
for model in $(in_kleidi python -m kleidi.cli local-models | tr -d '\r'); do
  if grep -qx "$model" <<< "$(dc exec -T ollama ollama list 2>/dev/null | awk 'NR > 1 { print $1 }')"; then
    ok "Модель $model уже есть"; continue
  fi
  retry 20 15 dc exec -T ollama ollama pull "$model" || die "Модель $model не скачалась. Повторите ./install.sh, когда наладится интернет"
  ok "Модель $model скачана"
done

# --------------------------------------------------------------------------------------
step 6 "Учётные записи"
boot=$(in_kleidi python -m kleidi.cli bootstrap --admin "$KLEIDI_ADMIN_EMAIL" | tr -d '\r')
webui_key=$(printf '%s\n' "$boot" | sed -n 's/^KLEIDI_WEBUI_KEY=//p')
admin_key=$(printf '%s\n' "$boot" | sed -n 's/^ADMIN_KEY=//p')
if [ -n "$webui_key" ]; then env_set KLEIDI_WEBUI_KEY "$webui_key"; ok "Ключ веб-чата создан"; fi
[ -n "$(env_get KLEIDI_WEBUI_KEY)" ] || die "В .env нет KLEIDI_WEBUI_KEY. Выпустите ключ пользователю open-webui (docs/ADMIN_GUIDE.md)"
if [ -n "$admin_key" ]; then ok "Администратор $KLEIDI_ADMIN_EMAIL создан"; else ok "Администратор $KLEIDI_ADMIN_EMAIL уже был"; fi

# --------------------------------------------------------------------------------------
step 7 "Запуск веб-чата$([ -n "$https_on" ] && echo ' и HTTPS')"
dc up -d
echo "Первый запуск веб-чата занимает 1–3 минуты…"
retry 90 3 in_kleidi python -c "import urllib.request; urllib.request.urlopen('http://open-webui:8080/health')" >/dev/null 2>&1 \
  || { dc logs --tail 30 open-webui; die "Веб-чат не запустился (журнал выше)"; }
ok "Веб-чат работает"
chat_line=""
if chat_out=$(retry 5 5 in_kleidi python -m kleidi.cli user chat --create-only "$KLEIDI_ADMIN_EMAIL" 2>&1); then
  chat_line=$(printf '%s\n' "$chat_out" | tr -d '\r' | grep ' / ' | tail -1 || true)
  if [ -n "$chat_line" ]; then ok "Учётная запись администратора в чате создана"; else ok "Учётная запись администратора в чате уже была"; fi
else
  warn "Учётная запись в чате не создана: $chat_out"
fi
if [ -n "$https_on" ]; then
  if retry 15 2 dc cp caddy:/data/caddy/pki/authorities/local/root.crt ./kleidi-root.crt >/dev/null 2>&1; then
    ok "Корневой сертификат офиса сохранён: kleidi-root.crt"
  else
    warn "Сертификат пока не готов; позже: docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./kleidi-root.crt"
  fi
fi

# --------------------------------------------------------------------------------------
step 8 "Проверка моделей"
in_kleidi python -m kleidi.cli check --timeout 180 || warn "Не все модели ответили — см. сообщения выше (docs/ADMIN_GUIDE.md, «Если что-то не работает»)"

addr=$(env_get KLEIDI_DOMAIN)
# Новые секреты дописываются в first-login.txt, а не заменяют прежние: при повторном
# запуске ключ администратора из первой установки не теряется.
summary=$(mktemp)
{
  echo "Kleidi — данные для входа ($(date '+%d.%m.%Y %H:%M'))"
  echo "Перенесите их в надёжное место (менеджер паролей) и удалите этот файл."
  echo
  echo "Веб-панель администратора: http://127.0.0.1:8000/"
  [ -n "$https_on" ] && echo "  из офиса: https://$addr:8443/"
  [ -n "$admin_key" ] && echo "  API-ключ администратора: $admin_key"
  echo
  echo "Веб-чат: http://127.0.0.1:3000/"
  [ -n "$https_on" ] && echo "  из офиса: https://$addr/"
  [ -n "$chat_line" ] && echo "  логин / пароль: $chat_line"
  true
} > "$summary"
if [ -n "$admin_key$chat_line" ]; then
  { [ -s first-login.txt ] && echo; cat "$summary"; } >> first-login.txt
  chmod 600 first-login.txt 2>/dev/null || true
fi

printf '\n'
bold "Kleidi установлен."
cat "$summary"; rm -f "$summary"
[ -z "$admin_key" ] && echo "(API-ключ администратора выдавался при первой установке — см. first-login.txt или выпустите новый: docker compose exec kleidi python -m kleidi.cli key issue $KLEIDI_ADMIN_EMAIL)"
printf '\n'
echo "Дальше: откройте веб-панель, войдите по API-ключу и добавьте сотрудников на странице «Сотрудники»."
[ -n "$https_on" ] && echo "На компьютерах сотрудников один раз установите сертификат kleidi-root.crt (docs/ADMIN_GUIDE.md)."
echo "Обновление: ./update.sh   ·   Резервная копия: docker compose exec kleidi python -m kleidi.cli backup"
