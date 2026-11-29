# Развёртывание на VPS для Claude (телефон, Desktop, claude.ai)

Claude подключается к серверу из облака Anthropic, поэтому нужен публичный
адрес с HTTPS на порту 443. Здесь всё для этого: MCP-сервер в Docker и Caddy,
который сам получает и продлевает сертификат. Вход защищён OAuth: при
подключении вы один раз вводите пароль сервера.

## Что понадобится

- VPS с Docker и открытыми портами 80 и 443.
- Домен (или поддомен) с A-записью на IP сервера.
- Аккаунт Garmin Connect.

## 1. Получить токены Garmin (на своём компьютере)

Garmin часто блокирует вход с IP дата-центров, поэтому входить лучше дома:

```bash
uv run garmin-mcp-auth
```

Команда спросит email, пароль и код MFA и сохранит токены в `~/.garminconnect`.
Пароль Garmin на сервер не попадает — только эти токены (живут около полугода).

## 2. Подготовить сервер

```bash
git clone <адрес вашего репозитория> garmin_mcp
cd garmin_mcp/deploy
cp .env.example .env
mkdir -p data
```

В `.env` укажите домен и пароль для входа (не короче 12 символов):

```bash
openssl rand -base64 24   # сгенерировать пароль
```

Скопируйте токены Garmin со своего компьютера:

```bash
# на своём компьютере
scp -r ~/.garminconnect user@server:garmin_mcp/deploy/data/garminconnect
```

## 3. Запустить

```bash
docker compose up -d --build
docker compose logs -f garmin-mcp
```

Проверка (подставьте свой домен):

```bash
curl https://garmin.example.com/healthz   # ok
curl https://garmin.example.com/readyz    # {"status":"ready"} — вход в Garmin удался
curl -i -X POST https://garmin.example.com/mcp   # 401 — без входа доступа нет
```

Если `/readyz` отвечает `failed`, токены Garmin не подошли: повторите шаг 1 с
`--force-reauth`, скопируйте их заново и выполните `docker compose restart garmin-mcp`.

## 4. Подключить Claude

1. В claude.ai или Claude Desktop: Customize → Connectors → «+» → Add custom connector.
2. URL: `https://<ваш домен>/mcp`. Остальное не трогайте.
3. Нажмите Connect: откроется страница входа сервера, введите пароль из `.env`.

Коннектор привязан к аккаунту Claude, а не к устройству; после добавления
проверьте, что он появился в мобильном приложении.

## Обслуживание

- **Обновление:** `git pull && docker compose up -d --build`.
- **Смена пароля:** измените `.env`, затем `docker compose up -d`. Уже выданные
  токены продолжают работать; чтобы отозвать их все, удалите
  `data/oauth/oauth_state.json` и перезапустите сервер.
- **Токены Garmin истекли** (инструменты отвечают ошибкой авторизации):
  повторите шаги 1 и копирование, затем перезапустите контейнер.
- **Меньше инструментов:** `GARMIN_TOOL_PROFILE` в `.env` (например `minimal`).

В `data/` лежат токены Garmin и состояние OAuth. Каталог исключён из git и из
сборки образа; не публикуйте его и делайте резервную копию по желанию.
