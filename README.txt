PERUZA BOTHOST GATEWAY V3 — TELEGRAM + BITRIX24
================================================

Главный файл: index.js
Команда запуска: npm start
Порт: 3000 (или автоматический PORT от BotHost)

Обязательные переменные:
BOT_TOKEN=новый токен BotFather
CHAT_ID=id чата или группы
ALLOWED_ORIGINS=https://rena-tlt.ru,https://www.rena-tlt.ru
SITE_ID=peruza-rus-2026

Bitrix24:
BITRIX24_WEBHOOK=https://portal.bitrix24.ru/rest/USER_ID/SECRET/
BITRIX24_ASSIGNED_BY_ID=необязательно
BITRIX24_SOURCE_ID=WEB
BITRIX24_STATUS_ID=NEW

GET /health — проверка состояния.
POST /lead — приём заявки.

Логика доставки:
- заявка создаётся в Bitrix24;
- уведомление отправляется в Telegram;
- если один канал временно упал, второй всё равно сохраняет заявку;
- ошибка возвращается только если не сработал ни один канал.

Секрет webhook и токен Telegram нельзя хранить в публичном сайте.
