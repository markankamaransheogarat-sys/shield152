# Деплой «Щит-152» на российский VPS (Selectel / Timeweb / REG.RU / Yandex Cloud)

Чтобы сервис полностью соответствовал **ч. 5 ст. 18 152-ФЗ** (первичная локализация ПДн в РФ) и напрямую без прокси открывал `egrul.nalog.ru` и `pd.rkn.gov.ru`, боевой инстанс должен работать на сервере в российском ЦОД.

## 1. Требования к серверу
- OS: Ubuntu 24.04 LTS / Debian 12
- RAM: от 2 ГБ (+ 2 ГБ swap для Chromium сканера)
- Открытые порты: `22/tcp`, `80/tcp`, `443/tcp`
- Домен `.ru` / `.рф` с A-записью на IP сервера

## 2. Установка Node.js 22 и Chromium
```bash
apt update && apt install -y curl git nginx certbot python3-certbot-nginx ufw
curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
apt install -y nodejs
useradd --system --home /opt/shield152 --shell /usr/sbin/nologin shield152
```

## 3. Развёртывание приложения
```bash
git clone https://github.com/markankamaransheogarat-sys/shield152.git /opt/shield152
cd /opt/shield152
npm ci
npm run build
npx playwright-core install chromium
npx playwright-core install-deps chromium
mkdir -p /opt/shield152/data
chown -R shield152:shield152 /opt/shield152
```

## 4. Настройка `.env`
```bash
cp /opt/shield152/.env.example /opt/shield152/.env
```
Обязательно укажите в `/opt/shield152/.env`:
- `NODE_ENV=production`
- `PUBLIC_BASE_URL=https://shield152.ru`
- `ALLOW_DEMO_AUTH_CODE=false` (при подключённом SMTP/уведомлении) и `ALLOW_DEMO_BILLING=false`
- `DADATA_API_KEY` и `TELEGRAM_BOT_TOKEN`
- `YOOKASSA_SHOP_ID` и `YOOKASSA_SECRET_KEY` (в кабинете ЮKassa укажите URL вебхуков: `https://shield152.ru/api/v1/billing/yookassa-webhook`)
- Реквизиты поставщика (`SUPPLIER_NAME`, `SUPPLIER_INN`, `SUPPLIER_BANK`, `SUPPLIER_BIK`, `SUPPLIER_ACCOUNT`, `SUPPLIER_CORR_ACCOUNT`) для печатных Б2Б-счетов.

Проверьте путь до бинарника Chromium (`CHROMIUM_PATH`) командой:
```bash
find /root/.cache/ms-playwright /home -name chrome -type f 2>/dev/null
```
Если кэш Chromium ставился под `root`, перенесите его или установите под пользователем `shield152` (`PLAYWRIGHT_BROWSERS_PATH=/opt/shield152/data/ms-playwright`), чтобы unit `ProtectHome=true` имел к нему доступ!

## 5. Systemd + Nginx + TLS
```bash
cp /opt/shield152/deploy/shield152.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now shield152

cp /opt/shield152/deploy/nginx.shield152.conf /etc/nginx/sites-available/shield152
# Замените shield152.ru на ваш домен внутри nginx.shield152.conf
ln -s /etc/nginx/sites-available/shield152 /etc/nginx/sites-enabled/
nginx -t && systemctl reload nginx
certbot --nginx -d shield152.ru -d www.shield152.ru
```

## 6. Проверка перед продажами («сапожник с сапогами»)
1. Подайте уведомление об обработке ПДн в РКН от своего ИП/ООО.
2. Укажите свои реальные ИНН/ОГРН в подвале `public/index.html` и подключите собственный `shield.js`.
3. Прогоните `https://shield152.ru` через свой же сканер — оценка должна быть **100/100**.
