# Shop POS – upgraded edition

A Flask + SQLite point-of-sale application for small shops. Amounts are stored as numeric MWK values.

## Run locally
1. Install Python 3.10 or newer.
2. Open a terminal in this folder.
3. Run `python -m venv .venv`
4. Activate it:
   - Windows: `.venv\\Scripts\\activate`
   - macOS/Linux: `source .venv/bin/activate`
5. Run `pip install -r requirements.txt`
6. Run `python app.py`
7. Open `http://127.0.0.1:5000` and register the first shop owner.

## Included
- Shop registration, owner and worker accounts, hashed passwords
- CSRF protection and role-based access
- Product create/edit/delete, images, barcode field and stock restocking history
- Phone-camera barcode scanning (browser needs camera permission and HTTPS, except localhost)
- Cart, server-side price/stock validation and atomic sale recording
- Printable receipts, transaction history, date filters and CSV export
- Daily totals, estimated profit, payment breakdown, low-stock report and WhatsApp share link
- Password change and basic Chichewa labels

## Important limitations
- Airtel Money and TNM Mpamba selections record the payment method only. They do not verify or collect a mobile-money payment.
- Camera barcode scanning uses an external JavaScript library and needs internet access to load that library.
- The app does not yet provide offline sale synchronisation, SMS/OTP password recovery, automated WhatsApp sending, or multi-shop central administration.
- Profit is an estimate based on the current product cost saved at the time of sale; it excludes rent, transport, wages and other overheads.
- This is a project-ready baseline, not a security-certified production service. Before public deployment, configure a persistent secret key, HTTPS, backups, monitoring, and a secure database/storage strategy.

## Environment variables
- `SECRET_KEY`: set a long random secret in deployment.
- `SHOP_POS_DATABASE`: optional SQLite database path.
- `PORT`: optional web server port.
- `COOKIE_SECURE=1`: set when served over HTTPS.

## Existing database
The app uses the same `shop.db` location as the original project by default and adds the missing `product_name` column to sale_items when required. Back up your original `shop.db` before upgrading.

