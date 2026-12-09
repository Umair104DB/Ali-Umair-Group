# Ali Umair Group private shop management app

A local Flask and SQLite starter application for a multi-shop business. It includes owner, manager, and worker roles, product inventory, customer khata, sales, expenses, daily reports, and activity logs.

## Important privacy and deployment details

- This starter runs on `127.0.0.1`, so it is only reachable from the computer running it.
- For shops in different locations to share data, you need a private network connection to one shared host, or a private VPN and a server that is not publicly exposed. Do not expose the Flask development server directly to the internet.
- Before using real business data, arrange encrypted remote access, reliable backups, and production hosting/security review. SQLite is suitable for a small prototype. For concurrent multi-shop use, PostgreSQL is a better production database.
- This app does not send reports by email or WhatsApp. Daily reports are available in the Reports page and can be printed from the browser.
- Amounts are stored as paisa integers to avoid common floating point rounding issues.

## Requirements

Python 3.10 or newer and internet access for installing Flask once.

## Windows setup

1. Extract the ZIP to a folder such as `C:\\KhataFlow`.
2. Open that folder in VS Code.
3. Double-click `run_windows.bat`, or open a terminal in the folder and run:

   ```powershell
   py -3 -m venv .venv
   .venv\\Scripts\\Activate.ps1
   python -m pip install -r requirements.txt
   python app.py
   ```

4. Open `http://127.0.0.1:5000/setup` in your browser.
5. Create the first owner account. Use a unique username and a password with at least 10 characters.
6. Sign in, open Shops, create your shops, then open Users to create manager accounts.
7. Managers sign in and create worker accounts for their own shop.
8. Start adding products and customers, then record sales and expenses.

If PowerShell blocks activation, use `run_windows.bat`, which uses the virtual environment without requiring manual activation.

## macOS / Linux

Run `chmod +x run_mac_linux.sh`, then `./run_mac_linux.sh`. Open `http://127.0.0.1:5000/setup`.

## Using it on a phone

When running on a computer, `127.0.0.1` only works on that computer. To access it from another device, the application needs a shared host and private network routing. Do not simply change the host to `0.0.0.0` on a public or untrusted network. For separate locations, use a private VPN such as a managed WireGuard/Tailscale setup to connect the devices to a private server, and deploy behind a production WSGI server with HTTPS. Ask a trusted administrator to configure this before entering real customer or financial data.

## Main workflow

- Owner: create shops, create managers, see all-shop reports.
- Manager: add products, adjust stock, deactivate products, create workers, manage customers, record sales and expenses.
- Worker: view inventory and customers, record sales, expenses, and khata entries. Workers cannot change inventory records or create accounts in this starter.
- Credit sale: select a customer and choose Credit. The app reduces stock and adds the amount to customer khata.
- Customer payment: open Customers, select Khata, and record a Payment.
- Reports: choose a date to see shop-wise sales, cash sales, credit sales, expenses, and number of sales.
- Activity: view recent account and transaction activity.


## Public Ali Umair Group product website

- Open the public product catalogue at `http://127.0.0.1:5000/store`.
- Sign in to the private app and open Products to add products for each shop. The owner chooses a shop; a manager can add products only for their own shop.
- Product name, category, price, description, stock, and an optional JPG/PNG/WEBP photo are stored in the existing database. Active products are automatically listed on the public catalogue.
- Use the `Preview public website` link on the Products page to see the customer-facing catalogue. The catalogue has animated product cards, search, shop filters, mobile-responsive layout, and a product enquiry button when a business WhatsApp number is configured.
- Optional: set `PUBLIC_CONTACT_WHATSAPP` in `.env` to your business WhatsApp number in international digits, for example `923001234567`. Do not include `+`, spaces, or dashes. This creates product enquiry links; it does not integrate the WhatsApp API.
- Product photos are saved under `static/uploads/products/`. Back up this folder along with `khataflow.db`.
- This catalogue displays products and prices; it does not accept online payments, reserve stock, or place orders.
- For customers to access the website outside your computer, deploy the Flask app on a host with HTTPS and persistent storage. Back up the database and uploaded images before deployment. Do not use a temporary filesystem for product images or SQLite data.

## Performance with large data

- The app creates database indexes automatically the first time it starts after this update (takes a few seconds; the database file grows because indexes are stored in it). Do not interrupt that first start.
- The database now runs in WAL mode, so you will also see `khataflow.db-wal` and `khataflow.db-shm` files next to it. This is normal and is what lets many users work at once.
- Customer lists and khata histories are paged (50 to 100 rows per page) and searched on the server, so they stay fast with hundreds of thousands of records.
- `waitress` (in requirements.txt) is used automatically as a multi-user server. Run `pip install -r requirements.txt` once after updating.

## Backups

Stop the application and copy `khataflow.db` (and `khataflow.db-wal` / `khataflow.db-shm` if present) to a secure backup location. Keep backups encrypted and restrict access. Test restoring a backup before relying on the system.

## Current starter limitations

- English interface with a language switch placeholder for future Urdu translation.
- WhatsApp API messaging is not integrated yet. SMS sending requires a compatible gateway and environment configuration.
- No product purchase/supplier module, refunds, cash drawer reconciliation, or export to Excel yet.
- No built-in password reset. The owner should keep credentials safe.
- This is a working starter, not a production-audited financial system.


## Owner combined khata across shops

- Each manager sees the khata records for customers in their own shop only.
- The owner can open Combined khata from the Customers page. Records are grouped across shops by matching normalized phone numbers. Customers without a phone number are not merged by name. Check that matching phone numbers belong to the same person before relying on a combined balance.
- The owner can also open each shop's separate ledger.

## SMS integration

The app includes SMS buttons for payment reminders, khata statements, custom messages, combined owner khata, sales receipts, and payment confirmations. It records send attempts in the Messages page. SMS delivery will not work until you configure a compatible gateway.

For local Windows testing, copy `.env.example` to `.env` and fill in the real values. The app loads `.env` automatically. On a cloud host, set these values in the host environment settings instead:

- `SMS_API_URL`: the SMS provider's HTTPS API endpoint.
- `SMS_API_TOKEN`: the provider's API token.
- `SMS_SENDER_ID`: your approved sender ID.

The included adapter sends a JSON POST request with `to`, `sender`, and `message` fields, using `Authorization: Bearer <token>`. Your chosen provider must support that request format, or `send_sms_via_gateway()` in `app.py` must be adapted to the provider's documented API. Never commit API tokens to GitHub.

Customers must have a phone number and recorded SMS consent before the app attempts to send. Existing customers default to no consent after the database migration. Update consent only after the customer has agreed. The Messages page shows provider acceptance or failure, not guaranteed mobile delivery.
