# Smoke test checklist

1. Start the app and open `/setup`.
2. Create the first owner account.
3. Add two shops.
4. Create a manager for each shop.
5. Sign out and sign in as a manager. Confirm only that shop's records are visible.
6. Create a worker as the manager. Confirm the worker cannot access Accounts or modify product inventory.
7. Add a product and customer.
8. Record a cash sale. Confirm stock decreases.
9. Record a credit sale for a customer. Confirm stock decreases and customer khata increases.
10. Record a payment in the customer khata. Confirm the balance decreases.
11. Record an expense and open Daily reports for today's date.
12. Review Activity for the logged changes.
