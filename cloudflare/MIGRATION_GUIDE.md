# Zovio Migration Guide: Railway → Cloudflare Workers + Durable Objects + R2

Target Cloudflare account: `mahapatrasubhan07@gmail.com` (`c05646ceff6d30fd210bc9f053870be5`).

## 1. Authenticate Wrangler Locally
```powershell
npx wrangler login
npx wrangler whoami
```

## 2. Validate & Deploy the Edge Worker + Durable Objects + Static Assets
```powershell
npm run cf:dry-run
npm run cf:deploy
```
This deploys:
- `public/` static web UI directly to Cloudflare Edge (`env.ASSETS`)
- `ZovioRealtimeHub` SQLite Durable Object (WebSocket Hibernation API for real-time signaling and room fan-out)
- `ZovioBillingSession` SQLite Durable Object (checkout session persistence)
- SpendTrace-grade Razorpay verification endpoints (`/api/razorpay/config`, `/api/razorpay/create-order`, `/api/razorpay/verify-payment`)

## 3. Enable R2 for Encrypted Media Storage
1. Open Cloudflare Dashboard → **R2 Object Storage** → enable R2 on account `c05646ceff6d30fd210bc9f053870be5` (10 GB/month free tier, zero egress fees).
2. Create the bucket:
   ```powershell
   npx wrangler r2 bucket create zovio-media
   ```
3. Uncomment the `r2_buckets` block in `wrangler.jsonc` and re-run `npm run cf:deploy`.

## 4. Set Production Secrets (Never Commit Secrets)
```powershell
npx wrangler secret put RAZORPAY_KEY_SECRET
npx wrangler secret put GEMINI_API_KEY
# Optional during zero-downtime cutover before Railway expires:
npx wrangler secret put LEGACY_ORIGIN_URL
```

## 5. Switch to Live Razorpay Keys When Ready
Update `RAZORPAY_KEY_ID` in `wrangler.jsonc` (and `.env` if running Node locally) from `rzp_test_TzXvVUr1oeHz60` to `rzp_live_...`, and set `RAZORPAY_KEY_SECRET` via `wrangler secret put`.
Live Mode strictly refuses activation unless `RAZORPAY_KEY_SECRET` is configured and passes constant-time HMAC-SHA256 + Razorpay Payments API amount/status/currency/order verification.
