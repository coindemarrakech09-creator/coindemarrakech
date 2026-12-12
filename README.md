# Coin De Marrakech — Version 3 (Development Demo)

This is the V3 working package, based on the existing V2 project. It contains the multilingual public site, an interactive 2.5D table explorer, delivery/reservation builders, and a visual admin dashboard.

## Languages
Arabic, Italian, French, English, and Spanish. Text fields are represented as per-language values in the content data and can be edited in the admin dashboard.

## Run locally
Requirements: Node.js 20+ and npm.

1. Copy `.env.example` to `.env`.
2. Set a unique `SESSION_SECRET` (32+ characters), `ADMIN_USERNAME`, and `ADMIN_PASSWORD` (14+ characters).
3. Run `npm install`.
4. Run `npm start`.
5. Open `http://localhost:3000`; admin: `http://localhost:3000/admin/`.

Never commit `.env`, real passwords, API tokens, or customer data.

## Important deployment status
This package currently uses SQLite and local disk uploads in its Express server. Those are suitable for local development, but they are **not production-persistent on Vercel serverless functions**. Do not deploy this package to Vercel as a production ordering/reservation system until the database and media storage are migrated to managed persistent services and the API/session layer is adapted and tested for Vercel.

GitHub stores the source code; GitHub Pages cannot run this Node.js server. Vercel can host the application after the required serverless/database/storage migration.

## Delivery configuration
The Google Maps short link supplied for the restaurant is prefilled as an editable placeholder. Driving-distance delivery remains unavailable until the owner enters verified numeric restaurant latitude/longitude in the admin dashboard. The 10 km limit is based on driving route distance.

## Demo data
Menu prices are sample values and must be confirmed by the restaurant. Replace demo media with approved restaurant photos/videos in the admin dashboard. The generated image is a concept visual, not a photograph of the actual restaurant or its dishes.

## Tests
Run `npm test` for JavaScript syntax checks. This does not replace live integration, concurrency, security, or production deployment testing.
