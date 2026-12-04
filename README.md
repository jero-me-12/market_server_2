Samy Digital Marketing Web Application

A lightweight local-marketplace web app — an Instagram-style feed where users sign up, post items for sale, and buyers can like, save, comment on, and message sellers about listings. Built as a single-page HTML/JS frontend backed by a Flask + SQLite API.

## Features

- **Browse & search** — Instagram-style scrollable feed of listings with search and category filters (General, Furniture, Electronics, Clothing, Vehicles, Other), plus a fixed bottom navigation bar (Home / Browse / Post)
- **Accounts** — email/password signup and login, with an optional profile picture
- **Password recovery** — forgot-password flow with a reset code (currently shown in-app; swap in an email/SMS provider for production)
- **Post items** — title, price (UGX), category, description, location, contact (phone/WhatsApp), and a photo (from gallery or camera)
- **Edit & delete your items** — update any of your posted items' details or remove them from your Profile page
- **Item details** — tap an item for a full detail view with location, contact info, likes, and comments
- **Engagement** — like, save, and comment on items; tap any photo to view it full-screen
- **Contact sellers** — buyers can message a seller directly from an item's page
- **Profile page** — view your own posted items, saved items, and messages from buyers; edit or delete a listing
- **Settings → My Account** — notification/privacy toggles plus a consolidated account section: change/reset password, become an agent, logout, delete account
- **Become an Agent** — a simple application form for people who want to represent YourMarket in their area
- **Sponsored ads carousel** — rotating promo banners on the marketplace page
- **Share** — share a listing via WhatsApp
- **Smooth page transitions** — animated fade/slide between screens instead of instant jumps

## Tech stack

- **Frontend:** a single `index.html` file — vanilla HTML/CSS/JS, no build step or framework
- **Backend:** Python 3 + Flask, SQLite for storage, Werkzeug for password hashing
- **Auth:** simple bearer tokens (no sessions/cookies)

## Project structure

```
.
├── index.html       # Entire frontend (markup, styles, and JS)
├── app.py             # Flask API + SQLite setup
├── marketplace.db     # SQLite database (created automatically on first run)
└── uploads/           # Uploaded item photos and avatars (created automatically)
```

## Getting started

### Requirements
- Python 3.9+
- `flask` and `werkzeug` (`pip install flask werkzeug`)

### Run the backend
```bash
python3 app.py
```
This creates `marketplace.db` and the `uploads/` folder on first run, then starts the API at `http://127.0.0.1:5000`.

### Run the frontend
`index.html` is a static file that talks to the API at `http://127.0.0.1:5000` (see `API_BASE` near the top of its `<script>` block). Open it directly in a browser, or serve it with any static file server, e.g.:
```bash
python3 -m http.server 8000
```
then visit `http://127.0.0.1:8000/index.html`.

> If you deploy the API somewhere other than `127.0.0.1:5000`, update `API_BASE` in `index.html` to match.

## API reference

All endpoints are prefixed with `/api`. Authenticated endpoints expect `Authorization: Bearer <token>`.

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/signup` | Create an account (JSON or multipart with an `avatar` file) |
| POST | `/api/login` | Log in, returns a bearer token |
| POST | `/api/forgot-password` | Request a password reset code |
| POST | `/api/reset-password` | Reset password using the code |
| GET | `/api/me` | Current user's profile, items, saved items, and messages *(auth)* |
| DELETE | `/api/me` | Delete the current account and all its data *(auth)* |
| GET | `/api/items` | List items (supports `?search=` and `?category=`) |
| GET | `/api/items/<id>` | Get a single item |
| POST | `/api/items` | Create a new item — title, price, category, description, location, contact, image_url *(auth)* |
| PUT | `/api/items/<id>` | Edit your own item *(auth)* |
| DELETE | `/api/items/<id>` | Delete your own item *(auth)* |
| POST | `/api/items/<id>/contact` | Send a message to the seller |
| GET | `/api/items/<id>/messages` | View messages for your item *(auth, seller only)* |
| POST | `/api/items/<id>/like` | Toggle a like *(auth)* |
| POST | `/api/items/<id>/save` | Toggle a save *(auth)* |
| GET | `/api/items/<id>/comments` | List comments on an item |
| POST | `/api/items/<id>/comments` | Add a comment *(auth)* |
| POST | `/api/upload` | Upload an image, returns its URL *(auth)* |
| GET | `/uploads/<filename>` | Serve an uploaded image |
| POST | `/api/agent-apply` | Submit a "become an agent" application |
| GET | `/api/ads` | Sponsored ad banners for the carousel |
| GET | `/api/health` | Health check |

## Notes

- CORS is wide open (`Access-Control-Allow-Origin: *`) for local development — tighten this before deploying publicly.
- `debug=True` is enabled in `app.py`; turn this off in production.
- Password reset codes are currently returned directly in the API response rather than emailed/texted — this is a placeholder until an email/SMS provider is wired up.
