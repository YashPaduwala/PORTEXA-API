# PORTEXA Portfolio API

FastAPI service for account access and portfolio creation, management, preview, and download. Available themes are **3D Minimal** and **Mono Orbit**.

## Run locally

Use Python 3.12. Install dependencies with `pip install -r requirements.txt`.

Set `DATABASE_URL` to a PostgreSQL connection URL, `TOKEN_SECRET` to a stable random value, and `CORS_ORIGINS` to your frontend origins as a comma-separated list. These can be placed in a local `.env` file.

Start with `uvicorn main:app --reload --host 127.0.0.1 --port 8000`. Visit `/docs` or `/health`. The app creates its own tables on startup.

## Free deployment

1. Create a free PostgreSQL service on Aiven and copy its connection URL.
2. Push this repository to GitHub.
3. In Render, create a Web Service from the repository. Select the Free instance, or use the included `render.yaml` as a Blueprint.
4. Set the build command to `pip install -r requirements.txt` and start command to `uvicorn main:app --host 0.0.0.0 --port $PORT`.
5. Set `DATABASE_URL`, `TOKEN_SECRET`, and `CORS_ORIGINS` in Render's environment settings. Select Python 3.12.
6. Deploy and open `/health` on the Render URL. Point the frontend at that URL.

Render's free web services sleep after inactivity and have usage limits. The database is hosted separately so records survive backend restarts. This setup starts with fresh PostgreSQL tables and does not migrate Railway data.

## API

- `POST /api/auth/signup` and `POST /api/auth/login` return a Bearer access token.
- Authenticated clients manage portfolios under `/api/portfolios`.
- `GET /api/themes` lists themes.
- Public portfolios are available under `/api/public/portfolios/{id}), with HTML download at `/api/public/portfolios/{id}/download`.
