# Deployment guide

## Local development
Use the Python virtual environment and Uvicorn commands in the README. The development server binds to localhost by default.

## Docker Compose
```bash
docker compose up --build -d
docker compose ps
docker compose logs -f cyberagent-x
```
Open http://127.0.0.1:8000. The compose file publishes the service only on loopback and stores SQLite data in a named volume.

Stop:
```bash
docker compose down
```
Keep data:
```bash
docker compose down
```
To remove persisted data as well (destructive):
```bash
docker compose down -v
```

## Production warning
The current API does not implement user authentication or role-based access control. Do not publish it to the internet or bind the container port to a public interface. Before production deployment, add an authenticated reverse proxy or application authentication, TLS, RBAC, secret redaction, database migrations, backups, monitoring, and a security review.
