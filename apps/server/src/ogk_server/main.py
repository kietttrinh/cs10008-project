from fastapi import FastAPI

app = FastAPI(title="OGK server", version="0.1.0")

@app.get("/healthz")
async def healthz() -> dict[str, str]:
    """liveness check: answer as long as the process is running."""
    return{"status": "ok"}