import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .database import Base, SessionLocal, engine
from .routers import alerts, dashboard, devices, incidents, ingest
from .services.seed import seed


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(engine)
    if os.getenv("TRINETRA_MOCK", "true").lower() == "true":
        with SessionLocal() as db:
            seed(db)
    yield


app = FastAPI(title="TRINETRA API", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "https://trinetraai-jmtn.onrender.com",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(dashboard.router)
app.include_router(devices.router)
app.include_router(alerts.router)
app.include_router(incidents.router)
app.include_router(ingest.router)


@app.get("/api/health", tags=["system"])
def health():
    return {"status": "ok"}
