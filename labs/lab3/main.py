from contextlib import asynccontextmanager

from fastapi import FastAPI

from labs.lab3.config import DOMAIN_NAME
from labs.lab3.database import initialize_database
from labs.lab3.routers.categories import router as categories_router
from labs.lab3.routers.records import router as records_router
from shared.student import (
    GROUP_NAME,
    STUDENT_NAME,
    VARIANT_NUMBER,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    yield


app = FastAPI(title=DOMAIN_NAME, lifespan=lifespan)


@app.get("/")
def root():
    return {
        "status": "ok",
        "message": "This is the main page of this API. Here are some things to look at",
        "categories": "/categories",
        "records": "/records",
        "read about API structure": "/docs",
    }


@app.get("/ping")
def ping():
    return {"status": "ok"}


@app.get("/student")
def get_student():
    return {
        "student_name": STUDENT_NAME,
        "group_name": GROUP_NAME,
        "variant_number": VARIANT_NUMBER,
    }


app.include_router(categories_router)
app.include_router(records_router)
