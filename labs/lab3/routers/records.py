import sqlite3
from typing import Literal

from fastapi import APIRouter, HTTPException, Path, Query, Response, status

from labs.lab3.config import VALUE_MAX, VALUE_MIN
from labs.lab3.database import get_connection
from labs.lab3.repository import (
    create_record,
    create_records_bulk,
    delete_record,
    get_category_by_id,
    get_record_by_id,
    get_records,
    update_record,
)
from labs.lab3.schemas import RecordCreate, RecordRead, RecordReplace

router = APIRouter(prefix="/records", tags=["Records"])


@router.get("", response_model=list[RecordRead])
def read_records(
    category_id: int | None = Query(default=None, gt=0),
    status: Literal["new", "in_progress", "done"] | None = None,
    min_value: float | None = Query(default=None, ge=VALUE_MIN, le=VALUE_MAX),
    q: str | None = Query(default=None, min_length=1, max_length=120),
    limit: int = Query(default=5, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
):

    return get_records(
        category_id=category_id,
        status=status,
        min_value=min_value,
        q=q,
        limit=limit,
        offset=offset,
    )


@router.get("/{record_id}", response_model=RecordRead)
def read_record(record_id: int = Path(gt=0)):

    record = get_record_by_id(record_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Record not found"
        )
    return record


@router.post("", response_model=RecordRead, status_code=status.HTTP_201_CREATED)
def add_record(record: RecordCreate):
    category = get_category_by_id(record.category_id)

    if category is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Category not found"
        )

    try:
        new_record = create_record(
            code=record.code,
            title=record.title,
            category_id=record.category_id,
            value=record.value,
            status=record.status,
        )
    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Record with this code already exists",
        ) from None

    return new_record


@router.put("/{record_id}", response_model=RecordRead)
def replace_record(record: RecordReplace, record_id: int = Path(gt=0)):

    if get_record_by_id(record_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Record not found"
        )
    if get_category_by_id(record.category_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Category not found"
        )

    try:
        updated_record = update_record(
            record_id=record_id,
            code=record.code,
            title=record.title,
            category_id=record.category_id,
            value=record.value,
            status=record.status,
        )
    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Record with this code already exists",
        ) from None

    return updated_record


@router.delete("/{record_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_record(record_id: int = Path(gt=0)):

    deleted = delete_record(record_id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Record not found"
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/bulk", response_model=list[RecordRead], status_code=status.HTTP_201_CREATED
)
def add_records_bulk(records: list[RecordCreate]):
    for record in records:
        if get_category_by_id(record.category_id) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Category {record.category_id} not found",
            )

    connection = get_connection()
    try:
        created_records = create_records_bulk(
            connection, [record.model_dump() for record in records]
        )

        connection.commit()

    except sqlite3.IntegrityError:
        connection.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Duplicate record code or database constraint violation",
        ) from None
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()

    return created_records
