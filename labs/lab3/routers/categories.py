import sqlite3

from fastapi import APIRouter, HTTPException, Response, status

from labs.lab3.repository import create_category, delete_category, get_categories
from labs.lab3.schemas import CategoryCreate, CategoryRead

router = APIRouter(prefix="/categories", tags=["Categories"])


@router.get("", response_model=list[CategoryRead])
def read_categories():
    return get_categories()


@router.post("", response_model=CategoryRead, status_code=status.HTTP_201_CREATED)
def add_category(category: CategoryCreate):
    try:
        category_id = create_category(category.name)
    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Category already exists"
        ) from None

    return {"id": category_id, "name": category.name}


@router.delete("/{category_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_category(category_id: int):
    try:
        deleted = delete_category(category_id)
    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Category is used by existing records",
        ) from None

    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Category not found"
        )

    return Response(status_code=status.HTTP_204_NO_CONTENT)
