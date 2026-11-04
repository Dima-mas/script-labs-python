from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from labs.lab3.config import VALUE_MAX, VALUE_MIN


class CategoryCreate(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    name: str = Field(min_length=3, max_length=40)


class CategoryRead(BaseModel):
    id: int
    name: str


class RecordCreate(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    code: str = Field(min_length=3, max_length=100)
    title: str = Field(min_length=3, max_length=100)
    category_id: int = Field(gt=0)
    value: float = Field(ge=VALUE_MIN, le=VALUE_MAX, allow_inf_nan=False)
    status: Literal["new", "in_progress", "done"]


class RecordRead(RecordCreate):
    id: int
    category_name: str


class RecordReplace(RecordCreate):
    pass  # no different fields or rules


class RecordBulkCreate(BaseModel):
    records: list[RecordCreate] = Field(min_length=1, max_length=100)
