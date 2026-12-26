"""PostgreSQL connection helper."""

import os

import psycopg
from dotenv import load_dotenv
from psycopg.rows import dict_row

load_dotenv()


def get_connection():
    database_url = os.getenv("DATABASE_URL")
    if not database_url:
        raise RuntimeError("DATABASE_URL is not set")
    # main.py reads rows by column name, so return them as dictionaries.
    return psycopg.connect(database_url, row_factory=dict_row, connect_timeout=10)