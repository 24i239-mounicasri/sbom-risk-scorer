import os
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
from sqlalchemy.pool import StaticPool

# Retrieve database URL from environment; fallback to sqlite locally
DATABASE_URL = os.getenv("DATABASE_URL")
if not DATABASE_URL:
    # Use SQLite in-memory or file-based for local fallback
    DATABASE_URL = os.getenv("DATABASE_URL_SQLITE", "sqlite:///./app.db")

# Detect SQLite for special configuration
is_sqlite = DATABASE_URL.startswith("sqlite")

connect_args = {}
if is_sqlite:
    # Required for concurrent threads in SQLite
    connect_args = {"check_same_thread": False}
    # If in-memory, configure pool
    if ":memory:" in DATABASE_URL:
        engine = create_engine(
            DATABASE_URL,
            connect_args=connect_args,
            poolclass=StaticPool
        )
    else:
        engine = create_engine(DATABASE_URL, connect_args=connect_args)
else:
    # PostgreSQL settings
    engine = create_engine(
        DATABASE_URL,
        pool_pre_ping=True,
        pool_size=10,
        max_overflow=20
    )

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
