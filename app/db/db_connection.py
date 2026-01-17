from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from aws_secrets import get_secret
from typing import AsyncGenerator
import os
from dotenv import load_dotenv
load_dotenv()
environment = os.getenv('environment')

# loading secrets from aws in production
if environment == 'production':

    secrets = get_secret()

    PG_USER = secrets["PG_USER"]
    PG_PASSWORD = secrets["PG_PASSWORD"]
    PG_HOST = secrets['PG_HOST']
    PG_PORT = secrets["PG_PORT"]
    PG_DB = secrets["PG_DB"]

    DB_URL = f"postgresql+asyncpg://{PG_USER}:{PG_PASSWORD}@{PG_HOST}:{PG_PORT}/{PG_DB}"

# loading environment variables for development
if environment == 'development':
    PG_USER = os.getenv("PG_USER")
    PG_PASSWORD = os.getenv("PG_PASSWORD")
    PG_HOST = os.getenv('PG_HOST')
    PG_PORT = os.getenv("PG_PORT")
    PG_DB = os.getenv("PG_DB")

    DB_URL = f"postgresql+asyncpg://{PG_USER}:{PG_PASSWORD}@{PG_HOST}:{PG_PORT}/{PG_DB}"


engine = create_async_engine(url=DB_URL)
async_session_maker = async_sessionmaker(engine, expire_on_commit=False)


async def get_db_connection() -> AsyncGenerator[AsyncSession, None]:
    async with async_session_maker() as async_sesion:
        yield async_sesion
